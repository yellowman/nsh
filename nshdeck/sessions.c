/*
 * Copyright (c) 2026 Chris Cappuccio <chris@nmedia.net>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * session: the web users logged in, each with a connection to nshd and a
 * token its cookie carries. It trusts nothing front sends, delays a name
 * or address that keeps failing to log in, and checks one login per name
 * or address at a time. A user's requests go to nshd one at a time, and
 * session writes JSON but never parses it. A page's terminals, nsh on
 * ptys, share one stream, which resumes from the last DECK_REPLAY bytes.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <event.h>
#include <fcntl.h>
#include <imsg.h>
#include <resolv.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "nshd.h"
#include "facts.h"
#include "nshdeck.h"
#include "stringlist.h"
#include "kfacts.h"
#include "tables.h"

#define DECK_QUEUE	16		/* a user's requests waiting, at most */
#define DECK_OUTPUT	(1024 * 1024)	/* what nshd printed, kept, at most */
#define DECK_CHUNK	8192		/* JSON bytes per message to front */
#define DECK_FAILS	512		/* names and addresses counted */
#define DECK_QUIET	10		/* seconds between log lines, at least */
#define DECK_TRIES	5		/* failed logins in a row before a wait */
#define DECK_WAIT	60		/* longest wait, in seconds */
#define DECK_FORGET	(15 * 60)	/* idle seconds before a count resets */
#define DECK_PTY	3072		/* maximum nsh output read at once, */
					/* which is 4096 bytes in base64 */
#define DECK_TYPED	(64 * 1024)	/* what was typed to a terminal, */
					/* not yet written to it, at most */
#define DECK_FOLLOW	30		/* seconds a terminal waits for its */
					/* open, then its page's stream, */
					/* before it ends */
#define DECK_PAGES	DECK_TERMINALS	/* a user's pages, at most */
#define DECK_CWINDOW	(DECK_WINDOW / DECK_TERMINALS)	/* a terminal's */
					/* events front has not written */
#define DECK_REPLAY	(128 * 1024)	/* a page's events kept, at most */
#define DECK_FRAME	750		/* a frame's bytes typed, at most: */
					/* 1000 characters of base64 */
#define DECK_PAST	(64 * 1024)	/* a log's text kept for a new */
					/* stream, at most */
#define DECK_LOGS	4		/* the logs a stream may follow */
#define DECK_LABEL	(NSHD_VMNAME + sizeof(" \302\267 console"))
					/* a terminal's label, with its NUL */

/* a literal, to JSON j */
#define J(j, s)		j_raw((j), (s), sizeof(s) - 1)

/* JSON, as it is written, until it is sent */
struct jbuf {
	char			*p;
	size_t			 len;
	size_t			 size;		/* allocated size of p */
};

/* how far a user's login is */
enum { U_CONNECT, U_HELLO, U_LOGIN, U_READY };

/* how far a show asked of nshd's shows is; RO_DONE once it ended */
enum { RO_NONE, RO_CONNECT, RO_HELLO, RO_SHOW, RO_DONE };

/* a request of a user's, waiting or answered, or session's own watch */
struct pending {
	TAILQ_ENTRY(pending)	 entry;
	uint32_t		 id;		/* front's id; 0 for a watch */
	int			 gone;		/* front's client is gone */
	struct deck_request	 r;
	char			*text;		/* setrules' rules, a stage's */
	size_t			 textlen;	/* lines */
	size_t			 textoff;	/* bytes sent to nshd */
	struct jbuf		 lines;		/* how a stage's lines went */
	uint32_t		 channel;	/* an open's terminal */
};

/* an event stream of a user's */
struct stream {
	TAILQ_ENTRY(stream)	 entry;
	uint32_t		 id;
	int			 logs;		/* NSHD_WATCH_* it follows */
};

/* a log's text, its last DECK_PAST bytes, from the start of a line */
struct past {
	char			*text;
	size_t			 len;
};

/* a terminal's state */
enum { TS_RESERVED, TS_ASKED, TS_RUNS };

/* a page's event, kept for replay */
struct replay {
	TAILQ_ENTRY(replay)	 entry;
	int64_t			 id;
	uint32_t		 channel;	/* its terminal's */
	int64_t			 prev;		/* the terminal's prior */
						/* event, or 0 */
	size_t			 len;
	char			 text[];
};

/* a user's page, by the name it chose, and its terminals' events */
struct page {
	TAILQ_ENTRY(page)	 entry;
	struct user		*u;
	char			 name[DECK_PAGE + 1];
	uint32_t		 stream;	/* its stream's id, or 0 */
	int64_t			 seq;		/* its last event's number */
	TAILQ_HEAD(, replay)	 replay;
	size_t			 replaylen;
	int			 nterms;
	struct event		 idle;		/* forgets it once it has */
						/* no stream or terminal */
};

/* a user's terminal, on a channel never reused within the login */
struct terminal {
	TAILQ_ENTRY(terminal)	 entry;
	struct user		*u;
	uint32_t		 channel;
	struct page		*page;
	int			 announced;	/* "ready" sent */
	int64_t			 lastev;	/* its last event, or 0 */
	int			 n;		/* its label's number, nsh n */
	int			 rtable;	/* nsh's first table, or -1 */
	int32_t			 rows;		/* its open's size */
	int32_t			 cols;
	int			 state;
	int			 pty;		/* or a relay's socket, or -1 */
	struct event		 ev;
	short			 events;
	struct event		 follow;	/* ends it, if not followed */
	int			 sent;		/* events front has not */
						/* written */
	char			*typed;		/* not yet written to nsh */
	size_t			 typedlen;
	int32_t			 seq;		/* the last frame taken: its */
	u_char			 last[DECK_FRAME];	/* sequence, bytes */
	int			 lastlen;
	int32_t			 lastrows;	/* and size */
	int32_t			 lastcols;
	char			 vm[NSHD_VMNAME];	/* a console's VM, */
						/* else "" */
	uint32_t		 vmid;		/* and its id */
	int			 start;		/* start the VM first */
	char			*said;		/* what nshd printed */
	size_t			 saidlen;	/* starting the VM */
	struct event		 brk;		/* ends a BREAK */
	int			 breaking;	/* a BREAK is on */
	ssize_t			 brkat;		/* where a BREAK waits in */
						/* typed, or -1 */
	int32_t			 lastcontrol;	/* the last frame's */
};

struct user {
	TAILQ_ENTRY(user)	 entry;
	char			 token[DECK_TOKEN + 1];
	char			 name[NSHD_NAME];
	char			 addr[DECK_ADDR];	/* from httpd */
	int			 state;
	int			 perms;
	uint32_t		 connect;	/* the id parent connects for */
	struct deck_pipe	 nshd;
	int			 hasnshd;
	struct deck_pipe	 ro;		/* to nshd's shows, for cur */
	int			 toro;		/* RO_* */
	TAILQ_HEAD(, pending)	 queue;
	int			 nqueue;
	struct pending		*cur;		/* nshd answers it */
	int			 sent;		/* messages front has not written */
	int			 headed;	/* its head sent */
	int			 nrecords;
	struct facts_in		 in;
	struct jbuf		 j;		/* answer JSON for front */
	char			*out;		/* what nshd printed */
	size_t			 outlen;
	int			 lost;		/* some was not kept */
	struct nshd_context	 ctx;
	int			 hasctx;
	struct rows		*cmplt;		/* what a completion has read */
	int			 naming;	/* its names were asked for */
	TAILQ_HEAD(, stream)	 streams;
	struct past		 past[DECK_LOGS];	/* of each log followed */
	TAILQ_HEAD(, terminal)	 terms;
	int			 nterms;
	uint32_t		 channels;	/* the last channel given */
	TAILQ_HEAD(, page)	 pages;
	int			 npages;
	int			 watch;		/* what nshd was asked to watch */
	int			 watching;	/* a watch waits */
	time_t			 used;
};

static TAILQ_HEAD(, user)	 users = TAILQ_HEAD_INITIALIZER(users);
/* the logs, in the order of their watch bits, from NSHD_WATCH_DAEMON */
static const char		*lognames[DECK_LOGS] = { "daemon", "messages",
				    "authlog", "pflog" };
static int			 nusers;
static struct deck_pipe		 toparent, tofront;
static struct {
	uint32_t		 id;
	char			*p;
	size_t			 len;
} incoming;			/* rules for the next setrules request */
static struct event		 ev_idle;
static struct rows		*completing;	/* what kf_names() reads */
/* what a count is for, and how a login ended */
enum { FAIL_NAME = 1, FAIL_ADDR };
enum { EV_FAILED, EV_REFUSED, EV_SUCCEEDED };

static struct fail {
	int			 kind;		/* FAIL_*, or 0: none */
	char			 key[DECK_ADDR];	/* its name or address */
	int64_t			 last;		/* the last failure, in ms */
	int64_t			 until;		/* refused until, in ms */
	int64_t			 logged;	/* last logged, in ms */
	unsigned int		 row;		/* failed in a row */
	unsigned int		 failed;	/* failed, not logged */
	unsigned int		 refused;	/* refused, not logged */
} fails[DECK_FAILS];

static void	 sessions_parent(int, short, void *);
static void	 sessions_front(int, short, void *);
static void	 sessions_nshd(int, short, void *);
static void	 sessions_ro(int, short, void *);
static void	 sessions_idle(int, short, void *);
static void	 request(uint32_t, struct deck_request *);
static void	 login(uint32_t, struct deck_request *);
static void	 connected(uint32_t, int, int);
static void	 logged(struct user *, int32_t);
static void	 next(struct user *);
static void	 ask(struct user *, uint32_t, const void *, size_t);
static void	 rules(struct user *);
static void	 stage(struct user *);
static int	 staged(struct user *, struct imsg *);
static void	 answered(struct user *, int32_t);
static void	 kept(struct user *, const void *, size_t);
static int	 facts(struct user *, struct deck_pipe *, struct imsg *);
static void	 unshown(struct user *, const char *);
static void	 ro_close(struct user *);
static struct deck_pipe *answering(struct user *);
static void	 noticed(struct user *, struct ibuf *);
static void	 log_event(uint32_t, size_t, const void *, size_t);
static void	 past_add(struct past *, const void *, size_t);
static void	 past_free(struct past *);
static void	 rewatch(struct user *);
static void	 reserved(uint32_t, struct user *, struct deck_request *);
static void	 opened(uint32_t, struct user *, struct deck_request *);
static void	 closed(uint32_t, struct user *, struct deck_request *);
static void	 consoles(uint32_t, struct user *, struct deck_request *);
static struct page *page_get(uint32_t, struct user *, const char *);
static struct page *page_stream(uint32_t, struct user **);
static int	 page_send(struct page *, struct terminal *, struct jbuf *);
static void	 page_away(struct user *, struct page *);
static void	 page_idle(struct page *);
static void	 page_forget(int, short, void *);
static void	 page_free(struct user *, struct page *);
static struct terminal *term_channel(struct user *, uint32_t);
static struct terminal *term_named(struct user *, struct deck_request *);
static void	 term_started(struct user *, uint32_t, int32_t);
static void	 term_said(struct terminal *, const char *, size_t);
static void	 term_ready(struct terminal *);
static const char *term_label(struct terminal *, char *, size_t);
static void	 term_unfollowed(int, short, void *);
static void	 term_io(int, short, void *);
static void	 term_out(struct terminal *, const unsigned char *, size_t);
static void	 term_event(struct terminal *);
static void	 term_end(struct user *, struct terminal *, const char *,
		    const char *);
static const char *term_reason(struct terminal *, int32_t);
static ssize_t	term_relay(struct terminal *, int, const u_char *, size_t);
static void	 term_breakat(struct terminal *);
static void	 term_unbreak(int, short, void *);
static void	 typed(uint32_t, struct user *, struct deck_request *);
static void	 gone(uint32_t);
static void	 logout(struct user *, const char *);
static void	 record(void *, const struct facts_template *,
		    const struct facts_value *);
static void	 completed(void *, int, const char *, const char *);
static void	 head(uint32_t, int, int, const char *, int);
static void	 reply(uint32_t, int, const char *, ...)
		    __attribute__((__format__ (printf, 3, 4)));
static void	 j_raw(struct jbuf *, const char *, size_t);
static void	 j_str(struct jbuf *, const char *, size_t);
static void	 j_fmt(struct jbuf *, const char *, ...)
		    __attribute__((__format__ (printf, 2, 3)));
static void	 j_who(struct jbuf *, struct user *);
static int	 j_flush(struct jbuf *, uint32_t);
static void	 j_answer(struct user *);
static void	 j_fields(struct user *);
static void	 failed(const char *, const char *);
static void	 fail_key(const char *, char *, size_t);
static struct fail *fail_find(int, const char *);
static struct fail *fail_add(int, const char *, struct fail *, int64_t);
static void	 fail_log(int, struct fail *[2], const char *, const char *,
		    int64_t);
static int64_t	 msnow(void);
static struct user *user_token(const char *);
static void	 user_free(struct user *);
static void	 pending_free(struct pending *);

__dead void
sessions(int debug, int verbose)
{
	deck_child("session", debug, verbose);
	deck_drop(DECK_USER);
	if (pledge("stdio recvfd tty", NULL) == -1)
		fatal("pledge");

	if (pipe_init(&toparent, 3, sessions_parent, 1) == -1 ||
	    pipe_init(&tofront, 4, sessions_front, 0) == -1)
		fatal(NULL);
	evtimer_set(&ev_idle, sessions_idle, NULL);
	sessions_idle(0, 0, NULL);
	event_dispatch();
	exit(0);
}

/* parent's connections to nshd, each for the request that asked */
static void
sessions_parent(int fd, short event, void *arg)
{
	struct imsg	 imsg;
	int32_t		 serrno;
	int		 n;

	if (pipe_io(&toparent, event) == -1)
		exit(0);
	for (;;) {
		if ((n = imsgbuf_get(&toparent.ibuf, &imsg)) == -1)
			fatalx("parent sent what imsg cannot read");
		if (n == 0)
			break;
		if (imsg_get_type(&imsg) != DECK_CONNECTED ||
		    imsg_get_data(&imsg, &serrno, sizeof(serrno)) == -1)
			fatalx("parent sent imsg %u, which it may not",
			    imsg_get_type(&imsg));
		connected(imsg_get_id(&imsg), imsg_get_fd(&imsg), serrno);
		imsg_free(&imsg);
	}
	pipe_event(&toparent);
}

/* front's requests, and what front says of their clients */
static void
sessions_front(int fd, short event, void *arg)
{
	struct deck_request	 r;
	struct deck_pipe	*from;
	struct terminal		*t;
	struct page		*pg;
	struct imsg		 imsg;
	struct ibuf		 b;
	struct user		*u;
	char			*q;
	uint32_t		 id;
	int			 n;

	if (pipe_io(&tofront, event) == -1)
		exit(0);
	for (;;) {
		if ((n = imsgbuf_get(&tofront.ibuf, &imsg)) == -1)
			fatalx("front sent what imsg cannot read");
		if (n == 0)
			break;
		id = imsg_get_id(&imsg);
		switch (imsg_get_type(&imsg)) {
		case DECK_REQUEST:
			/*
			 * every use of n fits in 0 to 255, or is a
			 * terminal's -1, the login's own table
			 */
			if (imsg_get_data(&imsg, &r, sizeof(r)) == -1 ||
			    r.kind < DECK_LOGIN || r.kind > DECK_RESERVE ||
			    (incoming.len > 0 && (incoming.id != id ||
			    (r.kind != DECK_SETRULES &&
			    r.kind != DECK_STAGE))) ||
			    memchr(r.token, '\0', sizeof(r.token)) == NULL ||
			    memchr(r.addr, '\0', sizeof(r.addr)) == NULL ||
			    memchr(r.text, '\0', sizeof(r.text)) == NULL ||
			    memchr(r.password, '\0', sizeof(r.password)) ==
			    NULL ||
			    memchr(r.comment, '\0', sizeof(r.comment)) ==
			    NULL || memchr(r.daemon, '\0', sizeof(r.daemon)) ==
			    NULL || memchr(r.page, '\0', sizeof(r.page)) ==
			    NULL || memchr(r.vm, '\0', sizeof(r.vm)) == NULL ||
			    strspn(r.vm, DECK_VMCHARS) != strlen(r.vm) ||
			    (r.vm[0] == '\0') != (r.vmid == 0) ||
			    (r.start != 0 && r.start != 1) ||
			    (r.start && r.vm[0] == '\0') ||
			    (r.control != 0 && (r.control != DECK_CTL_BREAK ||
			    r.kind != DECK_TYPE)) ||
			    ((r.kind == DECK_RESERVE ||
			    r.kind == DECK_CONSOLES || r.kind == DECK_OPEN ||
			    r.kind == DECK_TYPE || r.kind == DECK_CLOSE) &&
			    (strlen(r.page) != DECK_PAGE ||
			    strspn(r.page, "0123456789abcdef") != DECK_PAGE)) ||
			    r.last < 0 ||
			    r.n < (r.kind == DECK_OPEN ? -1 : 0) ||
			    r.n > 255 || r.channel < 0 || r.seq < 0 ||
			    r.minutes < 0 || r.minutes > NSHD_CONFIRMMAX ||
			    (r.check != 0 && r.check != 1) ||
			    (r.logs & ~NSHD_WATCH_LOGS) != 0 ||
			    r.rows < 0 || r.rows > NSHD_TERMSIZE ||
			    r.cols < 0 || r.cols > NSHD_TERMSIZE)
				fatalx("front sent a request not whole");
			request(id, &r);
			explicit_bzero(&r, sizeof(r));
			free(incoming.p);
			memset(&incoming, 0, sizeof(incoming));
			break;
		case DECK_TEXT:
			if (imsg_get_ibuf(&imsg, &b) == -1)
				fatal("%s", __func__);
			if ((incoming.len > 0 && incoming.id != id) ||
			    ibuf_size(&b) == 0 ||
			    ibuf_size(&b) > NSHD_RULES - incoming.len ||
			    memchr(ibuf_data(&b), '\0', ibuf_size(&b)) != NULL)
				fatalx("front sent rules not a request's");
			if ((q = realloc(incoming.p, incoming.len +
			    ibuf_size(&b))) == NULL)
				fatal(NULL);
			memcpy(q + incoming.len, ibuf_data(&b), ibuf_size(&b));
			incoming.p = q;
			incoming.len += ibuf_size(&b);
			incoming.id = id;
			break;
		case DECK_READ:
			/* an answer front has written: read nshd again */
			TAILQ_FOREACH(u, &users, entry)
				if (u->cur != NULL && u->cur->id == id &&
				    (from = answering(u)) != NULL) {
					u->sent = 0;
					from->paused = 0;
					pipe_event(from);
				}
			/* or a page's stream: read its terminals again */
			if ((pg = page_stream(id, &u)) != NULL)
				TAILQ_FOREACH(t, &u->terms, entry)
					if (t->page == pg) {
						t->sent = 0;
						term_event(t);
					}
			break;
		case DECK_GONE:
			gone(id);
			break;
		default:
			fatalx("front sent imsg %u, which it may not",
			    imsg_get_type(&imsg));
		}
		imsg_free(&imsg);
	}
	pipe_event(&tofront);
}

/* a login, or a request of the user the token names */
static void
request(uint32_t id, struct deck_request *r)
{
	struct jbuf	 j = { NULL, 0, 0 };
	struct user	*u;
	struct pending	*p;
	struct stream	*s;
	size_t		 i;

	if (r->kind == DECK_LOGIN) {
		login(id, r);
		return;
	}
	if ((u = user_token(r->token)) == NULL) {
		reply(id, 401, "{\"error\":\"not logged in\"}");
		return;
	}
	u->used = time(NULL);
	switch (r->kind) {
	case DECK_LOGOUT:
		head(id, 200, 0, NULL, 1);
		reply(id, 0, "{\"ok\":true}");
		logout(u, NULL);
		return;
	case DECK_WHOAMI:
		head(id, 200, 0, NULL, 0);
		j_who(&j, u);
		j_flush(&j, id);
		pipe_compose(&tofront, DECK_END, id, -1, NULL, 0);
		return;
	case DECK_EVENTS:
		if ((s = calloc(1, sizeof(*s))) == NULL)
			fatal(NULL);
		s->id = id;
		s->logs = r->logs;
		TAILQ_INSERT_TAIL(&u->streams, s, entry);
		head(id, 200, 1, NULL, 0);
		/* a log nshd follows already begins with what is kept of it */
		for (i = 0; i < DECK_LOGS; i++)
			if ((s->logs & (NSHD_WATCH_DAEMON << i)) &&
			    u->past[i].len > 0)
				log_event(id, i, u->past[i].text, u->past[i].len);
		rewatch(u);
		return;
	case DECK_RESERVE:
		reserved(id, u, r);
		return;
	case DECK_OPEN:
		opened(id, u, r);
		return;
	case DECK_CONSOLES:
		consoles(id, u, r);
		return;
	case DECK_CLOSE:
		closed(id, u, r);
		return;
	case DECK_TYPE:
		typed(id, u, r);
		return;
	}
	if (u->nqueue == DECK_QUEUE) {
		reply(id, 503, "{\"error\":\"too many requests waiting\"}");
		return;
	}
	if ((p = calloc(1, sizeof(*p))) == NULL)
		fatal(NULL);
	p->id = id;
	p->r = *r;
	if (r->kind == DECK_SETRULES || r->kind == DECK_STAGE) {
		p->text = incoming.p;
		p->textlen = incoming.len;
		memset(&incoming, 0, sizeof(incoming));
	}
	TAILQ_INSERT_TAIL(&u->queue, p, entry);
	u->nqueue++;
	next(u);
}

/* a login: a user with no token yet, whose connection parent makes */
static void
login(uint32_t id, struct deck_request *r)
{
	struct user	*u, *v;
	struct pending	*p;
	struct fail	*f[2];
	const char	*addr = r->addr[0] != '\0' ? r->addr : "?";
	char		 key[DECK_ADDR], vkey[DECK_ADDR], name[NSHD_NAME];
	int64_t		 now = msnow(), wait = 0;
	int32_t		 ro = 0;
	size_t		 i;

	fail_key(addr, key, sizeof(key));
	f[0] = fail_find(FAIL_NAME, r->text);
	f[1] = fail_find(FAIL_ADDR, key);
	for (i = 0; i < 2; i++)
		if (f[i] != NULL && f[i]->until - now > wait)
			wait = f[i]->until - now;
	if (wait > 0) {
		fail_log(EV_REFUSED, f, r->text, addr, now);
		wait = (wait + 999) / 1000;
		reply(id, 429, "{\"error\":\"too many failed logins, wait "
		    "%lld s\",\"wait\":%lld}", (long long)wait, (long long)wait);
		return;
	}
	/* one login at a time for a name, and for an address */
	strlcpy(name, r->text, sizeof(name));
	TAILQ_FOREACH(v, &users, entry) {
		if (v->state == U_READY)
			continue;
		fail_key(v->addr, vkey, sizeof(vkey));
		if (strcmp(v->name, name) == 0 || strcmp(vkey, key) == 0) {
			fail_log(EV_REFUSED, f, r->text, addr, now);
			reply(id, 429, "{\"error\":\"another login for this "
			    "name or address is being checked, try again\","
			    "\"wait\":1}");
			return;
		}
	}
	if (nusers == DECK_SESSIONS) {
		reply(id, 503, "{\"error\":\"too many logged in\"}");
		return;
	}
	if ((u = calloc(1, sizeof(*u))) == NULL ||
	    (p = calloc(1, sizeof(*p))) == NULL)
		fatal(NULL);
	TAILQ_INIT(&u->queue);
	TAILQ_INIT(&u->streams);
	TAILQ_INIT(&u->terms);
	TAILQ_INIT(&u->pages);
	strlcpy(u->name, r->text, sizeof(u->name));
	strlcpy(u->addr, addr, sizeof(u->addr));
	u->state = U_CONNECT;
	u->connect = id;
	u->used = time(NULL);
	p->id = id;
	p->r = *r;
	u->cur = p;
	TAILQ_INSERT_TAIL(&users, u, entry);
	nusers++;
	pipe_compose(&toparent, DECK_CONNECT, id, -1, &ro, sizeof(ro));
}

/*
 * parent's connection for login id, or for show id, to nshd's shows, or
 * why there is none
 */
static void
connected(uint32_t id, int fd, int serrno)
{
	struct nshd_hello	 h = { NSHD_VERSION };
	struct user		*u;

	TAILQ_FOREACH(u, &users, entry)
		if ((u->state == U_CONNECT || u->toro == RO_CONNECT) &&
		    u->connect == id)
			break;
	if (u == NULL) {
		if (fd != -1)
			close(fd);
		return;
	}
	if (u->toro == RO_CONNECT && fd == -1) {
		log_warnx("nshd's shows: %s", strerror(serrno));
		unshown(u, "nshd's shows do not answer");
		return;
	}
	if (u->toro == RO_CONNECT) {
		if (pipe_init(&u->ro, fd, sessions_ro, 0) == -1)
			fatal(NULL);
		u->toro = RO_HELLO;
		pipe_compose(&u->ro, IMSG_CTL_HELLO, 0, -1, &h, sizeof(h));
		return;
	}
	if (fd == -1) {
		log_warnx("nshd: %s", strerror(serrno));
		reply(id, 503, "{\"error\":\"nshd does not answer\"}");
		user_free(u);
		return;
	}
	if (pipe_init(&u->nshd, fd, sessions_nshd, 1) == -1)
		fatal(NULL);
	u->hasnshd = 1;
	u->state = U_HELLO;
	pipe_compose(&u->nshd, IMSG_CTL_HELLO, 0, -1, &h, sizeof(h));
}

/* what nshd sends a user: answers, and notices */
static void
sessions_nshd(int fd, short event, void *arg)
{
	struct user		*u, *v;
	struct terminal		*t;
	struct nshd_session	 s;
	struct nshd_result	 res;
	struct nshd_login	 lg;
	struct imsg		 imsg;
	struct ibuf		 b;
	int			 n, pty;

	u = NULL;
	TAILQ_FOREACH(v, &users, entry)
		if (&v->nshd == arg)
			u = v;
	if (u == NULL)
		fatalx("%s: from no user", __func__);
	if (pipe_io(&u->nshd, event) == -1) {
		logout(u, "nshd closed the session");
		return;
	}
	for (;;) {
		if ((n = imsgbuf_get(&u->nshd.ibuf, &imsg)) == -1) {
			logout(u, "nshd sent what imsg cannot read");
			return;
		}
		if (n == 0)
			break;
		switch (imsg_get_type(&imsg)) {
		case IMSG_CTL_HELLO:
			if (imsg_get_data(&imsg, &s, sizeof(s)) == -1 ||
			    s.version != NSHD_VERSION ||
			    (u->state != U_HELLO && u->state != U_LOGIN)) {
				imsg_free(&imsg);
				logout(u, "nshd's hello is not one nshdeck "
				    "knows");
				return;
			}
			/* a login that succeeds is answered as a hello is */
			if (u->state == U_LOGIN) {
				u->perms = s.perms;
				logged(u, 0);
				break;
			}
			/* then the login, as system checks it */
			memset(&lg, 0, sizeof(lg));
			strlcpy(lg.name, u->cur->r.text, sizeof(lg.name));
			strlcpy(lg.password, u->cur->r.password,
			    sizeof(lg.password));
			explicit_bzero(u->cur->r.password,
			    sizeof(u->cur->r.password));
			pipe_compose(&u->nshd, IMSG_CTL_LOGIN, 0, -1, &lg,
			    sizeof(lg));
			explicit_bzero(&lg, sizeof(lg));
			u->state = U_LOGIN;
			break;
		case IMSG_CTL_OUTPUT:
			if (imsg_get_ibuf(&imsg, &b) == -1)
				fatal("%s", __func__);
			kept(u, ibuf_data(&b), ibuf_size(&b));
			break;
		case IMSG_CTL_FACTS:
			if (facts(u, &u->nshd, &imsg) == -1) {
				imsg_free(&imsg);
				logout(u, "nshd sent facts nshdeck cannot "
				    "read");
				return;
			}
			break;
		case IMSG_CTL_CONTEXT:
			if (imsg_get_data(&imsg, &u->ctx,
			    sizeof(u->ctx)) == -1 || memchr(u->ctx.ifname,
			    '\0', sizeof(u->ctx.ifname)) == NULL) {
				imsg_free(&imsg);
				logout(u, "nshd sent a context not whole");
				return;
			}
			u->hasctx = 1;
			break;
		case IMSG_CTL_RESULT:
			if (imsg_get_data(&imsg, &res, sizeof(res)) == -1) {
				imsg_free(&imsg);
				logout(u, "nshd sent a result not whole");
				return;
			}
			/* and one that fails, with a result */
			if (u->state == U_LOGIN) {
				imsg_free(&imsg);
				logged(u, res.status != 0 ? res.status : 1);
				return;
			}
			answered(u, res.status);
			break;
		case IMSG_CTL_STAGED:
			if (staged(u, &imsg) == -1) {
				imsg_free(&imsg);
				logout(u, "nshd sent a stage's line not asked "
				    "for");
				return;
			}
			break;
		case IMSG_CTL_TERMINAL:
		case IMSG_CTL_CONSOLE:
			/* nsh's pty or a console's relay, before */
			/* its result */
			if ((pty = imsg_get_fd(&imsg)) == -1 ||
			    u->cur == NULL || u->cur->r.kind != DECK_OPEN ||
			    (u->cur->r.vm[0] != '\0') !=
			    (imsg_get_type(&imsg) == IMSG_CTL_CONSOLE)) {
				if (pty != -1)
					close(pty);
				imsg_free(&imsg);
				logout(u, "nshd sent a terminal not asked for");
				return;
			}
			/* close it if unwanted; that ends nsh, or */
			/* frees the console */
			if ((t = term_channel(u, u->cur->channel)) == NULL ||
			    t->pty != -1)
				close(pty);
			else
				t->pty = pty;
			break;
		case IMSG_CTL_NOTICE:
			if (imsg_get_ibuf(&imsg, &b) == -1)
				fatal("%s", __func__);
			noticed(u, &b);
			break;
		default:
			imsg_free(&imsg);
			logout(u, "nshd sent what nshdeck does not know");
			return;
		}
		imsg_free(&imsg);
	}
	pipe_event(&u->nshd);
}

/* what nshd's shows send for u's show: hello, then its answer */
static void
sessions_ro(int fd, short event, void *arg)
{
	struct user		*u, *v;
	struct nshd_session	 s;
	struct nshd_show	 sh;
	struct nshd_result	 res;
	struct imsg		 imsg;
	struct ibuf		 b;
	int			 n;

	u = NULL;
	TAILQ_FOREACH(v, &users, entry)
		if (&v->ro == arg)
			u = v;
	if (u == NULL)
		fatalx("%s: from no user", __func__);
	if (pipe_io(&u->ro, event) == -1) {
		unshown(u, "nshd's shows closed the connection");
		return;
	}
	for (;;) {
		if ((n = imsgbuf_get(&u->ro.ibuf, &imsg)) == -1) {
			unshown(u, "nshd's shows sent what imsg cannot read");
			return;
		}
		if (n == 0)
			break;
		/* hello, then the show's answer, and nothing else */
		if ((imsg_get_type(&imsg) == IMSG_CTL_HELLO) !=
		    (u->toro == RO_HELLO)) {
			imsg_free(&imsg);
			unshown(u, "nshd's shows sent what nshdeck did not "
			    "ask");
			return;
		}
		switch (imsg_get_type(&imsg)) {
		case IMSG_CTL_HELLO:
			if (imsg_get_data(&imsg, &s, sizeof(s)) == -1 ||
			    s.version != NSHD_VERSION) {
				imsg_free(&imsg);
				unshown(u, "nshd's shows' hello is not one "
				    "nshdeck knows");
				return;
			}
			/* the show nshd's system was asked, in its table */
			memset(&sh, 0, sizeof(sh));
			sh.rtable = u->cur->r.n;
			strlcpy(sh.words, u->cur->r.text, sizeof(sh.words));
			pipe_compose(&u->ro, IMSG_CTL_SHOW, 0, -1, &sh,
			    sizeof(sh));
			u->toro = RO_SHOW;
			break;
		case IMSG_CTL_OUTPUT:
			if (imsg_get_ibuf(&imsg, &b) == -1)
				fatal("%s", __func__);
			kept(u, ibuf_data(&b), ibuf_size(&b));
			break;
		case IMSG_CTL_FACTS:
			if (facts(u, &u->ro, &imsg) == -1) {
				imsg_free(&imsg);
				unshown(u, "nshd's shows sent facts nshdeck "
				    "cannot read");
				return;
			}
			break;
		case IMSG_CTL_RESULT:
			if (imsg_get_data(&imsg, &res, sizeof(res)) == -1) {
				imsg_free(&imsg);
				unshown(u, "nshd's shows sent a result not "
				    "whole");
				return;
			}
			imsg_free(&imsg);
			ro_close(u);
			answered(u, res.status);
			return;
		default:
			imsg_free(&imsg);
			unshown(u, "nshd's shows sent what nshdeck does not "
			    "know");
			return;
		}
		imsg_free(&imsg);
	}
	pipe_event(&u->ro);
}

/*
 * nshd's answer to u's login. On success, give u its token and reset
 * the failure count for its name. On failure, count it for the name
 * and the address, answer 401, and free u.
 */
static void
logged(struct user *u, int32_t status)
{
	struct jbuf	 j = { NULL, 0, 0 };
	struct fail	*f[2];
	char		 key[DECK_ADDR];
	unsigned char	 rnd[DECK_TOKEN / 2];
	uint32_t	 id = u->cur->id;
	size_t		 i;

	if (status != 0) {
		failed(u->name, u->addr);
		reply(id, 401, "{\"error\":\"Login incorrect\"}");
		user_free(u);
		return;
	}
	arc4random_buf(rnd, sizeof(rnd));
	for (i = 0; i < sizeof(rnd); i++)
		snprintf(u->token + 2 * i, 3, "%02x", rnd[i]);
	explicit_bzero(rnd, sizeof(rnd));
	fail_key(u->addr, key, sizeof(key));
	f[0] = fail_find(FAIL_NAME, u->name);
	f[1] = fail_find(FAIL_ADDR, key);
	if (f[0] != NULL) {
		if (f[0]->failed > 0 || f[0]->refused > 0)
			fail_log(EV_SUCCEEDED, f, u->name, u->addr, msnow());
		memset(f[0], 0, sizeof(*f[0]));
	}
	u->state = U_READY;
	head(id, 200, 0, u->token, 0);
	j_who(&j, u);
	j_flush(&j, id);
	pipe_compose(&tofront, DECK_END, id, -1, NULL, 0);
	free(u->cur);
	u->cur = NULL;
	free(u->out);
	u->out = NULL;
	u->outlen = 0;
	log_info("%s logged in", u->name);
	/* watch u's permissions from now on */
	rewatch(u);
	next(u);
}

/*
 * Count a failed login for name from addr. Once either has DECK_TRIES
 * failures in a row, each failure makes it wait longer. Log the failure
 * unless both logged a line in the last DECK_QUIET seconds.
 */
static void
failed(const char *name, const char *addr)
{
	struct fail	*f[2];
	char		 key[DECK_ADDR];
	int64_t		 now = msnow(), wait;
	size_t		 i, k;

	fail_key(addr, key, sizeof(key));
	f[0] = fail_add(FAIL_NAME, name, NULL, now);
	f[1] = fail_add(FAIL_ADDR, key, f[0], now);
	for (k = 0; k < 2; k++) {
		if (now - f[k]->last >= DECK_FORGET * 1000)
			f[k]->row = 0;
		f[k]->last = now;
		f[k]->row++;
		wait = 0;
		if (f[k]->row >= DECK_TRIES)
			for (wait = 1, i = DECK_TRIES; i < f[k]->row &&
			    wait < DECK_WAIT; i++)
				wait *= 2;
		if (wait > DECK_WAIT)
			wait = DECK_WAIT;
		f[k]->until = now + wait * 1000;
	}
	fail_log(EV_FAILED, f, name, addr, now);
}

/*
 * The key that failures from addr are counted under: for an IPv6
 * address, its /64, since one host may hold all of it; else addr.
 */
static void
fail_key(const char *addr, char *key, size_t len)
{
	struct in6_addr	 in6;
	char		 a[DECK_ADDR], *p;

	strlcpy(a, addr, sizeof(a));
	if ((p = strchr(a, '%')) != NULL)
		*p = '\0';
	if (inet_pton(AF_INET6, a, &in6) == 1 &&
	    !IN6_IS_ADDR_V4MAPPED(&in6)) {
		memset(&in6.s6_addr[8], 0, 8);
		inet_ntop(AF_INET6, &in6, a, sizeof(a));
		snprintf(key, len, "%s/64", a);
	} else
		strlcpy(key, addr, len);
}

/* the count of kind for key, or NULL if there is none */
static struct fail *
fail_find(int kind, const char *key)
{
	size_t	 i;

	for (i = 0; i < DECK_FAILS; i++)
		if (fails[i].kind == kind && strcmp(fails[i].key, key) == 0)
			return (&fails[i]);
	return (NULL);
}

/*
 * The count of kind for key, made if there is none. A new count takes
 * the place of the one whose wait ended longest ago, but never keep's.
 */
static struct fail *
fail_add(int kind, const char *key, struct fail *keep, int64_t now)
{
	struct fail	*f;
	size_t		 i;

	if ((f = fail_find(kind, key)) != NULL)
		return (f);
	for (i = 0; i < DECK_FAILS; i++)
		if (&fails[i] != keep && (f == NULL ||
		    fails[i].until < f->until))
			f = &fails[i];
	memset(f, 0, sizeof(*f));
	f->kind = kind;
	strlcpy(f->key, key, sizeof(f->key));
	f->logged = now - DECK_QUIET * 1000;
	return (f);
}

/*
 * Log a login for name from addr that failed, was refused or succeeded,
 * as ev says. f holds the counts for the name and the address; either
 * may be NULL. Each line says how many were not logged before it. If
 * both counts logged a line in the last DECK_QUIET seconds, count the
 * login instead of logging it. A success is always logged.
 */
static void
fail_log(int ev, struct fail *f[2], const char *name, const char *addr,
    int64_t now)
{
	static const char	*verb[] = { "failed", "refused", "succeeded" };
	char			 line[512];
	size_t			 i, len;
	int			 due = ev == EV_SUCCEEDED;

	for (i = 0; i < 2; i++)
		if (f[i] != NULL && now - f[i]->logged >= DECK_QUIET * 1000)
			due = 1;
	for (i = 0; !due && i < 2; i++) {
		if (f[i] == NULL)
			continue;
		if (ev == EV_FAILED)
			f[i]->failed++;
		else
			f[i]->refused++;
	}
	if (!due)
		return;
	snprintf(line, sizeof(line), "login %s for %s from %s", verb[ev],
	    name, addr);
	for (i = 0; i < 2; i++) {
		if (f[i] == NULL)
			continue;
		len = strlen(line);
		snprintf(line + len, sizeof(line) - len, "; %s: %u in a row",
		    f[i]->key, f[i]->row);
		if (f[i]->failed > 0 || f[i]->refused > 0) {
			len = strlen(line);
			snprintf(line + len, sizeof(line) - len, ", not logged "
			    "%u failed and %u refused", f[i]->failed,
			    f[i]->refused);
		}
		f[i]->failed = f[i]->refused = 0;
		f[i]->logged = now;
	}
	log_warnx("%s", line);
}

/* the monotonic clock, in ms */
static int64_t
msnow(void)
{
	struct timespec	 ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

/* u's next request, to nshd, unless one is waiting for an answer */
static void
next(struct user *u)
{
	struct nshd_show	 sh;
	struct nshd_configure	 cf;
	struct nshd_line	 ln;
	struct nshd_commit	 cm;
	struct nshd_rollback	 rb;
	struct nshd_op		 op;
	struct nshd_watch	 w;
	struct nshd_terminal	 tm;
	struct nshd_console	 con;
	struct pending		*p;

	if (u->cur != NULL || u->state != U_READY ||
	    (p = TAILQ_FIRST(&u->queue)) == NULL)
		return;
	TAILQ_REMOVE(&u->queue, p, entry);
	u->nqueue--;
	u->cur = p;
	u->headed = u->nrecords = u->hasctx = u->sent = u->lost = 0;
	if (p->r.kind == DECK_COMPLETE) {
		u->cmplt = rows_new();
		facts_in_init(&u->in, rows_record, u->cmplt);
	} else
		facts_in_init(&u->in, record, u);
	switch (p->r.kind) {
	case DECK_SHOW:
	case DECK_CONFIG:
		memset(&sh, 0, sizeof(sh));
		/* a show's routing table, as the page asked; a config's, 0 */
		if (p->r.kind == DECK_SHOW)
			sh.rtable = p->r.n;
		strlcpy(sh.words, p->r.text, sizeof(sh.words));
		ask(u, IMSG_CTL_SHOW, &sh, sizeof(sh));
		break;
	case DECK_CONFIGURE:
		memset(&cf, 0, sizeof(cf));
		cf.mode = p->r.n;
		ask(u, IMSG_CTL_CONFIGURE, &cf, sizeof(cf));
		break;
	case DECK_LINE:
		memset(&ln, 0, sizeof(ln));
		strlcpy(ln.line, p->r.text, sizeof(ln.line));
		ask(u, IMSG_CTL_LINE, &ln, sizeof(ln));
		break;
	case DECK_EXIT:
		ask(u, IMSG_CTL_EXIT, NULL, 0);
		break;
	case DECK_COMMIT:
		memset(&cm, 0, sizeof(cm));
		cm.check = p->r.check;
		cm.minutes = p->r.minutes;
		strlcpy(cm.comment, p->r.comment, sizeof(cm.comment));
		ask(u, IMSG_CTL_COMMIT, &cm, sizeof(cm));
		break;
	case DECK_ROLLBACK:
		memset(&rb, 0, sizeof(rb));
		rb.n = p->r.n;
		ask(u, IMSG_CTL_ROLLBACK, &rb, sizeof(rb));
		break;
	case DECK_OP:
		memset(&op, 0, sizeof(op));
		op.rtable = p->r.n;
		strlcpy(op.line, p->r.text, sizeof(op.line));
		ask(u, IMSG_CTL_OP, &op, sizeof(op));
		break;
	case DECK_COMPLETE:
		/* the tables if we have none, else the names */
		u->naming = tables_ready();
		ask(u, u->naming ? IMSG_CTL_NAMES : IMSG_CTL_COMMANDS, NULL, 0);
		break;
	case DECK_OPEN:
		if (p->r.vm[0] != '\0') {
			memset(&con, 0, sizeof(con));
			strlcpy(con.vm, p->r.vm, sizeof(con.vm));
			con.id = p->r.vmid;
			con.start = p->r.start;
			ask(u, IMSG_CTL_CONSOLE, &con, sizeof(con));
			break;
		}
		memset(&tm, 0, sizeof(tm));
		tm.rows = p->r.rows > 0 ? p->r.rows : 24;
		tm.cols = p->r.cols > 0 ? p->r.cols : 80;
		tm.rtable = p->r.n;
		ask(u, IMSG_CTL_TERMINAL, &tm, sizeof(tm));
		break;
	case DECK_RULES:
	case DECK_SETRULES:
		rules(u);
		break;
	case DECK_STAGE:
		stage(u);
		break;
	default:
		/* session's own request: the watch its streams want */
		memset(&w, 0, sizeof(w));
		w.what = p->r.logs;
		ask(u, IMSG_CTL_WATCH, &w, sizeof(w));
		break;
	}
}

static void
ask(struct user *u, uint32_t type, const void *data, size_t len)
{
	pipe_compose(&u->nshd, type, 0, -1, data, len);
}

/* u's rules request to nshd: the rules asked for, or the next part */
static void
rules(struct user *u)
{
	struct nshd_rules	 rl;
	struct pending		*p = u->cur;
	size_t			 n;

	memset(&rl, 0, sizeof(rl));
	rl.set = p->r.kind == DECK_SETRULES;
	rl.rtable = p->r.n;
	strlcpy(rl.daemon, p->r.daemon, sizeof(rl.daemon));
	if ((n = p->textlen - p->textoff) > sizeof(rl.text))
		n = sizeof(rl.text);
	if (n > 0)
		memcpy(rl.text, p->text + p->textoff, n);
	rl.len = n;
	p->textoff += n;
	rl.last = p->textoff == p->textlen;
	ask(u, IMSG_CTL_RULES, &rl, sizeof(rl));
}

/*
 * u's stage, to nshd: the lines of its text, to run in the mode of the
 * interface it names, which is a bridge if n is 1
 */
static void
stage(struct user *u)
{
	static const char	 toolong[] = "% nshdeck: a stage longer than "
				    "nshd takes\n";
	struct nshd_stage	 sg;
	struct pending		*p = u->cur;

	memset(&sg, 0, sizeof(sg));
	sg.bridge = p->r.n;
	if (strlcpy(sg.ifname, p->r.text, sizeof(sg.ifname)) >=
	    sizeof(sg.ifname) || p->textlen > sizeof(sg.text)) {
		kept(u, toolong, sizeof(toolong) - 1);
		answered(u, 1);
		return;
	}
	memcpy(sg.text, p->text, p->textlen);
	sg.len = p->textlen;
	ask(u, IMSG_CTL_STAGE, &sg, sizeof(sg));
}

/*
 * How a line of u's stage went, as imsg says, kept with what nshd
 * printed for it: -1 if it is not whole, or u has no stage
 */
static int
staged(struct user *u, struct imsg *imsg)
{
	struct nshd_staged	 sd;
	struct pending		*p = u->cur;

	if (imsg_get_data(imsg, &sd, sizeof(sd)) == -1 ||
	    memchr(sd.line, '\0', sizeof(sd.line)) == NULL ||
	    p == NULL || p->r.kind != DECK_STAGE)
		return (-1);
	if (p->lines.len > 0)
		J(&p->lines, ",");
	J(&p->lines, "{\"line\":");
	j_str(&p->lines, sd.line, strlen(sd.line));
	J(&p->lines, ",\"output\":");
	j_str(&p->lines, u->out, u->outlen);
	j_fmt(&p->lines, ",\"ok\":%s}", sd.status == 0 ? "true" : "false");
	free(u->out);
	u->out = NULL;
	u->outlen = 0;
	u->lost = 0;
	return (0);
}

/*
 * u's request ended, as status says: the rest of its answer, what nshd
 * printed and how it ended; or for a watch, a refusal its streams hear
 */
static void
answered(struct user *u, int32_t status)
{
	struct jbuf	 j = { NULL, 0, 0 };
	struct pending	*p = u->cur;
	struct stream	*s;
	const char	*why;
	int32_t		 ro = 1;

	if (p == NULL)
		return;
	u->nshd.paused = 0;
	if (p->r.kind == DECK_SETRULES && status == 0 &&
	    p->textoff < p->textlen) {
		rules(u);
		return;
	}
	if (p->r.kind == DECK_RULES && u->lost) {
		/* rules cut short are not the rules */
		u->outlen = 0;
		why = "% nshdeck: the rules are longer than it keeps\n";
		kept(u, why, strlen(why));
		status = 1;
	}
	if (p->r.kind == DECK_COMPLETE && !u->naming && status == 0 &&
	    !p->gone) {
		/* the tables are here: build them, then ask for the names */
		facts_in_free(&u->in);
		facts_in_init(&u->in, rows_record, u->cmplt);
		if (tables_build(u->cmplt) == 0) {
			u->naming = 1;
			ask(u, IMSG_CTL_NAMES, NULL, 0);
			return;
		}
		why = "% nshdeck cannot use the command tables nshd sent\n";
		kept(u, why, strlen(why));
		status = 1;
	}
	if (p->id != 0 && !p->gone && p->r.kind == DECK_SHOW &&
	    status == NSHD_ELSEWHERE && u->toro == RO_NONE) {
		/* not the system's to answer: ask nshd's shows, as nsh does */
		free(u->out);
		u->out = NULL;
		u->outlen = 0;
		u->toro = RO_CONNECT;
		u->connect = p->id;
		pipe_compose(&toparent, DECK_CONNECT, p->id, -1, &ro,
		    sizeof(ro));
		return;
	}
	if (p->r.kind == DECK_OPEN)
		term_started(u, p->channel, status);
	else if (p->id == 0) {
		u->watching = 0;
		if (status != 0)
			TAILQ_FOREACH(s, &u->streams, entry) {
				J(&j, "event: refused\ndata: {\"text\":");
				j_str(&j, u->out, u->outlen);
				J(&j, "}\n\n");
				j_flush(&j, s->id);
			}
	} else if (!p->gone) {
		j_answer(u);
		if (p->r.kind == DECK_COMPLETE && status == 0) {
			completing = u->cmplt;
			tables_complete(p->r.text, p->r.n,
			    u->ctx.ifname[0] != '\0', u->ctx.bridge,
			    completed, u);
			completing = NULL;
		}
		if (p->r.kind == DECK_STAGE) {
			J(&u->j, "],\"results\":[");
			if (p->lines.len > 0)
				j_raw(&u->j, p->lines.p, p->lines.len);
		}
		J(&u->j, "]");
		if (p->r.kind == DECK_SHOW)
			j_fields(u);
		J(&u->j, ",\"output\":");
		j_str(&u->j, u->out, u->outlen);
		if (u->hasctx) {
			j_fmt(&u->j, ",\"context\":{\"mode\":%d,"
			    "\"rtable\":%d,\"bridge\":%d,\"interface\":",
			    u->ctx.mode, u->ctx.rtable, u->ctx.bridge);
			j_str(&u->j, u->ctx.ifname, strlen(u->ctx.ifname));
			J(&u->j, "}");
		}
		j_fmt(&u->j, ",\"status\":%d,\"ok\":%s}\n", status,
		    status == 0 ? "true" : "false");
		j_flush(&u->j, p->id);
		pipe_compose(&tofront, DECK_END, p->id, -1, NULL, 0);
	}
	facts_in_free(&u->in);
	rows_free(u->cmplt);
	u->cmplt = NULL;
	free(u->j.p);
	memset(&u->j, 0, sizeof(u->j));
	free(u->out);
	u->out = NULL;
	u->outlen = 0;
	pending_free(p);
	u->cur = NULL;
	u->toro = RO_NONE;
	rewatch(u);
	next(u);
}

/* what nshd printed for u's request, kept up to DECK_OUTPUT bytes */
static void
kept(struct user *u, const void *data, size_t len)
{
	char	*q;

	if (u->outlen + len > DECK_OUTPUT) {
		u->lost = 1;
		return;
	}
	if ((q = realloc(u->out, u->outlen + len)) == NULL)
		fatal(NULL);
	u->out = q;
	memcpy(u->out + u->outlen, data, len);
	u->outlen += len;
}

/*
 * facts from from, for u's request, as JSON to front, from paused once
 * front has DECK_WINDOW messages not yet written: -1 if they cannot be
 * read
 */
static int
facts(struct user *u, struct deck_pipe *from, struct imsg *imsg)
{
	struct ibuf	 b;

	if (imsg_get_ibuf(imsg, &b) == -1)
		fatal("%s", __func__);
	if (u->cur == NULL || u->cur->gone || u->state != U_READY)
		return (0);
	j_answer(u);
	if (facts_read(&u->in, ibuf_data(&b), ibuf_size(&b)) == -1)
		return (-1);
	if (u->j.len >= DECK_CHUNK &&
	    (u->sent += j_flush(&u->j, u->cur->id)) >= DECK_WINDOW)
		from->paused = 1;
	return (0);
}

/* u's show, which nshd's shows did not answer: ended, as why says */
static void
unshown(struct user *u, const char *why)
{
	log_warnx("%s: %s", u->name, why);
	ro_close(u);
	kept(u, "% ", 2);
	kept(u, why, strlen(why));
	kept(u, "\n", 1);
	answered(u, 1);
}

/* u's connection to nshd's shows, closed if it was made */
static void
ro_close(struct user *u)
{
	if (u->toro == RO_HELLO || u->toro == RO_SHOW)
		pipe_close(&u->ro);
	u->toro = RO_DONE;
}

/* the pipe that answers u's request: to nshd, to nshd's shows, or NULL */
static struct deck_pipe *
answering(struct user *u)
{
	if (u->toro == RO_HELLO || u->toro == RO_SHOW)
		return (&u->ro);
	if (u->toro == RO_NONE && u->hasnshd)
		return (&u->nshd);
	return (NULL);
}

/* send nshd's notice to u's streams; lost permissions end consoles */
static void
noticed(struct user *u, struct ibuf *b)
{
	static const char	*kinds[] = { "", "commit", "confirmed",
				    "applied", "back", "lock", "unlock",
				    "links", "routes", "log", "logend",
				    "perms" };
	struct nshd_notice	 nt;
	struct stream		*s;
	struct terminal		*t, *next;
	struct jbuf		 j = { NULL, 0, 0 };
	char			 why[128];
	size_t			 i = 0;
	int			 log = 0;

	if (ibuf_get(b, &nt, sizeof(nt)) == -1 || nt.kind < 1 ||
	    nt.kind >= (int)(sizeof(kinds) / sizeof(kinds[0])))
		return;
	if (nt.kind == NSHD_NOTICE_PERMS) {
		if (nt.n == u->perms)
			return;
		u->perms = nt.n;
		snprintf(why, sizeof(why), "%% Not allowed: your login class "
		    "no longer has the %s permission", nt.n != -1 &&
		    (nt.n & NSHD_VIEW) ? "console" : "view");
		TAILQ_FOREACH_SAFE(t, &u->terms, entry, next)
			if (t->vm[0] != '\0' && (nt.n == -1 ||
			    (nt.n & NSHD_VIEW) == 0 ||
			    (nt.n & NSHD_CONSOLE) == 0))
				term_end(u, t, "denied", why);
	}
	if (nt.kind == NSHD_NOTICE_LOG || nt.kind == NSHD_NOTICE_LOGEND) {
		log = nt.n;
		for (i = 0; i < DECK_LOGS &&
		    log != (NSHD_WATCH_DAEMON << i); i++)
			;
		if (i == DECK_LOGS)
			return;
		/*
		 * kept, while nshd is asked to follow it, for a stream that
		 * begins to follow it; none once it ends, as when the user
		 * may no longer follow it
		 */
		if (nt.kind == NSHD_NOTICE_LOGEND)
			past_free(&u->past[i]);
		else if (u->watch & log)
			past_add(&u->past[i], ibuf_data(b), ibuf_size(b));
	}
	TAILQ_FOREACH(s, &u->streams, entry) {
		if (log != 0 && (s->logs & log) == 0)
			continue;
		if (nt.kind == NSHD_NOTICE_LOG) {
			log_event(s->id, i, ibuf_data(b), ibuf_size(b));
			continue;
		}
		j_fmt(&j, "event: notice\ndata: {\"kind\":\"%s\"",
		    kinds[nt.kind]);
		if (log != 0)
			j_fmt(&j, ",\"log\":\"%s\"", lognames[i]);
		else
			j_fmt(&j, ",\"uid\":%u,\"n\":%d", nt.uid, nt.n);
		J(&j, ",\"text\":");
		j_str(&j, ibuf_data(b), ibuf_size(b));
		J(&j, "}\n\n");
		j_flush(&j, s->id);
	}
}

/* text of log i, as an event, to stream id */
static void
log_event(uint32_t id, size_t i, const void *text, size_t len)
{
	struct jbuf	 j = { NULL, 0, 0 };

	j_fmt(&j, "event: log\ndata: {\"kind\":\"log\",\"log\":\"%s\"",
	    lognames[i]);
	J(&j, ",\"text\":");
	j_str(&j, text, len);
	J(&j, "}\n\n");
	j_flush(&j, id);
}

/* text added to a log's past, of which the last DECK_PAST bytes stay */
static void
past_add(struct past *p, const void *text, size_t len)
{
	char	*nl;
	size_t	 over;

	if ((p->text = realloc(p->text, p->len + len)) == NULL)
		fatal(NULL);
	memcpy(p->text + p->len, text, len);
	p->len += len;
	if (p->len <= DECK_PAST)
		return;
	/* from the first line that begins in the last DECK_PAST bytes */
	over = p->len - DECK_PAST;
	nl = memchr(p->text + over - 1, '\n', p->len - over + 1);
	over = nl == NULL ? p->len : (size_t)(nl + 1 - p->text);
	memmove(p->text, p->text + over, p->len - over);
	p->len -= over;
}

static void
past_free(struct past *p)
{
	free(p->text);
	p->text = NULL;
	p->len = 0;
}

/* have nshd watch u's permissions, and what u's streams want */
static void
rewatch(struct user *u)
{
	struct stream	*s;
	struct pending	*p;
	size_t		 i;
	int		 want = NSHD_WATCH_PERMS;

	TAILQ_FOREACH(s, &u->streams, entry)
		want |= NSHD_WATCH_COMMITS | NSHD_WATCH_ROUTING |
		    NSHD_WATCH_PAST | s->logs;
	if (want == u->watch || u->watching || u->state != U_READY)
		return;
	if ((p = calloc(1, sizeof(*p))) == NULL)
		fatal(NULL);
	/* a log no longer followed keeps nothing: nshd sends it again */
	for (i = 0; i < DECK_LOGS; i++)
		if (u->watch & ~want & (NSHD_WATCH_DAEMON << i))
			past_free(&u->past[i]);
	p->r.logs = want;
	u->watch = want;
	u->watching = 1;
	TAILQ_INSERT_HEAD(&u->queue, p, entry);
	u->nqueue++;
	next(u);
}

/* reserve a terminal on a new channel, to open within DECK_FOLLOW seconds */
static void
reserved(uint32_t id, struct user *u, struct deck_request *r)
{
	struct timeval	 tv = { DECK_FOLLOW, 0 };
	struct terminal	*t;
	struct page	*pg;

	if (u->nterms == DECK_TERMINALS) {
		reply(id, 503, "{\"error\":\"too many terminals\"}");
		return;
	}
	if ((pg = page_get(id, u, r->page)) == NULL)
		return;
	if ((t = calloc(1, sizeof(*t))) == NULL)
		fatal(NULL);
	t->u = u;
	t->channel = ++u->channels;
	t->page = pg;
	pg->nterms++;
	t->state = TS_RESERVED;
	t->pty = -1;
	evtimer_set(&t->follow, term_unfollowed, t);
	evtimer_add(&t->follow, &tv);
	evtimer_set(&t->brk, term_unbreak, t);
	t->brkat = -1;
	TAILQ_INSERT_TAIL(&u->terms, t, entry);
	u->nterms++;
	reply(id, 200, "{\"ok\":true,\"channel\":%u}", t->channel);
}

/*
 * Open the reserved terminal on r's channel: ask nshd for its nsh, or for
 * the console of r's VM, and answer at once, the same way to a repeat.
 */
static void
opened(uint32_t id, struct user *u, struct deck_request *r)
{
	struct timeval	 tv = { DECK_FOLLOW, 0 };
	struct terminal	*t, *o;
	struct pending	*p;
	char		 label[DECK_LABEL];
	int		 n;

	if ((t = term_named(u, r)) == NULL) {
		if ((uint32_t)r->channel > u->channels ||
		    term_channel(u, r->channel) != NULL)
			reply(id, 404, "{\"error\":\"no such terminal\"}");
		else
			reply(id, 410, "{\"error\":\"the terminal is "
			    "closed\"}");
		return;
	}
	if (t->state != TS_RESERVED) {
		if (t->rows != r->rows || t->cols != r->cols ||
		    t->rtable != r->n || strcmp(t->vm, r->vm) != 0 ||
		    t->vmid != r->vmid || t->start != r->start)
			reply(id, 409, "{\"error\":\"the terminal was opened "
			    "with other fields\"}");
		else
			reply(id, 200, "{\"ok\":true,\"channel\":%u,"
			    "\"label\":\"%s\"}", t->channel,
			    term_label(t, label, sizeof(label)));
		return;
	}
	if (u->nqueue == DECK_QUEUE) {
		reply(id, 503, "{\"error\":\"too many requests waiting\"}");
		return;
	}
	if ((p = calloc(1, sizeof(*p))) == NULL)
		fatal(NULL);
	/* label an nsh with the lowest free number, a console with its VM */
	for (n = 1; r->vm[0] == '\0' && n <= DECK_TERMINALS; n++) {
		TAILQ_FOREACH(o, &u->terms, entry)
			if (o->n == n)
				break;
		if (o == NULL)
			break;
	}
	t->n = r->vm[0] == '\0' ? n : 0;
	strlcpy(t->vm, r->vm, sizeof(t->vm));
	t->vmid = r->vmid;
	t->start = r->start;
	t->rtable = r->n;
	t->rows = r->rows;
	t->cols = r->cols;
	t->state = TS_ASKED;
	if (t->page->stream != 0)
		evtimer_del(&t->follow);
	else
		evtimer_add(&t->follow, &tv);
	/* asked of nshd as u's requests are, by no client of front's */
	p->channel = t->channel;
	p->r = *r;
	TAILQ_INSERT_TAIL(&u->queue, p, entry);
	u->nqueue++;
	reply(id, 200, "{\"ok\":true,\"channel\":%u,\"label\":\"%s\"}",
	    t->channel, term_label(t, label, sizeof(label)));
	next(u);
}

/*
 * Stream r's page's consoles, replacing its old stream: replay the events
 * after r's last, end each terminal that lost some, then send "attached".
 */
static void
consoles(uint32_t id, struct user *u, struct deck_request *r)
{
	struct jbuf	 j = { NULL, 0, 0 };
	struct terminal	*t, *tn;
	struct replay	*e;
	struct page	*pg;
	uint32_t	*seen = NULL;
	char		*skip = NULL;
	size_t		 nseen = 0, i;
	int		 first = 1;

	if ((pg = page_get(id, u, r->page)) == NULL)
		return;
	if (r->last > pg->seq) {
		reply(id, 400, "{\"error\":\"no such event\"}");
		page_idle(pg);
		return;
	}
	if (pg->stream != 0)
		pipe_compose(&tofront, DECK_END, pg->stream, -1, NULL, 0);
	pg->stream = id;
	head(id, 200, 1, NULL, 0);
	/* terminals with events kept after r's last, and which lost some */
	TAILQ_FOREACH(e, &pg->replay, entry) {
		if (e->id <= r->last)
			continue;
		for (i = 0; i < nseen && seen[i] != e->channel; i++)
			;
		if (i < nseen)
			continue;
		if ((seen = reallocarray(seen, nseen + 1,
		    sizeof(*seen))) == NULL ||
		    (skip = realloc(skip, nseen + 1)) == NULL)
			fatal(NULL);
		seen[nseen] = e->channel;
		skip[nseen++] = e->prev > r->last;
	}
	TAILQ_FOREACH(e, &pg->replay, entry) {
		if (e->id <= r->last)
			continue;
		for (i = 0; seen[i] != e->channel; i++)
			;
		if (skip[i])
			continue;
		j_raw(&j, e->text, e->len);
		j_flush(&j, id);
	}
	TAILQ_FOREACH_SAFE(t, &u->terms, entry, tn) {
		if (t->page != pg)
			continue;
		for (i = 0; i < nseen && seen[i] != t->channel; i++)
			;
		if (t->lastev > r->last && (i == nseen || skip[i])) {
			term_end(u, t, "lost",
			    "output lost while the page was away");
			continue;
		}
		if (t->state != TS_RESERVED)
			evtimer_del(&t->follow);
		t->sent = 0;
		if (t->state == TS_RUNS && !t->announced)
			term_ready(t);
		else
			term_event(t);
	}
	free(seen);
	free(skip);
	J(&j, "event: attached\ndata: {\"channels\":[");
	TAILQ_FOREACH(t, &u->terms, entry)
		if (t->page == pg) {
			j_fmt(&j, "%s%u", first ? "" : ",", t->channel);
			first = 0;
		}
	j_fmt(&j, "],\"upto\":%u}\n\n", u->channels);
	j_flush(&j, id);
}

/* find or make u's page called name; NULL after refusing request id */
static struct page *
page_get(uint32_t id, struct user *u, const char *name)
{
	struct page	*pg;

	TAILQ_FOREACH(pg, &u->pages, entry)
		if (strcmp(pg->name, name) == 0) {
			evtimer_del(&pg->idle);
			return (pg);
		}
	if (u->npages == DECK_PAGES) {
		reply(id, 503, "{\"error\":\"too many pages\"}");
		return (NULL);
	}
	if ((pg = calloc(1, sizeof(*pg))) == NULL)
		fatal(NULL);
	pg->u = u;
	strlcpy(pg->name, name, sizeof(pg->name));
	evtimer_set(&pg->idle, page_forget, pg);
	TAILQ_INIT(&pg->replay);
	TAILQ_INSERT_TAIL(&u->pages, pg, entry);
	u->npages++;
	return (pg);
}

/* the page with stream id, and its user, or NULL */
static struct page *
page_stream(uint32_t id, struct user **up)
{
	struct user	*u;
	struct page	*pg;

	if (id == 0)
		return (NULL);
	TAILQ_FOREACH(u, &users, entry)
		TAILQ_FOREACH(pg, &u->pages, entry)
			if (pg->stream == id) {
				*up = u;
				return (pg);
			}
	return (NULL);
}

/* number, keep and send t's event j; returns the messages sent to front */
static int
page_send(struct page *pg, struct terminal *t, struct jbuf *j)
{
	struct jbuf	 e = { NULL, 0, 0 };
	struct replay	*r, *old;

	j_fmt(&e, "id: %lld\n", (long long)++pg->seq);
	j_raw(&e, j->p, j->len);
	free(j->p);
	memset(j, 0, sizeof(*j));
	if ((r = malloc(sizeof(*r) + e.len)) == NULL)
		fatal(NULL);
	r->id = pg->seq;
	r->channel = t->channel;
	r->prev = t->lastev;
	r->len = e.len;
	memcpy(r->text, e.p, e.len);
	t->lastev = pg->seq;
	TAILQ_INSERT_TAIL(&pg->replay, r, entry);
	pg->replaylen += r->len;
	while (pg->replaylen > DECK_REPLAY &&
	    (old = TAILQ_FIRST(&pg->replay)) != r) {
		TAILQ_REMOVE(&pg->replay, old, entry);
		pg->replaylen -= old->len;
		explicit_bzero(old, sizeof(*old) + old->len);
		free(old);
	}
	if (pg->stream == 0) {
		explicit_bzero(e.p, e.len);
		free(e.p);
		return (0);
	}
	return (j_flush(&e, pg->stream));
}

/* pg's stream is gone: its terminals wait DECK_FOLLOW seconds for another */
static void
page_away(struct user *u, struct page *pg)
{
	struct timeval	 tv = { DECK_FOLLOW, 0 };
	struct terminal	*t;

	pg->stream = 0;
	TAILQ_FOREACH(t, &u->terms, entry)
		if (t->page == pg && t->state != TS_RESERVED) {
			t->sent = 0;
			evtimer_add(&t->follow, &tv);
			term_event(t);
		}
	page_idle(pg);
}

/* forget pg later if it has no stream or terminal */
static void
page_idle(struct page *pg)
{
	struct timeval	 tv = { DECK_FOLLOW, 0 };

	if (pg->stream == 0 && pg->nterms == 0)
		evtimer_add(&pg->idle, &tv);
}

/* forget pg, idle for DECK_FOLLOW seconds */
static void
page_forget(int fd, short event, void *arg)
{
	struct page	*pg = arg;

	page_free(pg->u, pg);
}

/* free pg and its kept events */
static void
page_free(struct user *u, struct page *pg)
{
	struct replay	*e;

	evtimer_del(&pg->idle);
	while ((e = TAILQ_FIRST(&pg->replay)) != NULL) {
		TAILQ_REMOVE(&pg->replay, e, entry);
		explicit_bzero(e, sizeof(*e) + e->len);
		free(e);
	}
	TAILQ_REMOVE(&u->pages, pg, entry);
	u->npages--;
	explicit_bzero(pg, sizeof(*pg));
	free(pg);
}

/* close the terminal on r's channel; an ended one is already closed */
static void
closed(uint32_t id, struct user *u, struct deck_request *r)
{
	struct terminal	*t;

	if (r->channel == 0 || (uint32_t)r->channel > u->channels ||
	    ((t = term_channel(u, r->channel)) != NULL &&
	    t != term_named(u, r))) {
		reply(id, 404, "{\"error\":\"no such terminal\"}");
		return;
	}
	if (t != NULL)
		term_end(u, t, "closed", "closed");
	reply(id, 200, "{\"ok\":true}");
}

/* u's terminal on channel, or NULL */
static struct terminal *
term_channel(struct user *u, uint32_t channel)
{
	struct terminal	*t;

	TAILQ_FOREACH(t, &u->terms, entry)
		if (t->channel == channel)
			return (t);
	return (NULL);
}

/* u's terminal on r's channel, if r names its page; else NULL */
static struct terminal *
term_named(struct user *u, struct deck_request *r)
{
	struct terminal	*t;

	if ((t = term_channel(u, r->channel)) == NULL ||
	    strcmp(t->page->name, r->page) != 0)
		return (NULL);
	return (t);
}

/*
 * nshd's answer to the open on channel: run the terminal, or end it; a
 * console's page first gets what nshd printed of the VM's start.
 */
static void
term_started(struct user *u, uint32_t channel, int32_t status)
{
	struct terminal	*t;
	char		*why;

	if ((t = term_channel(u, channel)) == NULL)
		return;
	if (status != 0 || t->pty == -1) {
		if ((why = status != 0 && u->outlen > 0 ?
		    strndup(u->out, u->outlen) :
		    strdup("nshd gave no terminal")) == NULL)
			fatal(NULL);
		term_end(u, t, term_reason(t, status), why);
		free(why);
		return;
	}
	if (fcntl(t->pty, F_SETFL, O_NONBLOCK) == -1)
		fatal("fcntl");
	if (t->vm[0] != '\0' && u->outlen > 0)
		term_said(t, u->out, u->outlen);
	if (t->vm[0] != '\0')
		log_info("%s attached to VM %s's console", u->name, t->vm);
	t->state = TS_RUNS;
	if (t->page->stream != 0)
		term_ready(t);
}

/* the reason word for t's failed open, by nshd's status */
static const char *
term_reason(struct terminal *t, int32_t status)
{
	if (status == 0)
		return ("failed");
	if (t->vm[0] != '\0')
		switch (status) {
		case NSHD_CONSOLE_BUSY:
			return ("busy");
		case NSHD_CONSOLE_DENIED:
			return ("denied");
		case NSHD_CONSOLE_UNAVAILABLE:
			return ("unavailable");
		case NSHD_CONSOLE_STOPPED:
			return ("stopped");
		case NSHD_CONSOLE_STALE:
			return ("stale");
		}
	return ("refused");
}

/* keep s, what nshd printed of t's VM start, for t's page, in CR LF lines */
static void
term_said(struct terminal *t, const char *s, size_t len)
{
	size_t	 i, n = 0;

	if ((t->said = reallocarray(NULL, len, 2)) == NULL)
		fatal(NULL);
	for (i = 0; i < len; i++) {
		if (s[i] == '\n' && (i == 0 || s[i - 1] != '\r'))
			t->said[n++] = '\r';
		t->said[n++] = s[i];
	}
	t->saidlen = n;
}

/* t is running and followed: send "ready", any start output, and read t */
static void
term_ready(struct terminal *t)
{
	struct jbuf	 j = { NULL, 0, 0 };
	char		 label[DECK_LABEL];
	size_t		 off, n;

	j_fmt(&j, "event: ready\ndata: {\"channel\":%u,\"label\":\"%s\","
	    "\"kind\":\"%s\",\"controls\":[%s],\"rtable\":%d}\n\n",
	    t->channel, term_label(t, label, sizeof(label)),
	    t->vm[0] != '\0' ? "vm-serial" : "nsh",
	    t->vm[0] != '\0' ? "\"break\"" : "\"resize\"", t->rtable);
	t->sent += page_send(t->page, t, &j);
	t->announced = 1;
	for (off = 0; off < t->saidlen; off += n) {
		n = t->saidlen - off < DECK_PTY ? t->saidlen - off : DECK_PTY;
		term_out(t, (unsigned char *)t->said + off, n);
	}
	free(t->said);
	t->said = NULL;
	t->saidlen = 0;
	term_event(t);
}

/*
 * t's label in buf, len >= DECK_LABEL: nsh n, or its VM's name; safe in
 * JSON, as sessions_front() admits only DECK_VMCHARS in the name
 */
static const char *
term_label(struct terminal *t, char *buf, size_t len)
{
	if (t->vm[0] != '\0')
		snprintf(buf, len, "%s \302\267 console", t->vm);
	else
		snprintf(buf, len, "nsh %d", t->n);
	return (buf);
}

/* t not opened, or not followed, in time: end it */
static void
term_unfollowed(int fd, short event, void *arg)
{
	struct terminal	*t = arg;

	term_end(t->u, t, "unfollowed", t->state == TS_RESERVED ?
	    "not opened in time" :
	    "the page did not connect in time");
}

/*
 * relay between nsh, or a console's relay (NSHD_RELAY_*), and t's page
 */
static void
term_io(int fd, short event, void *arg)
{
	struct terminal	*t = arg;
	struct user	*u = t->u;
	unsigned char	 buf[DECK_PTY];
	const char	*ended;
	size_t		 len;
	ssize_t		 n;

	ended = t->vm[0] != '\0' ? "the VM's console ended" : "nsh ended";
	t->events = 0;
	if (event & EV_WRITE) {
		/* what was typed, up to a pending BREAK */
		len = t->brkat != -1 ? (size_t)t->brkat : t->typedlen;
		n = 0;
		if (len > 0 && (n = t->vm[0] != '\0' ? term_relay(t,
		    NSHD_RELAY_DATA, t->typed, len) : write(t->pty, t->typed,
		    len)) == -1 && errno != EAGAIN && errno != EINTR) {
			term_end(u, t, "ended", ended);
			return;
		}
		if (n > 0) {
			memmove(t->typed, t->typed + n, t->typedlen - n);
			t->typedlen -= n;
			if (t->brkat != -1)
				t->brkat -= n;
		}
		term_breakat(t);
	}
	if (event & EV_READ) {
		/* nsh or the VM is gone */
		if ((n = read(t->pty, buf, sizeof(buf))) == 0 ||
		    (n == -1 && errno != EAGAIN && errno != EINTR)) {
			term_end(u, t, "ended", ended);
			return;
		}
		if (n > 0 && t->vm[0] == '\0')
			term_out(t, buf, n);
		else if (n > 1 && buf[0] == NSHD_RELAY_DATA)
			term_out(t, buf + 1, n - 1);
		else if (n == 2 && buf[0] == NSHD_RELAY_END) {
			/* nshd ended it, or the VM stopped */
			term_end(u, t, term_reason(t, buf[1]),
			    buf[1] == NSHD_CONSOLE_DENIED ? "% Not allowed: "
			    "your login class no longer allows this console" :
			    ended);
			return;
		} else if (n > 0) {
			term_end(u, t, "ended", "the console's relay sent what "
			    "nshdeck cannot read");
			return;
		}
	}
	term_event(t);
}

/*
 * len bytes of buf, NSHD_RELAY_MAX at most, to console t's relay as a
 * packet of type: the bytes sent, or -1
 */
static ssize_t
term_relay(struct terminal *t, int type, const u_char *buf, size_t len)
{
	u_char	 p[1 + NSHD_RELAY_MAX];
	ssize_t	 n;

	if (len > NSHD_RELAY_MAX)
		len = NSHD_RELAY_MAX;
	p[0] = type;
	if (len > 0)
		memcpy(p + 1, buf, len);
	if ((n = send(t->pty, p, len + 1, 0)) == -1)
		return (-1);
	return (n - 1);
}

/* send n bytes of output, at most DECK_PTY, to t's page in base64 */
static void
term_out(struct terminal *t, const unsigned char *buf, size_t n)
{
	char		 b64[DECK_PTY / 3 * 4 + 1];
	struct jbuf	 j = { NULL, 0, 0 };

	if (b64_ntop(buf, n, b64, sizeof(b64)) == -1)
		fatalx("%s: b64_ntop", __func__);
	j_fmt(&j, "event: out\ndata: {\"channel\":%u,\"data\":\"",
	    t->channel);
	j_raw(&j, b64, strlen(b64));
	J(&j, "\"}\n\n");
	t->sent += page_send(t->page, t, &j);
}

/* watch t's pty: read while followed and within DECK_CWINDOW, write if typed */
static void
term_event(struct terminal *t)
{
	short	 events = 0;

	if (t->state != TS_RUNS)
		return;
	if (t->page->stream != 0 && t->sent < DECK_CWINDOW)
		events |= EV_READ;
	/* write typed bytes, or a BREAK due, unless a BREAK is on */
	if (!t->breaking && (t->typedlen > 0 || t->brkat == 0))
		events |= EV_WRITE;
	if (t->events != 0)
		event_del(&t->ev);
	t->events = events;
	if (events == 0)
		return;
	event_set(&t->ev, t->pty, events, term_io, t);
	event_add(&t->ev, NULL);
}

/*
 * End t, telling its page reason and why, and close its pty, ending nsh
 * or freeing the VM's console.
 */
static void
term_end(struct user *u, struct terminal *t, const char *reason,
    const char *why)
{
	struct jbuf	 j = { NULL, 0, 0 };
	struct pending	*p;
	struct page	*pg = t->page;

	/* its open, if nshd is not yet asked for it, is not asked */
	TAILQ_FOREACH(p, &u->queue, entry)
		if (p->r.kind == DECK_OPEN && p->channel == t->channel) {
			TAILQ_REMOVE(&u->queue, p, entry);
			u->nqueue--;
			pending_free(p);
			break;
		}
	j_fmt(&j, "event: end\ndata: {\"channel\":%u,\"reason\":\"%s\","
	    "\"text\":", t->channel, reason);
	j_str(&j, why, strlen(why));
	J(&j, "}\n\n");
	page_send(pg, t, &j);
	evtimer_del(&t->follow);
	if (t->events != 0)
		event_del(&t->ev);
	if (t->vm[0] != '\0' && t->state == TS_RUNS)
		log_info("%s left VM %s's console: %s", u->name, t->vm, why);
	/* its relay ends a BREAK with the console */
	if (t->breaking)
		evtimer_del(&t->brk);
	if (t->pty != -1)
		close(t->pty);
	TAILQ_REMOVE(&u->terms, t, entry);
	u->nterms--;
	if (t->typed != NULL)
		explicit_bzero(t->typed, t->typedlen);
	free(t->typed);
	free(t->said);
	explicit_bzero(t, sizeof(*t));
	free(t);
	pg->nterms--;
	page_idle(pg);
}

/*
 * A frame of what u typed in the terminal r names: its bytes, which r
 * has in base64, to write to nsh, and its new size, if r has one. The
 * frame after the last one taken is taken, and answered with its
 * sequence; the last one taken, sent again as it was, is answered again
 * and not written again; any other is refused, and the answer says the
 * last taken. A frame nsh has no room for is refused with 503, and none
 * of it taken, so it can be sent again
 */
static void
typed(uint32_t id, struct user *u, struct deck_request *r)
{
	struct terminal	*t;
	struct winsize	 ws;
	u_char		 buf[DECK_FRAME];
	char		*p;
	int		 len;

	if ((t = term_named(u, r)) == NULL || t->state != TS_RUNS) {
		reply(id, 404, "{\"error\":\"no such terminal\"}");
		return;
	}
	if ((len = b64_pton(r->text, buf, sizeof(buf))) == -1) {
		reply(id, 400, "{\"error\":\"data that is not base64, or "
		    "more than %d bytes\"}", DECK_FRAME);
		return;
	}
	if (r->control == DECK_CTL_BREAK && (t->vm[0] == '\0' || len > 0)) {
		explicit_bzero(buf, sizeof(buf));
		reply(id, 400, "{\"error\":\"a BREAK is for a console, in a "
		    "frame of its own\"}");
		return;
	}
	if (r->seq == t->seq && len == t->lastlen &&
	    memcmp(buf, t->last, len) == 0 && r->rows == t->lastrows &&
	    r->cols == t->lastcols && r->control == t->lastcontrol) {
		explicit_bzero(buf, sizeof(buf));
		reply(id, 200, "{\"ok\":true,\"ack\":%d}", t->seq);
		return;
	}
	if (r->seq != t->seq + 1) {
		explicit_bzero(buf, sizeof(buf));
		reply(id, 409, "{\"error\":\"%s\",\"ack\":%d}",
		    r->seq == t->seq ? "another frame was taken with that "
		    "sequence" : "a frame out of its sequence", t->seq);
		return;
	}
	/* one BREAK at a time */
	if (r->control == DECK_CTL_BREAK && (t->breaking || t->brkat != -1)) {
		explicit_bzero(buf, sizeof(buf));
		reply(id, 503, "{\"error\":\"a BREAK is in progress\","
		    "\"ack\":%d}", t->seq);
		return;
	}
	if (t->typedlen + len > DECK_TYPED) {
		explicit_bzero(buf, sizeof(buf));
		reply(id, 503, "{\"error\":\"nsh has not taken what was "
		    "typed\",\"ack\":%d}", t->seq);
		return;
	}
	/* send the BREAK once what precedes it is written */
	if (r->control == DECK_CTL_BREAK)
		t->brkat = t->typedlen;
	if (len > 0) {
		if ((p = realloc(t->typed, t->typedlen + len)) == NULL)
			fatal(NULL);
		t->typed = p;
		memcpy(t->typed + t->typedlen, buf, len);
		t->typedlen += len;
	}
	/* a serial console has no window size */
	if (r->rows > 0 && r->cols > 0 && t->vm[0] == '\0') {
		memset(&ws, 0, sizeof(ws));
		ws.ws_row = r->rows;
		ws.ws_col = r->cols;
		if (ioctl(t->pty, TIOCSWINSZ, &ws) == -1)
			log_warn("%s: TIOCSWINSZ", u->name);
	}
	t->seq = r->seq;
	memcpy(t->last, buf, len);
	t->lastlen = len;
	t->lastrows = r->rows;
	t->lastcols = r->cols;
	t->lastcontrol = r->control;
	explicit_bzero(buf, sizeof(buf));
	term_breakat(t);
	term_event(t);
	reply(id, 200, "{\"ok\":true,\"ack\":%d}", t->seq);
}

/*
 * ask console t's relay for its BREAK, a second long, once what precedes
 * it is sent; what follows waits that second
 */
static void
term_breakat(struct terminal *t)
{
	struct timeval	 tv = { 1, 0 };

	if (t->brkat != 0 || t->breaking)
		return;
	if (term_relay(t, NSHD_RELAY_BREAK, NULL, 0) == -1) {
		/* the relay has no room: asked again once it has */
		if (errno == EAGAIN || errno == EINTR)
			return;
		log_warn("%s: the console's BREAK", t->u->name);
	}
	t->brkat = -1;
	t->breaking = 1;
	evtimer_add(&t->brk, &tv);
}

/* console t's BREAK has had its second */
static void
term_unbreak(int fd, short event, void *arg)
{
	struct terminal	*t = arg;

	t->breaking = 0;
	/* now send what came after it */
	term_event(t);
}

/* front's client for id is gone: its request, waiting or answered */
static void
gone(uint32_t id)
{
	struct deck_pipe	*from;
	struct user		*u;
	struct pending		*p;
	struct stream		*s;
	struct page		*pg;

	/* a page's stream: its terminals wait for another */
	if ((pg = page_stream(id, &u)) != NULL)
		page_away(u, pg);
	TAILQ_FOREACH(u, &users, entry) {
		if (u->cur != NULL && u->cur->id == id) {
			u->cur->gone = 1;
			/* front sends no more READ for it */
			if ((from = answering(u)) != NULL) {
				from->paused = 0;
				pipe_event(from);
			}
		}
		TAILQ_FOREACH(p, &u->queue, entry)
			if (p->id == id) {
				TAILQ_REMOVE(&u->queue, p, entry);
				u->nqueue--;
				pending_free(p);
				break;
			}
		TAILQ_FOREACH(s, &u->streams, entry)
			if (s->id == id) {
				TAILQ_REMOVE(&u->streams, s, entry);
				free(s);
				rewatch(u);
				break;
			}
	}
}

/*
 * u logged out, its connection closed, and its requests and streams
 * ended; if nshd ended it, why is logged
 */
static void
logout(struct user *u, const char *why)
{
	if (why != NULL)
		log_warnx("%s: %s", u->name, why);
	else
		log_info("%s logged out", u->name);
	user_free(u);
}

/* each user unused for DECK_IDLE seconds, logged out */
static void
sessions_idle(int fd, short event, void *arg)
{
	struct timeval	 tv = { 60, 0 };
	struct user	*u, *next;
	time_t		 now = time(NULL);

	TAILQ_FOREACH_SAFE(u, &users, entry, next)
		if (u->state == U_READY && TAILQ_EMPTY(&u->streams) &&
		    TAILQ_EMPTY(&u->terms) && TAILQ_EMPTY(&u->pages) &&
		    u->cur == NULL &&
		    now - u->used > DECK_IDLE) {
			log_info("%s: unused, logged out", u->name);
			user_free(u);
		}
	evtimer_add(&ev_idle, &tv);
}

/* a record, as JSON, its fields by their names, absent ones left out */
static void
record(void *arg, const struct facts_template *t, const struct facts_value *v)
{
	struct user			*u = arg;
	struct jbuf			*j = &u->j;
	const struct facts_tfield	*f;
	char				 a[INET6_ADDRSTRLEN];
	size_t				 i, k;
	int				 first;

	if (u->nrecords++ > 0)
		J(j, ",");
	J(j, "{\"kind\":");
	j_str(j, t->kind, strlen(t->kind));
	for (i = 0; i < t->nfields; i++) {
		f = &t->fields[i];
		if (v[i].type == FACT_NONE)
			continue;
		J(j, ",");
		j_str(j, f->name, strlen(f->name));
		J(j, ":");
		switch (v[i].type) {
		case FACT_U64:
			if (f->naming == FACT_BITS) {
				J(j, "[");
				for (k = 0, first = 1; k < f->nnames; k++)
					if (v[i].v.u & f->names[k].value) {
						if (!first)
							J(j, ",");
						j_str(j, f->names[k].name,
						    strlen(f->names[k].name));
						first = 0;
					}
				J(j, "]");
				break;
			}
			if (f->naming == FACT_VALUES) {
				for (k = 0; k < f->nnames; k++)
					if (v[i].v.u == f->names[k].value)
						break;
				if (k < f->nnames) {
					j_str(j, f->names[k].name,
					    strlen(f->names[k].name));
					break;
				}
			}
			j_fmt(j, "%llu", (unsigned long long)v[i].v.u);
			break;
		case FACT_I64:
			j_fmt(j, "%lld", (long long)v[i].v.i);
			break;
		case FACT_STRING:
			j_str(j, v[i].v.str.s, v[i].v.str.len);
			break;
		case FACT_TIME:
			j_fmt(j, "%lld.%09u", (long long)v[i].v.t.sec,
			    (unsigned int)v[i].v.t.nsec);
			break;
		case FACT_ADDRESS:
			a[0] = '\0';
			if (v[i].v.a.family == FACT_INET && v[i].v.a.len == 4)
				inet_ntop(AF_INET, v[i].v.a.bytes, a,
				    sizeof(a));
			else if (v[i].v.a.family == FACT_INET6 &&
			    v[i].v.a.len == 16)
				inet_ntop(AF_INET6, v[i].v.a.bytes, a,
				    sizeof(a));
			else
				for (k = 0; k < v[i].v.a.len &&
				    k * 3 + 3 <= sizeof(a); k++)
					snprintf(a + k * 3, sizeof(a) - k * 3,
					    "%s%02x", k ? ":" : "",
					    v[i].v.a.bytes[k]);
			j_str(j, a, strlen(a));
			break;
		default:
			J(j, "null");
		}
	}
	J(j, "}");
}

/* Write one thing completion found as a record: an insert or a choice. */
static void
completed(void *arg, int insert, const char *s, const char *help)
{
	struct user	*u = arg;

	if (u->nrecords++ > 0)
		J(&u->j, ",");
	if (insert)
		J(&u->j, "{\"kind\":\"insert\",\"text\":");
	else
		J(&u->j, "{\"kind\":\"choice\",\"word\":");
	j_str(&u->j, s, strlen(s));
	if (help != NULL) {
		J(&u->j, ",\"help\":");
		j_str(&u->j, help, strlen(help));
	}
	J(&u->j, "}");
}

/* kf_names() for complete.c: the names nshd sent for this completion */
int
kf_names(int kind, StringList *sl)
{
	if (completing == NULL)
		return (-1);
	return (rows_names(completing, kind, sl));
}

/* an answer's head, to front */
static void
head(uint32_t id, int status, int events, const char *token, int clear)
{
	struct deck_head	 h;

	memset(&h, 0, sizeof(h));
	h.status = status;
	h.events = events;
	h.clear = clear;
	if (token != NULL)
		strlcpy(h.cookie, token, sizeof(h.cookie));
	pipe_compose(&tofront, DECK_HEAD, id, -1, &h, sizeof(h));
	explicit_bzero(&h, sizeof(h));
}

/* a whole answer, of status, with its head unless status is 0 */
static void
reply(uint32_t id, int status, const char *fmt, ...)
{
	va_list	 ap;
	char	*s;
	int	 len;

	if (status != 0)
		head(id, status, 0, NULL, 0);
	va_start(ap, fmt);
	if ((len = vasprintf(&s, fmt, ap)) == -1)
		fatal("%s", __func__);
	va_end(ap);
	pipe_compose(&tofront, DECK_BODY, id, -1, s, len);
	pipe_compose(&tofront, DECK_BODY, id, -1, "\n", 1);
	free(s);
	pipe_compose(&tofront, DECK_END, id, -1, NULL, 0);
}

/* len bytes of s, as they are, to j */
static void
j_raw(struct jbuf *j, const char *s, size_t len)
{
	char	*p;
	size_t	 size;

	if (j->len + len > j->size) {
		for (size = j->size ? j->size : DECK_CHUNK;
		    size < j->len + len; size *= 2)
			;
		if ((p = realloc(j->p, size)) == NULL)
			fatal(NULL);
		j->p = p;
		j->size = size;
	}
	memcpy(j->p + j->len, s, len);
	j->len += len;
}

/*
 * len bytes of s, as a JSON string: quotes, backslashes and control
 * characters escaped, and each byte that does not begin a whole
 * sequence of UTF-8 as U+FFFD
 */
static void
j_str(struct jbuf *j, const char *s, size_t len)
{
	const unsigned char	*p = (const unsigned char *)s;
	char			 e[8];
	size_t			 i, n, k;

	J(j, "\"");
	for (i = 0; i < len; i += n) {
		n = 1;
		if (p[i] == '"' || p[i] == '\\') {
			e[0] = '\\';
			e[1] = p[i];
			j_raw(j, e, 2);
			continue;
		}
		if (p[i] < 0x20 || p[i] == 0x7f) {
			snprintf(e, sizeof(e), "\\u%04x", p[i]);
			j_raw(j, e, 6);
			continue;
		}
		if (p[i] < 0x80) {
			j_raw(j, (const char *)p + i, 1);
			continue;
		}
		/* the sequence's length, by its first byte, or 0 */
		n = p[i] >= 0xf5 ? 0 : p[i] >= 0xf0 ? 4 : p[i] >= 0xe0 ? 3 :
		    p[i] >= 0xc2 ? 2 : 0;
		for (k = 1; n > 0 && k < n; k++)
			if (i + k >= len || (p[i + k] & 0xc0) != 0x80)
				n = 0;
		/* not overlong, nor a surrogate, nor past U+10FFFF */
		if ((n == 3 && ((p[i] == 0xe0 && p[i + 1] < 0xa0) ||
		    (p[i] == 0xed && p[i + 1] >= 0xa0))) ||
		    (n == 4 && ((p[i] == 0xf0 && p[i + 1] < 0x90) ||
		    (p[i] == 0xf4 && p[i + 1] >= 0x90))))
			n = 0;
		if (n == 0) {
			J(j, "\\ufffd");
			n = 1;
		} else
			j_raw(j, (const char *)p + i, n);
	}
	J(j, "\"");
}

static void
j_fmt(struct jbuf *j, const char *fmt, ...)
{
	va_list	 ap;
	char	*s;
	int	 len;

	va_start(ap, fmt);
	if ((len = vasprintf(&s, fmt, ap)) == -1)
		fatal("%s", __func__);
	va_end(ap);
	j_raw(j, s, len);
	free(s);
}

/* who u is, and the names of its class's permissions */
static void
j_who(struct jbuf *j, struct user *u)
{
	static const char	*names[] = { "view", "operate", "configure",
				    "admin", "exec", "console" };
	size_t			 i;
	int			 first = 1;

	J(j, "{\"user\":");
	j_str(j, u->name, strlen(u->name));
	J(j, ",\"perms\":[");
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++)
		if (u->perms > 0 && (u->perms & (1 << i))) {
			if (!first)
				J(j, ",");
			j_str(j, names[i], strlen(names[i]));
			first = 0;
		}
	J(j, "]}\n");
}

/* u's answer begun, if it is not: its head, and the start of its records */
static void
j_answer(struct user *u)
{
	if (u->headed)
		return;
	head(u->cur->id, 200, 0, NULL, 0);
	u->headed = 1;
	J(&u->j, "{\"records\":[");
}

/*
 * After a show's records, each kind they had: its fields in order, and
 * what each holds, as the page reads it
 */
static void
j_fields(struct user *u)
{
	const struct facts_template	*t;
	const struct facts_tfield	*f;
	const char			*is;
	size_t				 i, k;
	int				 first = 1;

	J(&u->j, ",\"fields\":{");
	for (i = 0; i < FACTS_KINDS; i++) {
		if ((t = u->in.t[i]) == NULL)
			continue;
		if (!first)
			J(&u->j, ",");
		first = 0;
		j_str(&u->j, t->kind, strlen(t->kind));
		J(&u->j, ":{");
		for (k = 0; k < t->nfields; k++) {
			f = &t->fields[k];
			switch (f->type) {
			case FACT_U64:
				is = f->naming == FACT_BITS ? "names" :
				    f->naming == FACT_VALUES ? "name" :
				    "number";
				break;
			case FACT_I64:
				is = "number";
				break;
			case FACT_ADDRESS:
				is = "address";
				break;
			case FACT_TIME:
				is = "time";
				break;
			default:
				is = "text";
			}
			if (k > 0)
				J(&u->j, ",");
			j_str(&u->j, f->name, strlen(f->name));
			j_fmt(&u->j, ":\"%s\"", is);
		}
		J(&u->j, "}");
	}
	J(&u->j, "}");
}

/* j sent to front for id, in messages that fit, and emptied; their number */
static int
j_flush(struct jbuf *j, uint32_t id)
{
	size_t	 off, n;
	int	 sent = 0;

	for (off = 0; off < j->len; off += n, sent++) {
		n = j->len - off > DECK_CHUNK ? DECK_CHUNK : j->len - off;
		pipe_compose(&tofront, DECK_BODY, id, -1, j->p + off, n);
	}
	free(j->p);
	memset(j, 0, sizeof(*j));
	return (sent);
}

/* the user whose token this is, logged in, or NULL */
static struct user *
user_token(const char *token)
{
	struct user	*u;

	if (strlen(token) != DECK_TOKEN)
		return (NULL);
	TAILQ_FOREACH(u, &users, entry)
		if (u->state == U_READY &&
		    timingsafe_bcmp(u->token, token, DECK_TOKEN) == 0)
			return (u);
	return (NULL);
}

/*
 * u, and its connection, gone: what it was asked ends, unanswered by
 * nshd, and its streams end
 */
static void
user_free(struct user *u)
{
	struct pending	*p;
	struct stream	*s;
	struct page	*pg;
	size_t		 i;

	while (!TAILQ_EMPTY(&u->terms))
		term_end(u, TAILQ_FIRST(&u->terms), "logout", "logged out");
	while ((pg = TAILQ_FIRST(&u->pages)) != NULL) {
		if (pg->stream != 0)
			pipe_compose(&tofront, DECK_END, pg->stream, -1, NULL,
			    0);
		page_free(u, pg);
	}
	if (u->cur != NULL) {
		/* an answer begun still ends as valid JSON */
		if (u->cur->id != 0 && !u->cur->gone && u->headed) {
			J(&u->j, "],\"error\":\"nshd ended the session\","
			    "\"ok\":false}\n");
			j_flush(&u->j, u->cur->id);
			pipe_compose(&tofront, DECK_END, u->cur->id, -1, NULL, 0);
		} else if (u->cur->id != 0 && !u->cur->gone)
			reply(u->cur->id, 503, "{\"error\":\"nshd ended the "
			    "session\"}");
		pending_free(u->cur);
	}
	while ((p = TAILQ_FIRST(&u->queue)) != NULL) {
		TAILQ_REMOVE(&u->queue, p, entry);
		if (p->id != 0)
			reply(p->id, 503, "{\"error\":\"logged out\"}");
		pending_free(p);
	}
	while ((s = TAILQ_FIRST(&u->streams)) != NULL) {
		TAILQ_REMOVE(&u->streams, s, entry);
		pipe_compose(&tofront, DECK_END, s->id, -1, NULL, 0);
		free(s);
	}
	for (i = 0; i < DECK_LOGS; i++)
		past_free(&u->past[i]);
	if (u->hasnshd)
		pipe_close(&u->nshd);
	ro_close(u);
	facts_in_free(&u->in);
	rows_free(u->cmplt);
	free(u->j.p);
	free(u->out);
	TAILQ_REMOVE(&users, u, entry);
	nusers--;
	explicit_bzero(u, sizeof(*u));
	free(u);
}

/* p, a request of a user's, freed with what it holds */
static void
pending_free(struct pending *p)
{
	free(p->text);
	free(p->lines.p);
	explicit_bzero(p, sizeof(*p));
	free(p);
}

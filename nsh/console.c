/*
 * Copyright (c) 2012 Nicholas Marriott <nicm@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF MIND, USE, DATA OR PROFITS, WHETHER
 * IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * vm console VM and vm start VM console: nsh's terminal on a VM's serial
 * console, with cu(1)'s escapes. nsh opens the tty that show vmd status
 * names, as the user, holds it exclusively and locks it, then checks the VM
 * again. Each attach and leave is logged. The console ends if the login
 * class loses view or console, or if nsh's session with nshd ends.
 */

#include <sys/types.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <imsg.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include <termios.h>
#include <unistd.h>

#include "externs.h"
#include "facts.h"
#include "showfacts.h"
#include "nshcmds.h"
#include "nshd.h"

#define CONSOLE_SPEED	115200		/* as vmctl runs cu */
#define CONSOLE_ESCAPE	'~'
#define CONSOLE_OUT	4096		/* max bytes queued, each way */

/* line state, for escapes */
enum { ST_NONE, ST_NEWLINE, ST_ESCAPE };

/* a console's VM, from show vmd status */
struct console_vm {
	char		name[VM_NAMELEN];
	char		tty[PATH_MAX];	/* its tty, if running */
	uint64_t	id;
	uint64_t	pid;		/* its pid, if running */
	int		found;
};

/* bytes queued: typed ones for the VM, or the VM's for the terminal */
struct console_out {
	unsigned char	buf[CONSOLE_OUT];
	size_t		len;
};

static void	console_record(void *, const struct facts_template *,
		    const struct facts_value *);
static int	console_find(char *, struct console_vm *);
static int	console_open(struct console_vm *);
static int	console_same(struct console_vm *, struct console_vm *, int);
static void	console_log(const char *, struct console_vm *);
static int	console_relay(int, struct console_vm *, struct imsgbuf *,
		    const sigset_t *, int *);
static int	console_typed(int, unsigned char *, size_t,
		    struct console_out *, struct console_out *, int *, int);
static void	console_break(int);
static void	console_put(struct console_out *, unsigned char);
static void	console_sig(int);

/* the signals that end the console, to be raised once it is undone */
static const int console_sigs[] = { SIGINT, SIGTERM, SIGHUP };

/*
 * vm console VM; if start, vm start VM console. 0, or -1 on an I/O
 * error or after printing why.
 */
int
vm_console(char *vm, int start)
{
	struct console_vm	 c, again;
	struct imsgbuf		 ib;
	struct sigaction	 sa, osa[nitems(console_sigs)];
	sigset_t		 ends, mask, waiting;
	char			 words[NSHD_WORDS];
	size_t			 i;
	int			 fd = -1, relayed = 0, sig = 0, r = -1;

	if (!nshd_console(&ib))
		return (-1);
	/*
	 * Each of console_sigs ends the console, and a SIGINT's longjmp
	 * would leave the terminal raw, or the tty and ib open: they are
	 * blocked from here on, except while the relay waits, and raised
	 * again once all is closed. While nshd answers, nshd_ask() takes a
	 * SIGINT itself
	 */
	sigemptyset(&ends);
	for (i = 0; i < nitems(console_sigs); i++)
		sigaddset(&ends, console_sigs[i]);
	sigprocmask(SIG_BLOCK, &ends, &mask);
	waiting = mask;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = console_sig;
	sa.sa_flags = SA_RESETHAND;
	sigemptyset(&sa.sa_mask);
	for (i = 0; i < nitems(console_sigs); i++) {
		sigdelset(&waiting, console_sigs[i]);
		sigaction(console_sigs[i], &sa, &osa[i]);
	}
	/* nshd says how the start went; a VM already running is used */
	if (start) {
		if (snprintf(words, sizeof(words), "vm start %s", vm) >=
		    (int)sizeof(words)) {
			printf("%% vm console: %s is too long\n", vm);
			goto done;
		}
		if ((r = facts_op(words, 0, 0)) != 0 && r != OP_RUNNING) {
			r = -1;
			goto done;
		}
		r = -1;
	}
	if (console_find(vm, &c) == -1)
		goto done;
	if (c.tty[0] == '\0') {
		printf("%% VM %s is not running\n", c.name);
		goto done;
	}
	if ((fd = console_open(&c)) == -1)
		goto done;
	/* recheck with vmd that the tty is still the VM's */
	if (console_find(vm, &again) == -1)
		goto done;
	if (!console_same(&c, &again, fd)) {
		printf("%% VM %s changed while its console opened; "
		    "try again\n", c.name);
		goto done;
	}
	console_log("attached to", &c);
	r = console_relay(fd, &c, &ib, &waiting, &sig);
	relayed = 1;
 done:
	if (fd != -1)
		close(fd);
	if (ib.fd != -1) {
		imsgbuf_clear(&ib);
		close(ib.fd);
	}
	if (relayed) {
		/* the tty is closed, so a terminal that is slow holds none */
		console_log("left", &c);
		printf("\r\n[EOT]\n");
	}
	for (i = 0; i < nitems(console_sigs); i++)
		sigaction(console_sigs[i], &osa[i], NULL);
	sigprocmask(SIG_SETMASK, &mask, NULL);
	if (sig != 0)
		raise(sig);
	return (r);
}

/* one of console_sigs, which SA_RESETHAND reports to console_relay() */
static void
console_sig(int sig)
{
}

/* show vmd status: copy a VM record into c, print a message record */
static void
console_record(void *arg, const struct facts_template *t,
    const struct facts_value *v)
{
	struct console_vm	 *c = arg;
	const struct facts_value *f;
	int			  map[FACTS_FIELDS];

	if (strcmp(t->kind, kind_message.name) == 0) {
		facts_bind(t, &kind_message, map);
		if ((f = facts_get(v, map, MSG_TEXT, FACT_STRING)) != NULL)
			printf("%.*s", (int)f->v.str.len, f->v.str.s);
		return;
	}
	if (strcmp(t->kind, kind_vm.name) != 0)
		return;
	facts_bind(t, &kind_vm, map);
	c->found++;
	if ((f = facts_get(v, map, VM_ID, FACT_U64)) != NULL)
		c->id = f->v.u;
	if ((f = facts_get(v, map, VM_PID, FACT_U64)) != NULL)
		c->pid = f->v.u;
	if ((f = facts_get(v, map, VM_NAME, FACT_STRING)) != NULL)
		snprintf(c->name, sizeof(c->name), "%.*s", (int)f->v.str.len,
		    f->v.str.s);
	if ((f = facts_get(v, map, VM_TTY, FACT_STRING)) != NULL)
		snprintf(c->tty, sizeof(c->tty), "%.*s", (int)f->v.str.len,
		    f->v.str.s);
}

/* look up vm in show vmd status into c; -1 after printing why */
static int
console_find(char *vm, struct console_vm *c)
{
	struct facts_in	 in;
	char		 words[NSHD_WORDS];
	int		 r;

	memset(c, 0, sizeof(*c));
	if (snprintf(words, sizeof(words), "vmd status %s", vm) >=
	    (int)sizeof(words)) {
		printf("%% vm console: %s is too long\n", vm);
		return (-1);
	}
	facts_in_init(&in, console_record, c);
	r = nshd_facts(1, words, 0, &in);
	facts_in_free(&in);
	if (r == -1) {
		nshd_why();
		return (-1);
	}
	return (r == 1 && c->found == 1 ? 0 : -1);
}

/* open, lock and set c's tty as cu does: the fd, or -1 after printing why */
static int
console_open(struct console_vm *c)
{
	struct termios	 tio;
	int		 fd;

	if ((fd = open(c->tty, O_RDWR | O_NONBLOCK | O_NOCTTY)) == -1) {
		if (errno == EBUSY)
			printf("%% VM %s's console is in use\n", c->name);
		else
			printf("%% VM %s's console: %s\n", c->name,
			    strerror(errno));
		return (-1);
	}
	if (!isatty(fd)) {
		printf("%% VM %s's console is not a tty\n", c->name);
		close(fd);
		return (-1);
	}
	if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
		if (errno == EWOULDBLOCK)
			printf("%% VM %s's console is in use by nsh or "
			    "nshdeck\n", c->name);
		else
			printf("%% VM %s's console: %s\n", c->name,
			    strerror(errno));
		close(fd);
		return (-1);
	}
	if (ioctl(fd, TIOCEXCL) == -1 || tcgetattr(fd, &tio) == -1) {
		printf("%% VM %s's console: %s\n", c->name, strerror(errno));
		close(fd);
		return (-1);
	}
	tio.c_iflag &= ~(ISTRIP | ICRNL);
	tio.c_oflag &= ~OPOST;
	tio.c_lflag &= ~(ICANON | ISIG | IEXTEN | ECHO);
	/* no CLOCAL, so the console ends when the VM stops */
	tio.c_cflag &= ~(CSIZE | PARENB | CLOCAL);
	tio.c_cflag |= CREAD | CS8;
	tio.c_cc[VMIN] = 1;
	tio.c_cc[VTIME] = 0;
	cfsetspeed(&tio, CONSOLE_SPEED);
	if (tcsetattr(fd, TCSAFLUSH, &tio) == -1) {
		printf("%% VM %s's console: %s\n", c->name, strerror(errno));
		close(fd);
		return (-1);
	}
	return (fd);
}

/* 1 if b, found again, is still a and its tty still names fd's device */
static int
console_same(struct console_vm *a, struct console_vm *b, int fd)
{
	struct stat	 sa, sb;

	return (b->found == 1 && a->id == b->id && a->pid == b->pid &&
	    strcmp(a->tty, b->tty) == 0 && fstat(fd, &sa) == 0 &&
	    stat(b->tty, &sb) == 0 && S_ISCHR(sa.st_mode) &&
	    sa.st_rdev == sb.st_rdev);
}

/* syslog the user's action, did, on c's console */
static void
console_log(const char *did, struct console_vm *c)
{
	struct passwd	*pw;

	if ((pw = getpwuid(getuid())) != NULL)
		syslog(LOG_INFO, "%s %s VM %s's console", pw->pw_name, did,
		    c->name);
	else
		syslog(LOG_INFO, "uid %u %s VM %s's console",
		    (unsigned int)getuid(), did, c->name);
}

/*
 * Run the console on fd in nsh's terminal until ~., EOF, hangup, or one
 * of console_sigs, which waiting leaves unblocked, into *sig. Each way's
 * bytes wait in a queue, read into only while it has room, so none is
 * lost, and the terminal is written without blocking, so neither it nor
 * the VM holds up ib, nshd's session. At ~. or EOF, the console sends
 * what waits each way, until a second passes with nothing sent, and
 * still watches ib and the signals. 0, or -1 if it failed, or if ib or a
 * signal took the console away
 */
static int
console_relay(int fd, struct console_vm *c, struct imsgbuf *ib,
    const sigset_t *waiting, int *sig)
{
	struct termios		 saved, tio;
	struct sigaction	 sa;
	struct pollfd		 pfd[4];
	struct timespec		 second = { 1, 0 };
	struct console_out	 out, scr;
	unsigned char		 buf[CONSOLE_OUT];
	size_t			 i;
	ssize_t			 n;
	int			 term, flags, state = ST_NEWLINE, r = 0;
	int			 leaving = 0;

	out.len = scr.len = 0;
	term = isatty(STDIN_FILENO);
	if (term) {
		if (tcgetattr(STDIN_FILENO, &saved) == -1) {
			printf("%% tcgetattr: %s\n", strerror(errno));
			return (-1);
		}
		tio = saved;
		tio.c_lflag &= ~(ICANON | IEXTEN | ECHO);
		tio.c_iflag &= ~(INPCK | ICRNL);
		tio.c_oflag &= ~OPOST;
		tio.c_cc[VMIN] = 1;
		tio.c_cc[VTIME] = 0;
		tio.c_cc[VDISCARD] = _POSIX_VDISABLE;
		tio.c_cc[VDSUSP] = _POSIX_VDISABLE;
		tio.c_cc[VINTR] = _POSIX_VDISABLE;
		tio.c_cc[VLNEXT] = _POSIX_VDISABLE;
		tio.c_cc[VQUIT] = _POSIX_VDISABLE;
		tio.c_cc[VSUSP] = _POSIX_VDISABLE;
		/* typed ahead is dropped, and output not waited for */
		if (tcflush(STDIN_FILENO, TCIFLUSH) == -1 ||
		    tcsetattr(STDIN_FILENO, TCSANOW, &tio) == -1) {
			printf("%% tcsetattr: %s\n", strerror(errno));
			return (-1);
		}
	}
	printf("Connected to %s (speed %d)\r\n", c->tty, CONSOLE_SPEED);
	fflush(stdout);
	if ((flags = fcntl(STDOUT_FILENO, F_GETFL)) == -1 ||
	    fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK) == -1) {
		printf("%% fcntl: %s\n", strerror(errno));
		if (term)
			tcsetattr(STDIN_FILENO, TCSANOW, &saved);
		return (-1);
	}
	for (;;) {
		/*
		 * Typed bytes while out has room, the VM's while scr has, and
		 * neither once leaving. stdin waits while out is full, as
		 * poll(2) reports a pipe's POLLHUP with bytes still in it
		 */
		pfd[0].fd = !leaving && out.len < sizeof(out.buf) ?
		    STDIN_FILENO : -1;
		pfd[0].events = POLLIN;
		pfd[1].events = (!leaving && scr.len < sizeof(scr.buf) ?
		    POLLIN : 0) | (out.len > 0 ? POLLOUT : 0);
		/* the VM's hangup waits until scr has room */
		pfd[1].fd = pfd[1].events != 0 ? fd : -1;
		/* root has no session; poll(2) ignores fd -1 */
		pfd[2].fd = ib->fd;
		pfd[2].events = POLLIN;
		/* the terminal: for its hangup; once leaving, to write */
		pfd[3].fd = !leaving || scr.len > 0 ? STDOUT_FILENO : -1;
		pfd[3].events = scr.len > 0 ? POLLOUT : 0;
		if (leaving && out.len == 0 && scr.len == 0)
			break;
		if ((n = ppoll(pfd, 4, leaving ? &second : NULL,
		    waiting)) == -1) {
			if (errno != EINTR) {
				r = -1;
				break;
			}
			/* SA_RESETHAND: which of console_sigs came */
			for (i = 0; i < nitems(console_sigs); i++)
				if (sigaction(console_sigs[i], NULL,
				    &sa) == 0 && sa.sa_handler != console_sig)
					*sig = console_sigs[i];
			if (*sig == 0)
				continue;
			out.len = 0;
			r = -1;
			break;
		}
		/* leaving: a second passed with nothing sent */
		if (n == 0)
			break;
		/* console taken away: drop unsent input */
		if ((pfd[2].revents & (POLLIN | POLLHUP | POLLERR)) &&
		    nshd_lowered(ib)) {
			out.len = 0;
			r = -1;
			break;
		}
		/* the terminal is gone: what the VM said has nowhere to go */
		if (pfd[3].revents & (POLLHUP | POLLERR)) {
			scr.len = 0;
			leaving = 1;
		}
		if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			n = leaving ? 0 : read(fd, scr.buf + scr.len,
			    sizeof(scr.buf) - scr.len);
			/* the VM is gone: what was typed has nowhere to go */
			if (n == 0 || (n == -1 && errno != EAGAIN &&
			    errno != EINTR)) {
				out.len = 0;
				leaving = 1;
			} else if (n > 0)
				scr.len += n;
		}
		if ((pfd[1].revents & POLLOUT) && out.len > 0) {
			if ((n = write(fd, out.buf, out.len)) > 0) {
				memmove(out.buf, out.buf + n, out.len - n);
				out.len -= n;
			} else if (n == -1 && errno != EAGAIN &&
			    errno != EINTR) {
				out.len = 0;
				leaving = 1;
			}
		}
		if ((pfd[3].revents & POLLOUT) && scr.len > 0) {
			if ((n = write(STDOUT_FILENO, scr.buf, scr.len)) > 0) {
				memmove(scr.buf, scr.buf + n, scr.len - n);
				scr.len -= n;
			} else if (n == -1 && errno != EAGAIN &&
			    errno != EINTR) {
				scr.len = 0;
				r = -1;
				leaving = 1;
			}
		}
		if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
			/* typed bytes never queue more than they are */
			if ((n = read(STDIN_FILENO, buf, sizeof(out.buf) -
			    out.len)) == -1 && (errno == EINTR ||
			    errno == EAGAIN))
				continue;
			if (n <= 0 || console_typed(fd, buf, n, &out, &scr,
			    &state, term) == 1)
				leaving = 1;
		}
	}
	/* as it was, dropping what was typed, not waiting on a slow terminal */
	fcntl(STDOUT_FILENO, F_SETFL, flags);
	if (term) {
		tcflush(STDIN_FILENO, TCIFLUSH);
		tcsetattr(STDIN_FILENO, TCSANOW, &saved);
	}
	return (r);
}

/*
 * queue n typed bytes in out, handling escapes if term, with what an
 * escape says in scr; 1 to leave, else 0
 */
static int
console_typed(int fd, unsigned char *buf, size_t n, struct console_out *out,
    struct console_out *scr, int *state, int term)
{
	char		 help[256];
	unsigned char	 c;
	size_t		 i, j;

	for (i = 0; i < n; i++) {
		c = buf[i];
		switch (*state) {
		case ST_NONE:
			if (term && c == '\r')
				*state = ST_NEWLINE;
			break;
		case ST_NEWLINE:
			if (term && c == CONSOLE_ESCAPE) {
				*state = ST_ESCAPE;
				continue;
			}
			if (c != '\r')
				*state = ST_NONE;
			break;
		case ST_ESCAPE:
			*state = ST_NEWLINE;
			switch (c) {
			case '.':
			case '\004':	/* ^D */
				return (1);
			case '#':
				console_break(fd);
				continue;
			case '?':
				snprintf(help, sizeof(help), "\r\n"
				    "%c.      leave the console\r\n"
				    "%c#      send break\r\n"
				    "%c%c      send %c\r\n"
				    "%c?      get this summary\r\n",
				    CONSOLE_ESCAPE, CONSOLE_ESCAPE,
				    CONSOLE_ESCAPE, CONSOLE_ESCAPE,
				    CONSOLE_ESCAPE, CONSOLE_ESCAPE);
				for (j = 0; help[j] != '\0'; j++)
					console_put(scr, help[j]);
				continue;
			}
			if (c != CONSOLE_ESCAPE)
				continue;
			break;
		}
		console_put(out, c);
	}
	return (0);
}

/* send BREAK for a second */
static void
console_break(int fd)
{
	ioctl(fd, TIOCSBRK, NULL);
	sleep(1);
	ioctl(fd, TIOCCBRK, NULL);
}

/* queue c if out has room, as typed bytes always do (console_relay()) */
static void
console_put(struct console_out *out, unsigned char c)
{
	if (out->len < sizeof(out->buf))
		out->buf[out->len++] = c;
}

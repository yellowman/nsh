/*
 * Copyright (c) 2026 Chris Cappuccio <chris@nmedia.net>
 * Copyright (c) 2014 Mike Larkin <mlarkin@openbsd.org>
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
 * show vmd status: a child of system asks vmd(8) on its control socket
 * as the session's user, so the socket's permissions apply, and sends
 * system nsh's records (systemproc.c). The child takes only the vmd
 * message types and lengths it knows; any other ends the show. vm start,
 * stop, pause and unpause ask vmd the same way (vmd_op()), and a web
 * login's VM console is found the same way (vmd_console()).
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <net/if.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <imsg.h>
#include <limits.h>
#include <login_cap.h>
#include <paths.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "externs.h"
#include "ctl.h"
#include "facts.h"
#include "showfacts.h"
#include "nshd.h"
#include "vmconsole.h"
#include "vmdmsg.h"

#define VMD_ABSENT	(-3)	/* vmd_list(): no VM of that name or id */
#define VMD_OTHER	(-4)	/* vmd_list(): the VM of that id is another */
#define VMD_LOOK	250	/* ms between looks at a VM pausing */

static int	vmd_relay(int, int, int);

/* a unit, to system, after its length; the child ends if it cannot */
static void
vmd_unit(void *arg, const void *buf, size_t len)
{
	uint8_t		 n[2] = { len >> 8, len & 0xff };

	if (write(STDOUT_FILENO, n, sizeof(n)) != sizeof(n) ||
	    write(STDOUT_FILENO, buf, len) != (ssize_t)len)
		_exit(1);
}

/* a VM's state, as vmctl names it: of the bits set, the first here */
static int
vmd_state(unsigned int mask)
{
	if (mask & VM_STATE_PAUSED)
		return (VMS_PAUSED);
	if (mask & VM_STATE_WAITING)
		return (VMS_WAITING);
	if (mask & VM_STATE_SHUTDOWN)
		return (VMS_STOPPING);
	if (mask & VM_STATE_RUNNING)
		return (VMS_RUNNING);
	if (mask == 0 || (mask & VM_STATE_DISABLED))
		return (VMS_STOPPED);
	return (VMS_UNKNOWN);
}

/* vi as a record; if it runs, pid, memory used and, if tty, its tty */
static int
vmd_record(struct facts_out *o, const struct vmop_info_result *vi, int tty)
{
	struct facts_value	 v[VM_NFIELDS];
	struct passwd		*pw;
	struct group		*gr;

	memset(v, 0, sizeof(v));
	facts_u64(&v[VM_ID], vi->vir_id);
	facts_string(&v[VM_NAME], vi->vir_name);
	facts_u64(&v[VM_STATE], vmd_state(vi->vir_state));
	if (vi->vir_creator_pid != 0 && vi->vir_id != 0) {
		facts_u64(&v[VM_PID], vi->vir_creator_pid);
		facts_u64(&v[VM_USED], vi->vir_used_size);
		/* the tty, for nsh's vm console and nshd */
		if (tty && vi->vir_ttyname[0] != '\0' &&
		    memchr(vi->vir_ttyname, '\0',
		    sizeof(vi->vir_ttyname)) != NULL)
			facts_string(&v[VM_TTY], vi->vir_ttyname);
	}
	facts_u64(&v[VM_VCPUS], vi->vir_ncpus);
	facts_u64(&v[VM_MEMORY], vi->vir_memory_size);
	facts_u64(&v[VM_UID], vi->vir_uid);
	if ((pw = getpwuid(vi->vir_uid)) != NULL)
		facts_string(&v[VM_OWNER], pw->pw_name);
	/* -1 for none */
	if (vi->vir_gid >= 0 && vi->vir_gid <= UINT32_MAX) {
		facts_u64(&v[VM_GID], vi->vir_gid);
		if ((gr = getgrgid(vi->vir_gid)) != NULL)
			facts_string(&v[VM_GROUP], gr->gr_name);
	}
	return (facts_record(o, &kind_vm, v));
}

/* is vi the VM vm names: by its id if vm is a number, else its name */
static int
vmd_named(const struct vmop_info_result *vi, const char *vm)
{
	const char	*errstr;
	uint32_t	 id;

	id = strtonum(vm, 1, UINT32_MAX, &errstr);
	if (errstr == NULL)
		return (vi->vir_id == id);
	return (strcmp(vi->vir_name, vm) == 0);
}

/* become pw's user; -1 after saying why */
static int
vmd_become(struct facts_out *o, struct passwd *pw)
{
	if (setusercontext(NULL, pw, pw->pw_uid,
	    LOGIN_SETGROUP | LOGIN_SETUSER) == -1) {
		facts_message(o, "%% nshd: cannot become %s\n", pw->pw_name);
		return (-1);
	}
	return (0);
}

/* restrict the child to promises; -1 after saying why */
static int
vmd_pledge(struct facts_out *o, const char *promises)
{
	if (pledge(promises, NULL) == -1) {
		facts_message(o, "%% vmd: %s\n", strerror(errno));
		return (-1);
	}
	return (0);
}

/* connect to vmd's socket; -1 after saying why, with *denied set if refused */
static int
vmd_open(struct facts_out *o, struct passwd *pw, int *denied)
{
	struct sockaddr_un	 sun;
	int			 fd;

	if (denied != NULL)
		*denied = 0;
	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1) {
		facts_message(o, "%% vmd: %s\n", strerror(errno));
		return (-1);
	}
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, VMD_SOCKET, sizeof(sun.sun_path));
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1) {
		if ((errno == EACCES || errno == EPERM) && denied != NULL)
			*denied = 1;
		if (errno == EACCES || errno == EPERM)
			facts_message(o, "%% vmd: %s may not use its control "
			    "socket\n", pw->pw_name);
		else if (errno == ENOENT || errno == ECONNREFUSED)
			facts_message(o, "%% vmd is not running\n");
		else
			facts_message(o, "%% vmd: %s\n", strerror(errno));
		return (-1);
	}
	return (fd);
}

/* ms left of VMD_WAIT from start, on the monotonic clock; 0 once it is up */
static int
vmd_left(const struct timespec *start)
{
	struct timespec	 now;
	long long	 ms;

	clock_gettime(CLOCK_MONOTONIC, &now);
	ms = VMD_WAIT - ((long long)(now.tv_sec - start->tv_sec) * 1000 +
	    (now.tv_nsec - start->tv_nsec) / 1000000);
	return (ms > 0 ? ms : 0);
}

/*
 * read vmd's next message on fd into imsg, waiting until VMD_WAIT from
 * start is up: 0, VMD_SILENT or VMD_UNREAD
 */
static int
vmd_within(int fd, struct imsgbuf *ib, struct imsg *imsg,
    const struct timespec *start)
{
	struct pollfd	 pfd;
	ssize_t		 n;

	while ((n = imsgbuf_get(ib, imsg)) == 0) {
		pfd.fd = fd;
		pfd.events = POLLIN;
		if (poll(&pfd, 1, vmd_left(start)) != 1 ||
		    (n = imsgbuf_read(ib)) == 0 ||
		    (n == -1 && errno != ERANGE && errno != EBADMSG))
			return (VMD_SILENT);
		/* a message whose header imsg refuses */
		if (n == -1)
			break;
	}
	return (n == 1 ? 0 : VMD_UNREAD);
}

/* read vmd's next message on fd into imsg, waiting VMD_WAIT at most */
int
vmd_next(int fd, struct imsgbuf *ib, struct imsg *imsg)
{
	struct timespec	 start;

	clock_gettime(CLOCK_MONOTONIC, &start);
	return (vmd_within(fd, ib, imsg, &start));
}

/*
 * send vmd's VMs, or only vm, as records; with id, only VM id, which vmd
 * must call vm; and that VM in *got if got is not NULL. VMD_ABSENT,
 * VMD_OTHER or -1 after saying why
 */
static int
vmd_list(struct facts_out *o, int fd, const char *vm, uint32_t id, int tty,
    struct vmop_info_result *got)
{
	struct imsgbuf		 ib;
	struct imsg		 imsg;
	struct vmop_info_result	 vi;
	int			 err, found = 0;

	if (imsgbuf_init(&ib, fd) == -1 ||
	    imsg_compose(&ib, IMSG_VMDOP_GET_INFO_VM_REQUEST, 0, 0, -1,
	    NULL, 0) == -1 || imsgbuf_flush(&ib) == -1) {
		facts_message(o, "%% vmd: %s\n", strerror(errno));
		return (-1);
	}
	for (;;) {
		if ((err = vmd_next(fd, &ib, &imsg)) != 0) {
			facts_message(o, err == VMD_SILENT ?
			    "%% vmd did not answer\n" :
			    "%% vmd sent an answer nsh cannot read\n");
			return (-1);
		}
		switch (imsg_get_type(&imsg)) {
		case IMSG_VMDOP_GET_INFO_VM_DATA:
			if (imsg_get_data(&imsg, &vi, sizeof(vi)) == -1 ||
			    memchr(vi.vir_name, '\0',
			    sizeof(vi.vir_name)) == NULL)
				goto unread;
			if (id != 0 ? vi.vir_id != id :
			    vm != NULL && !vmd_named(&vi, vm))
				break;
			if (id != 0 && strcmp(vi.vir_name, vm) != 0) {
				imsg_free(&imsg);
				facts_message(o, "%% vmd's VM %u is %s, not "
				    "%s\n", id, vi.vir_name, vm);
				return (VMD_OTHER);
			}
			found = 1;
			if (got != NULL)
				*got = vi;
			if (vmd_record(o, &vi, tty) == -1) {
				imsg_free(&imsg);
				facts_message(o, "%% nshd: VM %s cannot be "
				    "sent\n", vi.vir_name);
				return (-1);
			}
			break;
		case IMSG_VMDOP_GET_INFO_VM_END_DATA:
			if (imsg_get_data(&imsg, &err, sizeof(err)) == -1)
				goto unread;
			imsg_free(&imsg);
			if (err != 0) {
				facts_message(o, "%% vmd did not list every "
				    "running VM: %s\n", strerror(err));
				return (-1);
			}
			if (vm != NULL && !found) {
				if (id != 0)
					facts_message(o, "%% vmd has no VM %s "
					    "with id %u\n", vm, id);
				else
					facts_message(o, "%% vmd has no VM "
					    "%s\n", vm);
				return (VMD_ABSENT);
			}
			return (0);
		case IMSG_CTL_FAIL:
			if (imsg_get_data(&imsg, &err, sizeof(err)) == -1)
				goto unread;
			facts_message(o, "%% vmd refused: %s\n", strerror(err));
			imsg_free(&imsg);
			return (-1);
		default:
			goto unread;
		}
		imsg_free(&imsg);
	}
 unread:
	imsg_free(&imsg);
	facts_message(o, "%% vmd sent an answer nsh cannot read\n");
	return (-1);
}

/* show vmd status in system's child, as pw's user; 1 after saying why */
int
vmd_facts(struct passwd *pw, const char *vm, int tty)
{
	struct facts_out	 o;
	int			 fd;

	facts_out_init(&o, vmd_unit, NULL);
	if (vmd_become(&o, pw) == -1 ||
	    vmd_pledge(&o, "stdio unix getpw") == -1 ||
	    (fd = vmd_open(&o, pw, NULL)) == -1 ||
	    vmd_pledge(&o, "stdio getpw") == -1 ||
	    vmd_list(&o, fd, vm, 0, tty, NULL) < 0)
		return (1);
	return (0);
}

/* a unit read back as records */
static void
vmd_read(void *arg, const void *buf, size_t len)
{
	if (facts_read(arg, buf, len) == -1)
		_exit(1);
}

/* a message record, printed: vm start's and stop's output is text */
static void
vmd_print(void *arg, const struct facts_template *t,
    const struct facts_value *v)
{
	const struct facts_value	*f;
	int				 map[FACTS_FIELDS];

	if (strcmp(t->kind, kind_message.name) != 0)
		return;
	facts_bind(t, &kind_message, map);
	if ((f = facts_get(v, map, MSG_TEXT, FACT_STRING)) != NULL)
		printf("%.*s", (int)f->v.str.len, f->v.str.s);
}

/*
 * Ask vmd on fd to start or stop VM vm, by its id if byid, else by its
 * name, which vmd matches exactly, and say what vmd did: 0 if it did
 * it, OP_RUNNING if the VM to start is already running, else -1
 */
static int
vmd_ask(int fd, int stop, const char *vm, int byid)
{
	struct imsgbuf		 ib;
	struct imsg		 imsg;
	struct vmop_create_params vs;
	struct vmop_id		 vid;
	struct vmop_result	 vr;
	const char		*why;
	uint32_t		 type;
	int			 err;

	memset(&vs, 0, sizeof(vs));
	memset(&vid, 0, sizeof(vid));
	if (byid)
		vs.vmc_id = vid.vid_id = strtonum(vm, 1, UINT32_MAX, NULL);
	else {
		strlcpy(vs.vmc_name, vm, sizeof(vs.vmc_name));
		strlcpy(vid.vid_name, vm, sizeof(vid.vid_name));
	}
	if (imsgbuf_init(&ib, fd) == -1 || (stop ?
	    imsg_compose(&ib, IMSG_VMDOP_TERMINATE_VM_REQUEST, 0, 0, -1, &vid,
	    sizeof(vid)) :
	    imsg_compose(&ib, IMSG_VMDOP_START_VM_REQUEST, 0, 0, -1, &vs,
	    sizeof(vs))) == -1 || imsgbuf_flush(&ib) == -1) {
		printf("%% vmd: %s\n", strerror(errno));
		return (-1);
	}
	if ((err = vmd_next(fd, &ib, &imsg)) != 0) {
		printf("%% vmd %s\n", err == VMD_SILENT ? "did not answer" :
		    "sent an answer nsh cannot read");
		return (-1);
	}
	type = imsg_get_type(&imsg);
	if (type == IMSG_CTL_FAIL &&
	    imsg_get_data(&imsg, &err, sizeof(err)) == 0) {
		imsg_free(&imsg);
		printf("%% vmd refused: %s\n", strerror(err));
		return (-1);
	}
	if (type != (stop ? IMSG_VMDOP_TERMINATE_VM_RESPONSE :
	    IMSG_VMDOP_START_VM_RESPONSE) ||
	    imsg_get_data(&imsg, &vr, sizeof(vr)) == -1 ||
	    memchr(vr.vmr_ttyname, '\0', sizeof(vr.vmr_ttyname)) == NULL) {
		imsg_free(&imsg);
		printf("%% vmd sent an answer nsh cannot read\n");
		return (-1);
	}
	imsg_free(&imsg);
	if (vr.vmr_result == 0) {
		if (stop)
			printf("%% Asked VM %s to shut down\n", vm);
		else
			printf("%% VM %s started, tty %s\n", vm,
			    vr.vmr_ttyname);
		return (0);
	}
	/* an errno, or one of vmd's own */
	switch (vr.vmr_result) {
	case EALREADY:
		if (!stop) {
			printf("%% VM %s: already running\n", vm);
			return (OP_RUNNING);
		}
		why = "already shutting down";
		break;
	case ENOENT:
		why = "vmd has no such VM";
		break;
	case VMD_VM_STOP_INVALID:
		why = "not running";
		break;
	case VMD_BIOS_MISSING:
		why = "vmm's BIOS firmware is missing";
		break;
	case VMD_DISK_MISSING:
		why = "a disk image cannot be opened";
		break;
	case VMD_CDROM_MISSING:
		why = "its ISO image is missing";
		break;
	case VMD_CDROM_INVALID:
		why = "its ISO image is not a regular file";
		break;
	default:
		why = stop && vr.vmr_result == EINVAL ? "not running" :
		    strerror(vr.vmr_result);
	}
	printf("%% VM %s: %s\n", vm, why);
	return (-1);
}

/*
 * Ask vmd on fd to pause or unpause VM vm, which vmd lists as vi, by its
 * id if byid, else by its name, and say what vmd did: 0 once vmd lists
 * the VM as paused, or no longer paused, within VMD_WAIT, else -1. vmd
 * sends a refusal to the client that asks, and a result to the client
 * that started the VM, so a result on fd can be another request's, and
 * vmd's list decides
 */
static int
vmd_pause(int fd, int unpause, const char *vm, int byid,
    const struct vmop_info_result *vi)
{
	struct imsgbuf		 ib;
	struct imsg		 imsg;
	struct vmop_id		 vid;
	struct vmop_info_result	 now;
	struct timespec		 start;
	const char		*why = NULL;
	uint32_t		 reply, type;
	unsigned int		 state = 0;
	int			 err, looks, seen;

	switch (vmd_state(vi->vir_state)) {
	case VMS_RUNNING:
		if (unpause)
			why = "not paused";
		break;
	case VMS_PAUSED:
		if (!unpause)
			why = "already paused";
		break;
	case VMS_STOPPING:
		why = unpause ? "not paused" : "shutting down";
		break;
	case VMS_WAITING:
		why = unpause ? "not paused" : "waiting to start";
		break;
	default:
		why = unpause ? "not paused" : "not running";
	}
	if (why != NULL) {
		printf("%% VM %s: %s\n", vm, why);
		return (-1);
	}
	reply = unpause ? IMSG_VMDOP_UNPAUSE_VM_RESPONSE :
	    IMSG_VMDOP_PAUSE_VM_RESPONSE;
	memset(&vid, 0, sizeof(vid));
	if (byid)
		vid.vid_id = strtonum(vm, 1, UINT32_MAX, NULL);
	else
		strlcpy(vid.vid_name, vm, sizeof(vid.vid_name));
	if (imsgbuf_init(&ib, fd) == -1 || imsg_compose(&ib, unpause ?
	    IMSG_VMDOP_UNPAUSE_VM : IMSG_VMDOP_PAUSE_VM, 0, 0, -1, &vid,
	    sizeof(vid)) == -1 || imsgbuf_flush(&ib) == -1) {
		printf("%% vmd: %s\n", strerror(errno));
		return (-1);
	}
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (looks = 0;; looks++) {
		if (imsg_compose(&ib, IMSG_VMDOP_GET_INFO_VM_REQUEST, 0, 0, -1,
		    NULL, 0) == -1 || imsgbuf_flush(&ib) == -1) {
			printf("%% vmd: %s\n", strerror(errno));
			return (-1);
		}
		for (seen = 0;; imsg_free(&imsg)) {
			if ((err = vmd_within(fd, &ib, &imsg, &start)) != 0) {
				/* vmd answered before, so time is up */
				if (err == VMD_SILENT && looks > 0)
					goto late;
				printf("%% vmd %s\n", err == VMD_SILENT ?
				    "did not answer" :
				    "sent an answer nsh cannot read");
				return (-1);
			}
			type = imsg_get_type(&imsg);
			if (type == IMSG_VMDOP_GET_INFO_VM_END_DATA)
				break;
			if (type == IMSG_VMDOP_GET_INFO_VM_DATA) {
				if (imsg_get_data(&imsg, &now,
				    sizeof(now)) == -1)
					goto unread;
				if (now.vir_id == vi->vir_id) {
					seen = 1;
					state = now.vir_state;
				}
			} else if (type == IMSG_CTL_FAIL) {
				if (imsg_get_data(&imsg, &err,
				    sizeof(err)) == -1)
					goto unread;
				imsg_free(&imsg);
				printf("%% vmd refused: %s\n", strerror(err));
				return (-1);
			} else if (type != IMSG_VMDOP_PAUSE_VM_RESPONSE &&
			    type != IMSG_VMDOP_UNPAUSE_VM_RESPONSE)
				goto unread;
			else if (type == reply &&
			    imsg_get_data(&imsg, &err, sizeof(err)) == 0) {
				/* this request's refusal */
				imsg_free(&imsg);
				printf("%% VM %s: %s\n", vm, err == ENOENT ?
				    "vmd has no such VM" : strerror(err));
				return (-1);
			}
			/* another request's refusal, or a result: skipped */
		}
		imsg_free(&imsg);
		if (!seen) {
			printf("%% VM %s: vmd no longer lists it\n", vm);
			return (-1);
		}
		if (unpause ? !(state & VM_STATE_PAUSED) :
		    (state & VM_STATE_PAUSED)) {
			printf("%% VM %s %s\n", vm, unpause ? "unpaused" :
			    "paused");
			return (0);
		}
		/* look again if there is time */
		if (vmd_left(&start) <= VMD_LOOK)
			break;
		nanosleep(&(struct timespec){ 0, VMD_LOOK * 1000000L }, NULL);
	}
 late:
	printf("%% VM %s: %s after %d seconds\n", vm, unpause ?
	    "still paused" : "not paused", VMD_WAIT / 1000);
	return (-1);
 unread:
	imsg_free(&imsg);
	printf("%% vmd sent an answer nsh cannot read\n");
	return (-1);
}

/*
 * read VM id's record from vmd on fd into c, if vmd still calls it vm;
 * NSHD_CONSOLE_* after saying why
 */
static int
vmd_vm(int fd, const char *vm, uint32_t id, struct console_vm *c)
{
	struct facts_out	 o;
	struct facts_in		 in;
	int			 r;

	memset(c, 0, sizeof(*c));
	facts_in_init(&in, console_record, c);
	facts_out_init(&o, vmd_read, &in);
	r = vmd_list(&o, fd, vm, id, 1, NULL);
	facts_in_free(&in);
	if (r == VMD_ABSENT)
		return (NSHD_CONSOLE_STOPPED);
	if (r == VMD_OTHER)
		return (NSHD_CONSOLE_STALE);
	return (r < 0 ? NSHD_CONSOLE_UNAVAILABLE : 0);
}

/*
 * In system's child for vm's actions, as the session's user: ask vmd
 * to start, stop, pause or unpause the VM vm names, by its id if vm is
 * a number, as vmctl reads one, else by its name. With id, it is VM id,
 * which vmd must still call vm, asked for by its name on the same
 * connection. 0 if vmd did, OP_RUNNING if the VM to start is already
 * running, else -1 after saying why
 */
int
vmd_op(int action, const char *vm, uint32_t id)
{
	struct facts_out	 o;
	struct facts_in		 in;
	struct vmop_info_result	 vi;
	struct passwd		*pw;
	const char		*errstr;
	int			 fd, byid, r = -1;

	if ((pw = getpwuid(getuid())) == NULL) {
		printf("%% nshd: no user %u\n", (unsigned int)getuid());
		return (-1);
	}
	facts_in_init(&in, vmd_print, NULL);
	facts_out_init(&o, vmd_read, &in);
	/* first that vmd has the VM, which a start's reply does not say */
	if (vmd_pledge(&o, "stdio unix getpw") == 0 &&
	    (fd = vmd_open(&o, pw, NULL)) != -1 &&
	    vmd_pledge(&o, "stdio getpw") == 0 &&
	    vmd_list(&o, fd, vm, id, 0, &vi) == 0) {
		(void)strtonum(vm, 1, UINT32_MAX, &errstr);
		byid = id == 0 && errstr == NULL;
		if (action == VMA_PAUSE || action == VMA_UNPAUSE)
			r = vmd_pause(fd, action == VMA_UNPAUSE, vm, byid,
			    &vi);
		else
			r = vmd_ask(fd, action == VMA_STOP, vm, byid);
	}
	facts_in_free(&in);
	return (r);
}

/*
 * The console of VM id, which vmd must still call vm, for a web login:
 * start it if start, by its name on the connection that found it, open
 * its tty, and once vmd names it again, relay it to a socket sent on
 * give, until system closes give (vmd_relay()). 0 once the relay ends,
 * or NSHD_CONSOLE_* after saying why
 */
int
vmd_console(struct passwd *pw, const char *vm, uint32_t id, int start,
    int give)
{
	struct facts_out	 o;
	struct facts_in		 in;
	struct console_vm	 c, again, none;
	struct imsgbuf		 ib;
	int			 fd, tty, why, denied, null, sp[2];

	/* the request's output is text: print o's messages */
	memset(&none, 0, sizeof(none));
	facts_in_init(&in, console_record, &none);
	facts_out_init(&o, vmd_read, &in);
	if (vmd_become(&o, pw) == -1 || vmd_pledge(&o, "stdio rpath wpath "
	    "tty flock unix sendfd getpw") == -1)
		return (NSHD_CONSOLE_FAILED);
	if ((fd = vmd_open(&o, pw, &denied)) == -1)
		return (denied ? NSHD_CONSOLE_DENIED :
		    NSHD_CONSOLE_UNAVAILABLE);
	if (vmd_pledge(&o, "stdio rpath wpath tty flock sendfd getpw") == -1)
		return (NSHD_CONSOLE_FAILED);
	if ((why = vmd_vm(fd, vm, id, &c)) != 0)
		return (why);
	/* vmd_ask() says how the start went; a VM already running is used */
	if (start) {
		if ((why = vmd_ask(fd, 0, c.name, 0)) != 0 &&
		    why != OP_RUNNING)
			return (NSHD_CONSOLE_FAILED);
		if ((why = vmd_vm(fd, vm, id, &c)) != 0)
			return (why);
	}
	if (c.tty[0] == '\0') {
		printf("%% VM %s is not running\n", c.name);
		return (NSHD_CONSOLE_STOPPED);
	}
	if ((tty = console_open(&c, &why)) == -1)
		return (why);
	/* recheck with vmd that the tty is still the VM's */
	if ((why = vmd_vm(fd, vm, id, &again)) != 0 ||
	    !console_same(&c, &again, tty)) {
		if (why == 0)
			printf("%% VM %s changed while its console opened; "
			    "try again\n", c.name);
		close(tty);
		return (why == NSHD_CONSOLE_UNAVAILABLE ? why :
		    NSHD_CONSOLE_STALE);
	}
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp) == -1 ||
	    imsgbuf_init(&ib, give) == -1) {
		printf("%% nshd: %s\n", strerror(errno));
		return (NSHD_CONSOLE_FAILED);
	}
	imsgbuf_allow_fdpass(&ib);
	if (imsg_compose(&ib, 0, 0, 0, sp[0], NULL, 0) == -1 ||
	    imsgbuf_flush(&ib) == -1) {
		printf("%% nshd: cannot pass the console: %s\n",
		    strerror(errno));
		return (NSHD_CONSOLE_FAILED);
	}
	imsgbuf_clear(&ib);
	close(fd);
	/* the request's output ends here; the relay goes on */
	fflush(stdout);
	if ((null = open(_PATH_DEVNULL, O_RDWR)) == -1 ||
	    dup2(null, STDOUT_FILENO) == -1 ||
	    dup2(null, STDERR_FILENO) == -1 ||
	    pledge("stdio tty", NULL) == -1)
		_exit(NSHD_CONSOLE_FAILED);
	close(null);
	return (vmd_relay(tty, sp[1], give));
}

/*
 * Relay tty and nshdeck's sock (NSHD_RELAY_*) until the VM stops, nshdeck
 * closes sock or system closes give to end the console. A BREAK lasts a
 * second, and nothing is taken from sock meanwhile. At the end, what
 * waits is dropped, the BREAK ended and the tty closed: 0
 */
static int
vmd_relay(int tty, int sock, int give)
{
	struct pollfd	 pfd[3];
	struct timespec	 now, until = { 0, 0 };
	unsigned char	 out[1 + NSHD_RELAY_MAX], in[1 + NSHD_RELAY_MAX];
	size_t		 outlen = 0, inlen = 0, inoff = 0;
	ssize_t		 n;
	int		 breaking = 0, why = 0, wait;

	/* a signal's end would leave a BREAK on: system closes give */
	signal(SIGTERM, SIG_IGN);
	if (fcntl(tty, F_SETFL, O_NONBLOCK) == -1 ||
	    fcntl(sock, F_SETFL, O_NONBLOCK) == -1)
		why = NSHD_CONSOLE_FAILED;
	while (why == 0) {
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (breaking && timespeccmp(&now, &until, >=)) {
			ioctl(tty, TIOCCBRK, NULL);
			breaking = 0;
		}
		wait = !breaking ? INFTIM : (until.tv_sec - now.tv_sec) *
		    1000 + (until.tv_nsec - now.tv_nsec) / 1000000 + 1;
		/*
		 * The VM's bytes, one packet at a time; typed ones in turn.
		 * The tty only for what it waits for: a hangup it cannot act
		 * on yet would wake it at once, and again. sock always, as
		 * nshdeck's hangup ends it
		 */
		pfd[0].events = (outlen == 0 ? POLLIN : 0) |
		    (inoff < inlen ? POLLOUT : 0);
		pfd[0].fd = pfd[0].events != 0 ? tty : -1;
		pfd[1].events = (outlen > 0 ? POLLOUT : 0) |
		    (inoff == inlen && !breaking ? POLLIN : 0);
		pfd[1].fd = sock;
		pfd[2].fd = give;
		pfd[2].events = POLLIN;
		if (poll(pfd, 3, wait) == -1) {
			if (errno != EINTR)
				why = NSHD_CONSOLE_FAILED;
			continue;
		}
		if (pfd[2].revents & (POLLIN | POLLHUP)) {
			why = NSHD_CONSOLE_DENIED;	/* system ended it */
			break;
		}
		/* nshdeck is gone: what it typed goes no further */
		if (pfd[1].revents & (POLLHUP | POLLERR))
			break;
		if (outlen == 0 && (pfd[0].revents & (POLLIN | POLLHUP))) {
			/* the VM stopped: vmd's pty lost its carrier */
			if ((n = read(tty, out + 1, NSHD_RELAY_MAX)) == 0 ||
			    (n == -1 && errno != EAGAIN && errno != EINTR)) {
				why = NSHD_CONSOLE_STOPPED;
				break;
			}
			if (n > 0) {
				out[0] = NSHD_RELAY_DATA;
				outlen = n + 1;
			}
		}
		if (outlen > 0) {
			if (send(sock, out, outlen, MSG_NOSIGNAL) != -1)
				outlen = 0;
			else if (errno != EAGAIN && errno != EINTR)
				break;		/* nshdeck is gone */
		}
		if (inoff == inlen && !breaking &&
		    (pfd[1].revents & (POLLIN | POLLHUP))) {
			if ((n = recv(sock, in, sizeof(in), 0)) == 0 ||
			    (n == -1 && errno != EAGAIN && errno != EINTR))
				break;		/* nshdeck closed it */
			if (n > 1 && in[0] == NSHD_RELAY_DATA) {
				inoff = 1;
				inlen = n;
			} else if (n == 1 && in[0] == NSHD_RELAY_BREAK) {
				/* what came before it is written */
				ioctl(tty, TIOCSBRK, NULL);
				breaking = 1;
				clock_gettime(CLOCK_MONOTONIC, &until);
				until.tv_sec++;
			} else if (n > 0)
				break;		/* not a relay's packet */
		}
		if (inoff < inlen) {
			if ((n = write(tty, in + inoff, inlen - inoff)) > 0)
				inoff += n;
			else if (n == -1 && errno != EAGAIN && errno != EINTR) {
				why = NSHD_CONSOLE_STOPPED;
				break;
			}
			if (inoff == inlen)
				inoff = inlen = 0;
		}
	}
	/* what waits is dropped, and the BREAK ended, with the console */
	tcflush(tty, TCIOFLUSH);
	if (breaking)
		ioctl(tty, TIOCCBRK, NULL);
	if (why != 0) {
		out[0] = NSHD_RELAY_END;
		out[1] = why;
		send(sock, out, 2, MSG_NOSIGNAL);
	}
	close(tty);
	close(sock);
	close(give);
	return (0);
}

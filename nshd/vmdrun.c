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
 * A commit's vmd enable and disable. nshd starts vmd with its own file,
 * records its pid and start time (VMD_RECORD), and stops no vmd: disable
 * succeeds once nshd's vmd has exited, and until then names its VMs, as
 * listed on a socket its child made (SO_PEERCRED). nshd neither adopts
 * nor runs beside another vmd.
 */

#include <sys/types.h>
#include <sys/signal.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/un.h>

#include <net/if.h>

#include <errno.h>
#include <fcntl.h>
#include <imsg.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "externs.h"
#include "ctl.h"
#include "vmdmsg.h"

#ifndef VMD_RECORD
#define VMD_RECORD	"/var/run/nshd.vmd"	/* the vmd nshd started */
#endif

/* VMD_RECORD: a pid and its start time */
struct vmdrec {
	pid_t		 pid;
	u_int64_t	 sec;
	u_int32_t	 usec;
};

int vmd_enable(int, char **, ...);
int vmd_disable(int, char **, ...);
int vmd_reload(int, char **, ...);

static struct kinfo_proc *vmd_procs(size_t *);
static int vmd_parent(struct kinfo_proc *, size_t, struct kinfo_proc *);
static int vmd_ours(pid_t);
static int vmd_record(struct vmdrec *);
static int vmd_keep(struct kinfo_proc *);
static int vmd_started(void);
static int vmd_control(pid_t);
static int vmd_vms(int, struct imsgbuf *, struct vmop_info_result **,
    size_t *);
static void vmd_said(int);
static const char *vmd_state(unsigned int);
static void vmd_guests(pid_t);

/* all processes, *n of them; NULL after printing why */
static struct kinfo_proc *
vmd_procs(size_t *n)
{
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0,
	    sizeof(struct kinfo_proc), 0 };
	struct kinfo_proc *kp;
	size_t len;

	for (;;) {
		if (sysctl(mib, 6, NULL, &len, NULL, 0) == -1)
			break;
		/* room for any started since */
		len += 16 * sizeof(*kp);
		mib[5] = len / sizeof(*kp);
		if ((kp = malloc(len)) == NULL)
			break;
		if (sysctl(mib, 6, kp, &len, NULL, 0) == 0) {
			*n = len / sizeof(*kp);
			return kp;
		}
		free(kp);
		if (errno != ENOMEM)
			break;
	}
	printf("%% vmd: kern.proc: %s\n", strerror(errno));
	return NULL;
}

/* is p, of the n in kp, a vmd and not a vmd's child? */
static int
vmd_parent(struct kinfo_proc *kp, size_t n, struct kinfo_proc *p)
{
	size_t i;

	if ((p->p_psflags & PS_ZOMBIE) || strcmp(p->p_comm, "vmd") != 0)
		return 0;
	for (i = 0; i < n; i++)
		if (kp[i].p_pid == p->p_ppid)
			return strcmp(kp[i].p_comm, "vmd") != 0;
	return 1;
}

/*
 * does p run vmd with nshd's file and no other arguments? 1 if so, 0 if
 * not, -1 with errno set if its arguments cannot be read
 */
static int
vmd_ours(pid_t p)
{
	char *want[] = { VMD, "-f", VMCONF_TEMP ".0", NULL };
	int mib[4] = { CTL_KERN, KERN_PROC_ARGS, 0, KERN_PROC_ARGV };
	union {
		char	*argv[64];
		char	 buf[4096];
	} a;
	size_t len = sizeof(a), i;

	mib[2] = p;
	/* an argv too long for a is not nshd's, nor is a process gone */
	if (sysctl(mib, 4, &a, &len, NULL, 0) == -1)
		return errno == ENOMEM || errno == ESRCH ? 0 : -1;
	for (i = 0; want[i] != NULL; i++)
		if (a.argv[i] == NULL || strcmp(a.argv[i], want[i]) != 0)
			return 0;
	return a.argv[i] == NULL;
}

/*
 * read VMD_RECORD into r: 0, or 1 if there is none, or -1 with errno set
 * if it cannot be read or names no process
 */
static int
vmd_record(struct vmdrec *r)
{
	FILE *f;
	long long p;
	int n, saved;

	if ((f = fopen(VMD_RECORD, "r")) == NULL)
		return errno == ENOENT ? 1 : -1;
	n = fscanf(f, "%lld %llu %u", &p, (unsigned long long *)&r->sec,
	    &r->usec);
	saved = ferror(f) ? errno : EFTYPE;
	fclose(f);
	if (n != 3 || p <= 0 || p > INT_MAX) {
		errno = saved;
		return -1;
	}
	r->pid = p;
	return 0;
}

/* record p as nshd's vmd; -1 after printing why */
static int
vmd_keep(struct kinfo_proc *p)
{
	int fd;

	if ((fd = open(VMD_RECORD, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW,
	    0600)) == -1 || dprintf(fd, "%d %llu %u\n", p->p_pid,
	    (unsigned long long)p->p_ustart_sec, p->p_ustart_usec) < 0 ||
	    close(fd) == -1) {
		printf("%% vmd: %s: %s; nshd will not know process %d "
		    "is its vmd\n", VMD_RECORD, strerror(errno),
		    p->p_pid);
		return -1;
	}
	return 0;
}

/*
 * nshd's vmd in *mine, another in *other, 0 if none: 0, or 1 if nshd
 * cannot tell whether *other is its vmd, after saying why; -1 after
 * printing why
 */
int
vmd_find(pid_t *mine, pid_t *other)
{
	struct kinfo_proc *kp, *p;
	struct vmdrec r;
	size_t i, n;
	int rec, ours, unknown = 0, why = 0;

	*mine = *other = 0;
	if ((kp = vmd_procs(&n)) == NULL)
		return -1;
	if ((rec = vmd_record(&r)) != 0)
		why = rec == 1 ? ENOENT : errno;
	for (i = 0; i < n; i++) {
		p = &kp[i];
		if (!vmd_parent(kp, n, p))
			continue;
		ours = 0;
		if (rec == 0 && p->p_pid == r.pid && p->p_ustart_sec == r.sec &&
		    p->p_ustart_usec == r.usec && p->p_uid == 0) {
			if ((ours = vmd_ours(p->p_pid)) == -1)
				why = errno;
		} else if (rec != 0 && p->p_uid == 0 &&
		    vmd_ours(p->p_pid) != 0)
			/* with no record to read, one run as nshd runs it */
			ours = -1;
		if (ours == 1)
			*mine = p->p_pid;
		else if (!unknown) {
			*other = p->p_pid;
			unknown = ours == -1;
		}
	}
	free(kp);
	if (!unknown)
		return 0;
	if (rec != 0)
		printf("%% vmd: %s: %s; nshd cannot tell whether process %d "
		    "is its vmd\n", VMD_RECORD, strerror(why), *other);
	else
		printf("%% vmd: process %d's arguments: %s; nshd cannot tell "
		    "whether it is its vmd\n", *other, strerror(why));
	return 1;
}

/* record the vmd nshd just started; -1 after printing why */
static int
vmd_started(void)
{
	struct kinfo_proc *kp;
	size_t i, n;
	int ours = 0, r = -1;

	if ((kp = vmd_procs(&n)) == NULL)
		return -1;
	for (i = 0; i < n; i++)
		if (vmd_parent(kp, n, &kp[i]) && kp[i].p_uid == 0 &&
		    (ours = vmd_ours(kp[i].p_pid)) != 0)
			break;
	if (i == n)
		printf("%% vmd exited after starting; see %s\n",
		    DAEMON_LOG);
	else if (ours == 1)
		r = vmd_keep(&kp[i]);
	else
		printf("%% vmd: process %d's arguments: %s; nshd cannot "
		    "tell whether it is the vmd it started\n", kp[i].p_pid,
		    strerror(errno));
	free(kp);
	return r;
}

/* vmd enable: start nshd's vmd if none runs; -1 after printing why */
int
vmd_enable(int argc, char **argv, ...)
{
	char *args[] = { VMD, "-f", VMCONF_TEMP ".0", NULL };
	pid_t mine, other;
	int r;

	if (ctl_guest("vmd") || vmd_find(&mine, &other) != 0)
		return -1;
	if (mine != 0)
		return 0;
	if (other != 0) {
		printf("%% vmd: process %d is a vmd nshd did not start; "
		    "not starting another\n", other);
		return -1;
	}
	if ((r = cmdargs_table(args[0], args, 0)) != 0) {
		if (r != -1 && r != 127)
			printf("%% %s exited with status %d\n", args[0], r);
		return -1;
	}
	return vmd_started();
}

/* print what vmd_next()'s err means */
static void
vmd_said(int err)
{
	printf("%% vmd: %s\n", err == VMD_SILENT ? "no answer" :
	    "an answer nsh cannot read");
}

/* connect to vmd's socket if a child of mine made it; -1 after printing why */
static int
vmd_control(pid_t mine)
{
	struct sockaddr_un	 sun;
	struct sockpeercred	 peer;
	struct kinfo_proc	*kp;
	socklen_t		 len = sizeof(peer);
	size_t			 i, n;
	int			 fd, ok = 0;

	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1) {
		printf("%% vmd: %s\n", strerror(errno));
		return -1;
	}
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, VMD_SOCKET, sizeof(sun.sun_path));
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1 ||
	    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == -1) {
		printf("%% vmd: %s: %s\n", VMD_SOCKET, strerror(errno));
		close(fd);
		return -1;
	}
	if ((kp = vmd_procs(&n)) == NULL) {
		close(fd);
		return -1;
	}
	for (i = 0; i < n; i++)
		if (kp[i].p_pid == peer.pid)
			ok = kp[i].p_ppid == mine &&
			    !(kp[i].p_psflags & PS_ZOMBIE);
	free(kp);
	if (!ok) {
		printf("%% vmd: %s is not the socket of nshd's vmd, "
		    "process %d\n", VMD_SOCKET, mine);
		close(fd);
		return -1;
	}
	return fd;
}

/* vmd's VMs into *vms, which the caller frees; -1 after printing why */
static int
vmd_vms(int fd, struct imsgbuf *ib, struct vmop_info_result **vms, size_t *n)
{
	struct imsg		 imsg;
	struct vmop_info_result	*v;
	int			 err;

	*vms = NULL;
	*n = 0;
	if (imsg_compose(ib, IMSG_VMDOP_GET_INFO_VM_REQUEST, 0, 0, -1,
	    NULL, 0) == -1 || imsgbuf_flush(ib) == -1) {
		printf("%% vmd: %s\n", strerror(errno));
		return -1;
	}
	for (;;) {
		if ((err = vmd_next(fd, ib, &imsg)) != 0) {
			vmd_said(err);
			break;
		}
		if (imsg_get_type(&imsg) == IMSG_VMDOP_GET_INFO_VM_DATA) {
			if ((v = reallocarray(*vms, *n + 1,
			    sizeof(**vms))) == NULL) {
				printf("%% vmd: %s\n", strerror(errno));
				imsg_free(&imsg);
				break;
			}
			*vms = v;
			if (imsg_get_data(&imsg, &v[*n], sizeof(*v)) == -1 ||
			    memchr(v[*n].vir_name, '\0',
			    sizeof(v->vir_name)) == NULL) {
				vmd_said(VMD_UNREAD);
				imsg_free(&imsg);
				break;
			}
			(*n)++;
		} else if (imsg_get_type(&imsg) ==
		    IMSG_VMDOP_GET_INFO_VM_END_DATA &&
		    imsg_get_data(&imsg, &err, sizeof(err)) == 0) {
			imsg_free(&imsg);
			if (err == 0)
				return 0;
			printf("%% vmd did not list every running VM: %s\n",
			    strerror(err));
			break;
		} else {
			vmd_said(VMD_UNREAD);
			imsg_free(&imsg);
			break;
		}
		imsg_free(&imsg);
	}
	free(*vms);
	*vms = NULL;
	return -1;
}

/* a VM's state, as vmctl names it: of the bits set, the first here */
static const char *
vmd_state(unsigned int state)
{
	if (state & VM_STATE_PAUSED)
		return "paused";
	if (state & VM_STATE_WAITING)
		return "waiting to start";
	if (state & VM_STATE_SHUTDOWN)
		return "stopping";
	if (state & VM_STATE_RUNNING)
		return "running";
	return NULL;
}

/* print each VM nshd's vmd, process mine, runs or will start */
static void
vmd_guests(pid_t mine)
{
	struct imsgbuf		 ib;
	struct vmop_info_result	*vms;
	const char		*st;
	size_t			 i, n;
	int			 fd;

	if ((fd = vmd_control(mine)) == -1)
		return;
	if (imsgbuf_init(&ib, fd) == -1) {
		printf("%% vmd: %s\n", strerror(errno));
		close(fd);
		return;
	}
	if (vmd_vms(fd, &ib, &vms, &n) == 0) {
		for (i = 0; i < n; i++)
			if ((st = vmd_state(vms[i].vir_state)) != NULL)
				printf("%% vmd: VM %s is %s\n", vms[i].vir_name,
				    st);
		free(vms);
	}
	imsgbuf_clear(&ib);
	close(fd);
}

/*
 * vmd disable: 0 once nshd's vmd is not running. A running one is left
 * running, its VMs named: -1 after printing why
 */
int
vmd_disable(int argc, char **argv, ...)
{
	pid_t	 mine, other;
	int	 r;

	if ((r = vmd_find(&mine, &other)) == -1)
		return -1;
	/* what it cannot tell is not nshd's vmd's end */
	if (r == 1) {
		printf("%% vmd: not disabled\n");
		return -1;
	}
	if (mine == 0) {
		if (other != 0)
			printf("%% vmd: process %d is a vmd nshd did not "
			    "start; leaving it running\n", other);
		unlink(VMD_RECORD);
		return 0;
	}
	if (other != 0)
		printf("%% vmd: process %d is a vmd nshd did not start, and "
		    "may own the control socket\n", other);
	else
		vmd_guests(mine);
	printf("%% vmd: nshd does not stop a running vmd; process %d keeps "
	    "running\n", mine);
	return -1;
}

/* vmd reload: nshd's vmd reads its configuration again; -1 if not */
int
vmd_reload(int argc, char **argv, ...)
{
	struct imsgbuf	 ib;
	struct imsg	 imsg;
	pid_t		 mine, other;
	int		 fd, err, r = -1;

	/* one nshd cannot tell is its own is no vmd to reload */
	if (vmd_find(&mine, &other) != 0)
		return -1;
	if (other != 0) {
		printf("%% vmd: process %d is a vmd nshd did not start, and "
		    "may own the control socket\n", other);
		return -1;
	}
	if (mine == 0) {
		printf("%% vmd: nshd's vmd is not running\n");
		return -1;
	}
	if ((fd = vmd_control(mine)) == -1)
		return -1;
	if (imsgbuf_init(&ib, fd) == -1) {
		printf("%% vmd: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	if (imsg_compose(&ib, IMSG_VMDOP_RELOAD, 0, 0, -1, NULL, 0) == -1 ||
	    imsgbuf_flush(&ib) == -1)
		printf("%% vmd: %s\n", strerror(errno));
	else if ((err = vmd_next(fd, &ib, &imsg)) != 0)
		vmd_said(err);
	else {
		if (imsg_get_type(&imsg) == IMSG_CTL_OK)
			r = 0;
		else if (imsg_get_type(&imsg) == IMSG_CTL_FAIL)
			printf("%% vmd: the reload failed; vmd logs why\n");
		else
			vmd_said(VMD_UNREAD);
		imsg_free(&imsg);
	}
	imsgbuf_clear(&ib);
	close(fd);
	return r;
}

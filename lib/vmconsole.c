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


#include <sys/types.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "facts.h"
#include "showfacts.h"
#include "nshd.h"
#include "vmconsole.h"

/* show vmd status: copy a VM record into c, print a message record */
void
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

/*
 * Open, lock and set c's tty as cu does: the fd, or -1 after printing
 * why, with the NSHD_CONSOLE_* reason in *why if why is not NULL.
 */
int
console_open(struct console_vm *c, int *why)
{
	struct termios	 tio;
	int		 fd, dummy;

	if (why == NULL)
		why = &dummy;
	*why = NSHD_CONSOLE_FAILED;
	if ((fd = open(c->tty, O_RDWR | O_NONBLOCK | O_NOCTTY)) == -1) {
		if (errno == EBUSY) {
			*why = NSHD_CONSOLE_BUSY;
			printf("%% VM %s's console is in use\n", c->name);
		} else {
			if (errno == EACCES || errno == EPERM)
				*why = NSHD_CONSOLE_DENIED;
			printf("%% VM %s's console: %s\n", c->name,
			    strerror(errno));
		}
		return (-1);
	}
	if (!isatty(fd)) {
		printf("%% VM %s's console is not a tty\n", c->name);
		close(fd);
		return (-1);
	}
	if (flock(fd, LOCK_EX | LOCK_NB) == -1) {
		if (errno == EWOULDBLOCK) {
			*why = NSHD_CONSOLE_BUSY;
			printf("%% VM %s's console is in use by nsh or "
			    "nshdeck\n", c->name);
		} else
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
int
console_same(struct console_vm *a, struct console_vm *b, int fd)
{
	struct stat	 sa, sb;

	return (b->found == 1 && a->id == b->id && a->pid == b->pid &&
	    strcmp(a->tty, b->tty) == 0 && fstat(fd, &sa) == 0 &&
	    stat(b->tty, &sb) == 0 && S_ISCHR(sa.st_mode) &&
	    sa.st_rdev == sb.st_rdev);
}

/* an NSHD_CONSOLE_* reason as text, for a log */
const char *
console_why(int why)
{
	switch (why) {
	case NSHD_CONSOLE_BUSY:
		return ("in use");
	case NSHD_CONSOLE_DENIED:
		return ("not allowed");
	case NSHD_CONSOLE_UNAVAILABLE:
		return ("vmd not available");
	case NSHD_CONSOLE_STOPPED:
		return ("VM not running");
	case NSHD_CONSOLE_STALE:
		return ("VM changed");
	}
	return ("failed");
}

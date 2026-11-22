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
 * A VM's serial console, for nsh's vm console and nshd's console for
 * nshdeck (vmd_console()). The tty is opened as the user, held exclusively
 * and locked, then the VM is checked again (console_same()). Failures are
 * NSHD_CONSOLE_* (nshd.h). Include facts.h, showfacts.h and nshd.h first.
 */

#define CONSOLE_SPEED	115200		/* as vmctl runs cu */

/* a console's VM, from show vmd status */
struct console_vm {
	char		name[VM_NAMELEN];
	char		tty[PATH_MAX];	/* its tty, if running */
	uint64_t	id;
	uint64_t	pid;		/* its pid, if running */
	int		found;
};

void	console_record(void *, const struct facts_template *,
	    const struct facts_value *);
int	console_open(struct console_vm *, int *);
int	console_same(struct console_vm *, struct console_vm *, int);
const char *console_why(int);

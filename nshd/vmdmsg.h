/*
 * Copyright (c) 2026 Chris Cappuccio <chris@nmedia.net>
 * Copyright (c) 2010-2015 Reyk Floeter <reyk@openbsd.org>
 * Copyright (c) 2014-2023 Mike Larkin <mlarkin@openbsd.org>
 * Copyright (c) 2015 Mike Larkin <mlarkin@openbsd.org>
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
 * vmd(8)'s control socket and messages, as show vmd status (vmdfacts.c)
 * and vmd disable and reload (vmdrun.c) use them; include after
 * <imsg.h>. vmd's proc.h and vmd.h are in its source, and vmd.h needs
 * vmm(4)'s <machine/vmmvar.h>, so the parts nshd uses are copied here
 * as proc.h 1.32, vmd.h 1.155 and <dev/vmm/vmm.h> 1.16 have them; copy
 * them again when vmd changes.
 */

#ifndef VMDMSG_H
#define VMDMSG_H

/* from proc.h */
enum {
	IMSG_NONE = 0,
	IMSG_CTL_OK,
	IMSG_CTL_FAIL,
	IMSG_CTL_VERBOSE,
	IMSG_CTL_RESET,
	IMSG_PROC_MAX
};

/* from <dev/vmm/vmm.h> */
#define VMM_MAX_NAME_LEN	64
#define VMM_MAX_VCPUS_PER_VM	64

/* from vmd.h */
#define SOCKET_NAME		"/var/run/vmd.sock"
#define VM_TTYNAME_MAX		16

/* the start of enum imsg_type, through the messages nshd uses */
enum imsg_type {
	IMSG_VMDOP_START_VM_REQUEST = IMSG_PROC_MAX,
	IMSG_VMDOP_START_VM_CDROM,
	IMSG_VMDOP_START_VM_DISK,
	IMSG_VMDOP_START_VM_IF,
	IMSG_VMDOP_START_VM_END,
	IMSG_VMDOP_START_VM_RESPONSE,
	IMSG_VMDOP_PAUSE_VM,
	IMSG_VMDOP_PAUSE_VM_RESPONSE,
	IMSG_VMDOP_UNPAUSE_VM,
	IMSG_VMDOP_UNPAUSE_VM_RESPONSE,
	IMSG_VMDOP_WAIT_VM_REQUEST,
	IMSG_VMDOP_TERMINATE_VM_REQUEST,
	IMSG_VMDOP_TERMINATE_VM_RESPONSE,
	IMSG_VMDOP_TERMINATE_VM_EVENT,
	IMSG_VMDOP_GET_INFO_VM_REQUEST,
	IMSG_VMDOP_GET_INFO_VM_DATA,
	IMSG_VMDOP_GET_INFO_VM_END_DATA,
	IMSG_VMDOP_LOAD,
	IMSG_VMDOP_RECEIVE_VMM_FD,
	IMSG_VMDOP_RECEIVE_PSP_FD,
	IMSG_VMDOP_RELOAD,
};

struct vmop_info_result {
	size_t			 vir_memory_size;
	size_t			 vir_used_size;
	size_t			 vir_ncpus;
	uint8_t			 vir_vcpu_state[VMM_MAX_VCPUS_PER_VM];
	pid_t			 vir_creator_pid;
	uint32_t		 vir_id;
	char			 vir_name[VMM_MAX_NAME_LEN];

	char			 vir_ttyname[VM_TTYNAME_MAX];
	uid_t			 vir_uid;
	int64_t			 vir_gid;
	unsigned int		 vir_state;
};

/* When set, VM is running now (PROC_PARENT only) */
#define VM_STATE_RUNNING	0x01
/* When set, VM is not started by default (PROC_PARENT only) */
#define VM_STATE_DISABLED	0x02
/* When set, VM is marked to be shut down */
#define VM_STATE_SHUTDOWN	0x04
#define VM_STATE_PAUSED		0x10
#define VM_STATE_WAITING	0x20

/* nshd's own */
#ifndef VMD_SOCKET
#define VMD_SOCKET	SOCKET_NAME
#endif
#define VMD_WAIT	5000	/* ms to wait for each message */

/* vmd_next()'s failures */
#define VMD_SILENT	-1	/* vmd did not answer */
#define VMD_UNREAD	-2	/* vmd's message is unreadable */

int	vmd_next(int, struct imsgbuf *, struct imsg *);

#endif /* VMDMSG_H */

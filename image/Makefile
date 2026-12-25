# Image builder for OpenBSD 8.0/amd64.
# The following license covers the files in this directory.
#
# Copyright (c) 2026 Chris Cappuccio
#
# Permission to use, copy, modify, and distribute this software for any
# purpose with or without fee is hereby granted, provided that the above
# copyright notice and this permission notice appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
# OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
# From the repository root, run doas make -C image image REL=/usr/rel.
# OpenBSD 8.0/amd64. REL contains base80.tgz, bsd, bsd.mp and bsd.rd.
REL?=		/usr/rel
IMAGE?=		nsh80-amd64.img
CONSOLE?=	com0
NSHSRC?=	${.CURDIR}/..
JOBS?=		2

.NOTPARALLEL:
.PHONY: image preflight release programs clean

# Keep the vnode disk and the cleanup trap in the same shell.
image: preflight release programs
	@set -e; \
	tmp=$$(mktemp -d "${IMAGE}.XXXXXXXX"); disk=; \
	trap 'if [ -n "$$disk" ]; then vnconfig -u "$$disk" || exit 1; fi; \
	    rm -f "$$tmp/disk"; rmdir "$$tmp"' EXIT; \
	trap 'exit 1' HUP INT TERM; \
	dd if=/dev/zero of="$$tmp/disk" bs=1m count=3072; \
	disk=$$(vnconfig "$$tmp/disk"); \
	case "$$disk" in vnd[0-9]*) ;; *) exit 1 ;; esac; \
	echo "Building ${IMAGE} on $$disk"; \
	fdisk -yi -b 65536 -f /usr/mdec/mbr $$disk; \
	echo '/ *' | disklabel -wAT- $$disk; \
	newfs -t msdos /dev/r$${disk}i; \
	newfs -q /dev/r$${disk}a; \
	ksh "${.CURDIR}/populate.sh" $$disk "$$tmp/mnt" "${REL}" "${NSHSRC}" "${CONSOLE}"; \
	fsck -fn /dev/r$${disk}a; \
	vnconfig -u $$disk; disk=; \
	ln "$$tmp/disk" "${IMAGE}"
	@echo "Wrote ${IMAGE}"

preflight:
	@test "`id -u`" = 0 || { echo 'Run make image as root.' >&2; exit 1; }
	@test "`uname -m`" = amd64 && test "`uname -r`" = 8.0
	@test "${CONSOLE}" = com0 || test "${CONSOLE}" = pc0
	@case "${IMAGE}" in ''|-*) echo 'Invalid IMAGE' >&2; exit 1 ;; esac
	@if [ -e "${IMAGE}" ] || [ -L "${IMAGE}" ]; then \
		echo "Refusing to overwrite ${IMAGE}" >&2; exit 1; fi

release:
	cd "${REL}" && sha256 -C "${.CURDIR}/sets.SHA256" base80.tgz bsd bsd.mp bsd.rd

# The nsh/compile.c rule uses *.c and otherwise depends on itself next time.
programs:
	test -f /usr/local/lib/libsqlite3.a
	rm -f "${NSHSRC}/nsh/compile.c"
	cd "${NSHSRC}" && ${MAKE} -j${JOBS} DEBUG= static

clean:
	cd "${NSHSRC}" && ${MAKE} clean

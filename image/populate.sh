#!/bin/ksh

set -eu
disk=$1
[[ $disk = vnd+([0-9]) ]] || exit 1
rel=$(cd "$3" && pwd)
src=$(cd "$4" && pwd)
console=$5
mkdir "$2"
m=$(cd "$2" && pwd)
cd "$(dirname "$0")"

cleanup() {
	if mount | awk -v m="$m" 'index($0, " on " m " type ") { seen=1 }
	    END { exit !seen }'; then
		umount "$m" || return 1
	fi
	rmdir "$m"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mount -t msdos -o -s /dev/${disk}i "$m"
mkdir -p "$m/efi/boot"
cp /usr/mdec/BOOTX64.EFI /usr/mdec/BOOTIA32.EFI "$m/efi/boot/"
umount "$m"

mount -o async /dev/${disk}a "$m"
(
	cd "$m"

	tar -xzphf "$rel/base80.tgz"
	tar -xzphf var/sysmerge/etc.tgz
	(cd dev && sh MAKEDEV all)

	# Prepare the MP relink kit as on a normal first boot. Zero the
	# consumed archive in place so it doesn't bloat the compressed image.
	cd usr/share/relink/kernel
	tar -xzpf ../kernel.tgz GENERIC.MP
	test -s GENERIC.MP/Makefile

	blocks=$(( $(stat -f %z ../kernel.tgz) / 1048576 + 1 ))
	dd if=/dev/zero of=../kernel.tgz bs=1m count="$blocks" conv=notrunc
	sync

	rm ../kernel.tgz
)

ksh install.sh "$disk" "$m" "$rel" "$src" "$console"
test ! -e "$m/usr/X11R6"
test ! -e "$m/etc/random.seed"
test ! -e "$m/var/db/nsh/nshrc"
test ! -e "$m/etc/ssh/ssh_host_ed25519_key"
chroot "$m" /usr/bin/id _nshconf
df -h "$m"
sync
umount "$m"

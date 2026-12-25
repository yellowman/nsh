#!/bin/ksh

set -eu
disk=$1
m=$2
rel=$3
src=$4
console=$5

[[ $disk = vnd+([0-9]) ]] || exit 1
[ -f "$m/etc/master.passwd" ] && [ -d "$m/dev" ] || exit 1
mount | grep -Fq "/dev/${disk}a on $m type ffs " || exit 1

case "$console" in
com0|pc0) ;;
*) echo 'CONSOLE must be com0 or pc0' >&2; exit 1 ;;
esac

install -o root -g wheel -m 700 "$rel/bsd.mp" "$m/bsd"
install -o root -g wheel -m 700 "$rel/bsd.rd" "$m/bsd.rd"
install -o root -g wheel -m 700 "$rel/bsd" "$m/bsd.sp"

duid=$(disklabel "$disk" | awk '/^duid:/ {print $2}')
[[ ${#duid} == 16 && $duid != 0000000000000000 ]] || exit 1

echo "$duid.a / ffs rw,noatime 1 1" >"$m/etc/fstab"
echo nsh >"$m/etc/myname"

ln -sf /usr/share/zoneinfo/UTC "$m/etc/localtime"
echo 'stty com0 115200' >"$m/etc/boot.conf"
echo "set tty $console" >>"$m/etc/boot.conf"

sed -i '/^tty00[[:space:]]/c\
tty00	"/usr/libexec/getty std.115200"	vt220	on secure
' "$m/etc/ttys"

install -d -o root -g wheel -m 700 "$m/var/db/nsh"
install -d -o root -g wheel -m 755 "$m/usr/local/man/man8"

for prog in nsh bgpnsh nshd; do
	bin=bin
	[ "$prog" != nshd ] || bin=sbin
	install -s -o root -g bin -m 555 "$src/$prog/$prog" "$m/usr/local/$bin/$prog"
	install -o root -g bin -m 444 "$src/$prog/$prog.8" "$m/usr/local/man/man8/"
done

install -o root -g wheel -m 555 "$src/rc.d/nshd" "$m/etc/rc.d/nshd"

for f in rc.local rc.conf.local motd pf.conf; do
	install -o root -g wheel -m 644 "$f" "$m/etc/$f"
done

cat profile >>"$m/root/.profile"
install -m 600 /dev/null "$m/etc/nsh.firstboot"
chroot "$m" /bin/ksh -e < accounts
installboot -v -r "$m" "$disk" "$m/usr/mdec/biosboot" "$m/usr/mdec/boot"


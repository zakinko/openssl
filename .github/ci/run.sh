#!/bin/sh
# sh run.sh <image> <mode>
set -e
NAME=$1 MODE=$2
TOP=$PWD
WORK=$PWD/.vm
IMG=https://github.com/zakinko/netbsd-ci-images/releases/download/images
git clone -q --depth 1 https://github.com/zakinko/netbsd-ci-images "$WORK"
git init -q src; cd src
for v in before after; do
	git fetch -q --depth 1 https://github.com/zakinko/openssl refs/wip/i386at-$v
	git archive --prefix=$v/ -o "$WORK/$v.tar" FETCH_HEAD
	git log -1 --format="$v %H" FETCH_HEAD
done
cd "$WORK"
for f in $NAME.qcow2 $NAME.qemu; do curl -fsSL -o $f $IMG/$f; done
case $MODE in
macppc)
	curl -fsSL -o $NAME.bootiso $IMG/$NAME.bootiso
	# no perl package for this release: configure and generate here
	tar xf before.tar; tar xf after.tar
	for v in before after; do (
		cd $v
		./Configure BSD-generic32 -DB_ENDIAN no-asm no-shared no-module no-dso no-fips -O1 > ../conf.log 2>&1 || { tail ../conf.log; exit 1; }
		make -s -j4 build_generated crypto/buildinf.h > ../gen.log 2>&1 || { tail ../gen.log; exit 1; }
	) || exit 1; done
	(cd after; make -k -j4 test/threadstest > ../host.log 2>&1 || true
	find . -name '*.o' -o -name '*.a' -o -name '*.d' -type f | xargs rm -f; rm -f test/threadstest; make -n test/threadstest | grep -n perl | cut -c1-200 | head || true)
	tar cf gen.tar before after ;;
*)	sed -i 's/^MEM=.*/MEM=3000/' $NAME.qemu ;;
esac
trap 'rc=$?; DIR=. sh stopvm.sh $NAME >/dev/null 2>&1 || true; exit $rc' EXIT INT TERM
DIR=. sh runvm.sh $NAME 2222
SSH=$(cat $NAME.ssh)
if [ $MODE = macppc ]; then
	$SSH "cd /root && tar xpf -" < gen.tar
	$SSH sh -s < $TOP/.github/ci/macppc.sh
	exit
fi
$SSH sh -s <<'G'
set -e
PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/bin
printf '\nnoipv6\nnoipv6rs\n' >> /etc/dhcpcd.conf
sysctl -w net.inet6.ip6.accept_rtadv=0 > /dev/null 2>&1 || true
route -qn add -inet6 2000::/3 ::1 -reject > /dev/null 2>&1 || true
route -qn delete -inet6 default > /dev/null 2>&1 || true
sysctl -w net.inet.udp.recvspace=131072 net.inet6.udp6.recvspace=131072
uname -a; sysctl hw.ncpu hw.physmem; cc --version | head -1
cc -dM -E -x c /dev/null | egrep 'LLONG_LOCK_FREE|__i[3456]86 '
ls /usr/lib/libatomic* 2>&1 || true
PKG_PATH=https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/i386/$(uname -r | cut -d_ -f1)/All pkg_add perl
G
case $MODE in clang*) $SSH 'PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/bin; PKG_PATH=https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/i386/$(uname -r | cut -d_ -f1)/All pkg_add clang' ;; esac
t=after; [ $MODE = before ] && t=before
$SSH "cd /root && tar xf -" < $t.tar
$SSH env MODE=$MODE sh -s < $TOP/.github/ci/i386.sh

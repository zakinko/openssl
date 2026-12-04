#!/bin/sh
# sh cross.sh <machine> <arch> <sets dir> <B|L> [<vm image>]
# NetBSD の cross gcc を建て、BROKEN_CLANG_ATOMICS 無しで threadstest が
# link できるかを before / after / after+BROKEN で比べる。VM が在れば走らせる。
set -e
M=$1 A=$2 SETS=$3 END=$4 VM=$5
TOP=$PWD; W=$PWD/.x; mkdir -p $W; cd $W
git init -q o
for v in before after; do
	(cd o && git fetch -q --depth 1 https://github.com/zakinko/openssl refs/wip/i386at-$v && git archive --prefix=$v/ FETCH_HEAD | tar xf - -C $W && git log -1 --format="$v %H" FETCH_HEAD)
done
cp -R after broken
git clone -q --depth 1 -b netbsd-11 https://github.com/NetBSD/src
(cd src && ./build.sh -U -u -j4 -m $M -a $A -O $W/obj -T $W/tools tools > $W/tools.log 2>&1) ||
# the host gcc defaults to C23, where static_assert is a keyword (binutils mips-formats.h)
(echo 'tools: retry with -std=gnu17'; rm -rf $W/obj $W/tools; cd src && HOST_CC='cc -std=gnu17' ./build.sh -U -u -j4 -m $M -a $A -O $W/obj -T $W/tools tools > $W/tools.log 2>&1) || { grep -n -E ' error: |Error [0-9]|rror:|cannot find|No such file' $W/tools.log | grep -v -E 'Werror|Wno-error' | head -25 | cut -c1-300; tail -15 $W/tools.log; exit 1; }
GCC=$(ls $W/tools/bin/*-gcc | head -1); P=${GCC%gcc}
echo "gcc: $GCC"; $GCC --version | head -1
mkdir sys
for s in base comp; do
	curl -fsSL -o $s.tgz https://cdn.netbsd.org/pub/NetBSD/NetBSD-11.1/$SETS/binary/sets/$s.tgz
	tar xzf $s.tgz -C sys ./usr/include ./usr/lib ./lib 2>/dev/null || true
done
ls sys/usr/include/stdio.h sys/usr/lib/libc.a sys/usr/lib/libpthread.a
CC="$GCC --sysroot=$W/sys"
$CC -dM -E -x c /dev/null | grep -E '__GCC_ATOMIC_(INT|LLONG|POINTER)_LOCK_FREE'
echo "libc.a atomic symbols ($(${P}nm sys/usr/lib/libc.a 2>/dev/null | grep -c ' T ') T in all): $(${P}nm sys/usr/lib/libc.a 2>/dev/null | grep -E ' [TW] (__atomic_|__sync_)' | awk '{print $3}' | sort -u | tr '\n' ' ' | cut -c1-900)"
for v in before after broken; do
	d=; [ $v = broken ] && d=-DBROKEN_CLANG_ATOMICS
	cd $W/$v
	CC="$CC" AR=${P}ar RANLIB=${P}ranlib ./Configure BSD-generic32 -D${END}_ENDIAN $d no-asm no-shared no-module no-dso no-fips -O1 > $W/conf-$v.log 2>&1 || { tail $W/conf-$v.log; exit 1; }
	make -s -j4 build_generated crypto/buildinf.h > $W/gen-$v.log 2>&1 || { tail $W/gen-$v.log; exit 1; }
	make -j4 -k test/threadstest > $W/build-$v.log 2>&1 < /dev/null && rc=0 || rc=$?
	o=crypto/libcrypto-lib-threads_pthread.o
	echo "== $v: make=$rc threads=$(grep -c 'define OPENSSL_THREADS' include/openssl/configuration.h) $(grep -E '^CNF_CFLAGS|^CFLAGS=' Makefile | tr '\n' ' ' | cut -c1-160)"
	echo "   object: undefined $(${P}nm -u $o | grep -E '__atomic|__sync' | awk '{print $2}' | tr '\n' ' ') sim_lock=$(${P}nm $o | grep -c atomic_sim_lock) lock_calls=$(${P}objdump -dr $o | grep -c pthread_mutex_lock)"
	grep -h 'undefined reference' $W/build-$v.log | sed 's/.*undefined/undefined/' | sort | uniq -c
	grep -h -E 'error:|Error code' $W/build-$v.log | grep -v 'undefined reference' | sort | uniq -c | head -5
	ls -l test/threadstest 2>&1 | cut -c1-120
done
cd $W
[ -x after/test/threadstest ] || { echo "after does not link"; exit 1; }
[ -n "$VM" ] || exit 0
# VM で走らせる
[ -x before/test/threadstest ] && b=before/test/threadstest || b=
tar cf run.tar after/test/threadstest after/test/default.cnf after/test/recipes/90-test_threads_data after/test/certs broken/test/threadstest $b
IMG=https://github.com/zakinko/netbsd-ci-images/releases/download/images
git clone -q --depth 1 https://github.com/zakinko/netbsd-ci-images vm; cd vm
for f in $VM.qcow2 $VM.qemu; do curl -fsSL -o $f $IMG/$f; done
curl -fsSL -o $VM.bootiso $IMG/$VM.bootiso 2>/dev/null || rm -f $VM.bootiso
trap 'rc=$?; DIR=. sh stopvm.sh $VM >/dev/null 2>&1 || true; exit $rc' EXIT INT TERM
DIR=. sh runvm.sh $VM 2222
SSH=$(cat $VM.ssh)
$SSH "cd /root && tar xpf -" < ../run.tar
$SSH sh -s <<'G'
PATH=/sbin:/usr/sbin:/bin:/usr/bin
uname -a
cd /root/after || exit 1
for b in after broken before; do
	[ -x /root/$b/test/threadstest ] || continue
	date; echo "== run $b"
	/root/$b/test/threadstest -config test/default.cnf test/recipes/90-test_threads_data > /root/$b.log 2>&1; echo "rc=$?"
	echo "ok=$(grep -c '^ok ' /root/$b.log)"; grep -E '^not ok|^1\.\.|rror' /root/$b.log | tail -5; ldd /root/$b/test/threadstest 2>&1 | tail -3
done
date
G

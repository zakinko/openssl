PATH=/sbin:/usr/sbin:/bin:/usr/bin:/usr/pkg/bin
L=/root
t=after; a=
[ $MODE = before ] && t=before
[ $MODE = i586 ] && a=-march=i586
case $MODE in clang) CC=clang; export CC;; clang586) CC=clang; export CC; a=-march=i586;; esac
${CC:-cc} --version | head -1; ${CC:-cc} $a -dM -E -x c /dev/null | egrep 'LLONG_LOCK_FREE|__i[3456]86 '
cd /root/$t || exit 1
./config $a > $L/conf.log 2>&1 || { tail $L/conf.log; exit 1; }
grep -i 'for target' $L/conf.log
make -j4 -k > $L/build.log 2>&1 < /dev/null; rc=$?
echo "make=$rc"
grep -h 'undefined reference' $L/build.log | sed 's/.*undefined/undefined/' | sort | uniq -c
echo "undefined atomics per object:"
for o in `find . -name '*.o'`; do u=`nm -u $o 2>/dev/null | grep __atomic`; [ -n "$u" ] && echo $o $u; done
nm crypto/libcrypto-shlib-threads_pthread.o | grep atomic_sim_lock
objdump -d crypto/libcrypto-shlib-threads_pthread.o | grep -c cmpxchg8b
ls -l apps/openssl libcrypto.so.* 2>&1
if [ $MODE = before ]; then
	make 2>&1 < /dev/null | tail -20
	[ $rc -ne 0 ]; exit
fi
[ $rc -eq 0 ] || { tail -30 $L/build.log; exit 1; }
grep -i 'warning:' $L/build.log | grep -i -e atomic -e threads
if [ $MODE = after ]; then
	make test HARNESS_JOBS=4 > $L/test.log 2>&1 < /dev/null; r=$?
	grep -v ' ok$' $L/test.log | grep -v 'skipped:' | tail -80
	echo "test=$r"; grep -E '^Files=|^Result' $L/test.log
	grep -E '90-test_threads|30-test_evp\.t|test_internal|test_rand\.t' $L/test.log
	exit $r
fi
make test TESTS='test_threads test_evp test_internal_* test_rand' < /dev/null 2>&1 | tail -60

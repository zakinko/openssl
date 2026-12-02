PATH=/sbin:/usr/sbin:/bin:/usr/bin
L=/root
uname -a; cc --version | head -1
cc -dM -E -x c /dev/null | grep LOCK_FREE
ls /usr/lib/libatomic* 2>&1
for v in before after; do
	cd /root/$v
	make crypto/libcrypto-lib-threads_pthread.o > $L/o.log 2>&1 || tail $L/o.log
	echo "$v:" `nm -u crypto/libcrypto-lib-threads_pthread.o | grep atomic`
done
cd /root/after; date
make test/threadstest > $L/b.log 2>&1 < /dev/null; echo make=$?; date
grep 'undefined ref' $L/b.log | sort | uniq -c | head; tail -5 $L/b.log
ls -l test/threadstest
./test/threadstest -config test/default.cnf test/recipes/90-test_threads_data 2>&1 | tail -60
# control: the same objects with the old threads_pthread.o
cp libcrypto.a $L/old.a && ar d $L/old.a libcrypto-lib-threads_pthread.o && ar r $L/old.a ../before/crypto/libcrypto-lib-threads_pthread.o
cc -pthread -o $L/ctl test/threadstest-bin-threadstest.o test/libtestutil.a $L/old.a -lpthread 2>&1 | grep undefined | sed 's/.*undefined/undefined/' | sort | uniq -c

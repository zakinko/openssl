#!/bin/sh
# Trace the socket calls of a failing QUIC test, built with and without
# pkgsrc's -D_XOPEN_SOURCE=600 -D__EXTENSIONS__.
set -u
PATH=/usr/gnu/bin:/usr/xpg4/bin:/opt/gcc-14/bin:$PATH
R=openssl-4.1.1; W=$PWD/w; rm -rf $W; mkdir -p $W; cd $W || exit 2
curl -sSfL -o o.tgz https://github.com/openssl/openssl/releases/download/$R/$R.tar.gz || exit 2
for v in plain xopen; do
	mkdir $v; (cd $v && gzip -dc ../o.tgz | tar xf -)
	cd $v/$R || exit 2
	f=; [ $v = xopen ] && f="-D_XOPEN_SOURCE=600 -D__EXTENSIONS__"
	CC=gcc ./Configure shared $f > cfg.log 2>&1 && gmake -j4 > build.log 2>&1; echo "== $v build rc=$?"
	gmake -j4 test/quicapitest test/dtls_multithread_test > /dev/null 2>&1
	grep -n 'define B_RECVMSG\|M_METHOD' /dev/null
	echo "-- nm: socket symbols in libcrypto"; nm -D libcrypto.so 2>/dev/null | grep -E ' U .*(socket|recvmsg|sendmsg|recvfrom|sendto|bind|connect|getsockopt|setsockopt)$' | sort -u
	echo "-- CMSG_LEN / recvmsg path chosen"; gcc -E $f -I include -I . crypto/bio/bss_dgram.c 2>/dev/null | grep -c 'recvmsg' 
	echo "-- truss"
	LD_LIBRARY_PATH=$PWD truss -f -t so_socket,recvmsg,recvfrom,sendmsg,sendto,setsockopt,getsockopt,bind,connect,getsockname -o tr.txt \
		test/quicapitest -test test_quic_write_read test/certs/servercert.pem test/certs/serverkey.pem test/recipes/75-test_quicapi_data > q.log 2>&1
	echo "quicapitest rc=$?"; grep -E 'ok|ERROR' q.log | head -8
	echo "calls:"; awk '{print $2}' tr.txt | sed 's/(.*//' | sort | uniq -c
	echo "errors:"; grep 'Err#' tr.txt | sed 's/^[0-9\/]* *//' | sort | uniq -c | sort -rn | head -15
	echo "first sendmsg/recvmsg lines:"; grep -E 'sendmsg|recvmsg|sendto|recvfrom' tr.txt | head -8
	cd $W
done

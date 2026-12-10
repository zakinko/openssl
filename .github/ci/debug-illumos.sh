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
	echo "-- undefined socket symbols in libcrypto/libssl"; for l in libcrypto.so libssl.so; do elfdump -s $l | grep UNDEF | grep -oE '(__xnet_)?(socket|recvmsg|sendmsg|recvfrom|sendto|bind|connect|getsockopt|setsockopt|getsockname|recvmmsg|sendmmsg)$' | sort -u | tr '\n' ' '; echo " ($l)"; done
	echo "-- CMSG_LEN / recvmsg path chosen"; gcc -E $f -I include -I . crypto/bio/bss_dgram.c 2>/dev/null | grep -c 'recvmsg' 
	for t in "dtls_multithread_test -test test_dtls_listener_clear_race apps/server.pem apps/server.pem" \
		"quicapitest -test test_quic_write_read default test/default-recordpadding.cnf test/certs test/recipes/75-test_quicapi_data"; do
		set -- $t; n=$1; shift
		echo "-- truss $n"
		LD_LIBRARY_PATH=$PWD truss -f -t so_socket,recvmsg,recvfrom,sendmsg,sendto,setsockopt,getsockopt,bind,connect,getsockname -o tr-$n.txt test/$n "$@" > $n.log 2>&1
		echo "rc=$?"; grep -E '^ *(#.*)?(not )?ok|ERROR' $n.log | head -6
		echo "calls:"; sed 's/^[0-9\/]* *//' tr-$n.txt | sed 's/(.*//' | sort | uniq -c
		echo "errors:"; grep 'Err#' tr-$n.txt | sed 's/^[0-9\/]* *//; s/0x[0-9A-Fa-f]*/X/g' | sort | uniq -c | sort -rn | head -12
		echo "samples:"; grep -E 'recvmsg|sendmsg|recvfrom|sendto' tr-$n.txt | head -6
	done
	cd $W
done

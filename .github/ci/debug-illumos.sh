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
	for t in "quicapitest -test test_quic_write_read -iter 2 default test/default-recordpadding.cnf test/certs test/recipes/75-test_quicapi_data"; do
		set -- $t; n=$1; shift
		echo "-- truss $n"
		LD_LIBRARY_PATH=$PWD truss -f -o tr-$n.txt test/$n "$@" > $n.log 2>&1
		echo "rc=$?"; grep -E '^ *(#.*)?(not )?ok|ERROR' $n.log | head -6
		echo "calls:"; sed 's/^[0-9\/]* *//' tr-$n.txt | sed 's/(.*//' | sort | uniq -c
		echo "errors:"; grep 'Err#' tr-$n.txt | sed 's/^[0-9\/]* *//; s/0x[0-9A-Fa-f]*/X/g' | sort | uniq -c | sort -rn | head -12
		echo "lwp and thread calls:"; grep -nE 'lwp_create|lwp_exit|lwp_park|thr_|Err#' tr-$n.txt | grep -v EAGAIN | head -40
		echo "around the first sendto:"; l=$(grep -n 'sendto(' tr-$n.txt | head -1 | cut -d: -f1); sed -n "$((l>60?l-60:1)),$((l+5))p" tr-$n.txt
	done
	cd $W
done

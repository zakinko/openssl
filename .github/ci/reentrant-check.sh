#!/bin/sh
# make test on master and on master with -D_REENTRANT for Solaris gcc.
set -u
PATH=/usr/gnu/bin:/usr/xpg4/bin:/opt/gcc-14/bin:$PATH
W=$PWD/w; rm -rf $W; mkdir -p $W; cd $W || exit 2
uname -a
for c in ${REFS}; do
	mkdir $c && cd $c || exit 2
	curl -sSfL https://codeload.github.com/zakinko/openssl/tar.gz/$c | gzip -dc | tar xf -
	cd openssl-* || exit 2
	CC=gcc ./Configure shared > cfg.log 2>&1; echo "== $c configure rc=$?"
	grep -o -- '-D_REENTRANT' configdata.pm | head -1
	gmake -j4 > build.log 2>&1; echo "build rc=$? warnings=$(grep -c 'warning:' build.log)"
	gmake test HARNESS_JOBS=4 > test.log 2>&1; echo "test rc=$?"
	grep -E '^Files=|^Result:' test.log | tail -2
	grep -E '\.t +\(Wstat' test.log | head -10
	echo "failed:"; sed -n "s/.*Looks like you failed .*\] \([0-9][0-9]-[^ ]*\.t\).*/  \1/p" test.log | sort -u
	cd $W
done

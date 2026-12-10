#!/bin/sh
# test_cmake_config on master and on master plus the fix.
set -u
[ "$(uname -s)" = SunOS ] && PATH=/usr/gnu/bin:/usr/xpg4/bin:$PATH
MK=${MAKE:-make}; W=$PWD/w; rm -rf $W; mkdir -p $W; cd $W || exit 2
uname -a; cmake --version | head -1
for c in ${BASE} ${FIX}; do
	mkdir $c && cd $c || exit 2
	curl -sSfL https://codeload.github.com/zakinko/openssl/tar.gz/$c | gzip -dc | tar xf -
	cd openssl-* || exit 2
	./Configure shared > cfg.log 2>&1 && $MK -j4 > build.log 2>&1; echo "== $c build rc=$?"
	$MK test TESTS=test_cmake_config V=1 > t.log 2>&1; echo "test rc=$?"
	grep -E '^(ok|not ok)|^Result|skipped' t.log
	grep -E 'ld: fatal|undefined' t.log | head -2
	cd $W
done

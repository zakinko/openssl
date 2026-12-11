#!/bin/sh
# make test for each commit in REFS; TESTS, if set, selects the tests.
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
	gmake test HARNESS_JOBS=4 ${TESTS:+TESTS="$TESTS"} > test.log 2>&1; echo "test rc=$?"
	grep -E '^Files=|^Result:' test.log | tail -2
	grep -E '^\[[0-9:]+\] [0-9][0-9]-' test.log | grep -v -E '\.\. ok|skipped' | head -20
	sed -n 's/.*Looks like you failed .*\] \([0-9][0-9]-[^ ]*\.t\).*/failed: \1/p' test.log
	# test_symbol_presence again with the system nm instead of GNU nm
	P=$(echo $PATH | sed 's|/usr/gnu/bin:||')
	echo "system nm: $(PATH=$P command -v nm): $(PATH=$P nm -V 2>&1 | head -1)"
	PATH=$P gmake test TESTS=test_symbol_presence V=1 2>&1 | grep -E '^(not )?ok|Duplicates|^#   [A-Z]|^Result'
	cd $W
done

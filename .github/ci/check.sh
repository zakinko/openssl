#!/bin/sh
# Build an OpenSSL release the way pkgsrc does, but without pkgsrc's
# per-OS workarounds, to see which of them are still needed.
# usage: check.sh <label>   env: REF (tag), MAKE, BUILDCC
set -u
# illumos and Solaris: grep -E and a tar that reads pax headers
[ "$(uname -s)" = SunOS ] && PATH=/usr/gnu/bin:/usr/xpg4/bin:$PATH
L=$1; R=${REF:-openssl-4.1.1}; MK=${MAKE:-make}
echo "== $L $R"; uname -a
W=$PWD/w; rm -rf $W; mkdir -p $W; cd $W || exit 2
U=https://github.com/openssl/openssl/releases/download/$R/$R.tar.gz
if command -v curl >/dev/null; then curl -sSfL -o o.tgz $U; elif command -v wget >/dev/null; then wget -q -O o.tgz $U; else ftp -o o.tgz $U; fi || exit 2
T=tar; command -v gtar >/dev/null && T=gtar
# illumos tar exits non-zero on the pax global header but extracts the rest.
gzip -dc o.tgz | $T xf -; cd $R || exit 2
perl -v | sed -n 2p
for c in cc gcc clang; do command -v $c >/dev/null && echo "$c: $($c --version 2>&1 | head -1)"; done
g() { echo "--- guess with: ${*:-(nothing)}"; env "$@" ./Configure -t > g.log 2>&1; echo "rc=$?"; grep -E 'Configuring OpenSSL|ERROR|WARNING|No C compiler' g.log | head -4; }
g
command -v gcc >/dev/null && g CC=gcc
command -v cc >/dev/null && g CC=cc
g KERNEL_BITS=32
g KERNEL_BITS=64
echo "--- build: CC=${BUILDCC:-(unset)} ./Configure shared ${CFG:-}"
if [ -n "${BUILDCC:-}" ]; then export CC=$BUILDCC; fi
./Configure shared ${CFG:-} > cfg.log 2>&1; echo "configure rc=$?"; grep 'Configuring OpenSSL' cfg.log
$MK -j4 > build.log 2>&1; rc=$?; echo "build rc=$rc warnings=$(grep -c 'warning:' build.log)"
if [ $rc != 0 ]; then grep -E 'error|Error' build.log | head -15; exit 1; fi
grep 'warning:' build.log | sort | uniq -c | sort -rn | head -8
# A hung test otherwise runs into the job timeout and loses the log.
$MK test HARNESS_JOBS=4 > test.log 2>&1 & tp=$!
n=0; while kill -0 $tp 2>/dev/null && [ $n -lt ${TEST_MINUTES:-60} ]; do sleep 60; n=$((n+1)); done
if kill -0 $tp 2>/dev/null; then
	echo "test timed out after $n minutes; last lines:"; tail -15 test.log
	ps -ax -o pid,etime,command | grep -E 'test/|perl' | grep -v grep | head -10
	kill $tp; pkill -f "$PWD/test/" 2>/dev/null; rc=124
else wait $tp; rc=$?; fi
echo "test rc=$rc"
grep -E '^Files=|^Result:' test.log | tail -2
grep -E '^test/.*\.t .*(Dubious|Failed)|^[0-9a-z_/.]+\.t +\(Wstat|Failed tests?:|not ok' test.log | head -25
# Show why each failed test failed.
for t in $(sed -n 's/^.*[0-9]-\(test_[a-z0-9_]*\)\.t *(Wstat.*/\1/p' test.log | sort -u | head -5); do
	echo "--- $t"; $MK test TESTS=$t V=1 2>&1 | grep -v "^#   cmake-build/" | tail -60
done
exit 0

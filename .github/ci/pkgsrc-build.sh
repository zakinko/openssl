#!/bin/sh
# Build and test the wip/openssl candidate with pkgsrc itself, as
# security/openssl, so that the package's own SunOS flags are what is
# measured.  usage: pkgsrc-build.sh <label> <package dir>
set -u
L=$1; P=$(cd "$2" && pwd)
[ "$(uname -s)" = SunOS ] && PATH=/usr/gnu/bin:/usr/xpg4/bin:$PATH
PREFIX=/usr/pkg; T=/usr/pkgsrc
echo "== $L"; uname -a
if [ ! -x $PREFIX/bin/bmake ]; then
	echo "--- bootstrap"
	cd /var/tmp && curl -fsSL --retry 3 -o pkgsrc.tar.gz https://cdn.NetBSD.org/pub/pkgsrc/current/pkgsrc.tar.gz || exit 2
	(cd /usr && gzip -dc /var/tmp/pkgsrc.tar.gz | tar xf -) ; rm -f /var/tmp/pkgsrc.tar.gz
	# libnbcompat calls chflags(), which Solaris 11 lacks, unless on
	# illumos or Linux; gcc 14 rejects the implicit declaration.
	f=$T/pkgtools/libnbcompat/files/lchflags.c
	sed 's/defined(__illumos__) || defined(__linux__)/defined(__illumos__) || defined(__sun) || defined(__linux__)/' $f > $f.new && mv $f.new $f
	grep -n 'defined(__sun)' $f
	cd $T/bootstrap && CC=${BUILDCC:-gcc} ./bootstrap --prefix $PREFIX --make-jobs 4 > /var/tmp/bootstrap.log 2>&1 || { tail -30 /var/tmp/bootstrap.log; exit 2; }
	cat >> $PREFIX/etc/mk.conf <<EOM
MAKE_JOBS=		4
SKIP_LICENSE_CHECK=	yes
WRKOBJDIR=		/var/tmp/pkgsrc-work
MASTER_SITE_OVERRIDE=	http://cdn.NetBSD.org/pub/pkgsrc/distfiles/
EOM
fi
PATH=$PREFIX/bin:$PREFIX/sbin:$PATH; export PATH
rm -rf $T/security/openssl && cp -R "$P" $T/security/openssl || exit 2
cd $T/security/openssl
echo "--- flags"; bmake show-var VARNAME=CPPFLAGS; bmake show-var VARNAME=LDFLAGS
bmake build > /var/tmp/build.log 2>&1; rc=$?; echo "build rc=$rc"
[ $rc = 0 ] || { grep -E 'error|Error|undefined|ld: fatal' /var/tmp/build.log | head -20; tail -20 /var/tmp/build.log; exit 1; }
W=$(bmake show-var VARNAME=WRKSRC)
grep -E "^(CPPFLAGS|LDFLAGS|EX_LIBS|CNF_CPPFLAGS|CNF_EX_LIBS)=" $W/Makefile
bmake test > /var/tmp/test.log 2>&1 & tp=$!
n=0; while kill -0 $tp 2>/dev/null && [ $n -lt ${TEST_MINUTES:-90} ]; do sleep 60; n=$((n+1)); done
if kill -0 $tp 2>/dev/null; then
	echo "test stopped after $n minutes"; tail -5 /var/tmp/test.log
	kill $tp; pkill -f "$W/test/" 2>/dev/null
else wait $tp; echo "test rc=$?"; fi
grep -E '^Files=|^Result:' /var/tmp/test.log | tail -2
grep -E '\.t +\(Wstat' /var/tmp/test.log | head -20
bmake package > /var/tmp/package.log 2>&1; echo "package rc=$?"
ls -l $(bmake show-var VARNAME=PKGFILE) 2>&1
exit 0

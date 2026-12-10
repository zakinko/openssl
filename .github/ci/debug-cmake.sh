#!/bin/sh
# test_cmake_config on Solaris, before and after naming OpenSSL::Crypto as a
# link dependency of OpenSSL::SSL for Unix shared libraries.
set -u
PATH=/usr/gnu/bin:/usr/xpg4/bin:$PATH
R=openssl-4.1.1; W=$PWD/w; rm -rf $W; mkdir -p $W; cd $W || exit 2
curl -sSfL -o o.tgz https://github.com/openssl/openssl/releases/download/$R/$R.tar.gz || exit 2
gzip -dc o.tgz | tar xf -; cd $R || exit 2
cmake --version | head -1
CC=gcc ./Configure shared > cfg.log 2>&1 && gmake -j4 > build.log 2>&1; echo "build rc=$?"
echo "-- libssl.so dynamic section"; elfdump -d libssl.so | grep -E 'NEEDED|RUNPATH|RPATH'
for v in before after; do
	if [ $v = after ]; then
		perl -0pi -e 's/(  set_target_properties\(OpenSSL::SSL PROPERTIES\n    IMPORTED_LINK_INTERFACE_LANGUAGES "C"\n    IMPORTED_LOCATION \$\{OPENSSL_LIBSSL_SHARED\}\)\n)/$1  set_property(TARGET OpenSSL::SSL\n    PROPERTY INTERFACE_LINK_LIBRARIES OpenSSL::Crypto)\n/' exporters/cmake/OpenSSLConfig.cmake.in
		git diff --no-index /dev/null /dev/null 2>/dev/null; grep -n -A1 'INTERFACE_LINK_LIBRARIES OpenSSL::Crypto' exporters/cmake/OpenSSLConfig.cmake.in
		rm -f exporters/OpenSSLConfig.cmake exporters/cmake/OpenSSLConfig.cmake; gmake > /dev/null 2>&1
	fi
	gmake test TESTS=test_cmake_config V=1 > t-$v.log 2>&1; echo "== $v rc=$?"
	grep -E '^(ok|not ok)|^Result' t-$v.log
	grep -E 'ld: fatal|undefined' t-$v.log | head -3
	grep -n 'ossl_config_dummy_sslonly' test-runs/test_cmake_config/cmake-build/CMakeFiles/ossl_config_dummy_sslonly.dir/link.txt 2>/dev/null | head -2
done

#!/bin/bash

# Build script for multiple versions of OpenSSH and their dependencies
# This script can be run on multiple machines with macOS on Apple Silicon
#
# Prerequisites:
# - macOS with Apple Silicon (arm64)
# - Xcode Command Line Tools
# - makedepend (for some OpenSSL versions)
#
# Directory structure:
# - openssh-X.Xp1/     : OpenSSH source directories
# - patches/           : Patches for Configure scripts
# - ~/opt/openssl-X.X/ : OpenSSL installation directories
# - ~/ssh-clients/     : OpenSSH installation directories

PATCHES_DIR="$(realpath "$(dirname $0)/patches")"

# build v9.9p2
## pre-requisites
# macOS
# brew install openssl makedepend
function build_9.9p2() {
(cd openssh-9.9p2 && \
./configure --prefix=$HOME/ssh-clients/openssh-9.9p2 CFLAGS="-I/opt/homebrew/opt/openssl/include" \
  LDFLAGS="-L/opt/homebrew/opt/openssl/lib"&& \
make ssh sftp scp ssh-keygen && \
make install-nokeys)
}


# build v8.2p1
#
# brew install autoconf automake pkg-config libtool openssl@3 zlib libedit
function build_openssl_1.1.1() {
	( curl -LO "https://www.openssl.org/source/openssl-1.1.1w.tar.gz" && \
		tar xzf openssl-1.1.1w.tar.gz && \
		cd openssl-1.1.1w && \
		./Configure darwin64-arm64-cc no-shared --prefix="$HOME/opt/openssl-1.1" && \
		make -j"$(sysctl -n hw.ncpu)" && \
		make install_sw
	)
}

function build_openssl_1.0.1() {
	# Build OpenSSL 1.0.1q with ENGINE support for openssh-7.6p1
	# Note: ENGINE support is required by openssh-7.6p1's --with-ssl-engine flag
	#
	# Known issues and fixes:
	# 1. The patched Configure script has darwin64-arm64-cc support but has a bug
	#    where RANLIB is set to ".1.0.0.dylib" instead of "ranlib"
	# 2. ARFLAGS gets incorrectly set to "ranlib" causing ar command to fail
	# 3. Both are fixed with sed commands after Configure runs
	( curl -LO "https://www.openssl.org/source/openssl-1.0.1q.tar.gz" && \
		tar xzf openssl-1.0.1q.tar.gz && \
		cd openssl-1.0.1q && \
		make clean || true && \
		cp "$PATCHES_DIR/openssl-1.0.1q/Configure" . && \
		./Configure darwin64-arm64-cc no-asm no-shared --prefix="$HOME/opt/openssl-1.0.1" && \
		# Fix RANLIB and ARFLAGS in Makefile (bug in Configure script for darwin64-arm64-cc)
		sed -i.bak 's/^RANLIB=.*$/RANLIB= ranlib/' Makefile && \
		sed -i.bak 's/^ARFLAGS=.*$/ARFLAGS=/' Makefile && \
		make depend && \
		make -j"$(sysctl -n hw.ncpu)" && \
		make install_sw SHLIBS= SHLIB_TARGET= SHLIB_EXT=
	)
}
function build_8.2p1() {
	(cd openssh-8.2p1 && \
		build_openssl_1.1.1 && \
		export CPPFLAGS="-I$HOME/opt/openssl-1.1/include" && \
		export LDFLAGS="-L$HOME/opt/openssl-1.1/lib" && \
		export PKG_CONFIG_PATH="$HOME/opt/openssl-1.1/lib/pkgconfig" && \
		export CFLAGS="-O2 -g -Wno-error=implicit-function-declaration -Wno-error=implicit-int" && \

		rm -f config.cache && \
		./configure ac_cv_c_bigendian=no --prefix=$HOME/ssh-clients/openssh-8.2p1 --without-openssl-header-check --with-ssl-engine --without-kerberos5 && \
		make -j"$(sysctl -n hw.ncpu)" ssh sftp scp ssh-keygen && \
		make install-nokeys 
	)
}

function build_7.6p1() {
	# Build OpenSSH 7.6p1 with OpenSSL 1.0.1q
	# - Requires OpenSSL with ENGINE support (--with-ssl-engine flag)
	# - Uses ac_cv_c_bigendian=no to prevent endianness detection issues on Apple Silicon
	# - CFLAGS include -Wno-error flags to handle implicit function declarations in old code
	(
		cd openssh-7.6p1 && \
		build_openssl_1.0.1 && \
		export CPPFLAGS="-I$HOME/opt/openssl-1.0.1/include" && \
		export LDFLAGS="-L$HOME/opt/openssl-1.0.1/lib" && \
		export PKG_CONFIG_PATH="$HOME/opt/openssl-1.0.1/lib/pkgconfig" && \
		export CFLAGS="-O2 -g -Wno-error=implicit-function-declaration -Wno-error=implicit-int" && \
		rm -f config.cache && \
		./configure ac_cv_c_bigendian=no --prefix=$HOME/ssh-clients/openssh-7.6p1 --without-openssl-header-check --with-ssl-engine --without-kerberos5 && \
		make -j"$(sysctl -n hw.ncpu)" ssh sftp scp ssh-keygen && \
		make install-nokeys
		)
}

function build_6.7p1() {
	# Build OpenSSH 6.7p1 with OpenSSL 1.0.1q
	# - Requires OpenSSL with ENGINE support (--with-ssl-engine flag)
	# - Uses ac_cv_header_vis_h=no and ac_cv_func_strnvis=no to use bundled vis implementation
	#   (system vis.h on macOS is incomplete and causes build failures)
	# - Uses ac_cv_c_bigendian=no to prevent endianness detection issues on Apple Silicon
	# - CFLAGS include -Wno-error flags to handle implicit function declarations in old code
	(
		tar -xzf openssh-6.7p1.tar.gz && \
		cd openssh-6.7p1 && \
		build_openssl_1.0.1 && \
		export CPPFLAGS="-I$HOME/opt/openssl-1.0.1/include" && \
		export LDFLAGS="-L$HOME/opt/openssl-1.0.1/lib" && \
		export PKG_CONFIG_PATH="$HOME/opt/openssl-1.0.1/lib/pkgconfig" && \
		export CFLAGS="-O2 -g -Wno-error=implicit-function-declaration -Wno-error=implicit-int" && \
		rm -f config.cache && \
		./configure ac_cv_c_bigendian=no ac_cv_header_vis_h=no ac_cv_func_strnvis=no --prefix=$HOME/ssh-clients/openssh-6.7p1 --without-openssl-header-check --with-ssl-engine --without-kerberos5 && \
		make -j"$(sysctl -n hw.ncpu)" ssh sftp scp ssh-keygen && \
		make install-nokeys
		)
}

function build_5.8p2() {
	# Build OpenSSH 5.8p2 with OpenSSL 1.0.1q
	# - This version does NOT support --with-ssl-engine flag
	# - Uses ac_cv_header_vis_h=no and ac_cv_func_strnvis=no to use bundled vis implementation
	#   (system vis.h on macOS is incomplete and causes build failures)
	# - Uses ac_cv_c_bigendian=no to prevent endianness detection issues on Apple Silicon
	# - CFLAGS include -Wno-error flags to handle implicit function declarations in old code
	(
		tar -xzf openssh-5.8p2.tar.gz && \
		cd openssh-5.8p2 && \
		build_openssl_1.0.1 && \
		export CPPFLAGS="-I$HOME/opt/openssl-1.0.1/include" && \
		export LDFLAGS="-L$HOME/opt/openssl-1.0.1/lib" && \
		export PKG_CONFIG_PATH="$HOME/opt/openssl-1.0.1/lib/pkgconfig" && \
		export CFLAGS="-O2 -g -Wno-error=implicit-function-declaration -Wno-error=implicit-int" && \
		rm -f config.cache && \
		./configure ac_cv_c_bigendian=no ac_cv_header_vis_h=no ac_cv_func_strnvis=no --prefix=$HOME/ssh-clients/openssh-5.8p2 --without-openssl-header-check --without-kerberos5 && \
		make -j"$(sysctl -n hw.ncpu)" ssh sftp scp ssh-keygen && \
		make install-nokeys
		)
}

##############################################################################
# Main execution
# Uncomment the version(s) you want to build
##############################################################################

# Build OpenSSH 9.9p2 (uses system OpenSSL via homebrew)
# build_9.9p2

# Build OpenSSH 8.2p1 with OpenSSL 1.1.1w
# build_8.2p1

# Build OpenSSH 7.6p1 with OpenSSL 1.0.1q (with ENGINE support)
# build_7.6p1

# Build OpenSSH 6.7p1 with OpenSSL 1.0.1q (with ENGINE support)
# build_6.7p1

# Build OpenSSH 5.8p2 with OpenSSL 1.0.1q (older version, no ENGINE support)
# build_5.8p2

# Build only OpenSSL 1.0.1q (for testing)
# build_openssl_1.0.1

# Build all versions (caution: takes a long time!)
# build_9.9p2
# build_8.2p1
# build_7.6p1
# build_6.7p1
# build_5.8p2

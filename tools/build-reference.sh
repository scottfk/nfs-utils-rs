#!/bin/bash
# build-reference.sh - build upstream C rpc.statd, sm-notify, rpc.idmapd, nfsidmap and libnfsidmap at the pinned release, for the differential tests
#
# 20261125 - Created by Claude (claude.ai, Anthropic) - scottfk
# 20261208 - nfs-utils-3.2.1 (Gentoo net-fs/nfs-utils-3.2.1): .tar.xz, Gentoo's patches, autoreconf, no --disable-static - Claude - scottfk
#
# Usage: tools/build-reference.sh [DIR]
#
# DIR defaults to ../nfs-utils (next to this checkout), which is where the
# tests will look (override with NFSUTILS_REFERENCE=/path/to/nfs-utils).
# The sources are the release tarball Gentoo's ebuild (tools/GENTOO_EBUILD,
# net-fs/nfs-utils-3.2.1) builds, with its PATCHES applied in order (the copies
# under contrib/gentoo/net-fs/nfs-utils/files), then autoreconf'd as the
# ebuild's eautoreconf does. A DIR that already holds the sources (a git
# checkout of the imported release, tagged gentoo-<version> once patched) is
# used as it is. The configure flags are the ebuild's for hydra's
# USE="-caps -junction -kerberos -ldap +libmount -nfsdctl +nfsv3 +nfsv4 -sasl
# -selinux -tcpd +uuid". Only the parts this port covers are built
# (support/, utils/statd, utils/idmapd, utils/nfsidmap).

set -euo pipefail

here=$(cd "$(dirname "$0")/.." && pwd)
dir=${1:-$here/../nfs-utils}
rel=$(cat "$here/tools/REFERENCE_TAG")
distdir=${DISTDIR:-/var/cache/distfiles}
tarball=$distdir/$rel.tar.xz
url=https://downloads.sourceforge.net/nfs/$rel.tar.xz
filesdir=$here/contrib/gentoo/net-fs/nfs-utils/files
# The ebuild's PATCHES, in its order.
patches=(
	nfs-utils-2.5.2-no-werror.patch
	nfs-utils-udev-sysctl.patch
	nfs-utils-2.6.4-C99-inline.patch
)

if [[ ! -f $dir/configure.ac ]]; then
	if [[ ! -f $tarball ]]; then
		tarball=$(mktemp -d)/$rel.tar.xz
		curl -fsSL -o "$tarball" "$url"
	fi
	mkdir -p "$dir"
	tar -xJf "$tarball" -C "$dir" --strip-components=1
	for p in "${patches[@]}"; do
		patch -d "$dir" -p1 -s --no-backup-if-mismatch < "$filesdir/$p"
	done
fi
cd "$dir"
if [[ ! -f Makefile ]]; then
	# eautoreconf: the no-werror patch changes configure.ac.
	autoreconf -fi >/dev/null 2>&1
	# As the ebuild does: its DEPEND guarantees these.
	libsqlite3_cv_is_recent=yes \
	ac_cv_header_keyutils_h=yes \
	ac_cv_header_sasl_h=no \
	ac_cv_header_sasl_sasl_h=no \
	CFLAGS="${CFLAGS:--O3 -pipe -march=native}" \
	LDFLAGS="${LDFLAGS:--Wl,-O1 -Wl,--as-needed -Wl,-z,pack-relative-relocs}" \
	./configure -q --prefix=/usr --sysconfdir=/etc --localstatedir=/var \
		--with-statedir=/var/lib/nfs \
		--enable-tirpc --with-tirpcinclude=/usr/include/tirpc/ \
		--with-pluginpath=/usr/lib64/libnfsidmap \
		--with-rpcgen --with-systemd=no --without-gssglue \
		--disable-caps --enable-ipv6 --disable-junction \
		--disable-gss --disable-svcgss --disable-ldap \
		--enable-libmount-mount --disable-nfsdctl \
		--enable-nfsv4 --enable-blkmapd --enable-nfsdcld \
		--enable-nfsdcltrack --enable-nfsv4server --enable-uuid \
		--without-tcp-wrappers
fi
make -s -C support
for d in utils/statd utils/idmapd utils/nfsidmap; do
	make -s -C "$d"
done
echo "reference: $dir (utils/statd/{statd,sm-notify} utils/idmapd/idmapd utils/nfsidmap/nfsidmap support/nfsidmap/.libs)"

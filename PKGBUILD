# Maintainer: Kavrion - X - Xscriptor <x@xscriptor.com>
# Optional Linux ABI personality package for Kavrion kernel installations.
# The kernel-side adapter is compiled into the Arch-compat kernel profile via
# the `abi-linux` Cargo feature; this package installs the ABI manifest and
# metadata consumed by profile activation tooling.

pkgname=kavrion-abi-linux
pkgver=0.1.0
pkgrel=1
pkgdesc='Optional Linux userspace ABI personality and kernel adapter for Kavrion'
arch=(x86_64)
url='https://github.com/kavrion/abi-linux'
license=('GPL-3.0-or-later' 'LicenseRef-Kavrion-Commercial')
depends=('kavrion-kernel')
provides=('abi-linux' 'kavrion-abi-linux')
conflicts=('abi-linux')
options=(!strip !debug)
source=(
  'abi-linux.toml'
  'README.md'
  'LICENSE'
  'LICENSE-GPL-3.0'
  'COMMERCIAL.md'
  'NOTICE'
)
sha256sums=(
  'SKIP'
  'SKIP'
  'SKIP'
  'SKIP'
  'SKIP'
  'SKIP'
)

package() {
  local dest="$pkgdir/usr/lib/kavrion/abis/abi-linux"
  install -d "$dest"
  install -Dm644 "$srcdir/abi-linux.toml" "$dest/manifest.toml"
  install -Dm644 "$srcdir/README.md" "$dest/README.md"
  install -Dm644 "$srcdir/LICENSE" "$dest/LICENSE"
  install -Dm644 "$srcdir/LICENSE-GPL-3.0" "$dest/LICENSE-GPL-3.0"
  install -Dm644 "$srcdir/COMMERCIAL.md" "$dest/COMMERCIAL.md"
  install -Dm644 "$srcdir/NOTICE" "$dest/NOTICE"
  install -Dm644 "$srcdir/LICENSE" \
    "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
  install -Dm644 "$srcdir/LICENSE-GPL-3.0" \
    "$pkgdir/usr/share/licenses/$pkgname/LICENSE-GPL-3.0"
  install -Dm644 "$srcdir/COMMERCIAL.md" \
    "$pkgdir/usr/share/licenses/$pkgname/COMMERCIAL.md"
  install -Dm644 "$srcdir/NOTICE" \
    "$pkgdir/usr/share/licenses/$pkgname/NOTICE"
}

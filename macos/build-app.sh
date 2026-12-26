#!/bin/sh
# Build Locket.app, on a Mac. The result is in macos/build/.
#
# SIGN_IDENTITY names a certificate in the keychain. Without one the app gets
# an ad-hoc signature, which is enough on the Mac that built it.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$here")
target=${CARGO_TARGET_DIR:-$repo/target}
app=$here/build/Locket.app

export MACOSX_DEPLOYMENT_TARGET=14.0
cargo build --locked --release --manifest-path "$repo/Cargo.toml" -p locket-mac
LOCKET_RUST_LIB=$target/release swift build -c release --package-path "$here"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$here/.build/release/Locket" "$target/release/locket-mac-host" "$app/Contents/MacOS/"
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml")
sed "s/@VERSION@/$version/" "$here/Info.plist.in" >"$app/Contents/Info.plist"

mkdir "$app/Contents/Resources/extension"
cp "$repo"/extension/*.js "$repo"/extension/*.html "$repo"/extension/*.png \
    "$repo/extension/manifest.json" "$app/Contents/Resources/extension/"

icons=$(mktemp -d)
trap 'rm -rf "$icons"' EXIT
mkdir "$icons/Locket.iconset"
for size in 16 32 128 256 512; do
    double=$((size * 2))
    sips -z $size $size "$repo/extension/icon128.png" \
        --out "$icons/Locket.iconset/icon_${size}x$size.png" >/dev/null
    sips -z $double $double "$repo/extension/icon128.png" \
        --out "$icons/Locket.iconset/icon_${size}x$size@2x.png" >/dev/null
done
iconutil -c icns "$icons/Locket.iconset" -o "$app/Contents/Resources/Locket.icns"

# The hardened runtime is what keeps other programs from attaching to a
# process that holds the vault's key.
for part in "$app/Contents/MacOS/locket-mac-host" "$app"; do
    codesign --force --options runtime --sign "${SIGN_IDENTITY:--}" "$part"
done
codesign --verify --strict "$app"
echo "$app"

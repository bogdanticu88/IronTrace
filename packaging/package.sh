#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")/.."
cargo build --locked --offline --release
version=$(awk -F '"' '/^version =/ {print $2; exit}' Cargo.toml)
platform=$(uname -s)
if [ "$platform" = Darwin ]; then platform=macOS; fi
name=IronTrace-$version-$platform-$(uname -m)
mkdir -p "$1"
out=$(cd "$1" && pwd)/$name.zip
if [ -e "$out" ]; then echo "Archive already exists" >&2; exit 1; fi
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
root=$stage/$name
mkdir -p "$root/bin" "$root/examples" "$root/brand"
cp brand/horizontal-primary.svg brand/horizontal-reversed.svg "$root/brand/"
cp target/release/irontrace target/release/irontrace-collect "$root/bin/"
cp README.md SECURITY.md TRUST.md RELEASE.md LICENSE COMMANDS.txt "$root/"
cp examples/assets.csv examples/reports.csv examples/minimal.csv examples/expected.csv examples/ics.json examples/single.json examples/advisory.json "$root/examples/"
"$root/bin/irontrace" --workspace "$stage/demo" demo >/dev/null
"$root/bin/irontrace" --workspace "$stage/demo" handover "$root/examples/shift.html" >/dev/null
"$root/bin/irontrace" catalog examples/ics.json "$root/examples/catalog.csv" >/dev/null
"$root/bin/irontrace" --workspace "$stage/demo" intel-html "$root/examples/intelligence.html" "$root/examples/catalog.csv" >/dev/null
cd "$root"
cat > Start.command <<'START'
#!/bin/sh
cd "$(dirname "$0")" || exit 1
export PATH="$PWD/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
exec "$PWD/bin/irontrace" menu
START
chmod 700 Start.command bin/*
if [ "$platform" = macOS ]; then
    for binary in bin/*; do
        if [ -n "${IRONTRACE_SIGN_IDENTITY:-}" ]; then
            codesign --force --options runtime --timestamp --sign "$IRONTRACE_SIGN_IDENTITY" "$binary"
        fi
        codesign --verify --strict "$binary"
    done
fi
shasum -a 256 bin/* Start.command README.md SECURITY.md TRUST.md RELEASE.md LICENSE COMMANDS.txt examples/* brand/* > SHA256SUMS
cd ..
zip -Xqr "$stage/release.zip" "$name"
mkdir test
cd test
unzip -q ../release.zip
cd "$name"
shasum -a 256 -c SHA256SUMS
printf 'demo\nq\n' | ./Start.command >/dev/null
bin/irontrace validate examples/expected.csv
bin/irontrace changes
bin/irontrace handover check.html
cmp examples/shift.html check.html
bin/irontrace intel-html research.html examples/catalog.csv
cmp examples/intelligence.html research.html
bin/irontrace help > check.txt
cmp COMMANDS.txt check.txt
cp "$stage/release.zip" "$out"
shasum -a 256 "$out"

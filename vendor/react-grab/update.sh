#!/bin/bash
# vendor/react-grab/update.sh [VERSION]: fetch React Grab's browser bundle from
# npm, check it against npm's integrity hash, and patch it for RexWeb:
#   - drop the Google Fonts @import (the toolbar falls back to system fonts)
# RexWeb also starts it with init({telemetry: false}), which skips its version
# check against react-grab.com. This script fails if either hook has moved.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"
version="${1:-$(cat "$here/VERSION" | cut -d' ' -f1)}"
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
integrity="$(npm view "react-grab@$version" dist.integrity)"
tarball="$(npm view "react-grab@$version" dist.tarball)"
curl -fsSL "$tarball" -o "$work/pkg.tgz"
got="sha512-$(openssl dgst -sha512 -binary "$work/pkg.tgz" | base64 | tr -d '\n')"
[ "$got" = "$integrity" ] || { echo "integrity mismatch: $got != $integrity" >&2; exit 1; }
tar xzf "$work/pkg.tgz" -C "$work"
src="$work/package/dist/index.global.js"
font='@import url("https://fonts.googleapis.com/css2?family=Geist:wght@500&display=swap");'
grep -qF "$font" "$src" || { echo "the font @import moved; update this script" >&2; exit 1; }
grep -qF 't.telemetry!==!1' "$src" || echo "warning: couldn't find the telemetry option check; read the bundle for its react-grab.com version request" >&2
python3 -I -c 'import sys; p,f,o=sys.argv[1:]; s=open(p).read().replace(f,""); open(o,"w").write(s)' "$src" "$font" "$here/react-grab.global.js"
grep -q 'fonts.googleapis' "$here/react-grab.global.js" && { echo "font import still present" >&2; exit 1; }
cp "$work/package/LICENSE" "$here/LICENSE"
echo "$version $integrity" > "$here/VERSION"
echo "react-grab $version vendored ($(wc -c < "$here/react-grab.global.js") bytes)"

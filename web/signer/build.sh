#!/bin/sh
# Builds the signer page into <out-dir>: index.html, headers, the font license, and the glue, wasm,
# page script, stylesheet and font under content-addressed names. index.html pins the scripts and
# the stylesheet by SRI, and the page script pins the wasm and the font, so the SHA-256 of
# index.html (printed as bundle_sha256) covers every byte the page runs or draws with.
set -eu
LC_ALL=C
export LC_ALL

out=${1:?usage: build.sh <out-dir>}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)

. "$here/../build-lib.sh"

glue=$(place "$tmp/pkg/alpha_channel.js" alpha_channel js)
wasm=$(place "$tmp/pkg/alpha_channel_bg.wasm" alpha_channel_bg wasm)
style=$(place "$here/style.css" style css)
font=$(place "$here/fonts/PublicSans-Regular.woff2" public_sans woff2)

sed -e "s|@WASM_URL@|$wasm|" -e "s|@WASM_SRI@|$(sri "$out/$wasm")|" \
  -e "s|@FONT_URL@|$font|" -e "s|@FONT_SRI@|$(sri "$out/$font")|" \
  "$here/page.js" > "$tmp/page.js"
unfilled "$tmp/page.js"
page=$(place "$tmp/page.js" page js)

sed -e "s|@STYLE_NAME@|$style|" -e "s|@STYLE_SRI@|$(sri "$out/$style")|" \
  -e "s|@GLUE_NAME@|$glue|" -e "s|@GLUE_SRI@|$(sri "$out/$glue")|" \
  -e "s|@PAGE_NAME@|$page|" -e "s|@PAGE_SRI@|$(sri "$out/$page")|" \
  "$here/index.html.in" > "$out/index.html"
unfilled "$out/index.html"
cp "$here/headers" "$out/headers"
cp "$here/fonts/OFL.txt" "$out/OFL.txt"

echo "bundle_sha256 sha256:$(hex "$out/index.html")"
echo "revision $(git -C "$root" rev-parse HEAD)$(git -C "$root" diff --quiet HEAD || echo -dirty)"

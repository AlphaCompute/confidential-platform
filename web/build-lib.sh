# Shared by web/*/build.sh, which sets $out, $here and $root first and sources this file.
command -v openssl >/dev/null || { echo "build.sh needs openssl" >&2; exit 1; }

mkdir -p "$out"
if [ -n "$(ls -A "$out")" ]; then
  echo "$out is not empty" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"$root/crates/alpha-channel/build-web.sh" "$tmp/pkg" no-modules >&2

hex() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1") | cut -d' ' -f1; }
sri() { printf 'sha256-%s' "$(openssl dgst -sha256 -binary "$1" | openssl base64 -A)"; }
# Copies <file> to <stem>-<first 16 hex of its SHA-256>.<ext> in $out and prints that name.
place() {
  name="$2-$(hex "$1" | cut -c1-16).$3"
  cp "$1" "$out/$name"
  printf '%s' "$name"
}
unfilled() {
  if grep -q '@[A-Z_0-9]*@' "$1"; then
    echo "a placeholder is left in $1" >&2
    exit 1
  fi
}

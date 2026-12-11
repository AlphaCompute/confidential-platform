#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

baseline=lint-baseline.tsv
biome=${BIOME:-$(command -v biome || echo "npx --yes @biomejs/biome@2.6.10")}

clippy_flags=(
  -W clippy::pedantic
  -W clippy::allow_attributes -W clippy::allow_attributes_without_reason
  -W clippy::as_conversions -W clippy::string_slice -W clippy::mem_forget -W clippy::exit
  -W clippy::dbg_macro -W clippy::print_stdout -W clippy::print_stderr
  -W clippy::unwrap_in_result -W clippy::let_underscore_must_use -W clippy::float_arithmetic
  -W clippy::missing_assert_message -W clippy::clone_on_ref_ptr -W clippy::rc_buffer
  -W clippy::verbose_file_reads -W clippy::self_named_module_files
  -W unused_qualifications -W unreachable_pub -W missing_debug_implementations
)

count() { sort | uniq -c | awk -v tool="$1" -v lint="${2:-}" '{ print tool "\t" (lint ? lint : $2) "\t" $1 }'; }

clippy() {
  local out
  out=$(mktemp)
  env -u RUSTFLAGS cargo clippy --workspace --all-targets --message-format=json -- "${clippy_flags[@]}" >"$out"
  jq -r 'select(.reason == "compiler-message") | .message
    | select(.level == "warning" and .code != null)
    | (.spans | map(select(.is_primary)) | first) as $s
    | [.code.code, ($s.file_name // ""), ($s.line_start // 0), ($s.column_start // 0)] | @tsv' "$out" |
    sort -u | cut -f1 | sort | uniq -c |
    awk '{ t = "rustc"; l = $2; if (sub(/^clippy::/, "", l)) t = "clippy"; print t "\t" l "\t" $1 }'
  rm -f "$out"
}

rust_comments() {
  git ls-files -z '*.rs' | xargs -0 perl -0777 -ne '
    while (/r(#*)".*?"\1|b?"(?:\\.|[^"\\])*"|\x27(?:\\.|[^\\\x27\n])\x27|(?<c>\/\/[^\n]*|\/\*.*?\*\/)/gs) {
      my $c = $+{c} // next;
      $n++ unless $c =~ m{^(?://[/!](?!/)|/\*[*!](?!/))};
    }
    END { print $n + 0, "\n" }' | awk '{ print "rust\tcomments\t" $1 }'
}

js_comments() {
  git ls-files -z 'web/*.js' | xargs -0 perl -0777 -ne '
    while (/\x27(?:\\.|[^\x27\\\n])*\x27|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`|(?<c>\/\/[^\n]*|\/\*.*?\*\/)/gs) {
      $n++ if defined $+{c};
    }
    END { print $n + 0, "\n" }' | awk '{ print "js\tcomments\t" $1 }'
}

suppressions() {
  printf 'rust\tsuppressions\t%s\n' "$(git grep -hE '#!?\[(allow|expect)\(' -- '*.rs' | wc -l | tr -d ' ')"
  printf 'js\tsuppressions\t%s\n' "$(git grep -hE 'eslint-disable|biome-ignore' -- 'web/*.js' | wc -l | tr -d ' ')"
}

run() {
  local out=$1 ok=" $2 " rc=0
  shift 2
  command -v "$1" >/dev/null || { echo "$1 is not installed" >&2; exit 1; }
  command "$@" >"$out" || rc=$?
  case $ok in *" $rc "*) ;; *) echo "$1 failed with exit code $rc" >&2; exit 1 ;; esac
}

deny() {
  local out
  out=$(mktemp)
  command -v cargo-deny >/dev/null || { echo "cargo-deny is not installed" >&2; exit 1; }
  cargo deny --workspace --format json check 2>"$out" >/dev/null || true
  jq -rs 'if any(.[]; .type == "summary") then .[]
      | select(.type == "diagnostic" and .fields.severity == "error") | .fields.code
    else error("cargo-deny printed no summary") end' "$out" | count deny
  rm -f "$out"
}

typos() {
  local out
  out=$(mktemp)
  run "$out" "0 2" typos --format json
  jq -r 'select(.type == "typo") | "typos"' "$out" | count typos typos
  rm -f "$out"
}

actionlint() {
  local out
  out=$(mktemp)
  run "$out" "0 1" actionlint -shellcheck= -pyflakes= -format '{{json .}}'
  jq -r '(. // [])[].kind' "$out" | count actionlint
  rm -f "$out"
}

zizmor() {
  local out
  out=$(mktemp)
  run "$out" "0 10 11 12 13 14" zizmor --offline --format json .github
  jq -rs '.[0][].ident' "$out" | count zizmor
  rm -f "$out"
}

biome() {
  local out
  out=$(mktemp)
  run "$out" "0 1" $biome lint --reporter=json
  jq -rs '.[0] | if .summary == null then error("biome printed no summary") else .diagnostics[]
    | (.category // "unknown") | sub("^lint/"; "") end' "$out" | count biome
  rm -f "$out"
}

deslop_please() {
  local out
  out=$(mktemp)
  run "$out" "0 1" deslop-please --json
  jq -rs '.[0].diagnostics[].lint' "$out" | count deslop-please
  rm -f "$out"
}

measure() {
  { clippy; rust_comments; js_comments; suppressions; deny; typos; actionlint; zizmor; biome; deslop_please; } |
    awk -F'\t' '$3 > 0' | LC_ALL=C sort
}

compare() {
  awk -F'\t' '
    NR == FNR { base[$1 "/" $2] = $3; next }
    { cur[$1 "/" $2] = $3 }
    END {
      for (k in base) keys[k]
      for (k in cur) keys[k]
      for (k in keys) {
        b = base[k] + 0; c = cur[k] + 0
        if (c > b) printf "raised  %-50s %d -> %d\n", k, b, c
        else if (c < b) printf "lowered %-50s %d -> %d\n", k, b, c
      }
    }' "$1" "$2" | LC_ALL=C sort
}

summary() {
  awk -F'\t' '{ t[$1] += $3; n += $3 } END { for (k in t) printf "  %-12s %6d\n", k, t[k]; printf "  %-12s %6d\n", "total", n }' "$1" | LC_ALL=C sort
}

mode=${1:-check}
case $mode in
  check | --update) ;;
  *) echo "usage: $0 [--update]" >&2; exit 2 ;;
esac

current=$(mktemp)
trap 'rm -f "$current"' EXIT
measure >"$current"

if [ ! -f "$baseline" ]; then
  [ "$mode" = --update ] || { echo "$baseline is missing; run $0 --update" >&2; exit 1; }
  cp "$current" "$baseline"
  summary "$baseline"
  exit 0
fi

diff=$(compare "$baseline" "$current")
raised=$(grep '^raised' <<<"$diff" || true)
lowered=$(grep '^lowered' <<<"$diff" || true)

if [ -n "$raised" ]; then
  echo "Lint counts above the baseline. Remove the cause; the baseline never grows." >&2
  echo "$raised" >&2
  exit 1
fi

if [ "$mode" = --update ]; then
  cp "$current" "$baseline"
  [ -z "$lowered" ] || echo "$lowered"
  summary "$baseline"
  exit 0
fi

if [ -n "$lowered" ]; then
  echo "Lint counts below the baseline. Run: scripts/lint-ratchet.sh --update && git add $baseline" >&2
  echo "$lowered" >&2
  exit 1
fi

echo "Lint counts match the baseline."
summary "$baseline"

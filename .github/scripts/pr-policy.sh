#!/usr/bin/env bash
# Executed from the trusted workflow revision. Inspect the separate bare repo only.
set -euo pipefail
umask 077
export LC_ALL=C GIT_ATTR_SOURCE="$BASE_SHA" GIT_ATTR_NOSYSTEM=1 GIT_NO_REPLACE_OBJECTS=1
[[ $(git rev-parse --is-bare-repository) == true ]]
range="$BASE_SHA..$HEAD_SHA"
# Never print PR-controlled strings, paths, regexes or matching lines, including in errors.
fail() { echo "::error::$1"; exit 1; }
for re in "$EXTRA_PATHS" "$EXTRA_TERMS"; do
  rc=0; grep -E -- "$re" </dev/null >/dev/null 2>&1 || rc=$?
  [[ -n $re && $rc == 1 ]] || fail 'A policy secret is missing or not a valid regex.'
done

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# Separate producer and matcher: a Git error is a failure, not a clean scan.
git diff --no-ext-diff --no-textconv --numstat "$BASE_SHA...$HEAD_SHA" -- ':!Cargo.lock' ':(exclude,glob)**/.sqlx/**' ':(exclude,glob)**/testdata/**' >"$work/stat" 2>/dev/null || fail 'Cannot inspect the diff.'
added=$(awk '$1 != "-" { n += $1 } END { printf "%.0f", n }' "$work/stat")
(( added <= 1000 )) || fail 'Split the change into pull requests of at most 1000 added lines.'

git log -m --no-renames --name-only -z --format= "$range" >"$work/paths" 2>/dev/null || fail 'Cannot inspect changed paths.'
reject_match() {
  local msg=$1 rc=0; shift
  grep "$@" >/dev/null 2>&1 || rc=$?
  case $rc in 0) fail "$msg";; 1) ;; *) fail 'Cannot evaluate policy.';; esac
}
reject_match 'The diff contains files that must stay local.' -azE -- "$EXTRA_PATHS" "$work/paths"

git rev-list "$range" -- CLAUDE.md >"$work/commits" 2>/dev/null || fail 'Cannot inspect commit history.'
link=$(printf AGENTS.md | git hash-object --stdin)
while read -r commit; do
  entry=$(git ls-tree "$commit" -- CLAUDE.md) || fail 'Cannot inspect the symlink.'
  [[ $entry == "120000 blob $link"$'\tCLAUDE.md' ]] || fail 'CLAUDE.md must stay a symlink to AGENTS.md.'
done <"$work/commits"

cc='^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9-]+\))?!?: [^ ]'
printf '%s\n' "$TITLE" >"$work/subjects"
git log --format=%s "$range" >>"$work/subjects" 2>/dev/null || fail 'Cannot inspect commit subjects.'
reject_match 'The title and commit subjects must follow Conventional Commits.' -avE -- "$cc" "$work/subjects"
printf '%s\n%s\n' "$TITLE" "$BODY" >"$work/messages"
git log --format=%B "$range" >>"$work/messages" 2>/dev/null || fail 'Cannot inspect commit messages.'
reject_match 'Forbidden terms in the title, body or commit messages.' -aiE -- "$EXTRA_TERMS" "$work/messages"

#!/usr/bin/env bash
# Run on Linux with git and GNU grep; the only policy inputs here are dummy values.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export BASE_REF=main TITLE='ci: update fixture' BODY='' EXTRA_PATHS='^private/' EXTRA_TERMS='dummy-term' LC_ALL=C
export GIT_AUTHOR_NAME=test GIT_COMMITTER_NAME=test GIT_AUTHOR_EMAIL=test@example.org GIT_COMMITTER_EMAIL=test@example.org
cd "$work"; git init -q source; cd source
printf 'base\n' > doc; ln -s AGENTS.md CLAUDE.md; git add .; git commit -qm 'docs: baseline'
BASE_SHA=$(git rev-parse HEAD); export BASE_SHA
export GIT_DIR="$work/objects.git"; git init -q --bare "$GIT_DIR"
fixture() {
  (unset GIT_DIR; git reset -q --hard "$BASE_SHA"; git clean -qfd; "$@"; git add -A; git commit -qm "${subject:-docs: fixture}")
  HEAD_SHA=$(env -u GIT_DIR git rev-parse HEAD); export HEAD_SHA
  git fetch -q --no-tags "$work/source" "$HEAD_SHA"
}
check() {
  local rc=0
  (cd "$work"; bash "$root/.github/scripts/pr-policy.sh") >"$work/log" 2>&1 || rc=$?
  if [[ $1 == pass ]]; then [[ $rc == 0 ]]; else [[ $rc != 0 ]] && grep -Fq -- "$2" "$work/log"; fi || { echo "failed: $*"; exit 1; }
  ! grep -Ei 'dummy-term|private/example|DO_NOT_ECHO' "$work/log" || exit 1
  echo "PASS: $*"
}
fixture touch file; check pass
BODY='Do_Not_Echo dummy-term' check fail 'Forbidden terms'
TITLE='DO_NOT_ECHO' check fail 'Conventional Commits'
EXTRA_TERMS='[' check fail 'regex'; EXTRA_PATHS='' check fail 'regex'
fixture bash -c 'mkdir private; touch private/example'; check fail 'must stay local'
fixture bash -c 'rm CLAUDE.md; touch CLAUDE.md'; check fail 'symlink'
fixture bash -c 'seq 1001 > doc; printf "doc binary\n" > .gitattributes'; check fail '1000'
fixture bash -c 'mkdir -p nested/testdata; seq 1001 > nested/testdata/data'; check pass
subject='docs: DO_NOT_ECHO dummy-term' fixture touch file; check fail 'Forbidden terms'
HEAD_SHA=0000000000000000000000000000000000000000 check fail ''

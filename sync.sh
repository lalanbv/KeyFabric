#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

action=${1:-}
[[ $# == 1 ]] || fail 'Usage: bash sync.sh check|plan|push'
case "$action" in
  check|plan|push) ;;
  pull) fail 'KeyFabric is the source. Bring mirror fixes to KeyFabric by pull request.' ;;
  *) fail 'Usage: bash sync.sh check|plan|push' ;;
esac

root=$(git rev-parse --show-toplevel)
cd "$root"
main_ref=refs/heads/main
source_url=$(git remote get-url origin)
prefixes=(KeyNexus KeyScout)
remotes=(nexus scout)
mirror_urls=()
mirror_heads=()
source_trees=()
splits=()

for index in "${!remotes[@]}"; do
  mirror_url=$(git remote get-url --push --all "${remotes[index]}")
  [[ "$mirror_url" != *$'\n'* && "$mirror_url" != "$source_url" ]] ||
    fail "${remotes[index]} must have one push URL distinct from origin."
  mirror_urls+=("$mirror_url")
done
[[ "${mirror_urls[0]}" != "${mirror_urls[1]}" ]] || fail 'Mirror URLs must be distinct.'

ref_head() {
  local advertised object_id advertised_ref
  advertised=$(git ls-remote --refs --exit-code -- "$1" "$main_ref") || return 1
  while IFS=$'\t' read -r object_id advertised_ref; do
    if [[ "$advertised_ref" == "$main_ref" ]]; then
      printf '%s\n' "$object_id"
      return 0
    fi
  done <<< "$advertised"
  return 1
}

fetch_commit() {
  if ! git cat-file -e "$2^{commit}" 2>/dev/null; then
    git fetch --no-tags --no-recurse-submodules --no-write-fetch-head -- "$1" "$2"
  fi
}

source=$(ref_head "$source_url") || fail 'Cannot resolve origin/main.'
if [[ -n "${KEYFABRIC_EXPECTED_SOURCE:-}" && "$source" != "$KEYFABRIC_EXPECTED_SOURCE" ]]; then
  fail 'origin/main differs from the checked-out source. Rerun against the new main.'
fi
fetch_commit "$source_url" "$source"
printf 'KeyFabric main %s\n' "$source"

check_source() {
  local current_source
  current_source=$(ref_head "$source_url") || fail 'Cannot recheck origin/main.'
  [[ "$current_source" == "$source" ]] || fail 'origin/main moved. Run again against the new main.'
}

verify_mirrors() {
  local index prefix remote_head remote_tree mismatches=0
  for index in "${!prefixes[@]}"; do
    prefix=${prefixes[index]}
    remote_head=$(ref_head "${mirror_urls[index]}") || fail "Cannot resolve $prefix main."
    fetch_commit "${mirror_urls[index]}" "$remote_head"
    remote_tree=$(git rev-parse --verify "$remote_head^{tree}")
    if [[ "$remote_tree" == "${source_trees[index]}" ]]; then
      printf '%s matches %s (tree %s)\n' "$prefix" "$remote_head" "$remote_tree"
    else
      printf '%s differs at %s (expected tree %s, got %s)\n' \
        "$prefix" "$remote_head" "${source_trees[index]}" "$remote_tree" >&2
      mismatches=1
    fi
  done
  check_source
  [[ $mismatches == 0 ]] || fail 'Mirror verification failed.'
}

for prefix in "${prefixes[@]}"; do
  tree=$(git rev-parse --verify "$source:$prefix") || fail "Missing source path $prefix."
  [[ $(git cat-file -t "$tree") == tree ]] || fail "Source path $prefix is not a tree."
  source_trees+=("$tree")
done

if [[ "$action" == check ]]; then
  verify_mirrors
  exit 0
fi

[[ $(git rev-parse --is-shallow-repository) == false ]] || fail 'Subtree publication requires full Git history.'

for index in "${!prefixes[@]}"; do
  prefix=${prefixes[index]}
  mirror_url=${mirror_urls[index]}
  mirror_head=$(ref_head "$mirror_url") || fail "Cannot resolve $prefix main."
  fetch_commit "$mirror_url" "$mirror_head"
  split=$(git subtree split --quiet --prefix="$prefix" "$source")
  [[ $(git rev-parse --verify "$split^{tree}") == "${source_trees[index]}" ]] || fail "$prefix split tree differs."
  git merge-base --is-ancestor "$mirror_head" "$split" ||
    fail "$prefix has diverged from KeyFabric. Reconcile in KeyFabric before publishing."
  mirror_heads+=("$mirror_head")
  splits+=("$split")
  printf '%s %s -> %s\n' "$prefix" "$mirror_head" "$split"
done

check_source
if [[ "$action" == plan ]]; then
  exit 0
fi

for index in "${!prefixes[@]}"; do
  if [[ "${mirror_heads[index]}" != "${splits[index]}" ]]; then
    check_source
    git push --no-follow-tags -- "${mirror_urls[index]}" "${splits[index]}:$main_ref" ||
      fail "Cannot publish ${prefixes[index]}. Check both mirrors and rerun after resolving the error."
  fi
done

verify_mirrors

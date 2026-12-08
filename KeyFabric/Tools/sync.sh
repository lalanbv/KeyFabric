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
components=(KeyNexus KeyScout)
remotes=(nexus scout)
prefixes=()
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

commit_with_source_identity() (
  local revision=$1 identity
  shift
  identity=$(git show -s --no-show-signature --format='%an%n%ae%n%aI%n%cn%n%ce%n%cI' "$revision")
  {
    IFS= read -r GIT_AUTHOR_NAME
    IFS= read -r GIT_AUTHOR_EMAIL
    IFS= read -r GIT_AUTHOR_DATE
    IFS= read -r GIT_COMMITTER_NAME
    IFS= read -r GIT_COMMITTER_EMAIL
    IFS= read -r GIT_COMMITTER_DATE
  } <<< "$identity"
  export GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_AUTHOR_DATE
  export GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL GIT_COMMITTER_DATE
  git commit-tree --no-gpg-sign "$@"
)

split_component() {
  local component=$1 prefix=$2 split_source=$source
  local history migration previous previous_split migration_tree bridge
  if [[ "$prefix" != "$component" ]]; then
    history=$(git rev-list --first-parent --reverse "$source" -- "$prefix")
    migration=${history%%$'\n'*}
    previous=$(git rev-parse --verify "$migration^") || fail "Missing pre-move history for $component."
    previous_split=$(git subtree split --quiet --prefix="$component" "$previous") ||
      fail "Cannot recover the previous subtree history for $component."
    migration_tree=$(git rev-parse --verify "$migration:$prefix")
    bridge=$previous_split
    if [[ "$migration_tree" != "$(git rev-parse --verify "$previous_split^{tree}")" ]]; then
      bridge=$(git show -s --no-show-signature --format=%B "$migration" |
        commit_with_source_identity "$migration" "$migration_tree" -p "$previous_split")
    fi

    # Seed subtree's existing-split lookup with the first nested commit.
    # The synthetic commit is unreferenced and carries the real source tree.
    split_source=$(commit_with_source_identity "$source" "$source^{tree}" -p "$source" \
      -m "衔接 $component 镜像历史" \
      -m "git-subtree-dir: $prefix"$'\n'"git-subtree-mainline: $migration"$'\n'"git-subtree-split: $bridge")
  fi
  git subtree split --quiet --prefix="$prefix" "$split_source"
}

verify_mirrors() {
  local index component remote_head remote_tree mismatches=0
  for index in "${!components[@]}"; do
    component=${components[index]}
    remote_head=$(ref_head "${mirror_urls[index]}") || fail "Cannot resolve $component main."
    fetch_commit "${mirror_urls[index]}" "$remote_head"
    remote_tree=$(git rev-parse --verify "$remote_head^{tree}")
    if [[ "$remote_tree" == "${source_trees[index]}" ]]; then
      printf '%s matches %s (tree %s)\n' "$component" "$remote_head" "$remote_tree"
    else
      printf '%s differs at %s (expected tree %s, got %s)\n' \
        "$component" "$remote_head" "${source_trees[index]}" "$remote_tree" >&2
      mismatches=1
    fi
  done
  check_source
  [[ $mismatches == 0 ]] || fail 'Mirror verification failed.'
}

for component in "${components[@]}"; do
  prefix="KeyFabric/$component"
  if ! git cat-file -e "$source:$prefix" 2>/dev/null; then
    prefix=$component
  fi
  tree=$(git rev-parse --verify "$source:$prefix") || fail "Missing source path $prefix."
  [[ $(git cat-file -t "$tree") == tree ]] || fail "Source path $prefix is not a tree."
  prefixes+=("$prefix")
  source_trees+=("$tree")
done

if [[ "$action" == check ]]; then
  verify_mirrors
  exit 0
fi

[[ $(git rev-parse --is-shallow-repository) == false ]] || fail 'Subtree publication requires full Git history.'

for index in "${!components[@]}"; do
  component=${components[index]}
  mirror_url=${mirror_urls[index]}
  mirror_head=$(ref_head "$mirror_url") || fail "Cannot resolve $component main."
  fetch_commit "$mirror_url" "$mirror_head"
  split=$(split_component "$component" "${prefixes[index]}")
  [[ $(git rev-parse --verify "$split^{tree}") == "${source_trees[index]}" ]] || fail "$component split tree differs."
  git merge-base --is-ancestor "$mirror_head" "$split" ||
    fail "$component has diverged from KeyFabric. Reconcile in KeyFabric before publishing."
  mirror_heads+=("$mirror_head")
  splits+=("$split")
  printf '%s %s -> %s\n' "$component" "$mirror_head" "$split"
done

check_source
if [[ "$action" == plan ]]; then
  exit 0
fi

for index in "${!components[@]}"; do
  if [[ "${mirror_heads[index]}" != "${splits[index]}" ]]; then
    check_source
    git push --no-follow-tags -- "${mirror_urls[index]}" "${splits[index]}:$main_ref" ||
      fail "Cannot publish ${components[index]}. Check both mirrors and rerun after resolving the error."
  fi
done

verify_mirrors

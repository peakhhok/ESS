#!/usr/bin/env bash
# Prune old GitHub releases: keep only the newest release of every minor series (0.38.x -> 0.38.1 stays).
# The git tags and commits are NOT touched (no --cleanup-tag); only the release pages and their installers go.
# The newest release overall always stays (the in-app updater reads its latest.json).
#
#   scripts/prune-releases.sh            # dry run: prints what would be deleted
#   scripts/prune-releases.sh --yes      # really delete
#
# Needs the GitHub CLI (`gh`) logged in with an account that may delete releases of the repository.
set -euo pipefail
REPO="${REPO:-peakhhok/ESS}"
DO=0; [ "${1:-}" = "--yes" ] && DO=1

# tag names, newest first
tags=$(gh api --paginate "repos/$REPO/releases?per_page=100" --jq '.[].tag_name')
del=$(printf '%s\n' "$tags" | sed 's/^v//' | sort -t. -k1,1nr -k2,2nr -k3,3nr | awk -F. '
  { k = $1 "." $2; if (!(k in seen)) { seen[k] = 1; next } print "v" $0 }')

n=$(printf '%s\n' "$del" | grep -c . || true)
echo "Releases to delete: $n (the newest of each minor series stays)"
printf '%s\n' "$del" | tr '\n' ' '; echo
[ "$DO" = 1 ] || { echo "Dry run. Run again with --yes to delete."; exit 0; }
for t in $del; do
  gh release delete "$t" --repo "$REPO" --yes && echo "deleted $t"
done

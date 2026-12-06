#!/usr/bin/env bash
# Delete EVERY GitHub release and EVERY version tag of the repository, so releases can start again from 0.1.0.
# Commits and branches are NOT touched. This cannot be undone.
#
#   scripts/reset-releases.sh            # dry run: prints what would be deleted
#   scripts/reset-releases.sh --yes      # really delete
#
# Needs the GitHub CLI (`gh`) logged in with an account that may delete releases and tags of the repository.
set -euo pipefail
REPO="${REPO:-peakhhok/ESS}"
DO=0; [ "${1:-}" = "--yes" ] && DO=1

releases=$(gh api --paginate "repos/$REPO/releases?per_page=100" --jq '.[].tag_name')
tags=$(gh api --paginate "repos/$REPO/git/matching-refs/tags/v?per_page=100" --jq '.[].ref' | sed 's|^refs/tags/||')

echo "Releases to delete: $(printf '%s\n' "$releases" | grep -c . || true)"
echo "Tags to delete:     $(printf '%s\n' "$tags" | grep -c . || true)"
[ "$DO" = 1 ] || { echo "Dry run. Run again with --yes to delete."; exit 0; }

for t in $releases; do
  gh release delete "$t" --repo "$REPO" --yes --cleanup-tag && echo "release deleted $t"
done
# tags that had no release (or were left over)
tags=$(gh api --paginate "repos/$REPO/git/matching-refs/tags/v?per_page=100" --jq '.[].ref' | sed 's|^refs/tags/||')
for t in $tags; do
  gh api -X DELETE "repos/$REPO/git/refs/tags/$t" && echo "tag deleted $t"
done
echo "Done. Releases left: $(gh api "repos/$REPO/releases?per_page=100" --jq 'length')"

#!/bin/sh
# Fails if any GitHub Actions workflow references an action by a mutable ref
# (tag or branch). Remote actions must be pinned to a full 40-character commit
# SHA, with a version comment, e.g.:
#
#   - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
#
# Dependabot keeps such pins current: it updates the SHA and the version
# comment together. Local actions (./path) and docker:// refs are exempt.

set -u

status=0
for f in $(find .github/workflows -name '*.yaml' -o -name '*.yml' 2>/dev/null); do
	# Numbered uses: lines, stripping allowed forms until only violations remain.
	violations=$(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' "$f" 2>/dev/null \
		| grep -v 'docker://' \
		| grep -vE '^[0-9]+:[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*\./' \
		| grep -vE '@[0-9a-f]{40}([[:space:]]+#.*)?[[:space:]]*$' \
		|| true)
	if [ -n "$violations" ]; then
		echo "FAILED: $f references actions without a full commit SHA pin:"
		echo "$violations"
		echo ""
		status=1
	fi
done

if [ "$status" -eq 0 ]; then
	echo "OK: all workflow actions pinned to full commit SHAs"
fi
exit "$status"

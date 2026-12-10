#!/bin/sh
# Enforces two properties for every GitHub Actions workflow reference:
#
#   1. Form: remote actions must be pinned to a full 40-character commit SHA.
#      Local actions (./path) and docker:// refs are exempt.
#   2. Provenance: every pin must carry a full-semver version comment
#      (# vX.Y.Z), and the pinned SHA must be exactly the commit that the
#      upstream repository's vX.Y.Z tag points at.
#
# The provenance check runs `git ls-remote` against the upstream repository,
# so it needs network access. Annotated tags are peeled with ^{}; a pin that
# matches either the peeled commit or the tag object is accepted.
#
# With this in place, a pin cannot silently drift from its stated version:
# a stale comment after a manual SHA bump fails, and a tag moved upstream
# (the tag-reassignment supply-chain attack) fails the build too.
#
# Dependabot keeps such pins current: it updates the SHA and the version
# comment together.

set -u

status=0
verified=""
tmp_pins=$(mktemp)
trap 'rm -f "$tmp_pins"' EXIT

fail() {
	echo "FAILED: $*" >&2
	status=1
}

comment_version() {
	# Prints the vX.Y.Z from a trailing "# vX.Y-Z" comment, or nothing.
	# Takes the text after the last '#' and matches a full semver.
	comment="${1##*#}"
	printf '%s\n' "$comment" | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' || true
}

for f in $(find .github/workflows -name '*.yaml' -o -name '*.yml' 2>/dev/null | sort); do
	uses_lines=$(grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:' "$f" 2>/dev/null || true)
	[ -n "$uses_lines" ] || continue

	# Property 1: form. Anything that is not exempt and not a full-SHA pin
	# is a mutable reference.
	form_violations=$(printf '%s\n' "$uses_lines" \
		| grep -v 'docker://' \
		| grep -vE '^[0-9]+:[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*\./' \
		| grep -vE '@[0-9a-f]{40}([[:space:]]+#.*)?[[:space:]]*$' \
		|| true)
	if [ -n "$form_violations" ]; then
		fail "$f references actions without a full commit SHA pin:"
		printf '%s\n' "$form_violations" >&2
	fi

	# Property 2: provenance. Collect well-formed pins for verification.
	printf '%s\n' "$uses_lines" \
		| grep -v 'docker://' \
		| grep -vE '^[0-9]+:[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*\./' \
		| grep -E '@[0-9a-f]{40}([[:space:]]+#.*)?[[:space:]]*$' \
		| sed "s|^|$f:|" \
		>> "$tmp_pins"
done

while IFS= read -r pin; do
	[ -n "$pin" ] || continue

	line="${pin#*:}"
	file="${pin%%:*}"
	content="${line#*:}"

	value=$(printf '%s\n' "$content" | sed -E 's/^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*//; s/[[:space:]]+#.*$//')
	ref="${value##*@}"
	action="${value%@*}"
	version=$(comment_version "$content")

	if [ -z "$version" ]; then
		fail "$file:$line pin is missing a full-semver version comment (# vX.Y.Z), needed for dependabot updates and provenance verification"
		continue
	fi

	# The upstream repository is the first two path segments (actions may
	# live in subdirectories).
	case "$action" in
	*/*/*)
		repo=$(printf '%s\n' "$action" | cut -d/ -f1-2)
		;;
	*/*)
		repo="$action"
		;;
	*)
		fail "$file:$line cannot determine upstream repository from '$action'"
		continue
		;;
	esac

	cache_key="$repo $version"
	case "$verified" in
	*"$cache_key"*) continue ;;
	esac

	url="https://github.com/$repo"
	if ! tag_hashes=$(git ls-remote "$url" "refs/tags/$version" "refs/tags/$version^{}" 2>/dev/null | cut -f1); then
		fail "$file:$line cannot reach $url to verify pin provenance"
		verified="$verified
$cache_key"
		continue
	fi

	if printf '%s\n' "$tag_hashes" | grep -qx "$ref"; then
		verified="$verified
$cache_key"
	else
		fail "$file:$line $action is pinned at $ref but upstream $version actually points at '$(printf '%s' "$tag_hashes" | head -1)'. The pin and its comment disagree; verify the tag yourself before changing either."
		verified="$verified
$cache_key"
	fi
done < "$tmp_pins"

if [ "$status" -eq 0 ]; then
	echo "OK: all workflow actions pinned to verified full commit SHAs"
fi
exit "$status"

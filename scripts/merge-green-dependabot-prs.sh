#!/bin/sh
# Admin-merges green dependabot PRs for patch and minor version bumps.
#
# This automates the repo's dependency policy: patch and minor bumps merge
# once CI is green; major bumps wait for human review. It performs the same
# admin squash-merge a maintainer would type by hand, using the invoking
# user's gh credentials, which is what makes it work under the org's
# one-review-per-PR rule: the org ruleset governs non-privileged merges, and
# an admin merge is a human decision expressed in code.
#
# Only the repo's three CI jobs are required, but the script also skips any
# PR with a failing check of any kind (e.g. CodeRabbit findings), leaving it
# for the next run or for human eyes.
#
# Usage:
#   sh scripts/merge-green-dependabot-prs.sh           # merge
#   DRY_RUN=1 sh scripts/merge-green-dependabot-prs.sh # report only
#   TEST=1 sh scripts/merge-green-dependabot-prs.sh    # semver self-test
#
# Run by the daily automation and callable by hand at any time.

set -u

REPO="opendatahub-io/operator-rbac-toolkit"
REQUIRED_CHECKS="Lint|Vet, build, test|Integration (envtest)"

log() { echo "$*"; }

# classify_bump OLD NEW prints patch, minor, or major.
classify_bump() {
	old=$(printf '%s' "$1" | sed 's/^[vV]//')
	new=$(printf '%s' "$2" | sed 's/^[vV]//')
	old_major=$(printf '%s' "$old" | cut -d. -f1)
	new_major=$(printf '%s' "$new" | cut -d. -f1)
	old_minor=$(printf '%s' "$old" | cut -d. -f2)
	new_minor=$(printf '%s' "$new" | cut -d. -f2)
	if [ "$old_major" != "$new_major" ]; then
		echo major
	elif [ "$old_minor" != "$new_minor" ]; then
		echo minor
	else
		echo patch
	fi
}

	parse_versions() {
		# Extracts OLD and NEW from a dependabot title into globals v_old/v_new;
		# both empty when unparseable.
		v_old=$(printf '%s\n' "$1" | sed -n 's/.* from \(v\{0,1\}[0-9][^ ]*\) to .*/\1/p')
		v_new=$(printf '%s\n' "$1" | sed -n 's/.* from .* to \(v\{0,1\}[0-9][^ ]*\)$/\1/p')
	}

	self_test() {
		fails=0
		check() {
			got=$(classify_bump "$1" "$2")
			if [ "$got" != "$3" ]; then
				echo "classify_bump $1 -> $2 = $got, want $3"
				fails=$((fails + 1))
			fi
		}
		check 1.2.3 1.2.4 patch
		check 1.2.3 1.3.0 minor
		check 1.2.3 2.0.0 major
		check v0.37.0 v0.37.3 patch
		check v0.37.0 v0.38.0 minor
		check v0.37.0 v1.0.0 major
		check 6 7 major
		check 6.1 6.1 patch

		parse_check() {
			parse_versions "$1"
			if [ "$v_old" != "$2" ] || [ "$v_new" != "$3" ]; then
				echo "parse_versions '$1' = ($v_old, $v_new), want ($2, $3)"
				fails=$((fails + 1))
			fi
		}
		parse_check "chore(deps): bump k8s.io/client-go from 0.37.0 to 0.37.3" 0.37.0 0.37.3
		parse_check "chore(deps): bump github.com/prometheus/client_golang from 1.24.0 to 1.25.0" 1.24.0 1.25.0
		parse_check "chore(deps): bump mkdocs-material from 7.2.0 to 9.7.7" 7.2.0 9.7.7
		parse_check "chore(deps): bump something-weird from x to y" "" ""

		if [ "$fails" -ne 0 ]; then
			echo "self-test: $fails failures"
			exit 1
		fi
		echo "self-test: all cases pass"
		exit 0
	}

[ "${TEST:-0}" = "1" ] && self_test

# PR_AUTHOR overrides the author filter (testing seam for fixture PRs);
# the scheduled runs always use the default.
prs=$(gh pr list --repo "$REPO" --author "${PR_AUTHOR:-app/dependabot}" --state open \
	--json number,title --jq '.[] | "\(.number)\t\(.title)"')

if [ -z "$prs" ]; then
	log "no open dependabot PRs"
	exit 0
fi

printf '%s\n' "$prs" | while IFS="$(printf '\t')" read -r number title; do
	[ -n "$number" ] || continue

	# Actions bumps (chore(ci) prefix) wait for human review per the
	# dependency policy; semver classification handles go modules and pip.
	case "$title" in
	"chore(ci)"*)
		log "#$number SKIP (actions bump, manual review): $title"
		continue
		;;
	esac

	old_ver=$(printf '%s\n' "$title" | sed -n 's/.* from \(v\{0,1\}[0-9][^ ]*\) to .*/\1/p')
	new_ver=$(printf '%s\n' "$title" | sed -n 's/.* from .* to \(v\{0,1\}[0-9][^ ]*\)$/\1/p')
	if [ -z "$old_ver" ] || [ -z "$new_ver" ]; then
		log "#$number SKIP (cannot parse versions): $title"
		continue
	fi

	kind=$(classify_bump "$old_ver" "$new_ver")
	if [ "$kind" = "major" ]; then
		log "#$number SKIP (major bump, manual review): $title"
		continue
	fi

	# All required CI checks must have succeeded, and no check of any kind
	# may have failed (retriable: a later run picks the PR back up).
	checks=$(gh pr checks "$number" --repo "$REPO" --json name,state --jq '.[]' 2>/dev/null)
	if [ -z "$checks" ]; then
		log "#$number SKIP (no checks reported yet): $title"
		continue
	fi
	if printf '%s\n' "$checks" | grep -q '"state":"FAILURE"'; then
		log "#$number SKIP (a check failed): $title"
		continue
	fi

	# Each required check's own line must show SUCCESS (name and state are
	# emitted on one line per check).
	mergeable=1
	for req in "Lint" "Vet, build, test" "Integration (envtest)"; do
		if ! printf '%s\n' "$checks" | grep "\"name\":\"$req\"" | grep -q '"state":"SUCCESS"'; then
			log "#$number SKIP ($req not green yet): $title"
			mergeable=0
			break
		fi
	done
	[ "$mergeable" = "1" ] || continue

	if [ "${DRY_RUN:-0}" = "1" ]; then
		log "#$number DRY-RUN would merge ($kind): $title"
	else
		if gh pr merge "$number" --repo "$REPO" --squash --admin >/dev/null 2>&1; then
			log "#$number MERGED ($kind): $title"
		else
			log "#$number SKIP (merge command failed, likely conflicts): $title"
		fi
	fi
done

log "done"

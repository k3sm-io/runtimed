# shellcheck shell=bash
#
# hack/lib/base-ref.sh -- the one home of which branch a change lands on, for the
# checks that ask what this branch changed. Sourced, never run.

# landing_base_ref: print the ref whose merge base with HEAD bounds this branch's
# changes: $CI_BASE_REF when non-empty; else origin/main on a release/ or hotfix/
# branch; else origin/dev, the integration branch (a detached HEAD included).
# It does not check that the ref resolves: every caller decides how that fails.
landing_base_ref() {
	local branch
	if [ -n "${CI_BASE_REF:-}" ]; then
		printf '%s\n' "$CI_BASE_REF"
		return 0
	fi
	branch="$(git symbolic-ref -q --short HEAD 2>/dev/null || true)"
	case "$branch" in
		release/*|hotfix/*) printf 'origin/main\n' ;;
		*) printf 'origin/dev\n' ;;
	esac
}

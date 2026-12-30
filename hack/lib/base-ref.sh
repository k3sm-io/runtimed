# shellcheck shell=bash
# hack/lib/base-ref.sh -- the ref a branch lands on, for "what did this branch change".
# Sourced, never executed; it defines landing_base_ref and runs nothing on its own.

# landing_base_ref: print the landing base ref. CI_BASE_REF wins when non-empty; else a
# release/ or hotfix/ branch lands on origin/main, and everything else (a detached HEAD
# included) on origin/dev. The caller checks that the ref resolves.
landing_base_ref() {
	if [ -n "${CI_BASE_REF:-}" ]; then
		printf '%s\n' "$CI_BASE_REF"
		return 0
	fi
	case "$(git symbolic-ref -q --short HEAD || true)" in
		release/*|hotfix/*) printf '%s\n' origin/main ;;
		*) printf '%s\n' origin/dev ;;
	esac
}

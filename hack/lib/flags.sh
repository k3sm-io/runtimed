# shellcheck shell=bash
# hack/lib/flags.sh -- the compile-time flags this repository declares. Sourced from
# hack/ci.sh, never executed, with the working directory at the repository root.
#
# hack/flags.declared lists the flags, one id per line and nothing else. The code
# under flag <id> is built only with -tags k3sm_flag_<id>, so a default build, vet
# or test never reads it: the gate runs all three again for every declared flag.
# A tree without the file declares none.

# flags_load: sets flags_declared to the ids. Returns 1, saying why on stderr, for a
# malformed or repeated line, and for a tag in the Go code that no line declares.
flags_declared=()
flags_load() {
	local id seen=" " used
	flags_declared=()
	if [ -e hack/flags.declared ]; then
		while IFS= read -r id || [ -n "$id" ]; do
			if ! [[ "$id" =~ ^[a-z][a-z0-9_]*$ ]]; then
				echo "hack/flags.declared: not one flag id: '$id'" >&2
				return 1
			fi
			case "$seen" in *" $id "*) echo "hack/flags.declared: $id is declared twice" >&2; return 1 ;; esac
			seen="$seen$id "
			flags_declared+=("$id")
		done < hack/flags.declared
	fi
	used="$(flags_go_build_lines | sed 's/^[^:]*://' | grep -oE 'k3sm_flag_[A-Za-z0-9_]+' | sort -u)" || true
	for id in $used; do
		case "$seen" in
			*" ${id#k3sm_flag_} "*) ;;
			*) echo "$id is a build tag of the code but not in hack/flags.declared, so no stage would compile it" >&2; return 1 ;;
		esac
	done
}

# flags_go_build_lines: the go:build lines of the tree's Go files that name a flag,
# each as <file>:<line>.
flags_go_build_lines() {
	find . -name '*.go' -not -path './.git/*' -exec grep -HE '^//go:build .*k3sm_flag_' {} + || true
}

# flags_packages <id>: the packages, as ./<dir>, that hold a file under flag <id>.
flags_packages() {
	flags_go_build_lines | grep -E "k3sm_flag_$1([^A-Za-z0-9_]|\$)" | sed -e 's/:.*//' -e 's|/[^/]*$||' | sort -u
}

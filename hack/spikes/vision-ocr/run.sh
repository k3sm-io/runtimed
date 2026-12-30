#!/bin/bash
# Spike (see hack/spikes/vision-ocr/README.md). Builds the probes into a temp
# dir, runs them in whatever sandbox this shell is already in, and prints what
# Vision text recognition did and which sandbox-gated calls it made.
#
#   hack/spikes/vision-ocr/run.sh [report-file]
#
# It is a measurement, so it exits 0 whenever it could measure, whether or not
# recognition worked; the last line says which. Exit 2 means it could not build.
#
# What it writes: a temp dir (the probes, the Swift module cache, the logs), the
# probe's cache dir Library/Caches/ocrprobe under the home directory, and the
# optional report file. The first two are removed on exit. Apple's tools may also
# update caches of their own, such as xcrun's lookup database in the user temp
# dir; those are left alone.
#
# It installs and downloads nothing: with no developer directory selected it
# stops before the compiler stubs in /usr/bin could offer to install one.
set -u

if ! xcode-select -p >/dev/null 2>&1; then
	echo "vision-ocr: no developer directory is selected; nothing was built or installed" >&2
	exit 2
fi

here="$(cd "$(dirname "$0")" && pwd)"
report="${1:-}"
work="$(mktemp -d "${TMPDIR:-/tmp}/vision-ocr.XXXXXX")" || exit 2
home="${CFFIXED_USER_HOME:-$HOME}"
realhome="$(cd "$HOME" && pwd -P)"
cache="Library/Caches/ocrprobe"

cleanup() {
	rm -rf "$work" "$home/$cache" "$realhome/$cache"
}
trap cleanup EXIT

out="$work/report.txt"
say() { printf '%s\n' "$*" | tee -a "$out"; }

sdk="${SDKROOT:-$(xcrun --show-sdk-path 2>/dev/null)}"
export SDKROOT="$sdk"

say "== host: macOS $(sw_vers -productVersion) ($(sw_vers -buildVersion)), $(sysctl -n machdep.cpu.brand_string)"
say "== sdk: $(xcrun --sdk "$sdk" --show-sdk-version 2>/dev/null || echo unknown) ($sdk)"
say "== home as CoreFoundation sees it: $home"

build() {
	swiftc -O -module-cache-path "$work/module-cache" -o "$work/ocrprobe" "$here/ocrprobe.swift" &&
		clang -O -o "$work/sbcheck" "$here/sbcheck.c" \
			-framework IOKit -framework IOSurface -framework CoreVideo -framework CoreFoundation &&
		clang -O -dynamiclib -fobjc-arc -o "$work/libtrace.dylib" "$here/trace.m" \
			-framework Foundation -framework IOKit -framework IOSurface -framework CoreVideo
}
if ! build >"$work/build.log" 2>&1; then
	say "== build failed:"
	tail -20 "$work/build.log" | tee -a "$out"
	[ -n "$report" ] && mkdir -p "$(dirname "$report")" && cp "$out" "$report"
	exit 2
fi

say "== what the sandbox answers"
mkdir -p "$home/$cache" 2>/dev/null
"$work/sbcheck" "$home/$cache" "$realhome/$cache" 2>/dev/null | tee -a "$out"

insert="$work/libtrace.dylib"
[ -n "${DYLD_INSERT_LIBRARIES:-}" ] && insert="$DYLD_INSERT_LIBRARIES:$insert"

# One case per process, so each trace belongs to one case. The framework logs
# are mirrored to stderr (OS_ACTIVITY_DT_MODE) and cut down to the lines that
# name a refusal. Arguments are NAME=value settings, then the probe's own
# arguments: everything goes through one env call, because a second /usr/bin/env
# in the chain is a platform binary and dyld drops DYLD_* on the way through it.
ok_any=0
trace() {
	local label="$1"
	shift
	say "== $label"
	local settings=()
	while [ $# -gt 0 ] && [[ "$1" == *=* ]]; do
		settings+=("$1")
		shift
	done
	env DYLD_INSERT_LIBRARIES="$insert" OS_ACTIVITY_DT_MODE=YES ${settings[@]+"${settings[@]}"} "$work/ocrprobe" "$@" >"$work/case.out" 2>"$work/case.err"
	local rc=$?
	grep '^RESULT case=' "$work/case.out" | tee -a "$out"
	grep -q 'ok=true' "$work/case.out" && ok_any=1
	[ "$rc" -gt 1 ] && say "   probe exit=$rc"
	grep -E '^TRACE (iokit-open|IOSurfaceCreate|CVPixelBufferCreate|NSXPCConnection|issue-extension)|sandbox_extension_issue_file failed|Sandbox restriction|E5RT Error|STL exception|Compile for platform' "$work/case.err" |
		sed -E 's/^[0-9-]+ [0-9:.+]+ ocrprobe\[[0-9:]+\] //; s/(sandbox_extension_issue_file failed for ).*(\/main[^ ]*: .*)$/\1...\2/; s/\.tmp\.[0-9_]+\.bundle/.tmp.bundle/; s/(Sandbox restriction\.).*/\1/' |
		awk '!seen[$0]++ { print "   " $0 }' | tee -a "$out"
}

for c in fast-default fast-cpu accurate-default accurate-cpu; do
	trace "case $c" --only "$c"
done
trace "case fast-cpu, plain-memory pixel buffer as input" --only fast-cpu --input pb
trace "case accurate-cpu, home given as its real path" CFFIXED_USER_HOME="$realhome" --only accurate-cpu
trace "case accurate-cpu, extension faked as issued" OCRPROBE_FAKE_EXT=1 --only accurate-cpu

if [ "$ok_any" = 1 ]; then
	say "SUMMARY vision-ocr=available (at least one case read the string back)"
else
	say "SUMMARY vision-ocr=unavailable (no case read the string back)"
fi
[ -n "$report" ] && mkdir -p "$(dirname "$report")" && cp "$out" "$report"
exit 0

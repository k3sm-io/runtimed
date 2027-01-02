#!/usr/bin/env bash
#
# Kept terminal sessions: a command on a terminal in a container's context that
# runs on with no client attached and survives a restart of the daemon.
#
# Without --lab it needs no root and no node:
#
#   ks.0        this script parses and its sources are present
#   ks.1        the flag is declared, so hack/ci.sh covers the code under it
#   ks.2-ks.8   the shim: a session outlives its daemon connection, its group dies
#               with it, a kept terminal is let go of within a bound and counted
#               until then, one stream per attachment
#   ks.9-ks.11  the daemon: each end is logged once and swept, one stream per
#               attachment
#   ks.12       the real shim, built, signed and confined by the real pod profile:
#               the session survives the loss of the connection that opened it
#
# With --lab it also restarts the daemon of THIS Mac's installed node (ks.20). The
# node's runtimed must be built with -tags k3sm_flag_pod_connect. Run it as the user that
# owns the daemon's socket, with a sudo that asks no password (or as root), and set
#
#   K3SM_LAB_POD        the pod id (the Pod's uid) of a running host-process pod
#   K3SM_LAB_CONTAINER  the container's name
#   K3SM_LAB_SOCKET     the daemon's socket (default /var/lib/k3sm/run/runtimed.sock)
#   K3SM_LAB_LABEL      its launchd label (default io.k3sm.server)
#
# Without --lab that leg is reported as OWED, never as passed.
#
# Usage:  hack/acceptance/kept-terminal-session.sh [--lab]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
NAME=kept-terminal-session
TAG=k3sm_flag_pod_connect

LAB=0
case "$#:${1:-}" in
	0:) ;;
	1:--lab) LAB=1 ;;
	*) echo "usage: hack/acceptance/$NAME.sh [--lab]" >&2; exit 2 ;;
esac
cd "$REPO_ROOT"

PASS=0; FAIL=0
ladder() { if [ "$1" = ok ]; then echo "PASS  $2"; PASS=$((PASS+1)); else echo "FAIL  $2"; FAIL=$((FAIL+1)); fi; }

# run_test <rung> <tags> <package> <test>: go test exits 0 when the name matches
# nothing and when the test skips, so the test's own PASS line is required.
run_test() {
	local id="$1" tags="$2" pkg="$3" name="$4" out rc=0
	out="$(GOARCH=arm64 CGO_ENABLED=1 go test -race -count=1 -v -tags "$tags" -run "^${name}\$" "$pkg" 2>&1)" || rc=$?
	if [ "$rc" -eq 0 ] && grep -qE "^--- PASS: ${name} " <<<"$out"; then
		ladder ok "$id  $name"
	else
		tail -40 <<<"$out"
		ladder no "$id  $name (go test exit $rc; a skipped or renamed test fails here)"
	fi
}

echo "==> $NAME"

b0=ok
bash -n "$HERE/$NAME.sh" || b0=no
for f in internal/execshim/session.go internal/execshim/terminal_darwin.go pkg/runtime/session.go \
	pkg/runtime/session_lab_darwin_test.go pkg/supervisor/shimsession_integration_darwin_test.go; do
	[ -f "$f" ] || { echo "missing: $f" >&2; b0=no; }
done
ladder "$b0" "ks.0  the script parses and its sources are present"

b1=ok
grep -qx "${TAG#k3sm_flag_}" hack/flags.declared || b1=no
ladder "$b1" "ks.1  the flag is declared in hack/flags.declared"

run_test ks.2  "$TAG" ./internal/execshim TestSessionSurvivesTheDaemon
run_test ks.3  "$TAG" ./internal/execshim TestSessionOnARealPTY
run_test ks.4  "$TAG" ./internal/execshim TestSessionEndKillsItsGroup
run_test ks.5  "$TAG" ./internal/execshim TestFinishReleasesTheTerminal
run_test ks.6  "$TAG" ./internal/execshim TestStoreLimits
run_test ks.7  "$TAG" ./internal/execshim TestReattachWithoutReading
run_test ks.8  "$TAG" ./internal/execshim TestUnreadRefusalsEndTheStream
run_test ks.9  "$TAG" ./pkg/runtime TestSessionEndIsLoggedOnce
run_test ks.10 "$TAG" ./pkg/runtime TestSessionEndSweepsBeforeThePodStops
run_test ks.11 "$TAG" ./pkg/runtime TestReattachWithoutReadingAtTheDaemon
run_test ks.12 "integration,$TAG" ./pkg/supervisor TestKeptSessionUnderThePodProfile

if [ "$LAB" = 1 ]; then
	if [ -z "${K3SM_LAB_POD:-}" ] || [ -z "${K3SM_LAB_CONTAINER:-}" ]; then
		ladder no "ks.20  --lab needs K3SM_LAB_POD and K3SM_LAB_CONTAINER"
	else
		run_test ks.20 "integration,$TAG" ./pkg/runtime TestLabSessionSurvivesADaemonRestart
	fi
else
	echo "OWED  ks.20  a session survives a launchd restart of an installed node's daemon (--lab)"
fi

echo "$NAME: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]

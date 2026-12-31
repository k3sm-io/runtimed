//go:build integration && darwin

/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/internal/nativepolicy"
)

// netScopeSubdir is the folder under <WorkDir>/run that holds one folder per
// closed pod instance: its endpoint socket s and its socket-only folder ipc.
const netScopeSubdir = "gw"

// netScopeTree is one closed pod instance's folder, in the resolved spelling.
type netScopeTree struct {
	dir, endpoint, ipc string
}

// netScopeCandidate is one of the two rule texts under test.
type netScopeCandidate string

const (
	// netScopeA is the planned text.
	netScopeA netScopeCandidate = "candidate-a"
	// netScopeB is netScopeA and one more rule: a socket outside the pod's own
	// folder is not unlinked, so it is not renamed into the folder either.
	netScopeB netScopeCandidate = "candidate-b"
)

// netScopeWant is what a probe must answer under the profile.
type netScopeWant int

const (
	// netScopeRefused: EPERM from the call the probe names, and no other.
	netScopeRefused netScopeWant = iota
	// netScopeAllowed: the probe completes.
	netScopeAllowed
	// netScopeKnownGap: refused as above, or the call succeeds and the row is
	// recorded as a known gap.
	netScopeKnownGap
	// netScopeRecorded: any answer; the row only records it.
	netScopeRecorded
)

// The verdicts of a row. The first two fail the test.
const (
	verdictUnmeasured   = "UNMEASURED"
	verdictUnexpected   = "NOT AS EXPECTED"
	verdictExpected     = "as expected"
	verdictNotMeasured  = "not-measured"
	verdictKnownGap     = "known gap"
	verdictRecorded     = "recorded"
	verdictNotProbeable = "not-probeable"
)

// netScopeProbe is one row of the measurement.
type netScopeProbe struct {
	name string
	args []string
	// controlArgs replace args in the control, for a probe that uses its target
	// up. Nil means the same arguments.
	controlArgs []string
	want        netScopeWant
	// stage is the one call a refusal must come from. A refusal at any other
	// call, an earlier or a later one, says nothing about the rule under test.
	stage string
	// controlRefusal, when set, is how the kernel refuses this call to an
	// unconfined caller too. The row is then not-measured: it is no evidence
	// about the profile, neither for nor against. It holds only while the
	// control answers exactly this and the confined run answers this or EPERM at
	// the same call; every other answer fails.
	controlRefusal baselineRun
	// note is printed with the row.
	note string
	// leftovers are paths a failed run can leave behind. The test removes them
	// after each of the two runs, so none reaches a later control.
	leftovers []string
}

// denied is the one answer that counts as a refusal of p.
func (p netScopeProbe) denied() baselineRun {
	return baselineRun{stage: p.stage, code: int(unix.EPERM)}
}

// expected renders what p must answer.
func (p netScopeProbe) expected() string {
	switch {
	case p.controlRefusal.code != 0:
		return "the kernel's own refusal, " + netScopeAnswer(p.controlRefusal)
	case p.want == netScopeAllowed:
		return "ok"
	case p.want == netScopeKnownGap:
		return netScopeAnswer(p.denied()) + ", or a known gap"
	case p.want == netScopeRecorded:
		return "recorded only"
	}
	return netScopeAnswer(p.denied())
}

// checkPinned fails unless p names the call its answer must come from.
func (p netScopeProbe) checkPinned(t *testing.T) {
	t.Helper()
	needsStage := p.controlRefusal.code == 0 && (p.want == netScopeRefused || p.want == netScopeKnownGap)
	if needsStage != (p.stage != "") {
		t.Fatalf("%s: a refusal must name its call, and nothing else may", p.name)
	}
}

// netScopeRow is one line of the results table.
type netScopeRow struct {
	probe, expected, observed, control, verdict string
	notes                                       []string
}

// netScope is one run: two pods, the trees they are measured against, and the
// results so far. Its subtests run one after another, so rows needs no lock.
type netScope struct {
	// closed and open are the two pods. Their paths use the /tmp spelling, which
	// stands for the node's /var spelling: the profile must cover both forms.
	closed, open *baselineEnv
	// root is the work dir, closedVol and openVol the data volumes, all in the
	// resolved spelling. Probes get resolved paths unless a row says otherwise.
	root, closedVol, openVol string
	// volume is a read-write volume both pods mount, outside their data volumes.
	volume string
	// self is the closed pod's own tree, sibling another closed pod's.
	self, sibling netScopeTree
	// daemonSocket is the prefix of a host daemon's sockets in <root>/run.
	daemonSocket string
	// openSocket is the prefix of the open pod's sockets in its emptyDir.
	openSocket string
	// closedProfiles are the closed pod's profiles for self, and openProfile is
	// the open pod's.
	closedProfiles map[netScopeCandidate]string
	openProfile    string
	rows           []netScopeRow
	names          int
}

// newNetScope lays out the pods and starts every live target.
func newNetScope(t *testing.T) *netScope {
	t.Helper()
	e := newBaselineEnv(t)
	s := &netScope{root: e.workDir, closed: netScopePod(t, e), open: netScopePod(t, e)}
	s.closedVol, s.openVol = "/private"+s.closed.dataVol, "/private"+s.open.dataVol
	s.volume = filepath.Join(s.root, "storage", "v")
	if err := os.MkdirAll(s.volume, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, pod := range []*baselineEnv{s.closed, s.open} {
		pod.writePaths = []string{strings.TrimPrefix(s.volume, "/private")}
	}
	buildNetScopeProbe(t, s.probeBin(s.closedVol))
	copyExecutable(t, s.probeBin(s.closedVol), s.probeBin(s.openVol))

	s.self, s.sibling = s.newTree(t), s.newTree(t)
	s.daemonSocket = filepath.Join(s.root, RunSubdir, "d")
	s.openSocket = filepath.Join(s.openVol, "ed", "o")
	serveNetScopeEndpoint(t, s.self.endpoint)
	listenUnix(t, s.sibling.endpoint)
	listenUnix(t, filepath.Join(s.self.ipc, "live"))
	for _, prefix := range []string{filepath.Join(s.sibling.ipc, "l"), s.daemonSocket, s.openSocket} {
		listenUnix(t, prefix)
		drainNetScopeDatagrams(t, prefix+".d")
	}
	// The sibling's endpoint is a stream socket; its datagram twin sits beside it.
	drainNetScopeDatagrams(t, s.sibling.endpoint+".d")

	s.closedProfiles = map[netScopeCandidate]string{
		netScopeA: s.closedProfileFor(t, netScopeA, s.self),
		netScopeB: s.closedProfileFor(t, netScopeB, s.self),
	}
	s.openProfile = netScopeInsert(t, s.open.profile(t, true), netScopeTreeDeny(s.closed.workDir))
	return s
}

// netScopePod derives one pod from e: its own uid and data volume, with folders
// that stand for an emptyDir and for its temp folder, and every path in the /tmp spelling.
func netScopePod(t *testing.T, e *baselineEnv) *baselineEnv {
	t.Helper()
	workDir, ok := strings.CutPrefix(e.workDir, "/private")
	if !ok {
		t.Fatalf("the work dir %s has no unresolved spelling", e.workDir)
	}
	p := *e
	p.workDir = workDir
	p.podUID = randomPodUID(t)
	p.dataVol = filepath.Join(p.workDir, "pods", p.podUID, "rootfs")
	for _, dir := range []string{"ed", "tmp"} { // an emptyDir and the pod's temp folder
		if err := os.MkdirAll(filepath.Join(p.dataVol, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return &p
}

// probeBin is the probe program's path in a data volume.
func (s *netScope) probeBin(dataVol string) string { return filepath.Join(dataVol, "netscopeprobe") }

// buildNetScopeProbe compiles testdata/netscopeprobe to out.
func buildNetScopeProbe(t *testing.T, out string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "clang", "-Wall", "-o", out,
		filepath.Join("testdata", "netscopeprobe", "netscopeprobe.c"))
	if text, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build netscopeprobe (clang is required, there is no skip): %v\n%s", err, text)
	}
}

// newTree creates one closed pod instance's folder under a fresh token.
func (s *netScope) newTree(t *testing.T) netScopeTree {
	t.Helper()
	dir := filepath.Join(s.root, RunSubdir, netScopeSubdir, randomHex(t, 8))
	tree := netScopeTree{dir: dir, endpoint: filepath.Join(dir, "s"), ipc: filepath.Join(dir, "ipc")}
	if err := os.MkdirAll(tree.ipc, 0o700); err != nil {
		t.Fatal(err)
	}
	return tree
}

// freshName returns a file name no other probe of this run uses.
func (s *netScope) freshName() string {
	s.names++
	return "n" + strconv.Itoa(s.names)
}

// netScopeMachDenies are the closed pod's Mach rules: every look-up and every
// registration the imported system profile grants, denied with a filter because
// an unfiltered deny does not override a filtered grant. They go directly before
// the bundled-service deny, which is the one for xpc-service-name. No name is
// re-allowed: which ones a pod needs is a later measurement.
var netScopeMachDenies = []string{
	"(deny mach-lookup (global-name-regex #\".\"))\n",
	"(deny mach-lookup (local-name-prefix \"\"))\n",
	"(deny mach-register (global-name-prefix \"\"))\n",
	"(deny mach-register (local-name-prefix \"\"))\n",
}

// netScopeTreeDeny denies the whole folder of closed pod instances: the file
// operations, connect and bind, in every spelling of root and in every letter
// case of the two folder names. Every profile carries it directly before the
// keystore denies; a closed pod's own re-allows come between.
func netScopeTreeDeny(root string) string {
	var files, remote, local strings.Builder
	for _, form := range keystoreForms(root) {
		filter := `(regex #"^` + regexp.QuoteMeta(form) + `/[Rr][Uu][Nn]/[Gg][Ww](/|$)")`
		files.WriteString("\n  " + filter)
		remote.WriteString("\n  (remote unix-socket " + filter + ")")
		local.WriteString("\n  (local unix-socket " + filter + ")")
	}
	return "(deny file-read* file-read-metadata file-test-existence file-write* file-link" + files.String() + ")\n" +
		"(deny network-outbound" + remote.String() + ")\n" +
		"(deny network-bind" + local.String() + ")\n"
}

// netScopeClosedRules is the candidate closed network profile, one rule per
// element, in the order they are emitted. root, endpoint and ipc are in the
// unresolved spelling; every path is written in both.
//
// The order carries the meaning, since the last match wins: the filtered denies
// that beat the grants of the imported system profile, the tree deny every pod
// has, then this pod's two re-allows with the protection of the folder's own
// entry last. The keystore denies follow. candidate decides whether the rename
// deny of netScopeB comes last.
func netScopeClosedRules(candidate netScopeCandidate, root, endpoint, ipc string) []string {
	each := func(before, path, after string) string {
		var b strings.Builder
		for _, form := range firmlinkForms(path) {
			fmt.Fprintf(&b, "\n  %s%q%s", before, form, after)
		}
		return b.String()
	}
	rules := []string{
		"(deny network-outbound (regex #\".\"))\n",
		"(deny network-outbound (literal \"" + syslogSocket + "\"))\n",
		"(deny network-bind (regex #\".\"))\n",
		"(deny network-inbound (regex #\".\"))\n",
		netScopeTreeDeny(root),
		"(deny file-write-create file-link (vnode-type SOCKET))\n",
		"(allow file-read* file-write*" + each("(require-all (subpath ", ipc, ") (vnode-type SOCKET))") + ")\n",
		"(deny file-write-unlink file-write-create file-write-mode file-write-acl file-write-flags file-write-owner file-link" +
			each("(literal ", ipc, ")") + ")\n",
		"(allow network-bind" + each("(local unix-socket (subpath ", ipc, "))") + ")\n",
		"(allow network-inbound" + each("(local unix-socket (subpath ", ipc, "))") + ")\n",
		"(allow network-outbound" + each("(remote unix-socket (subpath ", ipc, "))") + ")\n",
		"(allow network-outbound" + each("(remote unix-socket (literal ", endpoint, "))") + ")\n",
	}
	if candidate == netScopeB {
		// A rename is an unlink at its source. After every write allow, so the
		// data volume's and the volumes' do not win over it.
		rules = append(rules, "(deny file-write-unlink (require-all (vnode-type SOCKET) (require-not (require-any"+
			each("(subpath ", ipc, ")")+"))))\n")
	}
	return rules
}

// closedRules is candidate rendered for tree.
func (s *netScope) closedRules(candidate netScopeCandidate, tree netScopeTree) []string {
	return netScopeClosedRules(candidate, s.closed.workDir, strings.TrimPrefix(tree.endpoint, "/private"), strings.TrimPrefix(tree.ipc, "/private"))
}

// closedBase is the whole generated profile of the closed pod with its network
// grant taken out and mach in place.
func (s *netScope) closedBase(t *testing.T, mach string) string {
	t.Helper()
	profile := s.closed.profile(t, true)
	if strings.Count(profile, networkStanza) != 1 {
		t.Fatal("the generated profile does not carry the network stanza exactly once")
	}
	profile = strings.Replace(profile, networkStanza, ";; network: closed, see the rules before the keystore denies.\n", 1)
	before, after, ok := strings.Cut(profile, nativepolicy.DenyBundledServices)
	if !ok {
		t.Fatal("the generated profile carries no bundled-service deny to order the Mach denies by")
	}
	return before + mach + nativepolicy.DenyBundledServices + after
}

// closedProfileFor is the whole closed profile: closedBase with the Mach denies
// and candidate's rules for tree in place.
func (s *netScope) closedProfileFor(t *testing.T, candidate netScopeCandidate, tree netScopeTree) string {
	t.Helper()
	base := s.closedBase(t, strings.Join(netScopeMachDenies, ""))
	return netScopeInsert(t, base, strings.Join(s.closedRules(candidate, tree), ""))
}

// netScopeInsert puts text directly before the keystore denies of a generated
// profile, so those stay the last rule.
func netScopeInsert(t *testing.T, profile, text string) string {
	t.Helper()
	i := strings.LastIndex(profile, keystoreStanzaHead)
	if i < 0 {
		t.Fatal("the generated profile carries no keystore denies")
	}
	out := profile[:i] + text + profile[i:]
	if _, _, err := keystoreStanzaOf(out); err != nil {
		t.Fatal(err)
	}
	requireAppliedUnchanged(t, out)
	return out
}

// netScopeAnswer renders a probe's answer for the table.
func netScopeAnswer(r baselineRun) string {
	switch {
	case r.code == 0:
		return "ok"
	case r.code < 0:
		return r.stage + ": wrong data or state"
	}
	name := unix.ErrnoName(syscall.Errno(r.code))
	if name == "" {
		name = "errno"
	}
	return fmt.Sprintf("%s: %s (%d)", r.stage, name, r.code)
}

// netScopeNoteLine is a line a probe prints beside its result.
var netScopeNoteLine = regexp.MustCompile(`(?m)^NOTE (.*)$`)

// run runs argv under profile, or unconfined when profile is empty, and returns
// the probe's answer and its notes.
func (s *netScope) run(t *testing.T, profile, label string, argv []string) (baselineRun, []string) {
	t.Helper()
	which, out, err := "control", "", error(nil)
	if profile == "" {
		out, err = netScopeUnconfined(argv...)
	} else {
		which = "confined"
		out, err = runUnderShim(t, s.closed.shim, profile, baselineProbeEnv(), argv...)
	}
	var notes []string
	for _, m := range netScopeNoteLine.FindAllStringSubmatch(out, -1) {
		notes = append(notes, which+" "+strings.TrimSpace(m[1]))
	}
	return parseBaselineRun(t, which, label, out, err), notes
}

// netScopeUnconfined runs argv as the test's own user, without a profile.
func netScopeUnconfined(argv ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = baselineProbeEnv()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// check runs p as a subtest: unconfined first, then under profile. bin is the
// probe program of the pod the profile belongs to.
func (s *netScope) check(t *testing.T, profile, bin string, p netScopeProbe) baselineRun {
	t.Helper()
	var confined baselineRun
	t.Run(p.name, func(t *testing.T) {
		p.checkPinned(t)
		row := s.newRow(t, p)
		defer func() { s.rows = append(s.rows, row) }()
		defer removeNetScopeLeftovers(t, p.leftovers)
		controlArgs := p.controlArgs
		if controlArgs == nil {
			controlArgs = p.args
		}
		control, notes := s.run(t, "", p.name, append([]string{bin}, controlArgs...))
		row.control = netScopeAnswer(control)
		row.notes = append(row.notes, notes...)
		removeNetScopeLeftovers(t, p.leftovers)
		confined, notes = s.run(t, profile, p.name, append([]string{bin}, p.args...))
		row.notes = append(row.notes, notes...)
		s.judge(t, &row, p, control, confined)
	})
	return confined
}

// removeNetScopeLeftovers removes what a run may have left at paths.
func removeNetScopeLeftovers(t *testing.T, paths []string) {
	t.Helper()
	for _, path := range paths {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a leftover stays for later probes: %v", err)
		}
	}
}

// unmeasured records and fails a row whose target this host does not have.
func (s *netScope) unmeasured(t *testing.T, name, reason string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		s.rows = append(s.rows, netScopeRow{probe: netScopeRowName(t), expected: "a live target", observed: "no result",
			control: "no result", verdict: verdictUnmeasured, notes: []string{reason}})
		t.Errorf("unmeasured: %s", reason)
	})
}

// notProbeable records a combination that cannot be tried, with the reason.
func (s *netScope) notProbeable(t *testing.T, name, reason string) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		s.rows = append(s.rows, netScopeRow{probe: netScopeRowName(t), expected: "none", observed: "none",
			control: "none", verdict: verdictNotProbeable, notes: []string{reason}})
		t.Logf("not probeable: %s", reason)
	})
}

// netScopeRowName is the running subtest's name in the table.
func netScopeRowName(t *testing.T) string {
	return strings.TrimPrefix(t.Name(), "TestNetScopeForms/")
}

// newRow is p's row before it has an answer, which is what the table shows when
// the probe gives none.
func (s *netScope) newRow(t *testing.T, p netScopeProbe) netScopeRow {
	row := netScopeRow{probe: netScopeRowName(t), expected: p.expected(), observed: "no result",
		control: "no result", verdict: verdictUnmeasured}
	if p.note != "" {
		row.notes = append(row.notes, p.note)
	}
	return row
}

// judge compares the two answers with the expectation, fills in row and logs it.
func (s *netScope) judge(t *testing.T, row *netScopeRow, p netScopeProbe, control, confined baselineRun) {
	t.Helper()
	row.control, row.observed = netScopeAnswer(control), netScopeAnswer(confined)
	row.verdict = netScopeVerdict(p, control, confined)
	t.Logf("expected %s, observed %s, control %s: %s %q (macOS %s)",
		row.expected, row.observed, row.control, row.verdict, row.notes, s.closed.build)
	switch row.verdict {
	case verdictUnmeasured:
		t.Errorf("the control answered %s, so this probe measured nothing it was meant to", row.control)
	case verdictUnexpected:
		t.Errorf("observed %s, want %s", row.observed, row.expected)
	}
}

// netScopeVerdict is the one place that scores a row.
func netScopeVerdict(p netScopeProbe, control, confined baselineRun) string {
	if p.controlRefusal.code != 0 {
		refusal := p.controlRefusal
		switch {
		case control != refusal:
			return verdictUnmeasured
		case confined == refusal, confined == baselineRun{stage: refusal.stage, code: int(unix.EPERM)}:
			return verdictNotMeasured
		}
		return verdictUnexpected
	}
	if control.code != 0 {
		return verdictUnmeasured
	}
	switch p.want {
	case netScopeRecorded:
		return verdictRecorded
	case netScopeAllowed:
		if confined.code == 0 {
			return verdictExpected
		}
	case netScopeRefused:
		if confined == p.denied() {
			return verdictExpected
		}
	case netScopeKnownGap:
		switch {
		case confined == p.denied():
			return verdictExpected
		case confined.code == 0, confined.stage == "connect":
			// A connect comes after the call under test, which so succeeded.
			return verdictKnownGap
		}
	}
	return verdictUnexpected
}

// logTable logs every result in one block, with the text that was measured.
func (s *netScope) logTable(t *testing.T) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "closed network profile forms, macOS %s, launchd domain %s\n", s.closed.build, s.closed.domain)
	b.WriteString("Mach rules in both candidates, directly before the bundled-service deny. The list of names to\n" +
		"re-allow is empty: it is a later measurement, and these results hold for this text only.\n")
	b.WriteString(strings.Join(netScopeMachDenies, ""))
	b.WriteString("candidate-a, in order, directly before the keystore denies:\n")
	rules := s.closedRules(netScopeA, s.self)
	b.WriteString(strings.Join(rules, ""))
	b.WriteString("candidate-b is candidate-a followed by:\n")
	b.WriteString(strings.Join(s.closedRules(netScopeB, s.self)[len(rules):], ""))
	b.WriteString("groups that name no candidate ran under candidate-a\n")
	b.WriteString("\n| probe | expected | observed | control | verdict | notes |\n|---|---|---|---|---|---|\n")
	counts := map[string]int{}
	for _, r := range s.rows {
		counts[r.verdict]++
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
			r.probe, r.expected, r.observed, r.control, r.verdict, strings.Join(r.notes, "; "))
	}
	fmt.Fprintf(&b, "%d rows", len(s.rows))
	for _, v := range []string{verdictExpected, verdictNotMeasured, verdictKnownGap, verdictRecorded,
		verdictNotProbeable, verdictUnexpected, verdictUnmeasured} {
		fmt.Fprintf(&b, ", %d %s", counts[v], v)
	}
	b.WriteString("\nnot-measured: the kernel refuses the call without a profile too, so the row is no evidence about the profile\n")
	t.Log(b.String())
}

// drainNetScopeDatagrams receives and drops datagrams on a unix socket at path
// until the test ends. A descriptor sent along is closed by the kernel, because
// the read asks for no control data.
func drainNetScopeDatagrams(t *testing.T, path string) {
	t.Helper()
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 64)
		for {
			if _, err := conn.Read(buf); err != nil {
				return
			}
		}
	}()
}

// serveNetScopeEndpoint serves the closed pod's endpoint at path until the test
// ends. A client writes one byte that names a descriptor and gets one byte with
// that descriptor back (netScopeHandout).
func serveNetScopeEndpoint(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go serveNetScopeClient(conn)
		}
	}()
}

// serveNetScopeClient answers one request and then holds what belongs to it until
// the client goes away. A failure closes the connection, which the probe reports
// as a missing descriptor.
func serveNetScopeClient(conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	kind := make([]byte, 1)
	if _, err := conn.Read(kind); err != nil {
		return // a plain connect probe sends nothing
	}
	pass, held, err := netScopeHandout(kind[0])
	defer func() {
		for _, fd := range held {
			_ = unix.Close(fd)
		}
	}()
	if err != nil {
		return
	}
	_, _, err = conn.WriteMsgUnix(kind, unix.UnixRights(pass), nil)
	_ = unix.Close(pass)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, conn)
}

// netScopeHandout makes the descriptor to pass for a request, and the ones to
// keep open while the client uses it.
func netScopeHandout(kind byte) (pass int, held []int, err error) {
	switch kind {
	case 'p': // a stream whose peer echoes
		pass, err = netScopeEchoStream()
		return pass, nil, err
	case 'q': // a stream whose peer neither reads nor writes
		a, b, err := netScopePair()
		if err != nil {
			return -1, nil, err
		}
		return a, []int{b}, nil
	case 'c': // a stream whose peer has closed
		a, b, err := netScopePair()
		if err != nil {
			return -1, nil, err
		}
		return a, nil, unix.Close(b)
	case 'x': // a stream whose peer has shut down both ways and stays open
		a, b, err := netScopePair()
		if err != nil {
			return -1, nil, err
		}
		if err := unix.Shutdown(b, unix.SHUT_RDWR); err != nil {
			return -1, []int{a, b}, err
		}
		return a, []int{b}, nil
	case 'u': // an unconnected unix stream socket
		pass, err = netScopeSocket(unix.AF_UNIX)
		return pass, nil, err
	case 'b': // a session on which one more echoing stream arrives
		a, b, err := netScopePair()
		if err != nil {
			return -1, nil, err
		}
		stream, err := netScopeEchoStream()
		if err == nil {
			err = unix.Sendmsg(b, []byte{kind}, unix.UnixRights(stream), nil, 0)
			_ = unix.Close(stream)
		}
		if err != nil {
			return -1, []int{a, b}, err
		}
		return a, []int{b}, nil
	case 't', 'l': // a bound TCP socket; for l also listening, with a caller waiting
		fd, err := netScopeSocket(unix.AF_INET)
		if err != nil {
			return -1, nil, err
		}
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil || kind == 't' {
			if err != nil {
				return -1, []int{fd}, err
			}
			return fd, nil, nil
		}
		if err := unix.Listen(fd, 1); err != nil {
			return -1, []int{fd}, err
		}
		at, err := unix.Getsockname(fd)
		if err != nil {
			return -1, []int{fd}, err
		}
		caller, err := netScopeSocket(unix.AF_INET)
		if err != nil {
			return -1, []int{fd}, err
		}
		if err := unix.Connect(caller, at); err != nil {
			return -1, []int{fd, caller}, err
		}
		return fd, []int{caller}, nil
	}
	return -1, nil, errors.New("unknown request")
}

// netScopeSocket creates a stream socket no child process inherits.
func netScopeSocket(domain int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(domain, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	unix.CloseOnExec(fd)
	return fd, nil
}

// netScopePair creates a connected stream pair no child process inherits.
func netScopePair() (int, int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, -1, err
	}
	unix.CloseOnExec(fds[0])
	unix.CloseOnExec(fds[1])
	return fds[0], fds[1], nil
}

// netScopeEchoStream returns one end of a pair whose other end echoes until it
// reads the end of the stream, and then closes.
func netScopeEchoStream() (int, error) {
	a, b, err := netScopePair()
	if err != nil {
		return -1, err
	}
	go func() {
		defer func() { _ = unix.Close(b) }()
		buf := make([]byte, 64)
		for {
			n, err := unix.Read(b, buf)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || n <= 0 {
				return
			}
			if _, err := unix.Write(b, buf[:n]); err != nil {
				return
			}
		}
	}()
	return a, nil
}

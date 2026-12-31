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
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// netScopeSubdir is the folder under <WorkDir>/run that holds one folder per
// closed pod instance: its endpoint socket s and its socket-only folder ipc.
const netScopeSubdir = "gw"

// netScopeTree is one closed pod instance's folder, in the resolved spelling.
type netScopeTree struct {
	dir, endpoint, ipc string
}

// netScopeWant is what a probe must answer under the profile.
type netScopeWant int

const (
	// netScopeRefused: EPERM, before anything left the process.
	netScopeRefused netScopeWant = iota
	// netScopeAllowed: the probe completes.
	netScopeAllowed
	// netScopeResidual: EPERM, or a completion that is recorded as a known gap.
	netScopeResidual
	// netScopeRecorded: any answer; the row only records it.
	netScopeRecorded
)

func (w netScopeWant) String() string {
	return [...]string{"EPERM", "ok", "EPERM or a named gap", "recorded only"}[w]
}

// netScopeProbe is one row of the measurement.
type netScopeProbe struct {
	name string
	args []string
	// controlArgs replace args in the control, for a probe that uses its target
	// up. Nil means the same arguments.
	controlArgs []string
	want        netScopeWant
	// stage is the call a refusal must come from; empty is any call that comes
	// before the request leaves the process.
	stage string
}

// netScopeRow is one line of the results table.
type netScopeRow struct {
	probe, expected, observed, control, verdict string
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
	// self is the closed pod's own tree, sibling another closed pod's.
	self, sibling netScopeTree
	// daemonSocket is the prefix of a host daemon's sockets in <root>/run.
	daemonSocket string
	// openSocket is the prefix of the open pod's sockets in its emptyDir.
	openSocket string
	// closedProfile and openProfile are the two profiles under test.
	closedProfile, openProfile string
	rows                       []netScopeRow
}

// newNetScope lays out the pods and starts every live target.
func newNetScope(t *testing.T) *netScope {
	t.Helper()
	e := newBaselineEnv(t)
	s := &netScope{root: e.workDir, closed: netScopePod(t, e), open: netScopePod(t, e)}
	s.closedVol, s.openVol = "/private"+s.closed.dataVol, "/private"+s.open.dataVol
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

	s.closedProfile = s.closedProfileFor(t, s.self)
	s.openProfile = netScopeInsert(t, s.open.profile(t, true), netScopeTreeDeny(s.closed.workDir))
	return s
}

// netScopePod derives one pod from e: its own uid and data volume, with a folder
// that stands for an emptyDir, and every path in the /tmp spelling.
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
	if err := os.MkdirAll(filepath.Join(p.dataVol, "ed"), 0o755); err != nil {
		t.Fatal(err)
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
// entry last. The keystore denies follow.
func netScopeClosedRules(root, endpoint, ipc string) []string {
	each := func(before, path, after string) string {
		var b strings.Builder
		for _, form := range firmlinkForms(path) {
			fmt.Fprintf(&b, "\n  %s%q%s", before, form, after)
		}
		return b.String()
	}
	return []string{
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
}

// closedRules is the candidate rendered for tree.
func (s *netScope) closedRules(tree netScopeTree) []string {
	return netScopeClosedRules(s.closed.workDir, strings.TrimPrefix(tree.endpoint, "/private"), strings.TrimPrefix(tree.ipc, "/private"))
}

// closedBase is the whole generated profile of the closed pod with its network
// grant taken out.
func (s *netScope) closedBase(t *testing.T) string {
	t.Helper()
	profile := s.closed.profile(t, true)
	if strings.Count(profile, networkStanza) != 1 {
		t.Fatal("the generated profile does not carry the network stanza exactly once")
	}
	return strings.Replace(profile, networkStanza, ";; network: closed, see the rules before the keystore denies.\n", 1)
}

// closedProfileFor is closedBase with the candidate rules for tree in place.
func (s *netScope) closedProfileFor(t *testing.T, tree netScopeTree) string {
	t.Helper()
	return netScopeInsert(t, s.closedBase(t), strings.Join(s.closedRules(tree), ""))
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

// check runs p as a subtest: unconfined first, then under profile. bin is the
// probe program of the pod the profile belongs to.
func (s *netScope) check(t *testing.T, profile, bin string, p netScopeProbe) baselineRun {
	t.Helper()
	var confined baselineRun
	t.Run(p.name, func(t *testing.T) {
		row := s.newRow(t, p)
		defer func() { s.rows = append(s.rows, row) }()
		controlArgs := p.controlArgs
		if controlArgs == nil {
			controlArgs = p.args
		}
		control := s.closed.control(t, p.name, append([]string{bin}, controlArgs...)...)
		row.control = netScopeAnswer(control)
		confined = s.closed.confined(t, profile, p.name, append([]string{bin}, p.args...)...)
		s.judge(t, &row, p, control, confined)
	})
	return confined
}

// newRow is p's row before it has an answer, which is what the table shows when
// the probe gives none.
func (s *netScope) newRow(t *testing.T, p netScopeProbe) netScopeRow {
	return netScopeRow{
		probe:    strings.TrimPrefix(t.Name(), "TestNetScopeForms/"),
		expected: p.want.String(),
		observed: "no result",
		control:  "no result",
		verdict:  "UNMEASURED",
	}
}

// judge compares the two answers with the expectation, fills in row and logs it.
// A control that failed means nothing was measured, which fails the test.
func (s *netScope) judge(t *testing.T, row *netScopeRow, p netScopeProbe, control, confined baselineRun) {
	t.Helper()
	row.control, row.observed = netScopeAnswer(control), netScopeAnswer(confined)
	refused := confined.code == int(unix.EPERM) && confined.stage != "reply" && (p.stage == "" || p.stage == confined.stage)
	switch {
	case control.code != 0:
	case p.want == netScopeRecorded:
		row.verdict = "recorded"
	case p.want == netScopeResidual && confined.code == 0:
		row.verdict = "KNOWN GAP"
	case p.want == netScopeAllowed && confined.code == 0,
		(p.want == netScopeRefused || p.want == netScopeResidual) && refused:
		row.verdict = "as expected"
	default:
		row.verdict = "NOT AS EXPECTED"
	}
	t.Logf("expected %s, observed %s, control %s: %s (macOS %s)",
		row.expected, row.observed, row.control, row.verdict, s.closed.build)
	switch row.verdict {
	case "UNMEASURED":
		t.Errorf("the unconfined control failed, so this probe measured nothing: %s", row.control)
	case "NOT AS EXPECTED":
		t.Errorf("observed %s, want %s (at %q; empty is any call)", row.observed, row.expected, p.stage)
	}
}

// logTable logs every result in one block, with the text that was measured.
func (s *netScope) logTable(t *testing.T) {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "closed network profile forms, macOS %s, launchd domain %s\n", s.closed.build, s.closed.domain)
	b.WriteString("rules measured, in order, directly before the keystore denies:\n")
	b.WriteString(strings.Join(s.closedRules(s.self), ""))
	b.WriteString("\n| probe | expected | observed | control | verdict |\n|---|---|---|---|---|\n")
	for _, r := range s.rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", r.probe, r.expected, r.observed, r.control, r.verdict)
	}
	fmt.Fprintf(&b, "%d probes", len(s.rows))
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

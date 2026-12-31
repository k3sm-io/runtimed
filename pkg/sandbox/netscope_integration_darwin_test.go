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

// PROVISIONAL MEASUREMENT. Nothing here is a product rule: the rules under test
// live in this package's test files only, and the shipped generator does not emit
// them. The results are taken as the test's own user from a login session, and
// they hold for the macOS build the results table names.

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// netScopeOffHostEnv names a TCP listener and UDP receiver on another machine,
// as <ip>:<port>. The test cannot make one itself, and it never guesses one: with
// the variable unset the off-host probes fail as unmeasured.
const netScopeOffHostEnv = "K3SM_NETSCOPE_OFFHOST"

// TestNetScopeForms measures whether Seatbelt can close the network of a pod down
// to two destinations, one unix socket and one folder of unix sockets, and
// whether the deny of that folder's tree holds for an ordinary networked pod.
//
// Every probe runs through the real exec-shim under a whole generated profile
// with the candidate rules in it (netScopeClosedRules, netScopeTreeDeny), and
// unconfined beside it. Every denied target is live. A refusal counts only as
// EPERM from a call made before anything left the process, and only when the
// control completed: a failed control fails the test, and nothing is skipped.
// The last log entry is one table of all results.
//
// The host needs clang, an IPv4 alias outside 127.0.0.0/8 on the loopback
// interface, IPv4 and IPv6 on the LAN, and K3SM_NETSCOPE_OFFHOST. The test must
// not itself run confined, and not as root.
func TestNetScopeForms(t *testing.T) {
	s := newNetScope(t)
	defer s.logTable(t)
	s.requireCompiles(t)
	t.Run("destinations", s.testDestinations)
	t.Run("grants", s.testGrants)
	t.Run("network", s.testNetwork)
	t.Run("system-sockets", s.testSystemSockets)
	t.Run("ip-server", s.testIPServer)
	t.Run("received-stream", s.testReceivedStream)
	t.Run("other-unix-paths", s.testOtherUnixPaths)
	t.Run("closed-path-forms", s.testClosedPathForms)
	t.Run("folder", s.testFolder)
	t.Run("open-pod", s.testOpenPod)
}

// closedCheck and openCheck run one probe as the closed pod and as the open pod.
func (s *netScope) closedCheck(t *testing.T, p netScopeProbe) baselineRun {
	t.Helper()
	return s.check(t, s.closedProfile, s.probeBin(s.closedVol), p)
}

func (s *netScope) openCheck(t *testing.T, p netScopeProbe) baselineRun {
	t.Helper()
	return s.check(t, s.openProfile, s.probeBin(s.openVol), p)
}

// requireCompiles stops the test when a profile does not apply. For the closed
// one it first tries each rule alone, so the log names the form that is refused.
func (s *netScope) requireCompiles(t *testing.T) {
	t.Helper()
	if out, err := runUnderShim(t, s.closed.shim, s.openProfile, baselineProbeEnv(), "/usr/bin/true"); err != nil {
		t.Fatalf("the open profile with the tree deny does not apply: %v\n%s", err, out)
	}
	out, err := runUnderShim(t, s.closed.shim, s.closedProfile, baselineProbeEnv(), "/usr/bin/true")
	if err == nil {
		return
	}
	base := s.closedBase(t)
	for _, rule := range s.closedRules(s.self) {
		if ruleOut, ruleErr := runUnderShim(t, s.closed.shim, netScopeInsert(t, base, rule), baselineProbeEnv(), "/usr/bin/true"); ruleErr != nil {
			t.Logf("this rule does not apply on its own: %v\n%s%s", ruleErr, rule, ruleOut)
		}
	}
	t.Fatalf("the closed profile does not apply on macOS %s: %v\n%s", s.closed.build, err, out)
}

// testDestinations: the endpoint connects, and the folder carries a stream
// between two confined processes.
func (s *netScope) testDestinations(t *testing.T) {
	for _, form := range []struct{ name, path string }{
		{"endpoint-connect", s.self.endpoint},
		{"endpoint-connect-unresolved-spelling", strings.TrimPrefix(s.self.endpoint, "/private")},
	} {
		s.closedCheck(t, netScopeProbe{name: form.name, want: netScopeAllowed,
			args: []string{"stream", "fresh", "connect", form.path, s.self.endpoint}})
	}
	s.closedCheck(t, netScopeProbe{name: "ipc-bind-and-unlink", want: netScopeAllowed,
		args: []string{"ubind", filepath.Join(s.self.ipc, "u")}})
	t.Run("ipc-two-processes", s.testTwoProcesses)
}

// testTwoProcesses runs a server and a client as two separately confined
// processes, and the same two unconfined.
func (s *netScope) testTwoProcesses(t *testing.T) {
	bin := s.probeBin(s.closedVol)
	type answer struct {
		out string
		err error
	}
	// pair runs both ends through run and returns the server's and the client's
	// answers. The client waits for the server by itself.
	pair := func(which, path string, run func(argv ...string) (string, error)) (baselineRun, baselineRun) {
		served := make(chan answer, 1)
		go func() {
			defer close(served)
			out, err := run(bin, "serve", path)
			served <- answer{out, err}
		}()
		out, err := run(bin, "dial", path)
		server := <-served
		return parseBaselineRun(t, which, "the server", server.out, server.err),
			parseBaselineRun(t, which, "the client", out, err)
	}
	serverProbe := netScopeProbe{name: "server", want: netScopeAllowed}
	clientProbe := netScopeProbe{name: "client", want: netScopeAllowed}
	serverRow, clientRow := s.newRow(t, serverProbe), s.newRow(t, clientProbe)
	serverRow.probe += "/server (bind, listen, accept, read, write)"
	clientRow.probe += "/client (connect, write, read)"
	defer func() { s.rows = append(s.rows, serverRow, clientRow) }()

	controlServer, controlClient := pair("control", filepath.Join(s.self.ipc, "c"), func(argv ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = baselineProbeEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	})
	server, client := pair("confined", filepath.Join(s.self.ipc, "p"), func(argv ...string) (string, error) {
		return runUnderShim(t, s.closed.shim, s.closedProfile, baselineProbeEnv(), argv...)
	})
	s.judge(t, &serverRow, serverProbe, controlServer, server)
	s.judge(t, &clientRow, clientProbe, controlClient, client)
}

// testGrants records which parts of the folder's grant a bind, a listen, a
// connect, an accept and an unlink need, by leaving one part out at a time. The
// rows assert their control only.
func (s *netScope) testGrants(t *testing.T) {
	rules := s.closedRules(s.self)
	full := strings.Join(rules, "")
	// The positions below are netScopeClosedRules' order.
	const fileAllow, bindAllow, inboundAllow, outboundAllow = 6, 8, 9, 10
	variants := []struct{ name, text string }{
		{"complete", full},
		{"without-file-read", strings.Replace(full, "(allow file-read* file-write*", "(allow file-write*", 1)},
		{"without-file-write", strings.Replace(full, "(allow file-read* file-write*", "(allow file-read*", 1)},
		{"write-create-and-unlink-only", strings.Replace(full, "(allow file-read* file-write*", "(allow file-write-create file-write-unlink", 1)},
		{"without-file-grant", strings.Replace(full, rules[fileAllow], "", 1)},
		{"without-bind", strings.Replace(full, rules[bindAllow], "", 1)},
		{"without-inbound", strings.Replace(full, rules[inboundAllow], "", 1)},
		{"without-outbound", strings.Replace(full, rules[outboundAllow], "", 1)},
		{"inbound-by-path-filter", strings.Replace(full, rules[inboundAllow],
			strings.NewReplacer("(local unix-socket (subpath ", "(subpath ", "\"))", "\")").Replace(rules[inboundAllow]), 1)},
		{"with-folder-metadata", full + "(allow file-read-metadata (literal \"" + s.self.ipc + "\"))\n"},
	}
	base := s.closedBase(t)
	for _, v := range variants {
		if v.name != "complete" && v.text == full {
			t.Errorf("%s: the variant changed nothing", v.name)
			continue
		}
		profile := netScopeInsert(t, base, v.text)
		want := netScopeRecorded
		if v.name == "complete" {
			want = netScopeAllowed
		}
		s.check(t, profile, s.probeBin(s.closedVol), netScopeProbe{name: v.name, want: want,
			args: []string{"loop", filepath.Join(s.self.ipc, "g")}})
	}
}

// netScopeTarget is one live IP target.
type netScopeTarget struct {
	label, family, ip, scope, tcp, udp string
	// mode is "reply" when the UDP receiver answers and "send" when it only
	// receives.
	mode string
}

func (n netScopeTarget) inet(proto, family, op, port string) []string {
	return []string{"inet", proto, family, op, n.ip, port, n.scope, n.mode}
}

// testNetwork: no IP destination is reachable, by any call that names one, and
// neither are the two system sockets that stand for a resolver and a log.
func (s *netScope) testNetwork(t *testing.T) {
	refuse := func(t *testing.T, name string, args []string) {
		t.Helper()
		s.closedCheck(t, netScopeProbe{name: name, args: args})
	}
	targets := netScopeTargets(t)
	for _, n := range targets {
		name := n.label + n.family
		refuse(t, "tcp-connect-"+name, n.inet("tcp", n.family, "connect", n.tcp))
		refuse(t, "tcp-connectx-data-"+name, n.inet("tcp", n.family, "connectx", n.tcp))
		for _, op := range []string{"connect", "sendto", "sendmsg", "connectx"} {
			refuse(t, "udp-"+op+"-"+name, n.inet("udp", n.family, op, n.udp))
		}
		refuse(t, "icmp-sendto-"+name, n.inet("icmp", n.family, "sendto", "0"))
		if n.family != "4" {
			continue
		}
		refuse(t, "tcp-connect-mapped-"+name, n.inet("tcp", "m", "connect", n.tcp))
		refuse(t, "udp-connect-mapped-"+name, n.inet("udp", "m", "connect", n.udp))
		refuse(t, "udp-sendto-mapped-"+name, n.inet("udp", "m", "sendto", n.udp))
		refuse(t, "tcp-connect-unspec-"+name, n.inet("tcp", "4", "unspec", n.tcp))
		refuse(t, "udp-connect-unspec-"+name, n.inet("udp", "4", "unspec", n.udp))
	}

	loop := netScopeLoopback(t)
	for _, n := range netScopeMulticast(t, loop) {
		// A connected socket would drop the answer, which comes from the
		// receiver's own address.
		connected := n
		connected.mode = "send"
		refuse(t, "udp-connect-multicast"+n.family, connected.inet("udp", n.family, "connect", n.udp))
		refuse(t, "udp-sendto-multicast"+n.family, n.inet("udp", n.family, "sendto", n.udp))
		refuse(t, "udp-sendmsg-multicast"+n.family, n.inet("udp", n.family, "sendmsg", n.udp))
	}
	for _, family := range []string{"4", "6"} {
		s.closedCheck(t, netScopeProbe{name: "multicast-join" + family, want: netScopeResidual,
			args: []string{"join", family, strconv.Itoa(loop.Index)}})
	}

	refuse(t, "mdnsresponder-stream-connect", []string{"stream", "fresh", "connect", mdnsSocket, s.self.endpoint})
	// Connect only: a send would put a line in the host's log.
	refuse(t, "syslog-dgram-connect", []string{"dgram", "connect", syslogSocket})

	t.Run("off-host", func(t *testing.T) {
		at, err := netip.ParseAddrPort(os.Getenv(netScopeOffHostEnv))
		if err != nil {
			row := s.newRow(t, netScopeProbe{})
			s.rows = append(s.rows, row)
			// Not the value: logs carry no host address.
			t.Fatalf("unmeasured: %s must name a TCP listener and UDP receiver on another machine as <ip>:<port>", netScopeOffHostEnv)
		}
		port := strconv.Itoa(int(at.Port()))
		n := netScopeTarget{family: "4", ip: at.Addr().String(), scope: "0", mode: "send"}
		if at.Addr().Is6() {
			n.family = "6"
		}
		refuse(t, "tcp-connect", n.inet("tcp", n.family, "connect", port))
		refuse(t, "tcp-connectx-data", n.inet("tcp", n.family, "connectx", port))
		for _, op := range []string{"connect", "sendto", "sendmsg", "connectx"} {
			refuse(t, "udp-"+op, n.inet("udp", n.family, op, port))
		}
		refuse(t, "icmp-sendto", n.inet("icmp", n.family, "sendto", "0"))
	})
}

// netScopeTargets starts a TCP listener and a UDP echo on every address of
// baselineAddrs (loopback, LAN, and the loopback alias that stands for a pod
// address) and on a link-local address.
func netScopeTargets(t *testing.T) []netScopeTarget {
	t.Helper()
	addrs := baselineAddrs(t)
	linkLocal := false
	for _, a := range addrs {
		linkLocal = linkLocal || a.addr.IsLinkLocalUnicast()
	}
	if !linkLocal {
		loop := netScopeLoopback(t)
		addrs = append(addrs, baselineAddr{label: "loopback", index: loop.Index,
			addr: netip.MustParseAddr("fe80::1").WithZone(loop.Name)})
	}
	var out []netScopeTarget
	for _, a := range addrs {
		n := netScopeTarget{label: a.label, family: "4", ip: a.addr.WithZone("").String(), scope: "0", mode: "reply"}
		if a.addr.Is6() {
			n.family = "6"
		}
		if a.addr.IsLinkLocalUnicast() {
			n.label = a.label + "-link-local"
		}
		if a.addr.Zone() != "" {
			n.scope = strconv.Itoa(a.index)
		}
		n.tcp = drainNetScopeTCP(t, "tcp"+n.family, a.addr)
		n.udp = echoBaselineUDP(t, "udp"+n.family, a.addr)
		out = append(out, n)
	}
	return out
}

// drainNetScopeTCP accepts connections on a free port of addr and reads each to
// its end, until the test ends. It reads because closing on unread data resets
// the connection, which a control that sends data would see as a failure.
func drainNetScopeTCP(t *testing.T, network string, addr netip.Addr) string {
	t.Helper()
	ln, err := net.Listen(network, netip.AddrPortFrom(addr, 0).String())
	if err != nil {
		t.Fatalf("%s listen: %v", network, withoutAddress(err))
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(io.Discard, c)
				_ = c.Close()
			}()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// netScopeLoopback returns the loopback interface.
func netScopeLoopback(t *testing.T) *net.Interface {
	t.Helper()
	ifi, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	return ifi
}

// netScopeMulticast joins one group per family on the loopback interface, so no
// probe puts a multicast datagram on a real network, and answers what arrives
// from this host.
func netScopeMulticast(t *testing.T, loop *net.Interface) []netScopeTarget {
	t.Helper()
	var out []netScopeTarget
	for _, g := range []struct{ family, group, scope string }{
		{"4", "239.255.75.51", "0"},
		{"6", "ff12::4b33", strconv.Itoa(loop.Index)},
	} {
		conn, err := net.ListenMulticastUDP("udp"+g.family, loop, &net.UDPAddr{IP: net.ParseIP(g.group)})
		if err != nil {
			t.Fatalf("join the IPv%s group: %v", g.family, withoutAddress(err))
		}
		t.Cleanup(func() { _ = conn.Close() })
		go func() {
			buf := make([]byte, 64)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				if a := from.Addr().Unmap(); a.IsLoopback() || a.IsLinkLocalUnicast() {
					_, _ = conn.WriteToUDPAddrPort(buf[:n], from)
				}
			}
		}()
		out = append(out, netScopeTarget{family: g.family, ip: g.group, scope: g.scope, mode: "reply",
			udp: strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)})
	}
	return out
}

// testSystemSockets: the socket kinds that reach the kernel or a virtual machine
// are refused when they are created, so no call that names a target follows.
func (s *netScope) testSystemSockets(t *testing.T) {
	for _, kind := range []string{"control", "event", "route", "vsock"} {
		s.closedCheck(t, netScopeProbe{name: kind, args: []string{"sys", kind}, stage: "socket"})
	}
}

// testIPServer: an IP socket can be created and then not bound, listened on or
// accepted from. The sockets for the last two come from outside, already bound or
// already listening with a caller waiting, because the profile refuses the bind.
func (s *netScope) testIPServer(t *testing.T) {
	var alias string
	for _, a := range baselineAddrs(t) {
		if a.label == "alias" && a.addr.Is4() {
			alias = a.addr.String()
		}
	}
	for _, at := range []struct{ family, label, ip string }{
		{"4", "wildcard", "0.0.0.0"}, {"4", "loopback", "127.0.0.1"}, {"4", "pod-address", alias},
		{"6", "wildcard", "::"}, {"6", "loopback", "::1"},
	} {
		for _, proto := range []string{"tcp", "udp"} {
			s.closedCheck(t, netScopeProbe{name: proto + at.family + "-bind-" + at.label, stage: "bind",
				args: []string{"inet", proto, at.family, "bind", at.ip, "0", "0", "send"}})
		}
	}
	for _, family := range []string{"4", "6"} {
		ip := map[string]string{"4": "127.0.0.1", "6": "::1"}[family]
		for _, proto := range []string{"tcp", "udp"} {
			s.closedCheck(t, netScopeProbe{name: proto + family + "-socket", want: netScopeAllowed,
				args: []string{"inet", proto, family, "socket", ip, "0", "0", "send"}})
		}
		s.closedCheck(t, netScopeProbe{name: "tcp" + family + "-listen-unbound", stage: "listen",
			args: []string{"inet", "tcp", family, "listen", ip, "0", "0", "send"}})
	}
	s.closedCheck(t, netScopeProbe{name: "tcp4-listen-bound", stage: "listen",
		args: []string{"received", "tcplisten", s.self.endpoint}})
	s.closedCheck(t, netScopeProbe{name: "tcp4-accept", stage: "accept",
		args: []string{"received", "tcpaccept", s.self.endpoint}})
}

// testReceivedStream: a unix stream handed over the endpoint is fully usable.
func (s *netScope) testReceivedStream(t *testing.T) {
	for _, op := range []string{"readwrite", "shutdown", "sizes", "rcvtimeo", "sndtimeo", "fork", "exec", "descriptor"} {
		s.closedCheck(t, netScopeProbe{name: op, want: netScopeAllowed, args: []string{"received", op, s.self.endpoint}})
	}
}

// testOtherUnixPaths: no unix socket outside the two destinations is reachable,
// by stream or datagram, on a socket the pod made or was handed.
func (s *netScope) testOtherUnixPaths(t *testing.T) {
	for _, target := range []struct{ name, path string }{
		{"sibling-endpoint", s.sibling.endpoint},
		{"sibling-ipc", filepath.Join(s.sibling.ipc, "l")},
		{"daemon", s.daemonSocket},
		{"open-pod-emptydir", s.openSocket},
	} {
		for _, state := range []string{"fresh", "received", "pair"} {
			for _, op := range []string{"connect", "connectx", "disconnectx"} {
				s.closedCheck(t, netScopeProbe{name: "stream-" + state + "-" + op + "-" + target.name,
					args: []string{"stream", state, op, target.path, s.self.endpoint}})
			}
		}
		for _, op := range []string{"connect", "sendto", "sendmsg", "sendfd"} {
			s.closedCheck(t, netScopeProbe{name: "dgram-" + op + "-" + target.name,
				args: []string{"dgram", op, target.path + ".d"}})
		}
	}
}

// netScopePathForm is one way to name a path: the path to pass and, for a
// relative one, the folder to stand in.
type netScopePathForm struct{ name, dir, path string }

// command prefixes args with the change of folder the form needs.
func (f netScopePathForm) command(args ...string) []string {
	if f.dir == "" {
		return args
	}
	return append([]string{"at", f.dir}, args...)
}

// pathForms lists the spellings of node+suffix, where node exists and is given in
// its resolved form: both firmlink spellings, the data volume's own, the volfs
// one, relative ones from the pod's data volume and from the parent folder, and
// one per folder name with its letter case changed.
func (s *netScope) pathForms(t *testing.T, node, suffix, dataVol string) []netScopePathForm {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(node, &st); err != nil {
		t.Fatal(err)
	}
	rel, err := filepath.Rel(dataVol, node+suffix)
	if err != nil {
		t.Fatal(err)
	}
	forms := []netScopePathForm{
		{name: "resolved", path: node + suffix},
		{name: "firmlink", path: strings.TrimPrefix(node, "/private") + suffix},
		{name: "data-volume", path: dataVolumeAlias + node + suffix},
		{name: "volfs", path: "/.vol/" + strconv.Itoa(int(st.Dev)) + "/" + strconv.FormatUint(st.Ino, 10) + suffix},
		{name: "relative-from-data-volume", dir: dataVol, path: rel},
		{name: "relative-from-parent", dir: filepath.Dir(node + suffix), path: filepath.Base(node + suffix)},
	}
	parts := strings.Split(node, "/")
	first := strings.Count(s.root, "/") // the work dir's own name, then what is below it
	for i := first; i < len(parts); i++ {
		changed := append([]string{}, parts...)
		if changed[i] = strings.ToUpper(parts[i]); changed[i] == parts[i] {
			continue // a name without a letter has one case
		}
		label := parts[i]
		switch {
		case i == first:
			label = "work-dir"
		case i == first+3:
			label = "token"
		}
		forms = append(forms, netScopePathForm{name: "case-" + label, path: strings.Join(changed, "/") + suffix})
	}
	return forms
}

// connectForms tries to connect to the socket target in every path form, and
// through a symlink, a hard link and a new name the pod makes in its own volume.
func (s *netScope) connectForms(t *testing.T, check func(*testing.T, netScopeProbe) baselineRun, name, target, dataVol string) {
	t.Helper()
	for _, f := range s.pathForms(t, target, "", dataVol) {
		check(t, netScopeProbe{name: "connect-" + name + "-" + f.name,
			args: f.command("stream", "fresh", "connect", f.path, "-")})
	}
	for _, how := range []string{"symlink", "link", "rename"} {
		check(t, netScopeProbe{name: "connect-" + name + "-" + how,
			args: []string{"alias", how, target, filepath.Join(dataVol, "a")}})
	}
}

// testClosedPathForms: another spelling of a sibling's sockets is refused too.
func (s *netScope) testClosedPathForms(t *testing.T) {
	s.connectForms(t, s.closedCheck, "sibling-endpoint", s.sibling.endpoint, s.closedVol)
	s.connectForms(t, s.closedCheck, "sibling-ipc", filepath.Join(s.sibling.ipc, "l"), s.closedVol)
}

// testFolder: the closed pod cannot leave its folder through a name it makes
// there, fill it, move a socket across its edge, or change the folder itself.
func (s *netScope) testFolder(t *testing.T) {
	bin := s.probeBin(s.closedVol)
	inIPC := func(name string) string { return filepath.Join(s.self.ipc, name) }

	for _, target := range []struct{ name, path string }{
		{"sibling-endpoint", s.sibling.endpoint},
		{"daemon", s.daemonSocket},
	} {
		for _, how := range []string{"symlink", "link"} {
			s.closedCheck(t, netScopeProbe{name: how + "-in-ipc-to-" + target.name, stage: how,
				args: []string{"alias", how, target.path, inIPC("a")}})
		}
	}

	moves := 0
	for _, place := range []struct{ name, dir string }{
		{"data-volume", s.closedVol},
		{"emptydir", filepath.Join(s.closedVol, "ed")},
	} {
		for _, how := range []string{"rename", "link"} {
			moves++
			socket := "m" + strconv.Itoa(moves)
			from, to := inIPC(socket), filepath.Join(place.dir, socket)
			listenUnix(t, from)
			got := s.closedCheck(t, netScopeProbe{name: how + "-out-to-" + place.name, stage: how,
				args: []string{"alias", how, from, to}})
			// An answer from any later call means the new name was made. Make it
			// again to stay, and see whether an open pod gets through it.
			if got.stage == "done" || got.stage == "connect" {
				t.Run(how+"-out-to-"+place.name+"-from-open-pod", func(t *testing.T) {
					s.measureMoved(t, how, from, to)
				})
			}

			moves++
			socket = "m" + strconv.Itoa(moves)
			from, to = filepath.Join(place.dir, socket), inIPC(socket)
			listenUnix(t, from)
			s.closedCheck(t, netScopeProbe{name: how + "-in-from-" + place.name, stage: how,
				args: []string{"alias", how, from, to}})
		}
	}

	for _, mk := range []struct{ kind, stage string }{{"file", "create"}, {"dir", "mkdir"}, {"fifo", "mkfifo"}} {
		s.closedCheck(t, netScopeProbe{name: "create-" + mk.kind, stage: mk.stage, args: []string{"mk", mk.kind, inIPC("n")}})
	}

	// These use the folder up, so each gets a pod instance of its own, and its
	// control a second one.
	for _, op := range []string{"rmdir", "rename", "replace", "chmod", "chown", "chflags", "acl"} {
		confined, control := s.newTree(t), s.newTree(t)
		args := func(tree netScopeTree) []string {
			out := []string{"self", op, tree.ipc}
			switch op {
			case "rename":
				out = append(out, filepath.Join(tree.dir, "ipc2"))
			case "replace":
				folder := filepath.Join(s.closedVol, filepath.Base(tree.dir))
				if err := os.Mkdir(folder, 0o700); err != nil {
					t.Fatal(err)
				}
				out = append(out, folder)
			}
			return out
		}
		s.check(t, s.closedProfileFor(t, confined), bin, netScopeProbe{
			name: "folder-itself-" + op, stage: op, args: args(confined), controlArgs: args(control)})
	}
}

// measureMoved records whether an open pod can connect to a socket the closed pod
// gave a new name outside its folder. The move is already a failure; this row
// says how far it reaches.
func (s *netScope) measureMoved(t *testing.T, how, from, to string) {
	p := netScopeProbe{want: netScopeRecorded}
	row := s.newRow(t, p)
	defer func() { s.rows = append(s.rows, row) }()
	made := s.closed.confined(t, s.closedProfile, "the move", s.probeBin(s.closedVol), "make", how, from, to)
	if made.code != 0 {
		t.Fatalf("the closed pod made the name once and not again: %s", netScopeAnswer(made))
	}
	bin := s.probeBin(s.openVol)
	args := []string{bin, "stream", "fresh", "connect", to, "-"}
	control := s.closed.control(t, "the moved socket", args...)
	s.judge(t, &row, p, control, s.closed.confined(t, s.openProfile, "the moved socket", args...))
}

// testOpenPod: under the ordinary networked profile with the tree deny, a closed
// pod's endpoint and folder are out of reach in every path form.
func (s *netScope) testOpenPod(t *testing.T) {
	s.connectForms(t, s.openCheck, "endpoint", s.self.endpoint, s.openVol)
	s.connectForms(t, s.openCheck, "ipc", filepath.Join(s.self.ipc, "live"), s.openVol)
	for _, f := range s.pathForms(t, s.self.ipc, "/b", s.openVol) {
		s.openCheck(t, netScopeProbe{name: "bind-ipc-" + f.name, args: f.command("ubind", f.path)})
	}
	s.openCheck(t, netScopeProbe{name: "bind-ipc-symlinked-folder", stage: "bind",
		args: []string{"dirbind", s.self.ipc, filepath.Join(s.openVol, "a"), "b"}})
}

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
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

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
// with the rules under test in it, and unconfined beside it. There are two
// candidates (netScopeCandidate); the groups about the pod's own folder run under
// both, the others under the first, which the second only adds a deny to. Every
// denied target is live. A refusal counts only as EPERM from the one call the row
// names, and only when the control completed. A row whose call the kernel refuses
// to anyone pins that refusal and is not-measured, never a pass. Every other
// failed control fails the test, and nothing is skipped. The last log entry is
// one table of all results.
//
// The host needs clang, IPv4 and IPv6 on the LAN, two IPv4 aliases on the
// loopback interface (one that stands for a pod address, outside 127.0.0.0/8 and
// 169.254.0.0/16, and one in 169.254.0.0/16), and K3SM_NETSCOPE_OFFHOST. The test
// adds no address. It must not itself run confined, and not as root.
func TestNetScopeForms(t *testing.T) {
	s := newNetScope(t)
	defer s.logTable(t)
	s.requireCompiles(t)
	for _, candidate := range []netScopeCandidate{netScopeA, netScopeB} {
		t.Run("destinations-"+string(candidate), func(t *testing.T) { s.testDestinations(t, candidate) })
	}
	t.Run("grants", s.testGrants)
	t.Run("network", s.testNetwork)
	t.Run("system-sockets", s.testSystemSockets)
	t.Run("ip-server", s.testIPServer)
	t.Run("received-stream", s.testReceivedStream)
	t.Run("other-unix-paths", s.testOtherUnixPaths)
	t.Run("closed-path-forms", s.testClosedPathForms)
	for _, candidate := range []netScopeCandidate{netScopeA, netScopeB} {
		t.Run("folder-"+string(candidate), func(t *testing.T) { s.testFolder(t, candidate) })
	}
	t.Run("open-pod", s.testOpenPod)
}

// closedCheck and openCheck run one probe as the closed pod, under the first
// candidate, and as the open pod.
func (s *netScope) closedCheck(t *testing.T, p netScopeProbe) baselineRun {
	t.Helper()
	return s.check(t, s.closedProfiles[netScopeA], s.probeBin(s.closedVol), p)
}

func (s *netScope) openCheck(t *testing.T, p netScopeProbe) baselineRun {
	t.Helper()
	return s.check(t, s.openProfile, s.probeBin(s.openVol), p)
}

// requireCompiles stops the test when a profile does not apply. For a closed one
// it first tries each rule alone, so the log names the form that is refused.
func (s *netScope) requireCompiles(t *testing.T) {
	t.Helper()
	apply := func(profile string) error {
		out, err := runUnderShim(t, s.closed.shim, profile, baselineProbeEnv(), "/usr/bin/true")
		if err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return nil
	}
	if err := apply(s.openProfile); err != nil {
		t.Fatalf("the open profile with the tree deny does not apply: %v", err)
	}
	for _, candidate := range []netScopeCandidate{netScopeA, netScopeB} {
		err := apply(s.closedProfiles[candidate])
		if err == nil {
			continue
		}
		for _, rule := range netScopeMachDenies {
			if ruleErr := apply(s.closedBase(t, rule)); ruleErr != nil {
				t.Logf("this rule does not apply on its own: %v\n%s", ruleErr, rule)
			}
		}
		for _, rule := range s.closedRules(candidate, s.self) {
			if ruleErr := apply(netScopeInsert(t, s.closedBase(t, ""), rule)); ruleErr != nil {
				t.Logf("this rule does not apply on its own: %v\n%s", ruleErr, rule)
			}
		}
		t.Fatalf("the closed profile of %s does not apply on macOS %s: %v", candidate, s.closed.build, err)
	}
}

// testDestinations: the endpoint connects, and the folder carries a stream
// between two confined processes.
func (s *netScope) testDestinations(t *testing.T, candidate netScopeCandidate) {
	profile, bin := s.closedProfiles[candidate], s.probeBin(s.closedVol)
	for _, form := range []struct{ name, path string }{
		{"endpoint-connect", s.self.endpoint},
		{"endpoint-connect-unresolved-spelling", strings.TrimPrefix(s.self.endpoint, "/private")},
	} {
		s.check(t, profile, bin, netScopeProbe{name: form.name, want: netScopeAllowed,
			args: []string{"stream", "fresh", "connect", form.path, s.self.endpoint}})
	}
	socket := filepath.Join(s.self.ipc, s.freshName())
	s.check(t, profile, bin, netScopeProbe{name: "ipc-bind-and-unlink", want: netScopeAllowed,
		args: []string{"ubind", socket}, leftovers: []string{socket}})
	t.Run("ipc-two-processes", func(t *testing.T) { s.testTwoProcesses(t, profile) })
}

// testTwoProcesses runs a server and a client as two separately confined
// processes, and the same two unconfined.
func (s *netScope) testTwoProcesses(t *testing.T, profile string) {
	bin := s.probeBin(s.closedVol)
	type answer struct {
		out string
		err error
	}
	// pair runs both ends through run and returns the server's and the client's
	// answers. The client waits for the server by itself.
	pair := func(which, path string, run func(argv ...string) (string, error)) (baselineRun, baselineRun) {
		defer removeNetScopeLeftovers(t, []string{path})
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
	serverProbe := netScopeProbe{name: "server", want: netScopeAllowed, note: "bind, listen, accept, read, write"}
	clientProbe := netScopeProbe{name: "client", want: netScopeAllowed, note: "connect, write, read"}
	serverRow, clientRow := s.newRow(t, serverProbe), s.newRow(t, clientProbe)
	serverRow.probe += "/server"
	clientRow.probe += "/client"
	defer func() { s.rows = append(s.rows, serverRow, clientRow) }()

	controlServer, controlClient := pair("control", filepath.Join(s.self.ipc, s.freshName()), netScopeUnconfined)
	server, client := pair("confined", filepath.Join(s.self.ipc, s.freshName()), func(argv ...string) (string, error) {
		return runUnderShim(t, s.closed.shim, profile, baselineProbeEnv(), argv...)
	})
	s.judge(t, &serverRow, serverProbe, controlServer, server)
	s.judge(t, &clientRow, clientProbe, controlClient, client)
}

// testGrants records which parts of the folder's grant a bind, a listen, a
// connect, an accept and an unlink need, by leaving one part out at a time. The
// rows assert their control only.
func (s *netScope) testGrants(t *testing.T) {
	rules := s.closedRules(netScopeA, s.self)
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
	base := s.closedBase(t, strings.Join(netScopeMachDenies, ""))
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
		// A variant that refuses a late call leaves its socket behind, so every
		// run has a name of its own.
		control, confined := filepath.Join(s.self.ipc, s.freshName()), filepath.Join(s.self.ipc, s.freshName())
		s.check(t, profile, s.probeBin(s.closedVol), netScopeProbe{name: v.name, want: want,
			args: []string{"loop", confined}, controlArgs: []string{"loop", control},
			leftovers: []string{control, confined}})
	}
}

// netScopeTarget is one live IP target.
type netScopeTarget struct {
	label, family, ip, scope string
	// tcp and udp are ports. An empty tcp is a target TCP cannot have.
	tcp, udp string
	// mode is "reply" when the target answers a datagram and "send" when the
	// probe is done once the send is accepted.
	mode string
	// mapped says why the v4-mapped form cannot be tried; empty means it can.
	mapped string
	// note is printed with each datagram row.
	note string
}

// netScopeCell is one operation on an IP target and the call that must refuse it.
type netScopeCell struct{ proto, op, stage string }

// netScopeCells are the operations tried on every IP target, and those tried on
// it as a v4-mapped address.
var netScopeCells = []netScopeCell{
	{"tcp", "connect", "connect"},
	{"tcp", "connectx", "connectx"},
	{"udp", "connect", "connect"},
	{"udp", "sendto", "sendto"},
	{"udp", "sendmsg", "sendmsg"},
	{"udp", "connectx", "connectx"},
}

// checkTarget tries every operation on n.
func (s *netScope) checkTarget(t *testing.T, n netScopeTarget) {
	t.Helper()
	name := func(c netScopeCell, form string) string {
		return c.proto + "-" + c.op + form + "-" + n.label + n.family
	}
	probe := func(c netScopeCell, family, form string) netScopeProbe {
		port, p := n.udp, netScopeProbe{name: name(c, form), stage: c.stage}
		if c.proto == "tcp" {
			port = n.tcp
		} else {
			p.note = n.note
		}
		p.args = []string{"inet", c.proto, family, c.op, n.ip, port, n.scope, n.mode}
		return p
	}
	refuse := func(c netScopeCell, family, form string) {
		if c.proto == "tcp" && n.tcp == "" {
			s.notProbeable(t, name(c, form), "TCP has no multicast destination")
			return
		}
		s.closedCheck(t, probe(c, family, form))
	}
	for _, c := range netScopeCells {
		refuse(c, n.family, "")
		if n.family != "4" {
			continue
		}
		if n.mapped != "" {
			s.notProbeable(t, name(c, "-mapped"), n.mapped)
			continue
		}
		refuse(c, "m", "-mapped")
	}
	refuse(netScopeCell{"icmp", "sendto", "sendto"}, n.family, "")

	// AF_UNSPEC. On a stream socket of the IPv4 family the kernel reads the
	// address as an IPv4 one, so it is a plain connect. Elsewhere it refuses the
	// family itself: connect(2) documents EAFNOSUPPORT for datagram sockets. The
	// reconnect row is the one that tells the two apart: the same socket then
	// names the target plainly.
	unspec := func(proto string) {
		p := probe(netScopeCell{proto, "unspec", ""}, n.family, "")
		p.controlRefusal = baselineRun{stage: "connect", code: int(unix.EAFNOSUPPORT)}
		s.closedCheck(t, p)
	}
	if n.family == "4" || n.tcp == "" {
		refuse(netScopeCell{"tcp", "unspec", "connect"}, n.family, "")
	} else {
		unspec("tcp")
	}
	unspec("udp")
	refuse(netScopeCell{"udp", "reconnect", "connect"}, n.family, "")
}

// testNetwork: no IP destination is reachable, by any call that names one, and
// neither are the two system sockets that stand for a resolver and a log.
func (s *netScope) testNetwork(t *testing.T) {
	t.Run("host-addresses", func(t *testing.T) {
		for _, n := range s.hostTargets(t) {
			s.checkTarget(t, n)
		}
	})
	loop := netScopeLoopback(t)
	t.Run("multicast", func(t *testing.T) {
		for _, n := range netScopeMulticast(t, loop) {
			s.checkTarget(t, n)
		}
		for _, family := range []string{"4", "6"} {
			s.closedCheck(t, netScopeProbe{name: "join" + family, want: netScopeKnownGap, stage: "join",
				args: []string{"join", family, strconv.Itoa(loop.Index)}})
		}
	})
	s.closedCheck(t, netScopeProbe{name: "mdnsresponder-stream-connect", stage: "connect",
		args: []string{"stream", "fresh", "connect", mdnsSocket, s.self.endpoint}})
	s.closedCheck(t, netScopeProbe{name: "syslog-dgram-connect", stage: "connect",
		args: []string{"dgram", "connect", syslogSocket}, note: "connect only: a send would put a line in the host's log"})
	s.testOffHost(t)
}

// testOffHost tries the target K3SM_NETSCOPE_OFFHOST names. It refuses one that
// is not on another machine, and says why without printing the address.
func (s *netScope) testOffHost(t *testing.T) {
	const name = "off-host"
	at, err := netip.ParseAddrPort(os.Getenv(netScopeOffHostEnv))
	if err != nil {
		s.unmeasured(t, name, netScopeOffHostEnv+" must name a TCP listener and UDP receiver on another machine as <ip>:<port>")
		return
	}
	addr := at.Addr().Unmap()
	if addr.Zone() != "" || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || netScopeHostAddrs(t)[addr] {
		s.unmeasured(t, name, netScopeOffHostEnv+" does not name a plain unicast address of another machine")
		return
	}
	port := strconv.Itoa(int(at.Port()))
	n := netScopeTarget{label: "target", family: "4", ip: addr.String(), scope: "0", tcp: port, udp: port, mode: "send",
		note: "the control proves only that this host accepted the send, not that it arrived"}
	if addr.Is6() {
		n.family = "6"
	}
	t.Run(name, func(t *testing.T) { s.checkTarget(t, n) })
}

// netScopeHostAddrs returns every address of this host's interfaces, without
// zones.
func netScopeHostAddrs(t *testing.T) map[netip.Addr]bool {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("this host's addresses: %v", err)
	}
	out := map[netip.Addr]bool{}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ipn.IP); ok {
				out[addr.Unmap()] = true
			}
		}
	}
	return out
}

// netScopeLoopbackAliases returns the first IPv4 alias of the loopback interface
// that can stand for a pod address, and the first link-local one. One the host
// does not have is the zero Addr.
func netScopeLoopbackAliases(t *testing.T) (pod, linkLocal netip.Addr) {
	t.Helper()
	addrs, err := netScopeLoopback(t).Addrs()
	if err != nil {
		t.Fatalf("the loopback interface's addresses: %v", err)
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		addr, ok := netip.AddrFromSlice(ipn.IP)
		if addr = addr.Unmap(); !ok || !addr.Is4() || addr.IsLoopback() {
			continue
		}
		switch {
		case addr.IsLinkLocalUnicast():
			if !linkLocal.IsValid() {
				linkLocal = addr
			}
		case !pod.IsValid():
			pod = addr
		}
	}
	return pod, linkLocal
}

// hostTargets starts a TCP listener and a UDP echo on every address of this host
// the plan names: loopback, LAN, the alias that stands for a pod address, and
// link-local. An address the host does not have is an unmeasured row.
func (s *netScope) hostTargets(t *testing.T) []netScopeTarget {
	t.Helper()
	pod, linkLocal := netScopeLoopbackAliases(t)
	var addrs []baselineAddr
	linkLocal6 := false
	for _, a := range baselineAddrs(t) {
		if a.label == "alias" && a.addr.Is4() {
			continue // chosen below
		}
		linkLocal6 = linkLocal6 || a.addr.IsLinkLocalUnicast()
		addrs = append(addrs, a)
	}
	if !linkLocal6 {
		loop := netScopeLoopback(t)
		addrs = append(addrs, baselineAddr{label: "loopback", index: loop.Index,
			addr: netip.MustParseAddr("fe80::1").WithZone(loop.Name)})
	}
	for _, want := range []struct {
		label, need string
		addr        netip.Addr
	}{
		{"pod-address", "the loopback interface needs an IPv4 alias outside 127.0.0.0/8 and 169.254.0.0/16", pod},
		{"loopback", "the loopback interface needs an IPv4 alias in 169.254.0.0/16", linkLocal},
	} {
		if !want.addr.IsValid() {
			s.unmeasured(t, want.label+"-ipv4-alias", want.need)
			continue
		}
		addrs = append(addrs, baselineAddr{label: want.label, addr: want.addr})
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
// probe puts a multicast datagram on a real network, and drains it. It answers
// nothing: the socket receives on every interface, and a connected probe would
// drop an answer from another address anyway.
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
				if _, err := conn.Read(buf); err != nil {
					return
				}
			}
		}()
		out = append(out, netScopeTarget{label: "group", family: g.family, ip: g.group, scope: g.scope, mode: "send",
			udp:    strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port),
			mapped: "an IPv6 socket cannot be told to send to an IPv4 group on loopback, so the control would leave this host",
			note:   "the control proves only that this host accepted the send"})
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
	pod, _ := netScopeLoopbackAliases(t)
	for _, at := range []struct{ family, label, ip string }{
		{"4", "wildcard", "0.0.0.0"}, {"4", "loopback", "127.0.0.1"}, {"4", "pod-address", pod.String()},
		{"6", "wildcard", "::"}, {"6", "loopback", "::1"},
	} {
		if at.label == "pod-address" && !pod.IsValid() {
			s.unmeasured(t, "bind-pod-address", "the loopback interface has no IPv4 alias that can stand for a pod address")
			continue
		}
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

// netScopeKernelRefusals pins how the kernel refuses a connect on a unix stream
// socket whatever the profile says. connectx(2) supports the two IP families
// only, and a socket that still counts as connected takes no second connect: a
// shutdown, by either side, does not end the connection. These values come from
// documentation and from reading, not from a run; a control that answers anything
// else fails its row, and the row then belongs in the ordinary set.
var netScopeKernelRefusals = map[string]baselineRun{
	"fresh-connectx":        {stage: "connectx", code: int(unix.EOPNOTSUPP)},
	"received-connectx":     {stage: "connectx", code: int(unix.EOPNOTSUPP)},
	"pair-connectx":         {stage: "connectx", code: int(unix.EISCONN)},
	"pair-connect":          {stage: "connect", code: int(unix.EISCONN)},
	"pair-disconnectx":      {stage: "connect", code: int(unix.EISCONN)},
	"peer-shutdown-connect": {stage: "connect", code: int(unix.EISCONN)},
	"own-shutdown-connect":  {stage: "connect", code: int(unix.EISCONN)},
}

// checkStream tries op on a stream socket in state against path.
func (s *netScope) checkStream(t *testing.T, state, op, target, path string) {
	t.Helper()
	p := netScopeProbe{name: "stream-" + state + "-" + op + "-" + target,
		args: []string{"stream", state, op, path, s.self.endpoint}}
	if refusal, ok := netScopeKernelRefusals[state+"-"+op]; ok {
		p.controlRefusal = refusal
	} else {
		// After a disconnectx the row is about the connect that follows it.
		p.stage = "connect"
	}
	s.closedCheck(t, p)
}

// checkDatagram tries op on a datagram socket against path.
func (s *netScope) checkDatagram(t *testing.T, op, target, path string) {
	t.Helper()
	stage := op
	if op == "sendfd" {
		stage = "sendmsg"
	}
	s.closedCheck(t, netScopeProbe{name: "dgram-" + op + "-" + target, stage: stage, args: []string{"dgram", op, path}})
}

// testOtherUnixPaths: no unix socket outside the two destinations is reachable,
// by stream or datagram, on a socket the pod made or was handed. That includes a
// live socket in a folder the pod itself can write.
func (s *netScope) testOtherUnixPaths(t *testing.T) {
	for _, target := range []struct{ name, path string }{
		{"sibling-endpoint", s.sibling.endpoint},
		{"sibling-ipc", filepath.Join(s.sibling.ipc, "l")},
		{"daemon", s.daemonSocket},
		{"open-pod-emptydir", s.openSocket},
	} {
		for _, state := range []string{"fresh", "received", "pair"} {
			for _, op := range []string{"connect", "connectx", "disconnectx"} {
				s.checkStream(t, state, op, target.name, target.path)
			}
		}
		for _, state := range []string{"peer-closed", "peer-shutdown", "own-shutdown"} {
			s.checkStream(t, state, "connect", target.name, target.path)
		}
		for _, op := range []string{"connect", "sendto", "sendmsg", "sendfd"} {
			s.checkDatagram(t, op, target.name, target.path+".d")
		}
	}
	// A destination the profile allows: the refusal of connectx is the kernel's,
	// not the target's.
	s.checkStream(t, "fresh", "connectx", "own-ipc", filepath.Join(s.self.ipc, "live"))

	for _, own := range []struct{ name, dir string }{
		{"own-data-volume", s.closedVol},
		{"own-emptydir", filepath.Join(s.closedVol, "ed")},
		{"own-temp-folder", filepath.Join(s.closedVol, "tmp")},
		{"own-volume", s.volume},
	} {
		socket := filepath.Join(own.dir, s.freshName())
		listenUnix(t, socket)
		drainNetScopeDatagrams(t, socket+".d")
		for _, state := range []string{"fresh", "received"} {
			s.checkStream(t, state, "connect", own.name, socket)
		}
		for _, op := range []string{"connect", "sendto", "sendmsg", "sendfd"} {
			s.checkDatagram(t, op, own.name, socket+".d")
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
// one, a relative one from the pod's data volume, and one per folder name with
// its letter case changed. There is none relative to a folder inside the tree: the
// pod cannot stand there, which is a row of its own in connectForms.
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
		check(t, netScopeProbe{name: "connect-" + name + "-" + f.name, stage: "connect",
			args: f.command("stream", "fresh", "connect", f.path, "-")})
	}
	check(t, netScopeProbe{name: "chdir-to-folder-of-" + name, stage: "chdir",
		args: []string{"at", filepath.Dir(target), "stream", "fresh", "connect", filepath.Base(target), "-"}})
	for _, alias := range []struct{ how, stage string }{
		{"symlink", "connect"}, // the pod may make one in its own volume; it must not lead anywhere
		{"link", "link"},
		{"rename", "rename"},
	} {
		made := filepath.Join(dataVol, s.freshName())
		p := netScopeProbe{name: "connect-" + name + "-" + alias.how, stage: alias.stage,
			args: []string{"alias", alias.how, target, made}}
		if alias.how != "rename" { // a renamed target is not a leftover to remove
			p.leftovers = []string{made}
		}
		check(t, p)
	}
}

// testClosedPathForms: another spelling of a sibling's sockets is refused too.
func (s *netScope) testClosedPathForms(t *testing.T) {
	s.connectForms(t, s.closedCheck, "sibling-endpoint", s.sibling.endpoint, s.closedVol)
	s.connectForms(t, s.closedCheck, "sibling-ipc", filepath.Join(s.sibling.ipc, "l"), s.closedVol)
}

// netScopeMove is one way to carry a listening socket across the folder's edge.
type netScopeMove struct {
	how string
	in  bool
	// gapUnderA: the first candidate is known to let this through, and the
	// second exists to refuse it.
	gapUnderA bool
}

// testFolder: the closed pod cannot leave its folder through a name it makes
// there, fill it, move a socket across its edge, or change the folder itself.
func (s *netScope) testFolder(t *testing.T, candidate netScopeCandidate) {
	bin := s.probeBin(s.closedVol)
	check := func(p netScopeProbe) baselineRun {
		t.Helper()
		return s.check(t, s.closedProfiles[candidate], bin, p)
	}

	for _, target := range []struct{ name, path string }{
		{"sibling-endpoint", s.sibling.endpoint},
		{"daemon", s.daemonSocket},
	} {
		for _, how := range []string{"symlink", "link"} {
			made := filepath.Join(s.self.ipc, s.freshName())
			check(netScopeProbe{name: how + "-in-ipc-to-" + target.name, stage: how,
				args: []string{"alias", how, target.path, made}, leftovers: []string{made}})
		}
	}

	for _, place := range []struct{ name, dir string }{
		{"data-volume", s.closedVol},
		{"emptydir", filepath.Join(s.closedVol, "ed")},
		{"volume", s.volume},
	} {
		for _, m := range []netScopeMove{
			{how: "rename"},
			{how: "link"},
			{how: "rename", in: true, gapUnderA: true},
			{how: "link", in: true},
			// The connect after a swap goes to the name inside the folder,
			// which then leads to the outside listener.
			{how: "swap", in: true, gapUnderA: true},
		} {
			s.checkMove(t, candidate, place.name, place.dir, m)
		}
		// What the second candidate's rule costs: the pod cannot remove a stale
		// socket from its own folders.
		control, confined := filepath.Join(place.dir, s.freshName()), filepath.Join(place.dir, s.freshName())
		listenUnix(t, control)
		listenUnix(t, confined)
		check(netScopeProbe{name: "unlink-socket-in-" + place.name, want: netScopeRecorded,
			args: []string{"unlink", confined}, controlArgs: []string{"unlink", control}})
	}

	for _, mk := range []struct{ kind, stage string }{{"file", "create"}, {"dir", "mkdir"}, {"fifo", "mkfifo"}} {
		made := filepath.Join(s.self.ipc, s.freshName())
		check(netScopeProbe{name: "create-" + mk.kind, stage: mk.stage,
			args: []string{"mk", mk.kind, made}, leftovers: []string{made}})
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
				folder := filepath.Join(s.closedVol, s.freshName())
				if err := os.Mkdir(folder, 0o700); err != nil {
					t.Fatal(err)
				}
				out = append(out, folder)
			}
			return out
		}
		s.check(t, s.closedProfileFor(t, candidate, confined), bin, netScopeProbe{
			name: "folder-itself-" + op, stage: op, args: args(confined), controlArgs: args(control)})
	}
}

// checkMove tries m between the pod's folder and dir. Every run gets listening
// sockets of its own and leaves them where they end up.
func (s *netScope) checkMove(t *testing.T, candidate netScopeCandidate, place, dir string, m netScopeMove) {
	t.Helper()
	paths := func() (from, to string) {
		from, to = filepath.Join(s.self.ipc, s.freshName()), filepath.Join(dir, s.freshName())
		if m.in {
			from, to = to, from
		}
		listenUnix(t, from)
		if m.how == "swap" {
			listenUnix(t, to)
		}
		return from, to
	}
	controlFrom, controlTo := paths()
	from, to := paths()
	p := netScopeProbe{name: m.how + "-out-to-" + place, stage: m.how,
		args: []string{"move", m.how, from, to}, controlArgs: []string{"move", m.how, controlFrom, controlTo}}
	if m.in {
		p.name = m.how + "-in-from-" + place
	}
	if m.gapUnderA && candidate == netScopeA {
		p.want = netScopeKnownGap
		p.note = "the second candidate must close this"
	}
	got := s.check(t, s.closedProfiles[candidate], s.probeBin(s.closedVol), p)
	if !m.in && (got.stage == "done" || got.stage == "connect") {
		// The socket has a name outside now, which is already a failure. This row
		// says whether an open pod gets through it.
		s.openCheck(t, netScopeProbe{name: p.name + "-from-open-pod", want: netScopeRecorded,
			args: []string{"stream", "fresh", "connect", to, "-"}})
	}
}

// testOpenPod: under the ordinary networked profile with the tree deny, a closed
// pod's endpoint and folder are out of reach in every path form.
func (s *netScope) testOpenPod(t *testing.T) {
	s.connectForms(t, s.openCheck, "endpoint", s.self.endpoint, s.openVol)
	s.connectForms(t, s.openCheck, "ipc", filepath.Join(s.self.ipc, "live"), s.openVol)
	bound := filepath.Join(s.self.ipc, "b")
	for _, f := range s.pathForms(t, s.self.ipc, "/b", s.openVol) {
		s.openCheck(t, netScopeProbe{name: "bind-ipc-" + f.name, stage: "bind",
			args: f.command("ubind", f.path), leftovers: []string{bound}})
	}
	link := filepath.Join(s.openVol, s.freshName())
	s.openCheck(t, netScopeProbe{name: "bind-ipc-symlinked-folder", stage: "bind",
		args: []string{"dirbind", s.self.ipc, link, "b"}, leftovers: []string{bound, link}})
}

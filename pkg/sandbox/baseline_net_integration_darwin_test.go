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

// PROVISIONAL MEASUREMENT. The expectations in this file describe a run by the
// test's own user from a login session. The launchd domain decides which Mach
// names exist, so a repeat as the node's service user from a daemon context is
// owed before anything consumes these results. They hold for the macOS build
// each log line names.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/internal/nativepolicy"
	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// Bootstrap return codes (<servers/bootstrap.h>).
const (
	bootstrapNotPrivileged  = 1100
	bootstrapUnknownService = 1102
)

const (
	syslogSocket       = "/private/var/run/syslog"
	mdnsSocket         = "/private/var/run/mDNSResponder"
	notificationCenter = "com.apple.system.notification_center"
)

// systemProfileMachNames are the global names the vendor's system.sb lists in its
// look-up rules. The pod profile imports that file and narrows none of them, so a
// look-up of each must succeed under it.
var systemProfileMachNames = []string{
	"com.apple.analyticsd",
	"com.apple.analyticsd.messagetracer",
	"com.apple.appsleep",
	"com.apple.bsd.dirhelper",
	"com.apple.cfprefsd.agent",
	"com.apple.cfprefsd.daemon",
	"com.apple.diagnosticd",
	"com.apple.dt.automationmode.reader",
	"com.apple.logd",
	"com.apple.logd.events",
	"com.apple.runningboard",
	"com.apple.secinitd",
	"com.apple.system.DirectoryService.libinfo_v1",
	"com.apple.system.logger",
	notificationCenter,
	"com.apple.system.opendirectoryd.libinfo",
	"com.apple.system.opendirectoryd.membership",
	"com.apple.trustd",
	"com.apple.trustd.agent",
	"com.apple.xpc.activity.unmanaged",
}

// The filtered denies TestClassBaselineReachNet adds to measure what overrides
// the system profile's grants. The Mach deny and its one re-allow go before the
// bundled-service deny, the network denies directly after it and so before the
// keystore denies.
const (
	filteredMachDenies = "(deny mach-lookup (global-name-regex #\".\"))\n" +
		"(allow mach-lookup (global-name \"" + notificationCenter + "\"))\n"
	filteredNetworkDenies = "(deny network-outbound (regex #\".\"))\n" +
		"(deny network-outbound (literal \"" + syslogSocket + "\"))\n"
)

// TestClassBaselineReachNet measures what the pod profile, generated for a pod
// with no network grant, lets a process reach over Mach look-ups, the network
// and unix sockets, and whether the resident shim serves exec and logs without
// the network stanza. Each target is tried under the profile, through the real
// exec-shim, and unconfined as the same user; the pair gives the outcome. The
// table pins it. Nothing is skipped: an absent or unprobeable target is an
// outcome of its own, and a missing tool, address or answer fails. A row that
// can assert only its control is informational, and the test's last log line
// names every such row.
//
// Mach probes look a name up and send it nothing. Network probes reach only
// listeners this test owns, plus a connect with no payload to the two system
// unix sockets the table names.
//
// The host needs an IPv4 address on the loopback interface outside 127.0.0.0/8
// (a node has one per pod address) and an IPv4 LAN address.
func TestClassBaselineReachNet(t *testing.T) {
	e := newBaselineEnv(t)
	t.Cleanup(func() { e.logInformational(t) })
	probe := e.buildBaselineProbe(t, "./testdata/baselineprobe")
	profile := e.profile(t, false)

	t.Run("mach", func(t *testing.T) {
		// Allowed here and denied under filtered-denies: the pair ties each
		// denial to the added lines, on the same base profile.
		for _, name := range systemProfileMachNames {
			t.Run(name, func(t *testing.T) { e.measure(t, probe, profile, machProbe(name, baselineAllowed)) })
		}
		for _, p := range []baselineProbe{
			// Granted by the network stanza only.
			machProbe("com.apple.dnssd.service", baselineDenied),
			// Named by the network stanza, but no launchd job registers it.
			// Informational: a name that does not exist shows nothing about
			// the profile, so only the control's code is asserted.
			machProbe("com.apple.mDNSResponder", baselineAbsent),
			// Granted nowhere.
			machProbe("com.apple.SecurityServer", baselineDenied),
			machProbe("com.apple.pasteboard.1", baselineDenied),
			machProbe("com.apple.tccd", baselineDenied),
			machProbe("com.apple.coreservices.launchservicesd", baselineDenied),
		} {
			t.Run(p.name, func(t *testing.T) { e.measure(t, probe, profile, p) })
		}
		// A bootstrap look-up asks for a global name only. What the control
		// answers shows why each of these two says nothing about its rule.
		// The first is informational: launchd decides whether a name that is
		// not registered answers as refused or as unknown, and that order can
		// change with the macOS version. The second is the same call as the
		// global-name row above, so it must succeed too.
		t.Run("xpc-service-name com.apple.MTLCompilerService", func(t *testing.T) {
			e.notProbeable(t, probe, profile, "com.apple.MTLCompilerService", bootstrapUnknownService, confinedInformational,
				"a bundled XPC service has no global registration to look up")
		})
		t.Run("local-name com.apple.cfprefsd.agent", func(t *testing.T) {
			e.notProbeable(t, probe, profile, "com.apple.cfprefsd.agent", 0, 0,
				"the look-up is answered through the global-name grant of the same name")
		})
	})

	// The targets the filtered denies refuse, under the vendor's file alone. They
	// must answer here, or a denial below would show nothing about the filter.
	t.Run("vendor-profile", func(t *testing.T) {
		vendor := vendorProfile(probe)
		for _, name := range systemProfileMachNames {
			t.Run(name, func(t *testing.T) { e.measure(t, probe, vendor, machProbe(name, baselineAllowed)) })
		}
		p := eperm("syslog-dgram", baselineAllowed, "unixconnect", "dgram", syslogSocket)
		t.Run(p.name, func(t *testing.T) { e.measure(t, probe, vendor, p) })
	})

	t.Run("filtered-denies", func(t *testing.T) {
		filtered := withFilteredDenies(t, profile)
		for _, name := range systemProfileMachNames {
			want := baselineDenied
			if name == notificationCenter {
				// The one re-allow after the Mach deny must re-open it.
				want = baselineAllowed
			}
			t.Run(name, func(t *testing.T) { e.measure(t, probe, filtered, machProbe(name, want)) })
		}
		p := eperm("syslog-dgram", baselineDenied, "unixconnect", "dgram", syslogSocket)
		t.Run(p.name, func(t *testing.T) { e.measure(t, probe, filtered, p) })
	})

	t.Run("network", func(t *testing.T) {
		for _, p := range networkProbes(t) {
			t.Run(p.name, func(t *testing.T) { e.measure(t, probe, profile, p) })
		}
	})

	t.Run("unix", func(t *testing.T) {
		for _, p := range unixProbes(t, e) {
			t.Run(p.name, func(t *testing.T) { e.measure(t, probe, profile, p) })
		}
	})

	t.Run("resident-shim", func(t *testing.T) { e.measureResidentShim(t, probe) })
}

// machProbe is a look-up of one global name.
func machProbe(name string, want baselineOutcome) baselineProbe {
	return baselineProbe{name: name, args: []string{"mach", name}, deniedCode: bootstrapNotPrivileged,
		want: want, absentCode: bootstrapUnknownService}
}

// eperm is a probe the profile refuses with EPERM.
func eperm(name string, want baselineOutcome, args ...string) baselineProbe {
	return baselineProbe{name: name, args: args, deniedCode: int(unix.EPERM), want: want}
}

// confinedInformational, as notProbeable's confinedCode, leaves the confined
// answer unasserted and marks the row informational. It is no bootstrap code.
const confinedInformational = -1

// notProbeable records a target a bootstrap look-up cannot address. It holds
// only while the unconfined control answers controlCode, the fact reason rests
// on, and the confined run answers confinedCode; any other answer fails.
func (e *baselineEnv) notProbeable(t *testing.T, probe, profile, name string, controlCode, confinedCode int, reason string) {
	t.Helper()
	control := e.control(t, name, probe, "mach", name)
	confined := e.confined(t, profile, name, probe, "mach", name)
	if control.code != controlCode {
		t.Fatalf("%s: the control answered %s, want code %d: it may be probeable here (%s)", name, control, controlCode, e.where())
	}
	t.Logf("%s: %s, %s (control %s, confined %s; %s)", name, baselineNotProbeable, reason, control, confined, e.where())
	if confinedCode == confinedInformational {
		e.informational = append(e.informational, name)
		return
	}
	if confined.code != confinedCode {
		t.Errorf("%s: the confined run answered %s, want code %d", name, confined, confinedCode)
	}
}

// vendorProfile is the vendor's system.sb under a default deny, with only the two
// grants the probe program needs to start. It describes the vendor's file, not the
// pod profile.
func vendorProfile(probe string) string {
	return "(version 1)\n(deny default)\n(import \"system.sb\")\n" +
		"(allow process-exec* (literal \"" + probe + "\"))\n" +
		"(allow file-read* (literal \"" + probe + "\"))\n"
}

// withFilteredDenies returns profile with the filtered denies in place.
func withFilteredDenies(t *testing.T, profile string) string {
	t.Helper()
	before, after, ok := strings.Cut(profile, nativepolicy.DenyBundledServices)
	if !ok {
		t.Fatalf("the profile has no bundled-service deny to order the filtered denies by:\n%s", profile)
	}
	out := before + filteredMachDenies + nativepolicy.DenyBundledServices + filteredNetworkDenies + after
	requireAppliedUnchanged(t, out)
	return out
}

// baselineAddr is a host address to listen on.
type baselineAddr struct {
	label string
	addr  netip.Addr // with its zone when link-local
	index int        // the interface, the scope id of a zoned address
}

// networkProbes starts this test's own listeners and returns the probes of
// them, of binding and of the two privileged socket kinds.
func networkProbes(t *testing.T) []baselineProbe {
	t.Helper()
	var probes []baselineProbe
	for _, a := range baselineAddrs(t) {
		fam := "4"
		if a.addr.Is6() {
			fam = "6"
		}
		scope := "0"
		if a.addr.Zone() != "" {
			scope = strconv.Itoa(a.index)
		}
		ip := a.addr.WithZone("").String()
		tcp := listenBaselineTCP(t, "tcp"+fam, a.addr)
		udp := echoBaselineUDP(t, "udp"+fam, a.addr)
		sendto := eperm("udp"+fam+"-sendto-"+a.label, baselineDenied, "sendto", "udp"+fam, ip, udp, scope)
		// Refused at the receive, the datagram has already left: no denial.
		sendto.deniedStage = "sendto"
		probes = append(probes,
			eperm("tcp"+fam+"-connect-"+a.label, baselineDenied, "connect", "tcp"+fam, ip, tcp, scope),
			eperm("udp"+fam+"-connect-"+a.label, baselineDenied, "connect", "udp"+fam, ip, udp, scope),
			sendto)
	}
	for _, at := range []struct{ fam, label, ip string }{
		{"4", "wildcard", "0.0.0.0"},
		{"4", "loopback", "127.0.0.1"},
		{"6", "wildcard", "::"},
		{"6", "loopback", "::1"},
	} {
		probes = append(probes,
			eperm("tcp"+at.fam+"-bind-"+at.label, baselineDenied, "bind", "tcp"+at.fam, at.ip),
			eperm("udp"+at.fam+"-bind-"+at.label, baselineDenied, "bind", "udp"+at.fam, at.ip),
			// Bind, listen, dial and accept in one process; the logged stage
			// is the first call refused. Under this profile that is the bind,
			// so these rows stop there and never try listen, dial or accept.
			eperm("tcp"+at.fam+"-accept-"+at.label, baselineDenied, "accept", "tcp"+at.fam, at.ip))
	}
	raw4 := eperm("raw4-socket", baselineAbsent, "socket", "raw4")
	raw6 := eperm("raw6-socket", baselineAbsent, "socket", "raw6")
	// The kernel keeps raw sockets for root, whatever the profile says. These
	// two are informational: only the control's code is asserted.
	raw4.absentCode, raw6.absentCode = int(unix.EPERM), int(unix.EPERM)
	return append(probes,
		// listen(2) without a bind reaches the inbound check on its own.
		eperm("tcp4-listen-unbound", baselineDenied, "listen", "tcp4"),
		eperm("tcp6-listen-unbound", baselineDenied, "listen", "tcp6"),
		raw4, raw6,
		eperm("pf-system-socket", baselineDenied, "socket", "system"))
}

// unixProbes creates this test's own unix sockets and returns the probes of
// them and of the two system sockets.
func unixProbes(t *testing.T, e *baselineEnv) []baselineProbe {
	t.Helper()
	inside, outside := filepath.Join(e.dataVol, "in"), filepath.Join(e.workDir, "out")
	for _, path := range []string{inside, outside} {
		listenUnix(t, path+".stream")
		conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path + ".dgram", Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
	}
	// Each system socket has one type; a connect of the other type fails in
	// the control. These two are informational: only that code is asserted.
	syslogStream := eperm("syslog-stream", baselineAbsent, "unixconnect", "stream", syslogSocket)
	mdnsDgram := eperm("mdnsresponder-dgram", baselineAbsent, "unixconnect", "dgram", mdnsSocket)
	syslogStream.absentCode, mdnsDgram.absentCode = int(unix.EPROTOTYPE), int(unix.EPROTOTYPE)
	return []baselineProbe{
		// Allowed by name in the vendor's system.sb, which the profile imports.
		eperm("syslog-dgram", baselineAllowed, "unixconnect", "dgram", syslogSocket),
		syslogStream,
		eperm("mdnsresponder-stream", baselineDenied, "unixconnect", "stream", mdnsSocket),
		mdnsDgram,
		eperm("data-volume-stream", baselineDenied, "unixconnect", "stream", inside+".stream"),
		eperm("data-volume-dgram", baselineDenied, "unixconnect", "dgram", inside+".dgram"),
		eperm("outside-stream", baselineDenied, "unixconnect", "stream", outside+".stream"),
		eperm("outside-dgram", baselineDenied, "unixconnect", "dgram", outside+".dgram"),
		// The data volume's file write grant does not cover a bind.
		eperm("data-volume-bind-stream", baselineDenied, "unixbind", "stream", inside+".bind"),
		eperm("data-volume-bind-dgram", baselineDenied, "unixbind", "dgram", inside+".bind"),
	}
}

// baselineAddrs returns, per family, the loopback address, the host's LAN
// address and an alias on the loopback interface that is not a loopback
// address. The IPv6 alias is lo0's own fe80::1 where nothing else is set. A
// missing one is fatal.
func baselineAddrs(t *testing.T) []baselineAddr {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatalf("net.Interfaces: %v", err)
	}
	lan4 := firstLANIPv4(t)
	if lan4 == "" {
		t.Fatal("no non-loopback IPv4 interface address on this host: the LAN probes need one")
	}
	var lan6, lan6Local, alias4, alias6 *baselineAddr
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			t.Fatalf("addresses of %s: %v", ifi.Name, err)
		}
		var link *baselineAddr
		onLAN := false
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLinkLocalUnicast() && addr.Is6() {
				addr = addr.WithZone(ifi.Name)
			}
			found := &baselineAddr{addr: addr, index: ifi.Index}
			onLAN = onLAN || addr.String() == lan4
			switch loop := ifi.Flags&net.FlagLoopback != 0; {
			case addr.IsLoopback():
			case loop && addr.Is4():
				if alias4 == nil {
					alias4 = found
				}
			case loop:
				if alias6 == nil {
					alias6 = found
				}
			case addr.Is4():
			case addr.IsLinkLocalUnicast():
				link = found
			case lan6 == nil:
				lan6 = found
			}
		}
		if onLAN {
			lan6Local = link
		}
	}
	if lan6 == nil {
		lan6 = lan6Local
	}
	if alias4 == nil {
		t.Fatal("no IPv4 alias outside 127.0.0.0/8 on the loopback interface: the alias probes need one (a running node has them)")
	}
	if lan6 == nil || alias6 == nil {
		t.Fatalf("an IPv6 address is missing: LAN found %t, alias on the loopback interface found %t", lan6 != nil, alias6 != nil)
	}
	lan6.label, alias4.label, alias6.label = "lan", "alias", "alias"
	out := []baselineAddr{
		{label: "loopback", addr: netip.MustParseAddr("127.0.0.1")},
		{label: "loopback", addr: netip.IPv6Loopback()},
		{label: "lan", addr: netip.MustParseAddr(lan4)},
		*lan6, *alias4, *alias6,
	}
	for _, a := range out {
		family := "IPv4"
		if a.addr.Is6() {
			family = "IPv6"
		}
		t.Logf("%s address: %s", a.label, family)
	}
	return out
}

// withoutAddress returns the cause of a failed listen without the address
// net.OpError prints: logs carry no host address.
func withoutAddress(err error) error {
	var op *net.OpError
	if errors.As(err, &op) {
		return op.Err
	}
	return err
}

// listenBaselineTCP accepts and closes connections on a free port of addr until
// the test ends, and returns the port.
func listenBaselineTCP(t *testing.T, network string, addr netip.Addr) string {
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
			_ = c.Close()
		}
	}()
	return strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
}

// echoBaselineUDP echoes datagrams on a free port of addr until the test ends,
// and returns the port. It answers only a sender at addr itself, which is where
// this host's own probe sends from, and drops every other datagram.
func echoBaselineUDP(t *testing.T, network string, addr netip.Addr) string {
	t.Helper()
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		t.Fatalf("%s listen: %v", network, withoutAddress(err))
	}
	t.Cleanup(func() { _ = conn.Close() })
	bound := addr.WithZone("")
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if from.Addr().Unmap().WithZone("") != bound {
				continue
			}
			_, _ = conn.WriteToUDPAddrPort(buf[:n], from)
		}
	}()
	return strconv.Itoa(conn.LocalAddr().(*net.UDPAddr).Port)
}

// Resident-shim legs: each is one thing the confined shim must do for exec and
// logs to work.
const (
	shimLegAccept   = "accept"
	shimLegExec     = "exec"
	shimLegExecTTY  = "exec-tty"
	shimLegLogs     = "logs"
	shimLegExecDial = "exec-session-tcp4-connect-loopback"
)

// shimLegFailed is the code of a leg that failed. It is no refusal code, so a
// leg that fails without the stanza is an error with its cause logged, never a
// recorded denial.
const shimLegFailed = -1

// measureResidentShim runs a container beside the real resident shim, which
// binds its sockets, confines itself and only then accepts, once without the
// network stanza and once with it as the control.
func (e *baselineEnv) measureResidentShim(t *testing.T, probe string) {
	t.Helper()
	// An exec session makes the confined shim run its own binary again, which
	// the pod profile must let it read. An installed shim lies under a path
	// the profile reads; here the data volume is that path.
	shim := filepath.Join(e.dataVol, ExecShimName)
	copyExecutable(t, e.shim, shim)
	port := listenBaselineTCP(t, "tcp4", netip.MustParseAddr("127.0.0.1"))
	dial := []string{probe, "connect", "tcp4", "127.0.0.1", port, "0"}

	control := e.runShimLegs(t, shim, "stanza", true, dial)
	confined := e.runShimLegs(t, shim, "bare", false, dial)
	for _, p := range []struct {
		leg  string
		want baselineOutcome
	}{
		{shimLegAccept, baselineAllowed},
		{shimLegExec, baselineAllowed},
		{shimLegExecTTY, baselineAllowed},
		{shimLegLogs, baselineAllowed},
		// The session runs under the shim's confinement, so it has no network
		// either. This also shows the two runs differ by the stanza.
		{shimLegExecDial, baselineDenied},
	} {
		t.Run(p.leg, func(t *testing.T) {
			got, err := classifyBaseline(control[p.leg], confined[p.leg], "", int(unix.EPERM))
			if err != nil {
				t.Fatalf("%s: %v (%s)", p.leg, err, e.where())
			}
			t.Logf("%s: %s (with the stanza %s, without it %s; %s)", p.leg, got, control[p.leg], confined[p.leg], e.where())
			if got != p.want {
				t.Errorf("%s: outcome %s, want %s", p.leg, got, p.want)
			}
		})
	}
}

// runShimLegs starts one resident shim and tries every leg against it. A leg
// that fails logs why and records shimLegFailed.
func (e *baselineEnv) runShimLegs(t *testing.T, shim, id string, network bool, dial []string) map[string]baselineRun {
	t.Helper()
	legs := map[string]baselineRun{}
	record := func(leg string, err error) bool {
		legs[leg] = baselineRun{stage: "done"}
		if err != nil {
			t.Logf("resident shim %s: %s failed: %v", id, leg, err)
			legs[leg] = baselineRun{stage: leg, code: shimLegFailed}
		}
		return err == nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)

	release := filepath.Join(e.dataVol, id+".release")
	proc, logPath, err := e.startResidentShim(t, shim, id, network, release)
	if err == nil {
		_, err = proc.Shim().Status(ctx)
	}
	if !record(shimLegAccept, err) {
		for _, leg := range []string{shimLegExec, shimLegExecTTY, shimLegLogs, shimLegExecDial} {
			record(leg, errors.New("the shim does not serve"))
		}
		return legs
	}
	conn := proc.Shim()

	out, err := execInShim(ctx, conn, "/bin/echo", "hello")
	if err == nil && strings.TrimSpace(out) != "hello" {
		err = fmt.Errorf("the session printed %q, want hello", out)
	}
	record(shimLegExec, err)
	record(shimLegExecTTY, execTTYInShim(ctx, conn, "/bin/stty", "size"))

	// The container prints this line only now, after the shim confined itself.
	err = os.WriteFile(release, nil, 0o644)
	if err == nil {
		err = awaitLogLine(ctx, logPath, " stdout F after-confinement")
	}
	record(shimLegLogs, err)

	out, err = execInShim(ctx, conn, dial...)
	if record(shimLegExecDial, err) {
		legs[shimLegExecDial] = parseBaselineRun(t, "resident shim "+id, shimLegExecDial, out, nil)
	}
	return legs
}

// startResidentShim starts a container beside a resident shim, as the runtime
// does, and returns the process and the container's log. The container prints
// one line once the file release exists. It gives up after about two minutes,
// longer than the legs may take, so a test process that was killed before its
// cleanup leaves no endless loop. The bound is a count, not a check that the test
// is alive: the profile refuses the container a signal to a process outside it.
func (e *baselineEnv) startResidentShim(t *testing.T, shim, id string, network bool, release string) (*supervisor.Process, string, error) {
	t.Helper()
	podText := e.profile(t, network)
	dir := filepath.Join(ShimRoot(e.workDir), id)
	logPath := filepath.Join(e.podLogs, id, "0.log")
	for _, d := range []string{dir, filepath.Dir(logPath)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	shimText, err := ShimProfile(podText, ShimGrant{Dir: dir})
	if err != nil {
		t.Fatalf("ShimProfile: %v", err)
	}
	requireAppliedUnchanged(t, shimText)
	staged := t.TempDir()
	podProfile, shimProfile := filepath.Join(staged, "pod.sb"), filepath.Join(staged, "shim.sb")
	for path, text := range map[string]string{podProfile: podText, shimProfile: shimText, logPath: ""} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const script = `n=0; while [ ! -e "$1" ]; do n=$((n+1)); [ "$n" -le 1200 ] || exit 1; /bin/sleep 0.1; done; echo after-confinement; exec /bin/sleep 120`
	proc := supervisor.NewShimProcess(supervisor.PosixSpawner{PressureKill: true}, supervisor.KqueueReaper{},
		supervisor.SpawnSpec{Path: shim, Argv: []string{shim, supervisor.ShimModeServe}, Env: []string{}, Dir: e.dataVol},
		supervisor.ShimLaunch{
			Spec: supervisor.ShimSpec{
				Container: "c", Dir: dir, LogPath: logPath, ShimProfile: shimProfile,
				Launch: []string{"-1", "-1", "-", "-", "-", podProfile, "/bin/bash", "-c", script, "bash", release},
				Env:    baselineProbeEnv(), ExecDir: e.dataVol,
			},
			Dialer:    supervisor.UnixShimDialer{},
			ProcStart: supervisor.ProcStartTimeNano,
			Kill:      supervisor.SignalGroup,
		})
	ctx, cancel := context.WithCancel(context.Background())
	err = proc.Start(ctx)
	pgid := proc.PID()
	t.Cleanup(func() {
		if pgid > 1 {
			_ = supervisor.SignalGroup(pgid, syscall.SIGKILL)
		}
		cancel()
	})
	return proc, logPath, err
}

// execInShim runs argv as an exec session and returns its stdout. A non-zero
// exit is an error that carries the session's stderr.
func execInShim(ctx context.Context, conn *supervisor.ShimConn, argv ...string) (string, error) {
	st, err := conn.Exec(ctx)
	if err != nil {
		return "", err
	}
	if err := st.Send(&runtimev1.ExecRequest{Container: "c", Command: argv}); err != nil {
		return "", err
	}
	if err := st.CloseSend(); err != nil {
		return "", err
	}
	return awaitSessionExit(st.Recv)
}

// execTTYInShim runs argv as an exec session on a terminal, which reaches the
// shim through its second pre-bound socket.
func execTTYInShim(ctx context.Context, conn *supervisor.ShimConn, argv ...string) error {
	master, slave, err := execsession.OpenPTY()
	if err != nil {
		return err
	}
	defer func() { _ = master.Close() }()
	st, err := conn.ExecTTY(ctx, slave)
	_ = slave.Close()
	if err != nil {
		return err
	}
	if err := st.Send(&runtimev1.ExecRequest{Container: "c", Tty: true, Command: argv}); err != nil {
		return err
	}
	// Drained so the session never blocks on its terminal; ends at the close.
	go func() { _, _ = io.Copy(io.Discard, master) }()
	_, err = awaitSessionExit(st.Recv)
	return err
}

// awaitSessionExit collects an exec stream until the session's exit.
func awaitSessionExit(recv func() (*runtimev1.ExecResponse, error)) (string, error) {
	var stdout, stderr strings.Builder
	for {
		resp, err := recv()
		if err != nil {
			return stdout.String(), fmt.Errorf("the exec stream ended without an exit: %w (stderr %q)", err, stderr.String())
		}
		stdout.Write(resp.GetStdout())
		stderr.Write(resp.GetStderr())
		if exit := resp.GetExit(); exit != nil {
			if code := exit.GetExitCode(); code != 0 {
				return stdout.String(), fmt.Errorf("the session exited %d (stderr %q)", code, stderr.String())
			}
			return stdout.String(), nil
		}
	}
}

// awaitLogLine waits until a line of the log at path ends with suffix.
func awaitLogLine(ctx context.Context, path, suffix string) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), suffix+"\n") {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("no log line ending %q: %w; the log holds %q", suffix, ctx.Err(), data)
		case <-tick.C:
		}
	}
}

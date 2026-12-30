//go:build darwin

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

// Command baselineprobe makes one attempt at one network or Mach target and
// prints what the kernel or launchd answered. TestClassBaselineReachNet runs it
// twice per target: under the pod profile, and unconfined as the control.
//
//	baselineprobe mach <name>                               bootstrap look-up only, no message is sent
//	baselineprobe connect tcp4|tcp6|udp4|udp6 <ip> <port> <scope>
//	baselineprobe sendto udp4|udp6 <ip> <port> <scope>
//	baselineprobe bind tcp4|tcp6|udp4|udp6 <ip>
//	baselineprobe listen tcp4|tcp6                          listen(2) on a socket that was never bound
//	baselineprobe accept tcp4|tcp6 <ip>                     bind, listen, dial itself, accept
//	baselineprobe socket raw4|raw6|system
//	baselineprobe unixconnect stream|dgram <path>           connect(2) only, nothing is written
//	baselineprobe unixbind stream|dgram <path>
//
// It prints one line, "RESULT <stage> <code>": the call that failed and its
// errno (for mach, the bootstrap return code), or "RESULT done 0". It exits 0
// whenever it printed that line and 2 on a usage error.
package main

/*
#include <stdlib.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

static int k3sm_look_up(const char *name) {
	mach_port_t port = MACH_PORT_NULL;
	kern_return_t kr = bootstrap_look_up(bootstrap_port, name, &port);
	if (kr == KERN_SUCCESS) {
		mach_port_deallocate(mach_task_self(), port);
	}
	return (int)kr;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// sysprotoControl is SYSPROTO_CONTROL (<sys/sys_domain.h>).
const sysprotoControl = 2

// ioTimeoutSec bounds the wait for a datagram's echo and for a connection.
const ioTimeoutSec = 5

func main() {
	args := os.Args[1:]
	if len(args) < 2 {
		usage()
	}
	var stage string
	var err error
	switch op, rest := args[0], args[1:]; {
	case op == "mach" && len(rest) == 1:
		name := C.CString(rest[0])
		defer C.free(unsafe.Pointer(name))
		if kr := int(C.k3sm_look_up(name)); kr != 0 {
			report("lookup", kr)
			return
		}
	case op == "connect" && len(rest) == 4:
		stage, err = connect(rest[0], sockaddr(rest[1], rest[2], rest[3]))
	case op == "sendto" && len(rest) == 4:
		stage, err = sendto(rest[0], sockaddr(rest[1], rest[2], rest[3]))
	case op == "bind" && len(rest) == 2:
		stage, err = bind(rest[0], sockaddr(rest[1], "0", "0"))
	case op == "listen" && len(rest) == 1:
		stage, err = listenUnbound(rest[0])
	case op == "accept" && len(rest) == 2:
		stage, err = accept(rest[0], rest[1])
	case op == "socket" && len(rest) == 1:
		stage, err = create(rest[0])
	case op == "unixconnect" && len(rest) == 2:
		stage, err = unixSocket(rest[0], func(fd int) (string, error) {
			return "connect", unix.Connect(fd, &unix.SockaddrUnix{Name: rest[1]})
		})
	case op == "unixbind" && len(rest) == 2:
		stage, err = unixSocket(rest[0], func(fd int) (string, error) {
			if err := unix.Bind(fd, &unix.SockaddrUnix{Name: rest[1]}); err != nil {
				return "bind", err
			}
			return "unlink", unix.Unlink(rest[1])
		})
	default:
		usage()
	}
	if err == nil {
		report("done", 0)
		return
	}
	var errno unix.Errno
	if !errors.As(err, &errno) {
		fmt.Fprintf(os.Stderr, "baselineprobe: %s: %v\n", stage, err)
		os.Exit(2)
	}
	report(stage, int(errno))
}

func usage() {
	// Not the arguments themselves: they can be host addresses.
	fmt.Fprintf(os.Stderr, "baselineprobe: bad arguments (%d given)\n", len(os.Args)-1)
	os.Exit(2)
}

func report(stage string, code int) { fmt.Printf("RESULT %s %d\n", stage, code) }

// sockaddr parses a numeric address, port and IPv6 scope id.
func sockaddr(ip, port, scope string) unix.Sockaddr {
	addr, aerr := netip.ParseAddr(ip)
	p, perr := strconv.ParseUint(port, 10, 16)
	s, serr := strconv.ParseUint(scope, 10, 32)
	if aerr != nil || perr != nil || serr != nil {
		usage()
	}
	if addr.Is4() {
		return &unix.SockaddrInet4{Port: int(p), Addr: addr.As4()}
	}
	return &unix.SockaddrInet6{Port: int(p), ZoneId: uint32(s), Addr: addr.As16()}
}

// inet creates a socket of the named network, with a receive timeout.
func inet(network string) (int, error) {
	domain, typ := unix.AF_INET, unix.SOCK_STREAM
	if strings.HasSuffix(network, "6") {
		domain = unix.AF_INET6
	}
	if strings.HasPrefix(network, "udp") {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(domain, typ, 0)
	if err != nil {
		return -1, err
	}
	return fd, unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: ioTimeoutSec})
}

// connect connects, and for a datagram socket also exchanges one datagram with
// the test's echo listener: a UDP connect puts nothing on the wire.
func connect(network string, to unix.Sockaddr) (string, error) {
	fd, err := inet(network)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Connect(fd, to); err != nil {
		return "connect", err
	}
	if strings.HasPrefix(network, "tcp") {
		return "", nil
	}
	if _, err := unix.Write(fd, []byte("probe")); err != nil {
		return "write", err
	}
	_, err = unix.Read(fd, make([]byte, 16))
	return "read", err
}

// sendto is the unconnected datagram route, which never calls connect(2).
func sendto(network string, to unix.Sockaddr) (string, error) {
	fd, err := inet(network)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Sendto(fd, []byte("probe"), 0, to); err != nil {
		return "sendto", err
	}
	_, _, err = unix.Recvfrom(fd, make([]byte, 16), 0)
	return "recvfrom", err
}

func bind(network string, at unix.Sockaddr) (string, error) {
	fd, err := inet(network)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(fd) }()
	return "bind", unix.Bind(fd, at)
}

func listenUnbound(network string) (string, error) {
	fd, err := inet(network)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(fd) }()
	return "listen", unix.Listen(fd, 1)
}

func accept(network, ip string) (string, error) {
	fd, err := inet(network)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Bind(fd, sockaddr(ip, "0", "0")); err != nil {
		return "bind", err
	}
	if err := unix.Listen(fd, 1); err != nil {
		return "listen", err
	}
	self, err := unix.Getsockname(fd)
	if err != nil {
		return "getsockname", err
	}
	// A wildcard listener is dialled at the loopback address of its family.
	switch sa := self.(type) {
	case *unix.SockaddrInet4:
		sa.Addr = [4]byte{127, 0, 0, 1}
	case *unix.SockaddrInet6:
		sa.Addr = [16]byte{15: 1}
	}
	client, err := inet(network)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(client) }()
	if err := unix.Connect(client, self); err != nil {
		return "dial", err
	}
	conn, _, err := unix.Accept(fd)
	if err != nil {
		return "accept", err
	}
	return "close", unix.Close(conn)
}

func create(kind string) (string, error) {
	var domain, typ, proto int
	switch kind {
	case "raw4":
		domain, typ, proto = unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP
	case "raw6":
		domain, typ, proto = unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6
	case "system":
		domain, typ, proto = unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl
	default:
		usage()
	}
	fd, err := unix.Socket(domain, typ, proto)
	if err != nil {
		return "socket", err
	}
	return "close", unix.Close(fd)
}

func unixSocket(kind string, use func(fd int) (string, error)) (string, error) {
	typ := unix.SOCK_STREAM
	if kind == "dgram" {
		typ = unix.SOCK_DGRAM
	}
	fd, err := unix.Socket(unix.AF_UNIX, typ, 0)
	if err != nil {
		return "socket", err
	}
	defer func() { _ = unix.Close(fd) }()
	return use(fd)
}

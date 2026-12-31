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

package runtime

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// scriptedPFStream feeds PortForward a fixed list of frames and then ends the
// stream with an error, so the RPC returns on its own and no test waits on a
// clock. PortForward serializes Send and joins its readers before it returns, so
// got needs no lock.
type scriptedPFStream struct {
	grpc.ServerStream
	ctx  context.Context
	reqs []*runtimev1.PortForwardRequest
	got  []*runtimev1.PortForwardResponse
}

func (s *scriptedPFStream) Context() context.Context { return s.ctx }

func (s *scriptedPFStream) Send(resp *runtimev1.PortForwardResponse) error {
	s.got = append(s.got, resp)
	return nil
}

func (s *scriptedPFStream) Recv() (*runtimev1.PortForwardRequest, error) {
	if len(s.reqs) == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	req := s.reqs[0]
	s.reqs = s.reqs[1:]
	return req, nil
}

// TestPortForwardRefusesDeniedLocalPortOnLoopback pins that the unconfined daemon
// does not dial, for a port-forward client, a local port the pod's own sandbox
// profile denies. It matters where the pod's address is the node's loopback
// address: there "the pod's port" is any host listener's port.
func TestPortForwardRefusesDeniedLocalPortOnLoopback(t *testing.T) {
	const podID = "pod-pf-denied"
	const deniedPort = 12379
	profile := func(ports ...uint32) *runtimev1.SandboxProfile {
		return &runtimev1.SandboxProfile{AllowNetwork: true, DeniedLocalPorts: ports}
	}
	newPod := func(ip string, sp *runtimev1.SandboxProfile) *pod {
		return &pod{box: &runtimev1.PodBox{PodId: podID, SandboxProfile: sp}, podIP: ip}
	}
	// forward runs one PortForward over a fresh runtime holding p, opening one
	// connection per port (ids from 1), and returns the replies and daemon log.
	forward := func(t *testing.T, p *pod, ports ...int32) ([]*runtimev1.PortForwardResponse, string) {
		t.Helper()
		logs := &lockedBuffer{}
		cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
		rt := newTestRuntimeCfg(t, cfg, Deps{})
		rt.mu.Lock()
		rt.pods[podID] = p
		rt.mu.Unlock()
		t.Cleanup(func() {
			rt.mu.Lock()
			defer rt.mu.Unlock()
			delete(rt.pods, podID)
		})
		st := &scriptedPFStream{ctx: t.Context()}
		for i, port := range ports {
			st.reqs = append(st.reqs, &runtimev1.PortForwardRequest{PodId: podID, Port: port, ConnectionId: uint64(i + 1)})
		}
		if err := rt.PortForward(st); err != io.ErrUnexpectedEOF {
			t.Fatalf("PortForward = %v, want the scripted end of stream", err)
		}
		return st.got, logs.String()
	}
	// wantRefusal asserts resp is the fixed refusal and gives nothing away.
	wantRefusal := func(t *testing.T, resp *runtimev1.PortForwardResponse) {
		t.Helper()
		if got := codes.Code(resp.GetError().GetCode()); got != codes.PermissionDenied {
			t.Fatalf("reply code = %v (%q), want PermissionDenied", got, resp.GetError().GetMessage())
		}
		if !resp.GetClose() {
			t.Error("a refused connection was not closed")
		}
		msg := resp.GetError().GetMessage()
		if msg != portForwardRefusedSentence {
			t.Errorf("client message = %q, want the fixed sentence", msg)
		}
		if strings.ContainsAny(msg, "0123456789/") || strings.Contains(msg, "denied_local_ports") {
			t.Errorf("client message %q carries a port, an address, a path or a profile field", msg)
		}
	}

	cases := []struct {
		name    string
		ip      string
		profile *runtimev1.SandboxProfile
		refused bool
		logHas  string
	}{
		{name: "loopback, denied port", ip: "127.0.0.1", profile: profile(2381, deniedPort), refused: true, logHas: "denies this local port"},
		{name: "loopback, other port", ip: "127.0.0.1", profile: profile(2381)},
		{name: "loopback, empty list", ip: "127.0.0.1", profile: profile()},
		{name: "another 127/8 address", ip: "127.1.2.3", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "IPv6 loopback", ip: "::1", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "IPv6 loopback, other port", ip: "::1", profile: profile(2381)},
		{name: "IPv4-mapped loopback", ip: "::ffff:127.0.0.1", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "IPv4 unspecified", ip: "0.0.0.0", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "IPv6 unspecified", ip: "::", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "IPv6 unspecified with a zone", ip: "::%lo0", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "a name, not an address", ip: "localhost", profile: profile(deniedPort), refused: true, logHas: "denies this local port"},
		{name: "pod address, same port number", ip: "10.42.0.7", profile: profile(deniedPort)},
		{name: "IPv6 pod address, same port number", ip: "fd00::7", profile: profile(deniedPort)},
		{name: "loopback, no profile", ip: "127.0.0.1", refused: true, logHas: "no sandbox profile"},
		{name: "loopback, malformed list", ip: "127.0.0.1", profile: profile(70000), refused: true, logHas: "70000"},
		{name: "pod address, no profile", ip: "10.42.0.7"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newPod(tc.ip, tc.profile)
			if err := checkPortForward(p, deniedPort); (err != nil) != tc.refused {
				t.Fatalf("checkPortForward = %v, want refused = %v", err, tc.refused)
			}
			if !tc.refused {
				return // the RPC would dial; the listener subtest below covers that
			}
			got, logs := forward(t, p, deniedPort)
			if len(got) != 1 {
				t.Fatalf("got %d replies, want 1: %v", len(got), got)
			}
			wantRefusal(t, got[0])
			if !strings.Contains(logs, tc.logHas) || !strings.Contains(logs, strconv.Itoa(deniedPort)) {
				t.Errorf("daemon log %q does not name the port and %q", logs, tc.logHas)
			}
		})
	}

	// The check is per connection, not per stream: an allowed port is dialed, and
	// a denied one opened later on the same stream is still refused.
	t.Run("allowed listener, then a denied port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		open := ln.Addr().(*net.TCPAddr).Port
		denied := open - 1 // any port but the listener's; it is never dialed

		got, _ := forward(t, newPod("127.0.0.1", profile(uint32(denied))), int32(open), int32(denied))
		var refusals int
		for _, resp := range got {
			switch resp.GetConnectionId() {
			case 1:
				if resp.GetError() != nil {
					t.Errorf("the allowed port was not dialed: %v", resp.GetError())
				}
			case 2:
				refusals++
				wantRefusal(t, resp)
			}
		}
		if refusals != 1 {
			t.Errorf("got %d replies for the denied port, want 1", refusals)
		}
	})
}

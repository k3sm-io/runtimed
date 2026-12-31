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

// scriptedPFStream feeds PortForward a fixed list of frames, runs beforeEnd (when
// set) and then ends the stream with an error, so the RPC returns on its own and
// no test waits on a clock. By the time beforeEnd runs, every frame has been
// handled. PortForward serializes Send and joins its readers before it returns,
// so got needs no lock once it has.
type scriptedPFStream struct {
	grpc.ServerStream
	ctx       context.Context
	reqs      []*runtimev1.PortForwardRequest
	got       []*runtimev1.PortForwardResponse
	onSend    func(*runtimev1.PortForwardResponse)
	beforeEnd func()
}

func (s *scriptedPFStream) Context() context.Context { return s.ctx }

func (s *scriptedPFStream) Send(resp *runtimev1.PortForwardResponse) error {
	s.got = append(s.got, resp)
	if s.onSend != nil {
		s.onSend(resp)
	}
	return nil
}

func (s *scriptedPFStream) Recv() (*runtimev1.PortForwardRequest, error) {
	if len(s.reqs) == 0 {
		if s.beforeEnd != nil {
			s.beforeEnd()
		}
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
	frame := func(id uint64, port int32, data string) *runtimev1.PortForwardRequest {
		return &runtimev1.PortForwardRequest{PodId: podID, Port: port, ConnectionId: id, Data: []byte(data)}
	}
	// forward runs one PortForward of st's frames over a fresh runtime holding p,
	// and returns the replies and the daemon log.
	forward := func(t *testing.T, p *pod, st *scriptedPFStream) ([]*runtimev1.PortForwardResponse, string) {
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
		st.ctx = t.Context()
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
			got, logs := forward(t, p, &scriptedPFStream{reqs: []*runtimev1.PortForwardRequest{frame(1, deniedPort, "")}})
			if len(got) != 1 {
				t.Fatalf("got %d replies, want 1: %v", len(got), got)
			}
			wantRefusal(t, got[0])
			if !strings.Contains(logs, tc.logHas) || !strings.Contains(logs, strconv.Itoa(deniedPort)) {
				t.Errorf("daemon log %q does not name the port and %q", logs, tc.logHas)
			}
		})
	}

	// A refused connection costs one log line and one reply however many frames
	// follow it, whatever port they name. A close frees the id, and the next frame
	// for it is a new connection with its own check.
	t.Run("later frames of a refused connection", func(t *testing.T) {
		closeFrame := frame(1, deniedPort, "")
		closeFrame.Close = true
		got, logs := forward(t, newPod("127.0.0.1", profile(deniedPort)), &scriptedPFStream{reqs: []*runtimev1.PortForwardRequest{
			frame(1, deniedPort, "a"),
			frame(1, deniedPort, "b"),
			frame(1, deniedPort+1, "c"),
			closeFrame,
			frame(1, deniedPort, "d"),
			frame(1, deniedPort, "e"),
		}})
		if len(got) != 2 {
			t.Fatalf("got %d replies, want one per opened connection (2): %v", len(got), got)
		}
		for _, resp := range got {
			wantRefusal(t, resp)
		}
		if n := strings.Count(logs, "port-forward refused"); n != 2 {
			t.Errorf("daemon logged %d refusals, want 2: %s", n, logs)
		}
	})

	// The check is per connection, not per stream: an allowed port carries bytes
	// both ways while a denied one on the same stream is refused.
	t.Run("allowed listener beside a denied port", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer ln.Close()
		open := ln.Addr().(*net.TCPAddr).Port
		denied := open - 1 // any port but the listener's; it is never dialed

		drained := make(chan struct{}, 1) // the daemon relayed the pod's end of stream
		var podSide net.Conn
		st := &scriptedPFStream{
			reqs: []*runtimev1.PortForwardRequest{
				frame(1, int32(open), "ping"),
				frame(2, int32(denied), "x"),
				frame(2, int32(denied), "y"),
			},
			onSend: func(resp *runtimev1.PortForwardResponse) {
				if resp.GetConnectionId() == 1 && resp.GetClose() {
					select {
					case drained <- struct{}{}:
					default:
					}
				}
			},
		}
		st.beforeEnd = func() {
			// A connection of the test's own queues behind the daemon's, so Accept
			// returns even when the daemon never dialed, and the peer address tells
			// the two apart.
			own, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatalf("dial the listener: %v", err)
			}
			defer own.Close()
			podSide, err = ln.Accept()
			if err != nil {
				t.Fatalf("accept: %v", err)
			}
			if podSide.RemoteAddr().String() == own.LocalAddr().String() {
				_ = podSide.Close()
				t.Fatal("the daemon never dialed the allowed port")
			}
			if _, err := podSide.Write([]byte("pong")); err != nil {
				t.Fatalf("write to the client: %v", err)
			}
			if err := podSide.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatalf("end the pod's stream: %v", err)
			}
			<-drained
		}

		got, logs := forward(t, newPod("127.0.0.1", profile(uint32(denied))), st)
		defer podSide.Close()
		// PortForward closed its side when it returned, so this read ends.
		sent, err := io.ReadAll(podSide)
		if err != nil || string(sent) != "ping" {
			t.Errorf("the pod's listener read %q, %v; want %q", sent, err, "ping")
		}
		var back []byte
		var refusals int
		for _, resp := range got {
			switch resp.GetConnectionId() {
			case 1:
				if resp.GetError() != nil {
					t.Errorf("the allowed port was refused: %v", resp.GetError())
				}
				back = append(back, resp.GetData()...)
			case 2:
				refusals++
				wantRefusal(t, resp)
			}
		}
		if string(back) != "pong" {
			t.Errorf("the client read %q through the forward, want %q", back, "pong")
		}
		if n := strings.Count(logs, "port-forward refused"); refusals != 1 || n != 1 {
			t.Errorf("the denied port got %d replies and %d log lines, want 1 and 1", refusals, n)
		}
	})
}

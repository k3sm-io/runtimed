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
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"k3sm.io/runtimed/pkg/supervisor"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"
)

const (
	// noSuchPid is above darwin's highest pid, so no process ever has it.
	noSuchPid = 999999
	// shimMarker is in every failure these tests plant on the shim route.
	shimMarker = "PLANTED-SHIM-MARKER"
	// plantedExecShim is the helper path a real shim's failed start names.
	plantedExecShim = "/planted/libexec/k3sm-execshim"
)

// errShimStart is what a shim answers when it cannot start a session.
func errShimStart() error {
	return status.Errorf(codes.Internal, "exec: start: fork/exec %s: %s", plantedExecShim, shimMarker)
}

// fakeExecShim is a ContainerShim whose Exec runs exec after the first frame.
type fakeExecShim struct {
	shimv1.UnimplementedContainerShimServer
	exec func(shimv1.ContainerShim_ExecServer) error

	mu       sync.Mutex
	commands [][]string
}

func (s *fakeExecShim) Status(context.Context, *shimv1.StatusRequest) (*shimv1.StatusResponse, error) {
	return &shimv1.StatusResponse{ApiVersion: shimv1.APIVersion, ShimPid: noSuchPid, ChildPid: noSuchPid, Running: true}, nil
}

func (s *fakeExecShim) Exec(stream shimv1.ContainerShim_ExecServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.commands = append(s.commands, first.GetCommand())
	s.mu.Unlock()
	return s.exec(stream)
}

// fakeShimDialer dials the listener standing in for each shim socket path, or
// fails with the error planted for it.
type fakeShimDialer struct {
	mu    sync.Mutex
	addrs map[string]string // shim socket path -> listener path
	fails map[string]error
}

func (d *fakeShimDialer) DialShim(ctx context.Context, path string) (net.Conn, int, error) {
	d.mu.Lock()
	addr, err := d.addrs[path], d.fails[path]
	d.mu.Unlock()
	if err != nil {
		return nil, 0, err
	}
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "unix", addr)
	return conn, noSuchPid, err
}

func (d *fakeShimDialer) fail(path string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.fails[path] = errors.New(shimMarker)
}

// shimExecPod is an execArgvPod whose container is served by a fake shim.
type shimExecPod struct {
	*execArgvPod
	shim   *fakeExecShim
	dialer *fakeShimDialer
	conn   *supervisor.ShimConn
	srv    *grpc.Server
	dir    string // the shim dir the daemon knows, under its shim root
}

// shortSocketDir returns a new directory under /tmp in which a unix socket called
// name can be bound, and removes it at test end. It skips the test where there is
// none, as in a sandbox that denies /tmp: $TMPDIR there can be too long to bind in.
func shortSocketDir(t *testing.T, name string) string {
	t.Helper()
	const sunPathMax = 104 // darwin's sun_path size, terminator included
	dir, err := os.MkdirTemp("/tmp", "shim")
	if err != nil {
		t.Skipf("no short socket directory (a unix socket path must be under %d bytes): %v", sunPathMax, err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if n := len(filepath.Join(dir, name)); n >= sunPathMax {
		t.Skipf("the socket path is %d bytes; a unix socket path must be under %d bytes", n, sunPathMax)
	}
	return dir
}

// newShimExecPod creates a running pod with the image program /bin/tool and
// puts its container behind a real ShimConn to a fake shim, as AttachPod does
// for a shim it reconnects to. The listeners sit in a short temp dir (sun_path
// is 104 bytes) and stand in for the sockets of a dir under the shim root.
func newShimExecPod(t *testing.T, cfg Config, run func(shimv1.ContainerShim_ExecServer) error) *shimExecPod {
	t.Helper()
	p := newExecArgvPodCfg(t, cfg, map[string]string{"bin/tool": imageScript}, nil, nil)
	socks := shortSocketDir(t, "s")
	listen := func(name string) net.Listener {
		t.Helper()
		lis, err := net.Listen("unix", filepath.Join(socks, name))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = lis.Close() })
		return lis
	}
	rpc, pty := listen("s"), listen("p")
	dir := filepath.Join(p.rt.shimRoot(), "deadbeef")
	sp := &shimExecPod{
		execArgvPod: p,
		shim:        &fakeExecShim{exec: run},
		dialer: &fakeShimDialer{
			addrs: map[string]string{
				supervisor.ShimSockPath(dir):    rpc.Addr().String(),
				supervisor.ShimPtySockPath(dir): pty.Addr().String(),
			},
			fails: map[string]error{},
		},
		srv: grpc.NewServer(),
		dir: dir,
	}
	shimv1.RegisterContainerShimServer(sp.srv, sp.shim)
	go func() { _ = sp.srv.Serve(rpc) }()
	t.Cleanup(sp.srv.Stop)
	go func() {
		for {
			conn, err := pty.Accept()
			if err != nil {
				return
			}
			_ = supervisor.RecvHandoff(conn.(*net.UnixConn), func(_ byte, _ string, f *os.File) bool {
				_ = f.Close()
				return true
			})
			_ = conn.Close()
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, st, err := supervisor.ConnectShim(ctx, sp.dialer, supervisor.ShimIdentity{Container: "main", Dir: dir, Pid: noSuchPid}, nil)
	if err != nil {
		t.Fatalf("ConnectShim: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sp.conn = conn
	proc, err := supervisor.AdoptShim(ctx, newBlockingWaiter(), conn, st)
	if err != nil {
		t.Fatalf("AdoptShim: %v", err)
	}
	pd, ok := p.rt.lookupPod(p.podID)
	if !ok {
		t.Fatalf("pod %s not found", p.podID)
	}
	pd.mu.Lock()
	defer pd.mu.Unlock()
	for i, c := range pd.containers {
		if c.name == "main" {
			next := *c
			next.proc = proc
			pd.containers[i] = &next
			return sp
		}
	}
	t.Fatal("the pod has no container main")
	return nil
}

// loseShim makes the shim unreachable and waits until the connection reports it.
func (p *shimExecPod) loseShim(t *testing.T) {
	t.Helper()
	p.dialer.fail(supervisor.ShimSockPath(p.dir))
	p.srv.Stop()
	// Each Status blocks until gRPC has an answer. One sent before the client saw
	// the stop fails with the broken transport; one sent after it waits for the
	// redial, which fails with the planted error. The go test timeout is the guard.
	for {
		_, err := p.conn.Status(context.Background())
		if err == nil {
			t.Fatal("a stopped shim answered Status")
		}
		if strings.Contains(err.Error(), shimMarker) {
			return
		}
	}
}

// TestExecViaShimFailureHidesHostPaths pins that an exec on a shim-backed
// container, the route a production container takes, replies with the fixed
// sentence of the daemon-spawned route: the shim's socket, the exec-shim binary
// and the program's rootfs path stay in the daemon's one Warn line.
func TestExecViaShimFailureHidesHostPaths(t *testing.T) {
	const (
		unprepared = `exec of "/bin/tool" could not be prepared; the daemon log has the cause`
		lost       = `exec of "/bin/tool" ended before its exit status was reported; the daemon log has the cause`
	)
	startFails := func(shimv1.ContainerShim_ExecServer) error { return errShimStart() }
	cases := []struct {
		name    string
		tty     bool
		run     func(shimv1.ContainerShim_ExecServer) error
		setup   func(t *testing.T, p *shimExecPod)
		want    string
		logs    func(p *shimExecPod) string // the host path the log line keeps
		reached bool                        // the shim read the request
	}{
		{
			name:  "shim_unreachable",
			run:   startFails,
			setup: func(t *testing.T, p *shimExecPod) { p.loseShim(t) },
			want:  unprepared,
			logs:  func(p *shimExecPod) string { return supervisor.ShimSockPath(p.dir) },
		},
		{
			name:    "session_start_fails",
			run:     startFails,
			want:    unprepared,
			logs:    func(*shimExecPod) string { return plantedExecShim },
			reached: true,
		},
		{
			name: "session_lost_after_output",
			run: func(s shimv1.ContainerShim_ExecServer) error {
				if err := s.Send(&runtimev1.ExecResponse{Stdout: []byte("hi")}); err != nil {
					return err
				}
				return errShimStart()
			},
			want:    lost,
			logs:    func(*shimExecPod) string { return plantedExecShim },
			reached: true,
		},
		{
			name: "tty_hand_off_unreachable",
			tty:  true,
			run:  startFails,
			setup: func(_ *testing.T, p *shimExecPod) {
				p.dialer.fail(supervisor.ShimPtySockPath(p.dir))
			},
			want: unprepared,
			logs: func(p *shimExecPod) string { return supervisor.ShimPtySockPath(p.dir) },
		},
		{
			name:    "tty_session_start_fails",
			tty:     true,
			run:     startFails,
			want:    unprepared,
			logs:    func(*shimExecPod) string { return plantedExecShim },
			reached: true,
		},
		{
			name: "tty_session_lost_after_start",
			tty:  true,
			run: func(s shimv1.ContainerShim_ExecServer) error {
				if err := s.SendHeader(metadata.Pairs(
					supervisor.ShimSessionPidKey, "999999", supervisor.ShimSessionStartKey, "1")); err != nil {
					return err
				}
				return errShimStart()
			},
			want:    lost,
			logs:    func(*shimExecPod) string { return plantedExecShim },
			reached: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
			p := newShimExecPod(t, cfg, tc.run)
			if tc.setup != nil {
				tc.setup(t, p)
			}
			before, wraps := logs.String(), p.wrapCalls()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			st := newFakeExecStream(ctx)
			st.feed(&runtimev1.ExecRequest{PodId: p.podID, Command: []string{"/bin/tool"}, Tty: tc.tty})
			st.closeSend()
			err := p.rt.Exec(st)
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("Exec error = %v, want %v", err, codes.Unavailable)
			}
			msg := status.Convert(err).Message()
			if msg != tc.want {
				t.Errorf("reply = %q, want %q", msg, tc.want)
			}
			for _, leak := range []string{p.rt.cache.Root(), p.rootfs, p.rt.shimRoot(), plantedExecShim, shimMarker} {
				if strings.Contains(msg, leak) {
					t.Errorf("reply %q names %q", msg, leak)
				}
			}
			assertLoggedOnce(t, strings.TrimPrefix(logs.String(), before), shimMarker,
				[]string{tc.logs(p), p.podID, "container=main"})

			// The request took the shim route, with the resolved program.
			if got := p.wrapCalls(); got != wraps {
				t.Errorf("the daemon wrapped %d commands itself, want none", got-wraps)
			}
			p.shim.mu.Lock()
			defer p.shim.mu.Unlock()
			if got := len(p.shim.commands) == 1; got != tc.reached {
				t.Fatalf("shim read %v, want a request: %v", p.shim.commands, tc.reached)
			}
			if want := filepath.Join(p.rootfs, "bin/tool"); tc.reached && p.shim.commands[0][0] != want {
				t.Errorf("shim was sent %q, want %q", p.shim.commands[0][0], want)
			}
		})
	}
}

// TestExecViaShimClientGoneIsNotAFailure pins that a client that hangs up on a
// shim-served session ends it as cancelled, with no "exec failed" line.
func TestExecViaShimClientGoneIsNotAFailure(t *testing.T) {
	logs := &lockedBuffer{}
	cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	entered := make(chan struct{})
	p := newShimExecPod(t, cfg, func(s shimv1.ContainerShim_ExecServer) error {
		close(entered)
		<-s.Context().Done()
		return s.Context().Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	st := newFakeExecStream(ctx)
	st.feed(&runtimev1.ExecRequest{PodId: p.podID, Command: []string{"/bin/tool"}})
	done := make(chan error, 1)
	go func() { done <- p.rt.Exec(st) }()
	// The go test timeout is the guard on both waits.
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("Exec = %v before the session reached the shim", err)
	}
	cancel()
	if err := <-done; status.Code(err) != codes.Canceled {
		t.Errorf("Exec = %v, want %v", err, codes.Canceled)
	}
	if out := logs.String(); strings.Contains(out, "exec failed") {
		t.Errorf("a client hang-up was logged as a failure:\n%s", out)
	}
}

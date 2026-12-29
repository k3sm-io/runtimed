//go:build k3sm_flag_pod_connect && darwin && cgo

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

package execshim

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// The test binary plays three other processes, chosen by its arguments.
const (
	roleShim   = "session-shim"   // the resident shim, minus its container and its confinement
	roleDaemon = "session-daemon" // a node daemon that opens a session and stays attached
	roleExec   = "session-exec"   // the binary's name when the shim runs it in exec mode
)

func init() { testRoles = append(testRoles, sessionRole) }

// sessionRole runs the role this process was started for, if any.
func sessionRole() (int, bool) {
	var err error
	switch {
	case filepath.Base(os.Args[0]) == roleExec:
		err = execRole(os.Args[2:]) // after the mode
	case len(os.Args) == 3 && os.Args[1] == roleShim:
		err = shimRole(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == roleDaemon:
		err = daemonRole(os.Args[2], os.Args[3])
	default:
		return 0, false
	}
	fmt.Fprintln(os.Stderr, err)
	return 1, true
}

// execRole is exec mode. The real one refuses an unsandboxed process, so outside
// a sandbox the command is exec'd with the same environment and nothing else.
func execRole(args []string) error {
	if confined, err := selfSandboxed(); err == nil && confined {
		return RunExecSession(args[1], args[2], args[3:], args[0] == supervisor.LaunchSpecToken)
	}
	env, err := execSessionEnv(true, supervisor.LaunchSpecChildFD)
	if err != nil {
		return err
	}
	return unix.Exec(args[3], args[3:], env)
}

// shimRole serves ContainerShim on dir's sockets until it is killed.
func shimRole(dir string) error {
	start, _ := supervisor.ProcStartTimeNano(os.Getpid())
	s := &shimServer{
		spec: supervisor.ShimSpec{Container: "c", Dir: dir, ExecDir: "/", Env: []string{"PATH=/usr/bin:/bin"},
			Launch: []string{"-1", "-1", "-", "-", "-", "/pod.sb", "/bin/sleep"}},
		self: filepath.Join(dir, roleExec), pid: os.Getpid(), start: start,
		out: newRing(1), errs: newRing(1), handoffs: newHandoffStore(),
		sessions: map[int]struct{}{}, exited: make(chan struct{}), ext: newShimExtension(),
	}
	ptyLn, err := listen(supervisor.ShimPtySockPath(dir))
	if err != nil {
		return err
	}
	go s.acceptHandoffs(ptyLn)
	ln, err := listen(supervisor.ShimSockPath(dir))
	if err != nil {
		return err
	}
	s.grpc = grpc.NewServer(grpc.KeepaliveEnforcementPolicy(supervisor.ShimKeepaliveEnforcement))
	shimv1.RegisterContainerShimServer(s.grpc, s)
	fmt.Println("ready")
	return s.grpc.Serve(ln)
}

// daemonRole opens a session as the daemon does, attaches, prints the session
// once it has read its first output, and never returns.
func daemonRole(dir, shimPid string) error {
	pid, err := strconv.Atoi(shimPid)
	if err != nil {
		return err
	}
	conn, err := dialShim(dir, pid)
	if err != nil {
		return err
	}
	// The session: a counter in the background, then a shell loop that echoes
	// each line it reads with the terminal's size.
	st, err := openScript(conn, "shell", `i=0; while :; do i=$((i+1)); echo tick $i; /bin/sleep 0.05; done & while read l; do echo "got:$l:$(/bin/stty size)"; [ "$l" = quit ] && { kill %1; exit 7; }; done`)
	if err != nil {
		return err
	}
	a, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "shell", AttachmentId: "first", AllowInput: true, SeatClaim: takeWriter()})
	if err != nil {
		return err
	}
	if _, err := a.until("tick 3\r\n"); err != nil {
		return err
	}
	line, err := protojson.Marshal(st) // one line
	if err != nil {
		return err
	}
	fmt.Println(string(line))
	select {}
}

func takeWriter() *runtimev1.SessionSeatClaim {
	return &runtimev1.SessionSeatClaim{Name: wire.SeatWriter, Mode: runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE}
}

func endNamed(conn *supervisor.ShimConn, name, uid string) (*runtimev1.SessionStatus, error) {
	return conn.EndSession(context.Background(), &runtimev1.EndSessionRequest{PodId: "p1", Container: "c", Name: name, Uid: uid})
}

func dialShim(dir string, pid int) (*supervisor.ShimConn, error) {
	start, ok := supervisor.ProcStartTimeNano(pid)
	if !ok {
		return nil, fmt.Errorf("shim %d is gone", pid)
	}
	conn, _, err := supervisor.ConnectShim(context.Background(), supervisor.UnixShimDialer{},
		supervisor.ShimIdentity{Container: "c", Dir: dir, Pid: pid, StartUnixNano: start}, supervisor.ProcStartTimeNano)
	return conn, err
}

func openScript(conn *supervisor.ShimConn, name, script string) (*runtimev1.SessionStatus, error) {
	master, slave, err := execsession.OpenPTY()
	if err != nil {
		return nil, err
	}
	defer func() { _, _ = master.Close(), slave.Close() }()
	return conn.OpenTerminalSession(context.Background(), master, slave, "/bin/sh", &runtimev1.OpenSessionRequest{
		PodId: "p1", Container: "c", Name: name,
		Options: &runtimev1.OpenSessionRequest_Terminal{Terminal: &runtimev1.TerminalOptions{
			Command: []string{"sh", "-c", script}, Size: &runtimev1.TerminalSize{Width: 90, Height: 30}}},
	})
}

// remote is a client's end of an attach stream.
type remote struct {
	stream shimv1.ContainerShim_AttachSessionClient
	cancel context.CancelFunc
	first  *runtimev1.SessionAttached
	text   string // the output so far
	next   uint64 // the offset after it
	lost   uint64
	exit   *runtimev1.SessionEnded
	acked  uint64
}

func attachTo(conn *supervisor.ShimConn, start *runtimev1.AttachSessionStart) (*remote, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	st, err := conn.AttachSession(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	start.PodId, start.Container, start.Subject = "p1", "c", &runtimev1.SessionSubject{Username: "ann"}
	if err := st.Send(&runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{Start: start}}); err != nil {
		cancel()
		return nil, err
	}
	f, err := st.Recv()
	if err != nil {
		cancel()
		return nil, err
	}
	return &remote{stream: st, cancel: cancel, first: f.GetAttached(), next: f.GetAttached().GetOffset()}, nil
}

// read takes one frame.
func (a *remote) read() error {
	f, err := a.stream.Recv()
	if err != nil {
		return err
	}
	switch f := f.GetFrame().(type) {
	case *runtimev1.AttachSessionResponse_Data:
		if f.Data.GetOffset() != a.next {
			return fmt.Errorf("output at %d, want %d", f.Data.GetOffset(), a.next)
		}
		a.text += string(f.Data.GetData())
		a.next += uint64(len(f.Data.GetData()))
	case *runtimev1.AttachSessionResponse_Gap:
		a.lost += f.Gap.GetTo() - f.Gap.GetFrom()
		a.next = f.Gap.GetTo()
	case *runtimev1.AttachSessionResponse_Ack:
		a.acked = f.Ack.GetSequence()
	case *runtimev1.AttachSessionResponse_Exit:
		a.exit = f.Exit
	}
	return nil
}

// until reads to the first want and returns the text up to its end.
func (a *remote) until(want string) (string, error) {
	for !strings.Contains(a.text, want) {
		if err := a.read(); err != nil {
			return a.text, fmt.Errorf("waiting for %q after %q: %w", want, a.text, err)
		}
	}
	return a.text[:strings.Index(a.text, want)+len(want)], nil
}

func (a *remote) typeIn(seq uint64, s string) error {
	return a.stream.Send(inputFrame(seq, 0, s))
}

// startShimRole starts a shim process and returns its dir and pid.
func startShimRole(t *testing.T) (string, int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "ts") // short: the socket path must fit sun_path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := supervisor.CheckSunPath(supervisor.ShimSockPath(dir)); err != nil {
		t.Skip(err)
	}
	if err := os.Symlink(self, filepath.Join(dir, roleExec)); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, roleShim, dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stderr = os.Stderr
	readLine(t, cmd)
	return dir, cmd.Process.Pid
}

// readLine starts cmd, returns its first line, and kills it at the test's end.
func readLine(t *testing.T, cmd *exec.Cmd) []byte {
	t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadBytes('\n')
	if err != nil {
		t.Fatalf("%v: %v", cmd.Args[1:], err)
	}
	return line
}

// same reports whether pid is the process that began at start, and runs. One that
// has exited and awaits its reap does not.
func same(pid int, start int64) bool {
	table, _ := supervisor.ReadProcTable()
	return slices.ContainsFunc(table, func(e supervisor.ProcEntry) bool {
		return e.Pid == pid && e.StartUnixNano == start && !e.Zombie
	})
}

// awaitGone fails t unless pid stops being the process that began at start.
func awaitGone(t *testing.T, what string, pid int, start int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for same(pid, start) {
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("%s (pid %d) still runs", what, pid)
		}
	}
}

// TestSessionSurvivesTheDaemon is the assumption the design rests on, with four
// real processes: a shim, a daemon that opens a session and attaches, the
// session itself, and this test as the next daemon. The first daemon is killed.
// The session keeps its process, its output keeps coming with none missing, and
// it takes input and a new size from the next daemon.
func TestSessionSurvivesTheDaemon(t *testing.T) {
	dir, shim := startShimRole(t)
	self, _ := os.Executable()
	daemon := exec.Command(self, roleDaemon, dir, strconv.Itoa(shim))
	daemon.Stderr = os.Stderr
	line := readLine(t, daemon)
	var opened runtimev1.SessionStatus
	if err := protojson.Unmarshal(line, &opened); err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	if c := opened.GetTerminal().GetOptions().GetCommand(); len(c) != 3 || c[0] != "sh" {
		t.Errorf("the status shows the command %q, want it as it was asked for", c)
	}
	pid, start := int(opened.GetPid()), opened.GetStartUnixNano()
	if !same(pid, start) {
		t.Fatalf("session %d is not running", pid)
	}

	if err := daemon.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = daemon.Wait()

	conn, err := dialShim(dir, shim)
	if err != nil {
		t.Fatalf("the next daemon: %v", err)
	}
	defer conn.Close()
	st, err := conn.Status(context.Background())
	if err != nil || len(st.GetSessions()) != 1 {
		t.Fatalf("status = %v, %v", st, err)
	}
	if got := st.GetSessions()[0]; got.GetUid() != opened.GetUid() || int(got.GetPid()) != pid || got.GetEndReason() != notEnded || !same(pid, start) {
		t.Fatalf("after the daemon's death the session is %v, opened as %v", got, &opened)
	}
	a, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "shell", Uid: opened.GetUid(), AttachmentId: "second", AllowInput: true,
		SeatClaim: takeWriter(), ResumeOffset: proto.Uint64(0)})
	if err != nil {
		t.Fatal(err)
	}
	defer a.cancel()
	text, err := a.until("tick 40\r\n")
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 40; i++ {
		if !strings.Contains(text, fmt.Sprintf("tick %d\r\n", i)) {
			t.Fatalf("tick %d is missing: output was lost across the daemon's death", i)
		}
	}
	if err := errors.Join(a.stream.Send(sizeFrame(101, 33)), a.typeIn(1, "hi\r")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.until("got:hi:33 101\r\n"); err != nil {
		t.Fatal(err)
	}

	// A lost stream is a detach: the process stays, and a resume at the offset
	// the client reached loses nothing.
	a.cancel()
	b, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "shell", Uid: opened.GetUid(), AttachmentId: "second", AllowInput: true,
		SeatClaim: takeWriter(), ResumeOffset: proto.Uint64(a.next)})
	if err != nil {
		t.Fatal(err)
	}
	defer b.cancel()
	if b.first.GetLastInputSequence() != 1 || b.first.GetOffset() != a.next || !same(pid, start) {
		t.Fatalf("resumed = %v, want offset %d after input 1", b.first, a.next)
	}
	if err := errors.Join(b.typeIn(1, "hi\r"), b.typeIn(2, "quit\r")); err != nil {
		t.Fatal(err)
	}
	for b.exit == nil {
		if err := b.read(); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(b.text, "got:hi") || !strings.Contains(b.text, "got:quit") || b.lost != 0 {
		t.Errorf("after the resume: %q, %d bytes lost", b.text, b.lost)
	}
	if b.exit.GetExit().GetExitCode() != 7 || b.exit.GetEndReason() != endedByCommand {
		t.Errorf("exit = %v, want 7", b.exit)
	}
	if err := b.read(); !errors.Is(err, io.EOF) {
		t.Errorf("after the exit: %v", err)
	}
	// The status is kept until its limit or an end.
	ended, err := endNamed(conn, "shell", opened.GetUid())
	if err != nil || ended.GetExit().GetExitCode() != 7 {
		t.Errorf("EndSession = %v, %v", ended, err)
	}
	if _, err := endNamed(conn, "shell", ""); status.Code(err) != codes.NotFound {
		t.Errorf("a second end: %v", err)
	}
}

// TestSessionOnARealPTY covers what a fake terminal cannot: all output before
// an exit arrives, input to a program that does not read is dropped in time and
// not typed when it reads again, a stalled client does not hold the program, and
// a shell with its jobs is ended.
func TestSessionOnARealPTY(t *testing.T) {
	dir, shim := startShimRole(t)
	conn, err := dialShim(dir, shim)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	t.Run("output before the exit", func(t *testing.T) {
		if _, err := openScript(conn, "burst", "/usr/bin/head -c 300000 /dev/zero | /usr/bin/tr '\\0' x; echo; echo END"); err != nil {
			t.Fatal(err)
		}
		a, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "burst", AttachmentId: "a"})
		if err != nil {
			t.Fatal(err)
		}
		defer a.cancel()
		for a.exit == nil {
			if err := a.read(); err != nil {
				t.Fatal(err)
			}
		}
		if n := strings.Count(a.text, "x"); n != 300000 || !strings.HasSuffix(a.text, "END\r\n") || a.exit.GetExit().GetExitCode() != 0 {
			t.Errorf("%d of 300000 bytes, exit %v", n, a.exit)
		}
	})

	t.Run("a client that stops reading", func(t *testing.T) {
		if _, err := openScript(conn, "stall", "/usr/bin/head -c 20000000 /dev/zero | /usr/bin/tr '\\0' x; echo END"); err != nil {
			t.Fatal(err)
		}
		slow, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "stall", AttachmentId: "slow"})
		if err != nil {
			t.Fatal(err)
		}
		defer slow.cancel()
		fast, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "stall", AttachmentId: "fast"})
		if err != nil {
			t.Fatal(err)
		}
		defer fast.cancel()
		for fast.exit == nil { // slow reads nothing meanwhile
			if err := fast.read(); err != nil {
				t.Fatal(err)
			}
			fast.text = ""
		}
		for slow.exit == nil {
			if err := slow.read(); err != nil {
				t.Fatal(err)
			}
		}
		if slow.lost == 0 || !strings.HasSuffix(slow.text, "END\r\n") {
			t.Errorf("the stalled client lost %d bytes and ends with %q", slow.lost, slow.text[max(0, len(slow.text)-10):])
		}
	})

	t.Run("input nobody reads", func(t *testing.T) {
		// Raw mode, so the terminal's input fills instead of ringing the bell.
		if _, err := openScript(conn, "deaf", "/bin/stty raw -echo; echo ready; /bin/sleep 7; echo reading; /usr/bin/tr -d a"); err != nil {
			t.Fatal(err)
		}
		a, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "deaf", AttachmentId: "a", AllowInput: true, SeatClaim: takeWriter()})
		if err != nil {
			t.Fatal(err)
		}
		defer a.cancel()
		if _, err := a.until("ready"); err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		if err := errors.Join(a.typeIn(1, strings.Repeat("a", 20000)), a.typeIn(2, "LATE")); err != nil {
			t.Fatal(err)
		}
		var refused []*runtimev1.SessionRefused
		for len(refused) < 2 {
			f, err := a.stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			if r := f.GetRefused(); r != nil {
				refused = append(refused, r)
			}
		}
		took := time.Since(began)
		if refused[0].GetWritten() == 0 || refused[0].GetWritten() >= 20000 || refused[1].GetWritten() != 0 ||
			took < 4*time.Second || took > 7*time.Second {
			t.Errorf("refused %v after %v", refused, took)
		}
		t.Logf("the terminal took %d bytes of input unread", refused[0].GetWritten())
		end, err := endNamed(conn, "deaf", "")
		if err != nil || end.GetExit() == nil {
			t.Errorf("EndSession = %v, %v", end, err)
		}
	})

	t.Run("end a shell that ignores the hangup", func(t *testing.T) {
		st, err := openScript(conn, "stay", "trap '' HUP TERM; echo ready; while :; do /bin/sleep 1; done")
		if err != nil {
			t.Fatal(err)
		}
		a, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "stay", AttachmentId: "a"})
		if err != nil {
			t.Fatal(err)
		}
		defer a.cancel()
		if _, err := a.until("ready"); err != nil {
			t.Fatal(err)
		}
		end, err := endNamed(conn, "stay", st.GetUid())
		if err != nil || end.GetExit().GetSignal() != int32(syscall.SIGKILL) || same(int(st.GetPid()), st.GetStartUnixNano()) {
			t.Errorf("EndSession = %v, %v", end, err)
		}
	})
}

// TestSessionEndKillsItsGroup ends a session, by its command's exit, that left a
// background job which ignores a hangup and holds the terminal. The job is in the
// session's group and dies with it.
func TestSessionEndKillsItsGroup(t *testing.T) {
	dir, shim := startShimRole(t)
	conn, err := dialShim(dir, shim)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st, err := openScript(conn, "bg", `trap '' HUP; /bin/sleep 300 & echo "job $!."; read l`)
	if err != nil {
		t.Fatal(err)
	}
	a, err := attachTo(conn, &runtimev1.AttachSessionStart{Name: "bg", AttachmentId: "a", AllowInput: true, SeatClaim: takeWriter()})
	if err != nil {
		t.Fatal(err)
	}
	defer a.cancel()
	text, err := a.until(".\r\n")
	if err != nil {
		t.Fatal(err)
	}
	job, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(text), "job "), "."))
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	start, ok := supervisor.ProcStartTimeNano(job)
	if !ok {
		t.Fatalf("the background job %d never ran", job)
	}
	if err := a.typeIn(1, "x\r"); err != nil {
		t.Fatal(err)
	}
	for a.exit == nil {
		if err := a.read(); err != nil {
			t.Fatal(err)
		}
	}
	if a.exit.GetExit().GetExitCode() != 0 || a.exit.GetEndReason() != endedByCommand {
		t.Errorf("exit = %v, want 0", a.exit)
	}
	awaitGone(t, "the background job", job, start)
	awaitGone(t, "the command", int(st.GetPid()), st.GetStartUnixNano())
}

// TestOpenSessionRefusals covers what the shim refuses before a session starts.
func TestOpenSessionRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(*shimServer, *runtimev1.OpenSessionRequest)
		want codes.Code
	}{
		{"another container", func(_ *shimServer, r *runtimev1.OpenSessionRequest) { r.Container = "other" }, codes.NotFound},
		{"no kind", func(_ *shimServer, r *runtimev1.OpenSessionRequest) { r.Options = nil }, codes.Unimplemented},
		{"no descriptors handed over", func(*shimServer, *runtimev1.OpenSessionRequest) {}, codes.FailedPrecondition},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := &shimServer{spec: supervisor.ShimSpec{Container: "c"}, handoffs: newHandoffStore(), ext: newShimExtension()}
			req := openRequest()
			tc.edit(s, req)
			if _, err := s.OpenSession(t.Context(), req); status.Code(err) != tc.want {
				t.Errorf("%v, want %v", err, tc.want)
			}
		})
	}
}

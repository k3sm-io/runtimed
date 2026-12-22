//go:build darwin && cgo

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
	"encoding/json"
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
	"google.golang.org/protobuf/proto"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// The test binary plays three other processes, chosen by its arguments.
const (
	roleShim   = "terminal-shim"   // the resident shim, minus its container and its confinement
	roleDaemon = "terminal-daemon" // a node daemon that opens a session and stays attached
	roleExec   = "terminal-exec"   // the binary's name when the shim runs it in exec mode
)

// terminalRole runs the role this process was started for, if any.
func terminalRole() (int, bool) {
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
		spec: supervisor.ShimSpec{Container: "c", Dir: dir, ExecDir: "/", Terminals: true, Env: []string{"PATH=/usr/bin:/bin"},
			Launch: []string{"-1", "-1", "-", "-", "-", "/pod.sb", "/bin/sleep"}},
		self: filepath.Join(dir, roleExec), pid: os.Getpid(), start: start,
		out: newRing(1), errs: newRing(1), handoffs: newHandoffStore(),
		sessions: map[int]struct{}{}, exited: make(chan struct{}),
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
	st, err := openTerminal(conn, "shell", `i=0; while :; do i=$((i+1)); echo tick $i; /bin/sleep 0.05; done & while read l; do echo "got:$l:$(/bin/stty size)"; [ "$l" = quit ] && { kill %1; exit 7; }; done`)
	if err != nil {
		return err
	}
	a, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "shell", AttachmentId: "first", AllowInput: true, Claim: claimTake})
	if err != nil {
		return err
	}
	if _, err := a.until("tick 3\r\n"); err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(st); err != nil {
		return err
	}
	select {}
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

func openTerminal(conn *supervisor.ShimConn, name, script string) (*shimv1.TerminalStatus, error) {
	master, slave, err := execsession.OpenPTY()
	if err != nil {
		return nil, err
	}
	defer func() { _, _ = master.Close(), slave.Close() }()
	return conn.OpenTerminal(context.Background(), master, slave,
		&shimv1.OpenTerminalRequest{Name: name, Command: []string{"/bin/sh", "-c", script}, Size: &runtimev1.TerminalSize{Width: 90, Height: 30}})
}

// attachment is a client's end of an attach stream.
type attachment struct {
	stream shimv1.ContainerShim_AttachTerminalClient
	cancel context.CancelFunc
	first  *shimv1.TerminalAttached
	text   string // the output so far
	next   uint64 // the offset after it
	lost   uint64
	exit   *shimv1.ExitStatus
	acked  uint64
}

func attachTo(conn *supervisor.ShimConn, start *shimv1.AttachTerminalStart) (*attachment, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	st, err := conn.AttachTerminal(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	start.Container = "c"
	if err := st.Send(&shimv1.AttachTerminalRequest{Frame: &shimv1.AttachTerminalRequest_Start{Start: start}}); err != nil {
		cancel()
		return nil, err
	}
	f, err := st.Recv()
	if err != nil {
		cancel()
		return nil, err
	}
	return &attachment{stream: st, cancel: cancel, first: f.GetAttached(), next: f.GetAttached().GetOffset()}, nil
}

// read takes one frame.
func (a *attachment) read() error {
	f, err := a.stream.Recv()
	if err != nil {
		return err
	}
	switch f := f.GetFrame().(type) {
	case *shimv1.AttachTerminalResponse_Output:
		if f.Output.GetOffset() != a.next {
			return fmt.Errorf("output at %d, want %d", f.Output.GetOffset(), a.next)
		}
		a.text += string(f.Output.GetData())
		a.next += uint64(len(f.Output.GetData()))
	case *shimv1.AttachTerminalResponse_Gap:
		a.lost += f.Gap.GetTo() - f.Gap.GetFrom()
		a.next = f.Gap.GetTo()
	case *shimv1.AttachTerminalResponse_InputAck:
		a.acked = f.InputAck.GetSequence()
	case *shimv1.AttachTerminalResponse_Exit:
		a.exit = f.Exit
	}
	return nil
}

// until reads to the first want and returns the text up to its end.
func (a *attachment) until(want string) (string, error) {
	for !strings.Contains(a.text, want) {
		if err := a.read(); err != nil {
			return a.text, fmt.Errorf("waiting for %q after %q: %w", want, a.text, err)
		}
	}
	return a.text[:strings.Index(a.text, want)+len(want)], nil
}

func (a *attachment) typeIn(seq uint64, s string) error {
	return a.stream.Send(&shimv1.AttachTerminalRequest{Frame: &shimv1.AttachTerminalRequest_Input{Input: &shimv1.TerminalInput{Sequence: seq, Data: []byte(s)}}})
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

func same(pid int, start int64) bool {
	got, ok := supervisor.ProcStartTimeNano(pid)
	return ok && got == start
}

// TestTerminalSurvivesTheDaemon is the assumption the design rests on, with four
// real processes: a shim, a daemon that opens a session and attaches, the
// session itself, and this test as the next daemon. The first daemon is killed.
// The session keeps its process, its output keeps coming with none missing, and
// it takes input and a new size from the next daemon.
func TestTerminalSurvivesTheDaemon(t *testing.T) {
	dir, shim := startShimRole(t)
	self, _ := os.Executable()
	daemon := exec.Command(self, roleDaemon, dir, strconv.Itoa(shim))
	daemon.Stderr = os.Stderr
	line := readLine(t, daemon)
	var opened shimv1.TerminalStatus
	if err := json.Unmarshal(line, &opened); err != nil {
		t.Fatalf("%q: %v", line, err)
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
	if err != nil || len(st.GetTerminals()) != 1 {
		t.Fatalf("status = %v, %v", st, err)
	}
	if got := st.GetTerminals()[0]; got.GetUid() != opened.GetUid() || int(got.GetPid()) != pid || got.GetExit() != nil || !same(pid, start) {
		t.Fatalf("after the daemon's death the session is %v, opened as %v", got, &opened)
	}
	a, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "shell", Uid: opened.GetUid(), AttachmentId: "second", AllowInput: true,
		Claim: claimTake, ResumeOffset: proto.Uint64(0), Size: &runtimev1.TerminalSize{Width: 101, Height: 33}})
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
	if err := a.typeIn(1, "hi\r"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.until("got:hi:33 101\r\n"); err != nil {
		t.Fatal(err)
	}

	// A lost stream is a detach: the process stays, and a resume at the offset
	// the client reached loses nothing.
	a.cancel()
	b, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "shell", Uid: opened.GetUid(), AttachmentId: "second", AllowInput: true,
		Claim: claimTake, ResumeOffset: proto.Uint64(a.next)})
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
	if b.exit.GetExitCode() != 7 {
		t.Errorf("exit = %v, want 7", b.exit)
	}
	if err := b.read(); !errors.Is(err, io.EOF) {
		t.Errorf("after the exit: %v", err)
	}
	// The status is kept until its limit or an end.
	ended, err := conn.EndTerminal(context.Background(), "shell", opened.GetUid())
	if err != nil || ended.GetExit().GetExitCode() != 7 {
		t.Errorf("EndTerminal = %v, %v", ended, err)
	}
	if _, err := conn.EndTerminal(context.Background(), "shell", ""); status.Code(err) != codes.NotFound {
		t.Errorf("a second end: %v", err)
	}
}

// TestTerminalOnARealPTY covers what a fake terminal cannot: all output before
// an exit arrives, input to a program that does not read is dropped in time and
// not typed when it reads again, a stalled client does not hold the program, and
// a shell with its jobs is ended.
func TestTerminalOnARealPTY(t *testing.T) {
	dir, shim := startShimRole(t)
	conn, err := dialShim(dir, shim)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	t.Run("output before the exit", func(t *testing.T) {
		if _, err := openTerminal(conn, "burst", "/usr/bin/head -c 300000 /dev/zero | /usr/bin/tr '\\0' x; echo; echo END"); err != nil {
			t.Fatal(err)
		}
		a, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "burst", AttachmentId: "a"})
		if err != nil {
			t.Fatal(err)
		}
		defer a.cancel()
		for a.exit == nil {
			if err := a.read(); err != nil {
				t.Fatal(err)
			}
		}
		if n := strings.Count(a.text, "x"); n != 300000 || !strings.HasSuffix(a.text, "END\r\n") || a.exit.GetExitCode() != 0 {
			t.Errorf("%d of 300000 bytes, exit %v", n, a.exit)
		}
	})

	t.Run("a client that stops reading", func(t *testing.T) {
		if _, err := openTerminal(conn, "stall", "/usr/bin/head -c 20000000 /dev/zero | /usr/bin/tr '\\0' x; echo END"); err != nil {
			t.Fatal(err)
		}
		slow, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "stall", AttachmentId: "slow"})
		if err != nil {
			t.Fatal(err)
		}
		defer slow.cancel()
		fast, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "stall", AttachmentId: "fast"})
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
		if _, err := openTerminal(conn, "deaf", "/bin/stty raw -echo; echo ready; /bin/sleep 7; echo reading; /usr/bin/tr -d a"); err != nil {
			t.Fatal(err)
		}
		a, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "deaf", AttachmentId: "a", AllowInput: true, Claim: claimTake})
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
		var refused []*shimv1.TerminalInputRefused
		for len(refused) < 2 {
			f, err := a.stream.Recv()
			if err != nil {
				t.Fatal(err)
			}
			if r := f.GetInputRefused(); r != nil {
				refused = append(refused, r)
			}
		}
		took := time.Since(began)
		if refused[0].GetWritten() == 0 || refused[0].GetWritten() >= 20000 || refused[1].GetWritten() != 0 ||
			took < 4*time.Second || took > 7*time.Second {
			t.Errorf("refused %v after %v", refused, took)
		}
		t.Logf("the terminal took %d bytes of input unread", refused[0].GetWritten())
		end, err := conn.EndTerminal(context.Background(), "deaf", "")
		if err != nil || end.GetExit() == nil {
			t.Errorf("EndTerminal = %v, %v", end, err)
		}
	})

	t.Run("end a shell that ignores the hangup", func(t *testing.T) {
		st, err := openTerminal(conn, "stay", "trap '' HUP TERM; echo ready; while :; do /bin/sleep 1; done")
		if err != nil {
			t.Fatal(err)
		}
		a, err := attachTo(conn, &shimv1.AttachTerminalStart{Name: "stay", AttachmentId: "a"})
		if err != nil {
			t.Fatal(err)
		}
		defer a.cancel()
		if _, err := a.until("ready"); err != nil {
			t.Fatal(err)
		}
		end, err := conn.EndTerminal(context.Background(), "stay", st.GetUid())
		if err != nil || end.GetExit().GetSignal() != int32(syscall.SIGKILL) || same(int(st.GetPid()), st.GetStartUnixNano()) {
			t.Errorf("EndTerminal = %v, %v", end, err)
		}
	})
}

// TestTerminalsAreOffByDefault asks a shim whose spec does not turn them on.
func TestTerminalsAreOffByDefault(t *testing.T) {
	t.Parallel()
	s := &shimServer{spec: supervisor.ShimSpec{Container: "c"}}
	if _, err := s.OpenTerminal(t.Context(), &shimv1.OpenTerminalRequest{Container: "c"}); status.Code(err) != codes.Unimplemented {
		t.Errorf("OpenTerminal: %v", err)
	}
	s.spec.Terminals = true
	if _, err := s.OpenTerminal(t.Context(), &shimv1.OpenTerminalRequest{Container: "other"}); status.Code(err) != codes.NotFound {
		t.Errorf("another container: %v", err)
	}
	if _, err := s.OpenTerminal(t.Context(), &shimv1.OpenTerminalRequest{Container: "c", Name: "a", Command: []string{"sh"}}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("no descriptors handed over: %v", err)
	}
}

func TestTerminalEnv(t *testing.T) {
	t.Parallel()
	if got := terminalEnv([]string{"A=1"}); !slices.Equal(got, []string{"A=1", "TERM=xterm-256color"}) {
		t.Errorf("no TERM: %q", got)
	}
	if got := terminalEnv([]string{"TERM=vt100"}); !slices.Equal(got, []string{"TERM=vt100"}) {
		t.Errorf("own TERM: %q", got)
	}
}

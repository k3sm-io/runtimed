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
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// terminalType is the TERM a session gets when the container sets none.
const terminalType = "xterm-256color"

// viewerGrace bounds how long the shim's exit waits for viewers to read the end
// of a session that ended with the container.
const viewerGrace = time.Second

// checkTerminals refuses a terminal call for another container or with the
// feature off.
func (s *shimServer) checkTerminals(container string) error {
	if !s.spec.Terminals {
		return status.Error(codes.Unimplemented, "terminal sessions are off on this node")
	}
	return s.assert(container)
}

// OpenTerminal starts a session on the pty the daemon handed over: both ends, so
// nothing about the session needs the daemon again. The command starts as an
// exec session's does (sessionCommand), leading its own session with the pty as
// its controlling terminal.
func (s *shimServer) OpenTerminal(ctx context.Context, req *shimv1.OpenTerminalRequest) (*shimv1.OpenTerminalResponse, error) {
	if err := s.checkTerminals(req.GetContainer()); err != nil {
		return nil, err
	}
	md, _ := metadata.FromIncomingContext(ctx)
	take := func(kind byte, key string) *os.File {
		if v := md.Get(key); len(v) == 1 {
			return s.handoffs.take(kind, v[0])
		}
		return nil
	}
	master := take(supervisor.HandoffPtyMaster, supervisor.ShimPtyMasterTokenKey)
	slave := take(supervisor.HandoffPty, supervisor.ShimPtyTokenKey)
	started := false
	defer func() {
		if slave != nil {
			_ = slave.Close() // the session holds its own copy
		}
		if master != nil && !started {
			_ = master.Close()
		}
	}()
	if master == nil || slave == nil {
		return nil, status.Error(codes.FailedPrecondition, "terminal: no handed-off terminal for this call")
	}
	t, err := newTerminal(req, s.terms.remove)
	if err != nil {
		return nil, err
	}
	if err := s.terms.open(t, func() error { return s.startTerminal(t, master, slave) }); err != nil {
		return nil, err
	}
	started = true
	return &shimv1.OpenTerminalResponse{Status: t.status()}, nil
}

// startTerminal runs t's command on slave and moves master's output into t. Two
// goroutines live as long as the command: one reads the master to its end, the
// other reaps.
func (s *shimServer) startTerminal(t *terminal, master, slave *os.File) error {
	if err := execsession.SetWinsize(master, uint16(t.size.GetWidth()), uint16(t.size.GetHeight())); err != nil {
		return status.Errorf(codes.Internal, "terminal: %v", err)
	}
	cmd, release, err := s.sessionCommandEnv(context.Background(), t.command, terminalEnv(s.spec.Env))
	if err != nil {
		return status.Errorf(codes.Internal, "terminal: %v", err)
	}
	defer release()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		return status.Errorf(codes.Internal, "terminal: start: %v", err)
	}
	// Until the reaper below runs the pid cannot be reused.
	start, _ := supervisor.ProcStartTimeNano(cmd.Process.Pid)
	reaped := make(chan struct{})
	t.run(&ptySession{master: master, pid: cmd.Process.Pid, reaped: reaped}, cmd.Process.Pid, start)

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		execsession.PumpReader(master, func(b []byte) error { t.output(b); return nil })
	}()
	go func() {
		code, sig := waitStatus(cmd.Wait())
		close(reaped)
		// The last output is still in the master. The read ends when the
		// terminal's last holder is gone; a descendant that holds it open keeps
		// the exit back no longer than this.
		select {
		case <-drained:
		case <-time.After(time.Second):
		}
		t.exited(code, sig)
		<-drained
		_ = master.Close()
	}()
	return nil
}

// terminalEnv is env with TERM set.
func terminalEnv(env []string) []string {
	if slices.ContainsFunc(env, func(kv string) bool { return strings.HasPrefix(kv, "TERM=") }) {
		return env
	}
	return append(slices.Clone(env), "TERM="+terminalType)
}

// waitStatus reads a finished command's exit in the reaper's convention: a
// signal death reports 128 plus the signal.
func waitStatus(err error) (code, signal int) {
	if err == nil {
		return 0, 0
	}
	ee, ok := err.(*exec.ExitError)
	if !ok {
		return 1, 0
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), int(ws.Signal())
	}
	return ee.ExitCode(), 0
}

// AttachTerminal serves one viewer (terminal.serve).
func (s *shimServer) AttachTerminal(stream shimv1.ContainerShim_AttachTerminalServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "terminal: the first frame must be start")
	}
	if err := s.checkTerminals(start.GetContainer()); err != nil {
		return err
	}
	t, err := s.terms.get(start.GetName(), start.GetUid())
	if err != nil {
		return err
	}
	return t.serve(stream, start)
}

// EndTerminal ends a session and forgets it.
func (s *shimServer) EndTerminal(_ context.Context, req *shimv1.EndTerminalRequest) (*shimv1.EndTerminalResponse, error) {
	if err := s.checkTerminals(req.GetContainer()); err != nil {
		return nil, err
	}
	t, err := s.terms.get(req.GetName(), req.GetUid())
	if err != nil {
		return nil, err
	}
	t.end()
	st := t.status()
	if st.GetExit() == nil {
		return nil, status.Errorf(codes.DeadlineExceeded, "terminal: session %q did not end", t.name)
	}
	s.terms.remove(t)
	return &shimv1.EndTerminalResponse{Status: st}, nil
}

// endTerminals ends every session, the container having exited, and gives the
// viewers viewerGrace to read the end.
func (s *shimServer) endTerminals() {
	s.terms.shutdown()
	for deadline := time.Now().Add(viewerGrace); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if !slices.ContainsFunc(s.terms.statuses(), func(st *shimv1.TerminalStatus) bool { return st.GetViewers() > 0 }) {
			return
		}
	}
}

// ptySession is the terminalPTY of a started session.
type ptySession struct {
	master *os.File
	pid    int
	reaped <-chan struct{} // closed once pid may name another process
}

// typePoll is how long one wait for room in the terminal's input lasts before
// the deadline and the seat are looked at again.
const typePoll = 100 * time.Millisecond

// Type writes p one byte at a time, each only once select(2) reports room. A
// longer write could block with part of it typed, past the deadline, until the
// program reads again: the input would then arrive late. The master cannot be
// made non-blocking instead, because its reader shares the open file.
func (p *ptySession) Type(b []byte, deadline time.Time, keep func() bool) (int, error) {
	fd := int(p.master.Fd())
	for n := range b {
		for {
			left := time.Until(deadline)
			if left <= 0 || !keep() {
				return n, nil
			}
			select {
			case <-p.reaped:
				return n, os.ErrClosed
			default:
			}
			ready, err := writable(fd, min(left, typePoll))
			if err != nil {
				return n, err
			}
			if ready {
				break
			}
		}
		if _, err := p.master.Write(b[n : n+1]); err != nil {
			return n, err
		}
	}
	return len(b), nil
}

// writable waits up to d for fd to take a byte.
func writable(fd int, d time.Duration) (bool, error) {
	if fd >= unix.FD_SETSIZE {
		return false, unix.EBADF // select cannot name it
	}
	var set unix.FdSet
	set.Zero()
	set.Set(fd)
	tv := unix.NsecToTimeval(int64(d))
	n, err := unix.Select(fd+1, nil, &set, nil, &tv)
	if err == unix.EINTR {
		return false, nil
	}
	return n > 0, err
}

func (p *ptySession) SetSize(size *runtimev1.TerminalSize) error {
	return execsession.SetWinsize(p.master, uint16(size.GetWidth()), uint16(size.GetHeight()))
}

// Hangup and Kill signal the session's process group, until its leader has been
// reaped.
func (p *ptySession) Hangup() { p.signal(unix.SIGHUP) }
func (p *ptySession) Kill()   { p.signal(unix.SIGKILL) }

func (p *ptySession) signal(sig unix.Signal) {
	select {
	case <-p.reaped:
	default:
		_ = unix.Kill(-p.pid, sig)
	}
}

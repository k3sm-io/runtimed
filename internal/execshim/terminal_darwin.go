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
	"errors"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// drainWait bounds how long a finished command's last output is waited for.
const drainWait = time.Second

// startTerminal runs cmd on slave, leading its own session with the pty as its
// controlling terminal, and runs s on it. started is called with the command's
// pid once it runs, and reaped once the pid may name another process. The caller
// keeps slave; master is the session's once startTerminal returns nil.
//
// Two goroutines live as long as the command: one reads the master to its end,
// the other reaps.
func startTerminal(s *session, cmd *exec.Cmd, master, slave *os.File, started, reaped func(pid int)) error {
	t := &terminal{options: s.opened.GetTerminal(), size: s.opened.GetTerminal().GetSize()}
	if err := execsession.SetWinsize(master, uint16(t.size.GetWidth()), uint16(t.size.GetHeight())); err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	// Until the reaper below runs, the pid cannot be reused.
	pid := cmd.Process.Pid
	started(pid)
	startNano, _ := supervisor.ProcStartTimeNano(pid)
	gone := make(chan struct{})
	t.terminalPTY = &ptySession{master: master, pid: pid, reaped: gone}
	s.run(t, pid, startNano)

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		execsession.PumpReader(master, func(b []byte) error { s.output(b); return nil })
	}()
	go func() {
		code, sig := waitStatus(cmd.Wait())
		close(gone)
		reaped(pid)
		// The last output is still in the master. The read ends when the
		// terminal's last holder is gone; a descendant that holds it open keeps
		// the exit back no longer than this.
		wait := time.NewTimer(drainWait)
		select {
		case <-drained:
		case <-wait.C:
		}
		wait.Stop()
		s.exited(code, sig)
		<-drained
		_ = master.Close()
	}()
	return nil
}

// waitStatus reads a finished command's exit in the reaper's convention: a
// signal death reports 128 plus the signal.
func waitStatus(err error) (code, signal int) {
	if err == nil {
		return 0, 0
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return 1, 0
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), int(ws.Signal())
	}
	return ee.ExitCode(), 0
}

// ptySession is the terminalPTY of a started command.
type ptySession struct {
	master *os.File
	pid    int
	reaped <-chan struct{} // closed once pid may name another process
}

// writePoll is how long one wait for room in the terminal's input lasts before
// the deadline and the seat are looked at again.
const writePoll = 100 * time.Millisecond

// write writes b one byte at a time, each only once select(2) reports room. A
// longer write could block with part of it written, past the deadline, until the
// program reads again: the input would then arrive late. The master cannot be
// made non-blocking instead, because its reader shares the open file.
func (p *ptySession) write(b []byte, deadline time.Time, keep func() bool) (int, error) {
	fd := int(p.master.Fd())
	for n := range b {
		for {
			wait := writePoll
			if !deadline.IsZero() {
				wait = min(wait, time.Until(deadline))
			}
			if wait <= 0 || !keep() {
				return n, nil
			}
			select {
			case <-p.reaped:
				return n, os.ErrClosed
			default:
			}
			ready, err := writable(fd, wait)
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
	if fd < 0 || fd >= unix.FD_SETSIZE {
		return false, unix.EBADF // closed, or select cannot name it
	}
	var set unix.FdSet
	set.Zero()
	set.Set(fd)
	tv := unix.NsecToTimeval(int64(d))
	n, err := unix.Select(fd+1, nil, &set, nil, &tv)
	if errors.Is(err, unix.EINTR) {
		return false, nil
	}
	return n > 0, err
}

func (p *ptySession) resize(width, height uint16) error {
	return execsession.SetWinsize(p.master, width, height)
}

// hangup and kill signal the command's process group, until its leader has been
// reaped.
func (p *ptySession) hangup() { p.signal(unix.SIGHUP) }
func (p *ptySession) kill()   { p.signal(unix.SIGKILL) }

func (p *ptySession) signal(sig unix.Signal) {
	select {
	case <-p.reaped:
	default:
		_ = unix.Kill(-p.pid, sig)
	}
}

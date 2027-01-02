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
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// startTerminal runs cmd on slave, leading its own session with the pty as its
// controlling terminal, and runs s on it. started is called with the command's
// pid once it runs, and reaped once the pid may name another process. The caller
// keeps slave; master is the session's once startTerminal returns nil.
//
// Two goroutines live as long as the command: one reads the master, the other
// sees the session to its end (session.finish), which also ends the first.
func startTerminal(s *session, cmd *exec.Cmd, master, slave *os.File, started, reaped func(pid int)) error {
	t := &terminal{options: s.opened.GetTerminal(), size: s.opened.GetTerminal().GetSize()}
	if err := execsession.SetWinsize(master, uint16(t.size.GetWidth()), uint16(t.size.GetHeight())); err != nil {
		return err
	}
	stopped, stop, err := os.Pipe()
	if err != nil {
		return err
	}
	fd := int(master.Fd())
	if max(fd, int(stopped.Fd())) >= unix.FD_SETSIZE {
		_, _ = stopped.Close(), stop.Close()
		return errors.New("too many open files to wait for a terminal")
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		_, _ = stopped.Close(), stop.Close()
		return err
	}
	// Until finish reaps it, the pid cannot be reused.
	pid := cmd.Process.Pid
	started(pid)
	startNano, _ := supervisor.ProcStartTimeNano(pid)
	pty := &ptySession{master: master, fd: fd, pid: pid, exited: make(chan struct{}), reaped: make(chan struct{})}
	t.terminalPTY = pty
	s.run(t, pid, startNano)

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		defer func() { _ = stopped.Close() }()
		readTerminal(master, stopped, s.output)
	}()
	reap := sync.OnceValues(func() (int, int) {
		close(pty.reaped)
		code, sig := waitStatus(cmd.Wait())
		reaped(pid)
		return code, sig
	})
	go s.finish(startedTerminal{
		started: time.Now(),
		exited: func() (int, int, bool) {
			defer close(pty.exited)
			code, sig, known, err := awaitExit(pid)
			if err != nil {
				// No way to wait but to reap. killGroup then does nothing, and the
				// rest of the group is left to the daemon.
				code, sig = reap()
			}
			return code, sig, known
		},
		killGroup:   pty.kill,
		reap:        reap,
		drained:     drained,
		stopRead:    func() { _ = stop.Close() },
		closeMaster: func() { _ = master.Close() },
	})
	return nil
}

// readTerminal passes the master's output to emit until the terminal's last
// holder is gone or the other end of stopped is closed. It waits in select(2),
// never in a read: a close of the master does not end a read that is blocked,
// which would keep the descriptor open behind it.
func readTerminal(master, stopped *os.File, emit func([]byte)) {
	fd, stop := int(master.Fd()), int(stopped.Fd())
	buf := make([]byte, maxOutputFrame)
	for {
		var set unix.FdSet
		set.Zero()
		set.Set(fd)
		set.Set(stop)
		if _, err := unix.Select(max(fd, stop)+1, &set, nil, nil, nil); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return
		}
		if set.IsSet(stop) {
			return
		}
		n, err := master.Read(buf)
		if n > 0 {
			emit(buf[:n])
		}
		if err != nil {
			return
		}
	}
}

// awaitExit blocks until pid, a child of this process, has exited, and leaves it
// to be reaped. The kernel gives a parent the exit status with the event; known
// is false when it did not, as for a child that was gone before the wait began.
// An error says nothing about whether pid still runs.
func awaitExit(pid int) (code, signal int, known bool, err error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return 0, 0, false, err
	}
	defer func() { _ = unix.Close(kq) }()
	want := []unix.Kevent_t{{Ident: uint64(pid), Filter: unix.EVFILT_PROC, Flags: unix.EV_ADD | unix.EV_ONESHOT,
		Fflags: unix.NOTE_EXIT | unix.NOTE_EXITSTATUS}}
	if _, err := unix.Kevent(kq, want, nil, nil); errors.Is(err, unix.ESRCH) {
		return 0, 0, false, nil // it has exited already
	} else if err != nil {
		return 0, 0, false, err
	}
	got := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(kq, nil, got, nil)
		if errors.Is(err, unix.EINTR) || err == nil && n == 0 {
			continue
		}
		if err != nil {
			return 0, 0, false, err
		}
		if got[0].Fflags&unix.NOTE_EXITSTATUS == 0 {
			return 0, 0, false, nil
		}
		ws := unix.WaitStatus(got[0].Data & unix.NOTE_PDATAMASK)
		if ws.Signaled() {
			return 128 + int(ws.Signal()), int(ws.Signal()), true, nil
		}
		return ws.ExitStatus(), 0, true, nil
	}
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
	fd     int // master's; it is only waited on, so a closed one does no harm
	pid    int
	exited chan struct{} // closed once the command has exited
	reaped chan struct{} // closed before pid may name another process
}

// writePoll is how long one wait for room in the terminal's input lasts before
// the deadline and the seat are looked at again.
const writePoll = 100 * time.Millisecond

// write writes b one byte at a time, each only once select(2) reports room. A
// longer write could block with part of it written, past the deadline, until the
// program reads again: the input would then arrive late. The master cannot be
// made non-blocking instead, because its reader shares the open file.
func (p *ptySession) write(b []byte, deadline time.Time, keep func() bool) (int, error) {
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
			case <-p.exited:
				return n, os.ErrClosed
			default:
			}
			ready, err := writable(p.fd, wait)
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

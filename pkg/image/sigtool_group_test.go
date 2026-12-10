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

package image

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// helperPidFileEnv, when set in the environment of this test binary, turns
// TestHelperDetachedPipeHolder into the stub tool of
// TestSignatureToolWaitDelayBoundsDetachedPipeHolder; its value is the file the
// helper writes its detached child's pid to.
const helperPidFileEnv = "K3SM_IMAGE_TEST_DETACHED_HOLDER_PIDFILE"

// readPidFile returns the pid written to p, polling until bound for the writer
// to finish. ok is false if no complete pid appeared in time.
func readPidFile(p string, bound time.Duration) (pid int, ok bool) {
	deadline := time.Now().Add(bound)
	for {
		if b, err := os.ReadFile(p); err == nil && strings.HasSuffix(string(b), "\n") {
			if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
				return n, true
			}
		}
		if time.Now().After(deadline) {
			return 0, false
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// alive reports whether a process with pid exists.
func alive(pid int) bool {
	return unix.Kill(pid, 0) == nil
}

// killPidFileOnCleanup kills, when the test ends, the process whose pid a stub
// wrote to p, if it is still there. A grandchild is not the test's child, so it
// cannot be waited for; launchd reaps it once it is killed.
func killPidFileOnCleanup(t *testing.T, p string) {
	t.Helper()
	t.Cleanup(func() {
		if pid, ok := readPidFile(p, 0); ok && alive(pid) {
			_ = unix.Kill(pid, unix.SIGKILL) // best effort cleanup
		}
	})
}

// TestSignatureToolDeadlineKillsProcessGroup runs the real wrapper with a stub
// tool that forks a helper into its own process group (no job control in sh,
// so the background child keeps the group) and waits for it. At the deadline
// the whole group must be killed: the helper is gone shortly after the call
// returns, not left running on as an orphan.
func TestSignatureToolDeadlineKillsProcessGroup(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "helper.pid")
	killPidFileOnCleanup(t, pidFile)
	stubTools(t, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "/bin/sh", "-c",
			`/bin/sleep "$2" & printf '%s\n' "$!" > "$1"; wait`, "sh", pidFile, testStubSleep)
	})
	// Long enough for the shell to start and fork its helper on a loaded host.
	checkTimeout = 2 * time.Second

	start := time.Now()
	ok, err := CodesignTool{}.Signed(context.Background(), "/x")
	elapsed := time.Since(start)
	if ok || !errors.Is(err, ErrSignatureCheckTimeout) {
		t.Fatalf("Signed = %v, %v; want false, ErrSignatureCheckTimeout", ok, err)
	}
	if elapsed > checkTimeout+slack {
		t.Errorf("returned after %s, want within %s", elapsed, checkTimeout+slack)
	}
	pid, started := readPidFile(pidFile, 0)
	if !started {
		t.Fatal("the stub tool never forked its helper before the deadline")
	}
	// The killed helper is reaped by launchd, not by this process, so its
	// disappearance is polled for, under a generous bound.
	gone := time.Now().Add(slack)
	for alive(pid) {
		if time.Now().After(gone) {
			t.Fatalf("helper pid %d still alive %s after the deadline: only the tool was killed, not its process group", pid, slack)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestSignatureToolWaitDelayBoundsDetachedPipeHolder runs the real wrapper with
// output captured and a stub tool (this test binary, as
// TestHelperDetachedPipeHolder) whose child leaves the tool's process group and
// keeps the stderr pipe open. The group kill cannot reach that child, so only
// cmd.WaitDelay stops Wait from blocking on the pipe until the child exits.
func TestSignatureToolWaitDelayBoundsDetachedPipeHolder(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "holder.pid")
	killPidFileOnCleanup(t, pidFile)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stubTools(t, func(ctx context.Context) *exec.Cmd {
		cmd := exec.CommandContext(ctx, self, "-test.run=^TestHelperDetachedPipeHolder$")
		cmd.Env = append(os.Environ(), helperPidFileEnv+"="+pidFile)
		return cmd
	})
	// Long enough for the test binary to start and fork its child on a loaded
	// host; far below the child's own sleep, so a Wait that waited for the child
	// fails the bound.
	checkTimeout = 3 * time.Second

	start := time.Now()
	_, err = CodesignTool{}.AdHoc(context.Background(), "/x") // AdHoc captures stderr
	elapsed := time.Since(start)
	if !errors.Is(err, ErrSignatureCheckTimeout) {
		t.Fatalf("AdHoc err = %v, want ErrSignatureCheckTimeout", err)
	}
	if elapsed > checkTimeout+slack {
		t.Errorf("returned after %s, want within %s: Wait blocked on the detached child's pipe", elapsed, checkTimeout+slack)
	}
	pid, started := readPidFile(pidFile, 0)
	if !started {
		t.Fatal("the helper never forked its detached child before the deadline")
	}
	if !alive(pid) {
		t.Fatalf("detached child pid %d is gone: the test did not leave a pipe holder for WaitDelay to bound", pid)
	}
}

// TestHelperDetachedPipeHolder is not a test: it is the stub tool of
// TestSignatureToolWaitDelayBoundsDetachedPipeHolder and is skipped unless that
// test starts it. It starts a sleep in a NEW process group with this process's
// stderr (the wrapper's capture pipe), records its pid, and then blocks until it
// is killed.
func TestHelperDetachedPipeHolder(t *testing.T) {
	pidFile := os.Getenv(helperPidFileEnv)
	if pidFile == "" {
		t.Skip("helper process for TestSignatureToolWaitDelayBoundsDetachedPipeHolder")
	}
	child := exec.Command("/bin/sleep", testStubSleep)
	child.Stdout = os.Stderr
	child.Stderr = os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := child.Start(); err != nil {
		t.Fatalf("start detached child: %v", err)
	}
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)+"\n"), 0o600); err != nil {
		t.Fatalf("write pid file: %v", err)
	}
	time.Sleep(time.Hour) // killed by the wrapper's deadline long before this
}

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

package sandbox

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/internal/nativepolicy"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// scopeHelperEnv makes TestProcessScopeHelper act: "idle", "probe <pid>" or
// "group <own-pgid> <other-pgid>".
const scopeHelperEnv = "K3SM_TEST_PROCESS_SCOPE"

// scopeMarker is in the environment of the idle helper, the process the others
// must not read, and nowhere else. The helper is this test binary: the kernel
// withholds the environment of a platform binary whatever the profile says.
const scopeMarker = "K3SM_TEST_SCOPE_MARKER=environment-of-another-instance"

// scopeSleep is the argument of the children a confined helper starts.
const scopeSleep = "60.5"

// What the idle helper gives a reader without a profile, and one confined in
// another sandbox instance.
const (
	otherOpen   = "info=true procargs2=marker procargs=marker kinfo=true"
	otherHidden = "info=false procargs2=refused procargs=refused kinfo=false"
)

// scopeHelperRun is the flag that makes this test binary run only the helper.
const scopeHelperRun = "-test.run=^TestProcessScopeHelper$"

// procInfoReadable reports whether proc_info(2) returns pid's BSD info.
func procInfoReadable(pid int) bool {
	const callPidInfo, flavorTBSDInfo, size = 2, 3, 136 // sizeof(struct proc_bsdinfo)
	var buf [size]byte
	n, _, _ := unix.Syscall6(unix.SYS_PROC_INFO, callPidInfo, uintptr(pid), flavorTBSDInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), size)
	return int(n) == size
}

// processListable reports whether the kernel hands out its pid list.
func processListable() bool {
	const callListPids, allPids = 1, 1
	n, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, callListPids, allPids, 0, 0, 0, 0)
	return errno == 0 && int(n) > 0
}

// ownReport is what a process can read of pid, one of its own instance, one
// word per route. args is whether its arguments hold arg.
func ownReport(pid int, arg string) string {
	args, _ := unix.SysctlRaw("kern.procargs2", pid)
	_, kinfoErr := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return fmt.Sprintf("info=%v args=%v kinfo=%v", procInfoReadable(pid), bytes.Contains(args, []byte(arg)), kinfoErr == nil)
}

// otherReport is what a process can read of pid, the idle helper, one word per
// route. The argument sysctls, KERN_PROCARGS2 and the older KERN_PROCARGS,
// answer "refused", "marker" when the bytes hold scopeMarker, or "read".
func otherReport(pid int) string {
	route := func(name string) string {
		raw, err := unix.SysctlRaw(name, pid)
		switch {
		case err != nil:
			return "refused"
		case bytes.Contains(raw, []byte(scopeMarker)):
			return "marker"
		default:
			return "read"
		}
	}
	_, kinfoErr := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return fmt.Sprintf("info=%v procargs2=%s procargs=%s kinfo=%v",
		procInfoReadable(pid), route("kern.procargs2"), route("kern.procargs"), kinfoErr == nil)
}

// requireOpen fails unless an unconfined read of the idle helper shows its
// marker by every route: without that, a refusal proves nothing.
func requireOpen(t *testing.T, when string, pid int) {
	t.Helper()
	if got := otherReport(pid); got != otherOpen {
		t.Fatalf("control %s the probe: a read without a profile reports %q, want %q", when, got, otherOpen)
	}
}

// TestProcessScopeHelper is the confined process of the two tests below, which
// start this test binary under sandbox-exec. It does nothing in a normal run.
func TestProcessScopeHelper(t *testing.T) {
	args := strings.Fields(os.Getenv(scopeHelperEnv))
	if len(args) == 0 {
		t.Skip("helper of TestProcessInfoStaysInTheSandboxInstance")
	}
	num := func(i int) int {
		n, err := strconv.Atoi(args[i])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	switch args[0] {
	case "idle":
		fmt.Println("READY")
		_, _ = io.Copy(io.Discard, os.Stdin) // until the test ends
	case "probe":
		child := exec.Command("/bin/sleep", scopeSleep)
		left := exec.Command("/bin/sleep", scopeSleep)
		left.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		for _, c := range []*exec.Cmd{child, left} {
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Process.Kill(); _ = c.Wait() }()
		}
		// The shell exits at once, so its forked subshell is reparented to
		// launchd. The subshell never execs, and ends when this process does.
		hold, held, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = held.Close() }()
		sh := exec.Command("/bin/bash", "-c", "( read x ) <&3 >/dev/null 2>&1 & echo $!")
		sh.ExtraFiles = []*os.File{hold}
		out, err := sh.Output()
		if err != nil {
			t.Fatal(err)
		}
		orphan, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("self", ownReport(os.Getpid(), scopeHelperRun))
		fmt.Println("child", ownReport(child.Process.Pid, scopeSleep))
		fmt.Println("setsid-child", ownReport(left.Process.Pid, scopeSleep))
		fmt.Println("orphan", ownReport(orphan, "( read x )"))
		fmt.Println("other", otherReport(num(1)))
		_, allErr := unix.SysctlKinfoProcSlice("kern.proc.all")
		fmt.Printf("table pids=%v kinfo=%v\n", processListable(), allErr == nil)
	case "group":
		child := exec.Command("/bin/sleep", scopeSleep)
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
		fmt.Println("self", ownReport(os.Getpid(), scopeHelperRun))
		fmt.Println("child", ownReport(child.Process.Pid, scopeSleep))
		fmt.Println("other", otherReport(num(2)))
		own, ownErr := unix.SysctlKinfoProcSlice("kern.proc.pgrp", num(1))
		_, otherErr := unix.SysctlKinfoProcSlice("kern.proc.pgrp", num(2))
		self := false
		for i := range own {
			self = self || int(own[i].Proc.P_pid) == os.Getpid()
		}
		fmt.Printf("group own=%v self=%v other=%v\n", ownErr == nil, self, otherErr == nil)
	}
	fmt.Println("DONE")
}

// scopeHelper prepares cmd to run TestProcessScopeHelper with the given action.
func scopeHelper(cmd *exec.Cmd, action string) *exec.Cmd {
	cmd.Env = []string{"PATH=/usr/bin:/bin", scopeHelperEnv + "=" + action}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

// scopeProfile renders a pod profile that may read this test binary, and
// returns it with the binary's path and the work dir.
func scopeProfile(t *testing.T) (profile, self, workDir string) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		t.Fatal(err)
	}
	workDir, err = os.MkdirTemp("/tmp", "ps")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })
	profile, err = Generate(&runtimev1.SandboxProfile{
		DataVolumePath: filepath.Join(workDir, "pods", "p1", "rootfs"),
		ExtraReadPaths: []string{filepath.Dir(self)},
	}, GenerateOptions{Posture: Posture{WorkDir: workDir}})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	return profile, self, workDir
}

// startIdle starts a confined idle helper with scopeMarker in its environment
// and returns its pid once it is up.
func startIdle(t *testing.T, sb, self string) int {
	t.Helper()
	c := scopeHelper(exec.Command("/usr/bin/sandbox-exec", "-f", sb, self, scopeHelperRun), "idle")
	c.Env = append(c.Env, scopeMarker)
	if _, err := c.StdinPipe(); err != nil { // held open: the helper idles on it
		t.Fatal(err)
	}
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || strings.TrimSpace(line) != "READY" {
		t.Fatalf("idle helper said %q (%v), want READY", line, err)
	}
	return c.Process.Pid
}

// TestProcessInfoStaysInTheSandboxInstance pins the native profile's
// process-information scope by effect. Two processes confine themselves with
// the same profile text, so they are two sandbox instances. One reads its own
// state and arguments, its child's, those of a child that called setsid(2) and
// those of a descendant orphaned to launchd. Of the other it reads nothing, its
// environment included, by either argument sysctl, and it reads no process
// table.
//
// It applies a real profile with sandbox-exec and needs no root. A caller that
// is already sandboxed, such as a build pod, may not apply one, so there the
// test fails and only a run on an unconfined Mac decides it. It does not skip.
func TestProcessInfoStaysInTheSandboxInstance(t *testing.T) {
	profile, self, workDir := scopeProfile(t)
	sb := filepath.Join(workDir, "pod.sb")
	if err := os.WriteFile(sb, []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}
	other := startIdle(t, sb, self)
	requireOpen(t, "before", other)
	cmd := scopeHelper(exec.Command("/usr/bin/sandbox-exec", "-f", sb, self, scopeHelperRun),
		"probe "+strconv.Itoa(other))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	requireOpen(t, "after", other)
	for _, want := range []string{
		"self info=true args=true kinfo=true",
		"child info=true args=true kinfo=true",
		"setsid-child info=true args=true kinfo=true",
		"orphan info=true args=true kinfo=true",
		"other " + otherHidden,
		"table pids=false kinfo=false",
		"DONE",
	} {
		if !strings.Contains(string(out), want+"\n") {
			t.Errorf("the probe did not report %q:\n%s", want, out)
		}
	}
}

// TestShimListsOnlyItsOwnGroup pins the resident shim's one process-table
// grant by effect: under the shim profile filled in for its own group, a group
// leader lists that group and no other. The grant opens nothing else: the leader
// reads its own arguments and its child's, and nothing of a process under the
// pod profile, which is another sandbox instance.
//
// It applies a real profile with sandbox-exec and needs no root. A caller that
// is already sandboxed, such as a build pod, may not apply one, so there the
// test fails and only a run on an unconfined Mac decides it. It does not skip.
func TestShimListsOnlyItsOwnGroup(t *testing.T) {
	profile, self, workDir := scopeProfile(t)
	podSB, shimSB := filepath.Join(workDir, "pod.sb"), filepath.Join(workDir, "shim.sb")
	if err := os.WriteFile(podSB, []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}
	other := startIdle(t, podSB, self) // a session leader, so its pid is its group
	requireOpen(t, "before", other)
	shim, err := ShimProfile(profile, ShimGrant{Dir: filepath.Join(ShimRoot(workDir), "0a1b2c3d")})
	if err != nil {
		t.Fatal(err)
	}
	// The shell is the group leader and stays the same process through both
	// execs, so its pid is the group the profile must name.
	cmd := scopeHelper(exec.Command("/bin/bash", "-c",
		`echo $$; read go; export `+scopeHelperEnv+`="group $$ $2"; exec /usr/bin/sandbox-exec -f "$0" "$1" "`+scopeHelperRun+`"`,
		shimSB, self, strconv.Itoa(other)), "idle")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	r := bufio.NewReader(stdout)
	if line, err := r.ReadString('\n'); err != nil || strings.TrimSpace(line) != strconv.Itoa(cmd.Process.Pid) {
		t.Fatalf("leader said %q (%v), want pid %d", line, err, cmd.Process.Pid)
	}
	if err := os.WriteFile(shimSB, []byte(nativepolicy.ForShimGroup(shim, cmd.Process.Pid)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(stdin, "go\n"); err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	requireOpen(t, "after", other)
	for _, want := range []string{
		"self info=true args=true kinfo=true",
		"child info=true args=true kinfo=true",
		"other " + otherHidden,
		"group own=true self=true other=false",
		"DONE",
	} {
		if !strings.Contains(string(out), want+"\n") {
			t.Errorf("under the shim profile the leader did not report %q:\n%s", want, out)
		}
	}
}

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

package sandbox

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The pod descendant sweep (pkg/runtime, poddescendants.go) trusts three things
// about libsandbox that nothing at run time can check. The tests here measure
// them on every gate run, wherever it runs: on a host, where the test process
// is unsandboxed and applies a profile to a child, and inside a k3sm pod, where
// the test process itself runs under a real pod policy.

const (
	sandboxExecPath = "/usr/bin/sandbox-exec"
	allowAllProfile = "(version 1)(allow default)"
)

// selfSandboxed reports whether the test process runs under a Seatbelt policy.
func selfSandboxed(t *testing.T) bool {
	t.Helper()
	sb, _, ok := ProbePolicy(os.Getpid(), PolicyReadMetadata, "/")
	if !ok {
		t.Fatal("ProbePolicy(self) failed: sandbox_check does not answer for this process")
	}
	return sb
}

// realTempDir is a temp dir by its resolved path, the spelling libsandbox
// matches a filter against.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestSandboxedProcessCannotStackASandbox measures the nested-sandbox case:
// a process that already runs under a Seatbelt policy asks for a second one
// that denies a stat of a directory, the shape that would hide a pod process from the descendant sweep's probe. macOS refuses the second policy
// outright (sandbox_apply: Operation not permitted), so no such process exists
// and there is no stack whose evaluation by sandbox_check could be measured.
//
// Inside a pod the test process holds a real pod policy and asks directly. On a
// host it first enters the most permissive policy there is, (allow default), and
// asks from there: if even that outer policy cannot be added to, none can.
//
// The day macOS accepts the second policy this test fails, and what
// sandbox_check then says about the stack must be measured before the sweep's
// identity is trusted again.
func TestSandboxedProcessCannotStackASandbox(t *testing.T) {
	if _, err := os.Stat(sandboxExecPath); err != nil {
		t.Fatalf("sandbox-exec is missing, so nothing can be measured: %v", err)
	}
	inner := allowAllProfile + `(deny file-read-metadata (literal "` + realTempDir(t) + `"))`
	var cmd *exec.Cmd
	if selfSandboxed(t) {
		t.Log("this process runs under a Seatbelt policy: asking for a second one directly")
		cmd = exec.Command(sandboxExecPath, "-p", inner, "/usr/bin/true")
	} else {
		if out, err := exec.Command(sandboxExecPath, "-p", allowAllProfile, "/usr/bin/true").CombinedOutput(); err != nil {
			t.Fatalf("control: a first sandbox could not be applied, so a refused second one would prove nothing: %v\n%s", err, out)
		}
		cmd = exec.Command(sandboxExecPath, "-p", allowAllProfile, sandboxExecPath, "-p", inner, "/usr/bin/true")
	}
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("macOS let a sandboxed process add a second sandbox. The pod descendant sweep assumes it cannot: measure what sandbox_check says about the stack before trusting the sweep's identity.\n%s", out)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("the second sandbox-exec did not run to an exit status: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "sandbox_apply") {
		t.Errorf("the second sandbox was refused, but not by sandbox_apply (exit %d): %s", exit.ExitCode(), out)
	}
	t.Logf("second sandbox refused (exit %d): %s", exit.ExitCode(), strings.TrimSpace(string(out)))
}

// TestProbePolicyAgreesWithEnforcement compares sandbox_check's answer with
// what the kernel enforces, for this process: where the probe says a stat is
// allowed, lstat succeeds, and where it says denied, lstat fails with EPERM. A
// libsandbox whose answers drifted after a macOS update fails here. It can only
// compare when the test process is sandboxed (the gate inside a pod); on a host
// the known-child test below covers the same answers.
func TestProbePolicyAgreesWithEnforcement(t *testing.T) {
	if !selfSandboxed(t) {
		t.Skip("this process is not sandboxed: nothing is enforced on it to compare with")
	}
	allowed, denied := 0, 0
	for _, path := range []string{
		realTempDir(t), "/", "/usr", "/usr/bin", "/bin/sh", "/private", "/private/var",
		"/private/var/db", "/private/var/root", "/Users", "/Library", "/Library/Keychains", "/System",
	} {
		_, err := os.Lstat(path)
		var enforced bool
		switch {
		case err == nil:
			enforced = true
		case errors.Is(err, syscall.EPERM):
			enforced = false
		default:
			continue // absent, or refused by file permissions: says nothing about the policy
		}
		sb, probed, ok := ProbePolicy(os.Getpid(), PolicyReadMetadata, path)
		if !ok || !sb {
			t.Fatalf("ProbePolicy(self, %q) = sandboxed %v, ok %v", path, sb, ok)
		}
		if probed != enforced {
			t.Errorf("stat %q: the probe says allowed=%v, the kernel enforces allowed=%v", path, probed, enforced)
		}
		if enforced {
			allowed++
		} else {
			denied++
		}
	}
	if allowed == 0 {
		t.Error("no path this process may stat was compared, not even its own temp dir")
	}
	t.Logf("the probe agreed with the kernel on %d allowed and %d denied paths", allowed, denied)
}

// startChild starts a long-lived child and returns its pid.
func startChild(t *testing.T, name string, args ...string) int {
	t.Helper()
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd.Process.Pid
}

// TestProbePolicyAnswersForAKnownChild probes a child whose policy the test
// knows, which is the self-check the sweep cannot run for itself.
//
// Inside a pod the child inherits this process's policy, so every answer about
// the child must equal the answer about this process. On a host the child is
// put under a profile written here, and the probe must read that profile back:
// allowed and denied where it says so, "denied" for a path that does not exist,
// and a symlink answered for its target.
func TestProbePolicyAnswersForAKnownChild(t *testing.T) {
	if selfSandboxed(t) {
		child := startChild(t, "/bin/sleep", "60")
		for _, path := range []string{realTempDir(t), "/", "/usr", "/private/var/db", "/Users", "/Library"} {
			for _, op := range []PolicyOp{PolicyReadMetadata, PolicyWriteData} {
				_, want, ok := ProbePolicy(os.Getpid(), op, path)
				if !ok {
					t.Fatalf("ProbePolicy(self, %s, %q) failed", op, path)
				}
				sb, got, ok := ProbePolicy(child, op, path)
				if !ok || !sb {
					t.Fatalf("ProbePolicy(child, %s, %q) = sandboxed %v, ok %v; a child inherits its parent's policy", op, path, sb, ok)
				}
				if got != want {
					t.Errorf("%s on %q: the child answers allowed=%v, its parent allowed=%v; the policy is inherited", op, path, got, want)
				}
			}
		}
		return
	}

	if _, err := os.Stat(sandboxExecPath); err != nil {
		t.Fatalf("sandbox-exec is missing, so nothing can be measured: %v", err)
	}
	noStat, noWrite := realTempDir(t), realTempDir(t)
	links := realTempDir(t)
	toNoStat, toNoWrite := filepath.Join(links, "to-nostat"), filepath.Join(links, "to-nowrite")
	if err := os.Symlink(noStat, toNoStat); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(noWrite, toNoWrite); err != nil {
		t.Fatal(err)
	}
	profile := allowAllProfile +
		`(deny file-read-metadata (literal "` + noStat + `"))` +
		`(deny file-write-data (subpath "` + noWrite + `"))`
	// The shell reports once it runs, which is after sandbox-exec applied the
	// profile, and then becomes the sleeper under the same pid.
	cmd := exec.Command(sandboxExecPath, "-p", profile, "/bin/sh", "-c", "echo ready; exec /bin/sleep 60")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the sandboxed child: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || strings.TrimSpace(line) != "ready" {
		t.Fatalf("the sandboxed child never reported ready (%q, %v)", line, err)
	}
	child := cmd.Process.Pid

	for _, tc := range []struct {
		what string
		op   PolicyOp
		path string
		want bool
	}{
		{"a stat the profile denies", PolicyReadMetadata, noStat, false},
		{"a stat the profile allows", PolicyReadMetadata, noWrite, true},
		{"a write the profile denies", PolicyWriteData, noWrite, false},
		{"a write the profile allows", PolicyWriteData, noStat, true},
		{"a stat of a path that does not exist, under an allow", PolicyReadMetadata, filepath.Join(noWrite, "absent"), false},
		{"a stat through a symlink to the denied dir", PolicyReadMetadata, toNoStat, false},
		{"a stat through a symlink to an allowed dir", PolicyReadMetadata, toNoWrite, true},
	} {
		sb, got, ok := ProbePolicy(child, tc.op, tc.path)
		if !ok || !sb {
			t.Fatalf("%s: ProbePolicy = sandboxed %v, ok %v", tc.what, sb, ok)
		}
		if got != tc.want {
			t.Errorf("%s (%s on %q): allowed=%v, want %v", tc.what, tc.op, tc.path, got, tc.want)
		}
	}

	plain := startChild(t, "/bin/sleep", "60")
	if sb, _, ok := ProbePolicy(plain, PolicyReadMetadata, noStat); !ok || sb {
		t.Errorf("an unsandboxed child reads as sandboxed %v (ok %v)", sb, ok)
	}
}

// TestProbePolicyOfAGonePid records what the probe says about a pid that does
// not exist, and pins the one thing the sweep needs of it: such a pid never
// reads as "sandboxed, and allowed the stat", which is what the sweep's anchor
// requires. Measured on macOS 27.2.1, inside a pod and outside one, the answer
// is not an error but "sandboxed, denied", so a caller must not read ok as "the
// process exists".
func TestProbePolicyOfAGonePid(t *testing.T) {
	sb, allowed, ok := ProbePolicy(0x7FFFFFFE, PolicyReadMetadata, "/")
	t.Logf("a pid that does not exist: sandboxed=%v allowed=%v ok=%v", sb, allowed, ok)
	if ok && sb && allowed {
		t.Error("a pid that does not exist reads as sandboxed and allowed a stat of /: it could pass for a pod's process")
	}
}

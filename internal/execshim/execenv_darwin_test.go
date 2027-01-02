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
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"k3sm.io/runtimed/pkg/supervisor"
)

// testRoles are other processes this test binary can play: each reports whether
// the arguments ask for its role, and the exit code. An init adds to it.
var testRoles []func() (code int, played bool)

// TestMain lets this test binary stand in for k3sm-execshim in exec mode: a
// resident shim's session command runs its own binary with the exec mode token
// as argv[1], which a test run never passes.
func TestMain(m *testing.M) {
	for _, role := range testRoles {
		if code, played := role(); played {
			os.Exit(code)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == supervisor.ShimModeExec {
		os.Exit(fakeExecSession(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// fakeExecReport is what the fake exec-mode shim prints: what it was started
// with and what exec mode would hand its command.
type fakeExecReport struct {
	StartedWithDYLD []string `json:"startedWithDYLD"`
	FromPayload     bool     `json:"fromPayload"`
	Args            []string `json:"args"`
	Cwd             string   `json:"cwd"`
	Env             []string `json:"env"`
	Err             string   `json:"err,omitempty"`
}

// fakeExecSession is exec mode as a hardened-runtime build runs it, minus the
// confinement check and the exec: it first removes every DYLD_* variable from
// its own environ, as dyld does before main for a hardened process without the
// allow-dyld-environment-variables entitlement, then selects the session's
// environment exactly as RunExecSession does (execSessionEnv) and reports it.
func fakeExecSession(args []string) int {
	var rep fakeExecReport
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "DYLD_") {
			rep.StartedWithDYLD = append(rep.StartedWithDYLD, kv)
			_ = os.Unsetenv(name)
		}
	}
	rep.FromPayload = len(args) > 0 && args[0] == supervisor.LaunchSpecToken
	if rep.FromPayload {
		args = args[1:]
	}
	rep.Args = args
	rep.Cwd, _ = os.Getwd()
	env, err := execSessionEnv(rep.FromPayload, supervisor.LaunchSpecChildFD)
	rep.Env = env
	if err != nil {
		rep.Err = err.Error()
	}
	if err := json.NewEncoder(os.Stdout).Encode(rep); err != nil {
		return 1
	}
	return 0
}

// TestExecSessionEnvSurvivesHardenedExecshim drives a resident shim's exec
// session command (sessionCommand) against a fake exec-mode shim that prunes
// DYLD_* from its own environ the way dyld does for a hardened-runtime binary.
// The session's environment must still reach the command intact: the path
// interposer (DYLD_INSERT_LIBRARIES) with the rootfs and mount paths it
// rebases against. When the environment crossed in the exec-mode process's
// environ (the defect), the pruning removed DYLD_INSERT_LIBRARIES and this
// test fails on it.
//
// The real exec mode refuses to run outside a sandbox, so the fake reports the
// environment RunExecSession would exec with (execSessionEnv) rather than
// exec'ing a command; the structural half is asserted directly: the exec-mode
// process is started with no environment at all.
func TestExecSessionEnvSurvivesHardenedExecshim(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	const (
		dyld   = "DYLD_INSERT_LIBRARIES=/Library/k3sm/libk3smpath.dylib"
		rootfs = "K3SM_ROOTFS=/var/lib/k3sm/pods/p/rootfs"
		mounts = "K3SM_MOUNT_PATHS=/data:/config"
	)
	sessionEnv := []string{"PATH=/usr/bin:/bin", rootfs, mounts, "DUP=first", "DUP=second", dyld}
	s := &shimServer{
		self: self,
		spec: supervisor.ShimSpec{
			Launch:  []string{"-1", "-1", "-", "-", "-", "/pod.sb", "/bin/sleep"},
			Env:     sessionEnv,
			ExecDir: dir,
		},
	}
	cmd, release, err := s.sessionCommand(context.Background(), []string{"cat", "/data/f"})
	if err != nil {
		t.Fatalf("sessionCommand: %v", err)
	}
	defer release()
	if cmd.Env == nil || len(cmd.Env) != 0 {
		t.Fatalf("exec-mode shim environ = %q, want empty (non-nil)", cmd.Env)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the fake exec-mode shim: %v", err)
	}
	release()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("fake exec-mode shim: %v (stderr %q)", err, stderr.String())
	}
	var rep fakeExecReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("decode the fake's report %q: %v", stdout.String(), err)
	}
	if rep.Err != "" {
		t.Fatalf("exec session environment: %s", rep.Err)
	}
	if len(rep.StartedWithDYLD) != 0 {
		t.Errorf("exec-mode shim started with %q in its environ, want no DYLD_* variable", rep.StartedWithDYLD)
	}
	if !rep.FromPayload {
		t.Errorf("exec-mode argv %q carries no %s token", rep.Args, supervisor.LaunchSpecToken)
	}
	if want := []string{"-", "-", "cat", "/data/f"}; !slices.Equal(rep.Args, want) {
		t.Errorf("exec-mode args = %q, want %q", rep.Args, want)
	}
	wantDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Cwd != wantDir {
		t.Errorf("exec-mode cwd = %q, want %q", rep.Cwd, wantDir)
	}
	for _, kv := range []string{dyld, rootfs, mounts, "PATH=/usr/bin:/bin", "DUP=second"} {
		if !slices.Contains(rep.Env, kv) {
			t.Errorf("session command environment %q lacks %q", rep.Env, kv)
		}
	}
	if slices.Contains(rep.Env, "DUP=first") {
		t.Errorf("session command environment %q keeps the overridden DUP=first", rep.Env)
	}
}

// TestDedupEnv pins the last-wins rule exec mode applies to the session
// environment, os/exec's rule for the environ it replaced.
func TestDedupEnv(t *testing.T) {
	got := dedupEnv([]string{"A=1", "B=2", "A=3", "NOEQ", "C=", "B=4"})
	want := []string{"A=3", "NOEQ", "C=", "B=4"}
	if !slices.Equal(got, want) {
		t.Fatalf("dedupEnv = %q, want %q", got, want)
	}
	if v := envValue(want, "B"); v != "4" {
		t.Fatalf("envValue(B) = %q, want 4", v)
	}
	if v := envValue(want, "Z"); v != "" {
		t.Fatalf("envValue(Z) = %q, want empty", v)
	}
}

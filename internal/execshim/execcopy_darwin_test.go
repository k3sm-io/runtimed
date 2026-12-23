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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"k3sm.io/runtimed/internal/shadowexec"
	"k3sm.io/runtimed/pkg/supervisor"
)

// TestExecSessionReachesMountsThroughHostShell runs the real k3sm-execshim in
// exec mode, sandboxed as an exec session is, and asks host shells and tools
// for a file under a container mount. Only a process with the path interposer
// loaded finds it, so a pass means the environment AND the re-signed copy both
// reached the command. It runs the shim ad-hoc signed and ad-hoc signed with
// the hardened runtime, under which dyld drops DYLD_* from the shim itself.
//
// It needs the node's installed copies (sudo k3sm install), and skips without
// them.
func TestExecSessionReachesMountsThroughHostShell(t *testing.T) {
	const copies = "/Library/k3sm/shadow"
	for _, n := range []string{"bash", "cat"} {
		if err := shadowexec.Verify(copies, filepath.Join(copies, n), shadowexec.Lstat); err != nil {
			t.Skipf("no installed re-signed copies: %v", err)
		}
	}
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
		}
	}
	lib, bin := filepath.Join(tmp, "interposer.dylib"), filepath.Join(tmp, "k3sm-execshim")
	run("clang", "-arch", "arm64", "-arch", "arm64e", "-dynamiclib", "-o", lib, "../../shim/pathrebase_shim.c")
	run("go", "build", "-o", bin, "../../cmd/k3sm-execshim")

	rootfs := filepath.Join(tmp, "rootfs")
	const mount = "/k3sm-exec-session/vol"
	if err := os.MkdirAll(rootfs+mount, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"ok": "found\n", "run.sh": "#!/bin/sh\ncat " + mount + "/ok\n"} {
		if err := os.WriteFile(filepath.Join(rootfs+mount, name), []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	env := []string{
		"PATH=/usr/bin:/bin", "K3SM_ROOTFS=" + rootfs, "K3SM_MOUNT_PATHS=" + mount,
		shadowexec.DirEnv + "=" + copies, "DYLD_INSERT_LIBRARIES=" + lib,
	}
	confined, err := selfSandboxed()
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range []struct {
		name string
		args []string
	}{
		{"ad-hoc", nil},
		{"hardened runtime", []string{"-o", "runtime"}},
	} {
		run("/usr/bin/codesign", append(append([]string{"-f", "-s", "-"}, sig.args...), bin)...)
		for _, argv := range [][]string{
			{"/bin/sh", "-c", "test -f " + mount + "/ok && echo found"},
			{"sh", "-c", "cat " + mount + "/ok"},
			{"/bin/cat", mount + "/ok"},
			{mount + "/run.sh"},
		} {
			t.Run(sig.name+"/"+argv[0], func(t *testing.T) {
				args := append([]string{bin, supervisor.ShimModeExec, supervisor.LaunchSpecToken, "-", "-"}, argv...)
				if !confined { // exec mode refuses an unsandboxed process
					args = append([]string{"/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)"}, args...)
				}
				cmd := exec.Command(args[0], args[1:]...)
				release, err := supervisor.AttachLaunchPayload(cmd, supervisor.LaunchPayload{Env: env})
				if err != nil {
					t.Fatal(err)
				}
				defer release()
				out, err := cmd.CombinedOutput()
				if err != nil || strings.TrimSpace(string(out)) != "found" {
					t.Errorf("%q = %q, %v; want found", argv, out, err)
				}
			})
		}
	}
}

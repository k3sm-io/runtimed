//go:build integration && darwin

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
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestNestedSandboxRefused measures that macOS refuses a second sandbox inside
// a pod's own: one sandbox-exec command line, whose inner profile allows
// everything, runs its program unconfined and is refused at sandbox_apply when
// it runs as a pod's main process under a generated profile.
//
// The refusal counts only as sandbox-exec's own not-permitted error. Any other
// failure (the pod profile not applying, sandbox-exec not executable, the inner
// profile not compiling) fails the test. Nothing here skips: a host where
// either half cannot run has measured nothing. No root needed: the shim runs
// without a privilege drop.
func TestNestedSandboxRefused(t *testing.T) {
	const (
		marker  = "K3SM-NESTED-SANDBOX-RAN"
		refusal = "sandbox-exec: sandbox_apply: Operation not permitted"
	)
	program := []string{"/bin/echo", marker}
	nested := append([]string{"/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)"}, program...)
	env := os.Environ()

	// Control: unconfined, the nested command applies its profile and runs.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nested[0], nested[1:]...)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), marker) {
		t.Fatalf("unconfined, %q must run its program, so a refusal in the pod is unproven: err=%v\n%s", nested, err, out)
	}

	shim := buildExecShim(t)
	posture, dataVol := podVolume(t, "pod-nested")
	profile := genProfile(t, posture, dataVol)

	// Control: the pod profile applies and permits the inner program itself, so
	// the refusal below belongs to the nested sandbox.
	if out, err := runUnderShim(t, shim, profile, env, program...); err != nil || !strings.Contains(out, marker) {
		t.Fatalf("%q must run under the pod profile: err=%v\n%s\n--- profile ---\n%s", program, err, out, profile)
	}

	out, err := runUnderShim(t, shim, profile, env, nested...)
	if err == nil || strings.Contains(out, marker) {
		t.Fatalf("%q ran inside the pod profile; want it refused: err=%v\n%s", nested, err, out)
	}
	if !strings.Contains(out, refusal) {
		t.Fatalf("%q failed inside the pod profile for another reason; want %q: err=%v\n%s", nested, refusal, err, out)
	}
}

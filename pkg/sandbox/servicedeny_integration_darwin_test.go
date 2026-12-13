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
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/internal/nativepolicy"
)

// envServiceDenyHelper selects the in-sandbox half of TestIntegrationServiceDeny:
// the test binary, copied into the pod's data volume and run under the exec-shim,
// runs the Metal probe and prints its reason token.
const envServiceDenyHelper = "K3SM_SERVICEDENY_HELPER"

// TestServiceDenyMetalHelper is not a test on its own: it does nothing unless
// TestIntegrationServiceDeny runs this binary confined with the helper variable set.
func TestServiceDenyMetalHelper(t *testing.T) {
	if os.Getenv(envServiceDenyHelper) == "" {
		t.Skip("helper half of TestIntegrationServiceDeny")
	}
	fmt.Printf("K3SM-METAL-REASON=%s\n", probeMetal().Reason)
}

// TestIntegrationServiceDeny applies generated profiles through the real exec-shim
// (so nativepolicy.ForApplication is on the path, as for a pod) and checks:
//
//   - every generated profile shape compiles and applies under libsandbox;
//   - under the allow_gpu profile a Metal library build succeeds, so the compiler
//     service re-allow survives application;
//   - with the re-allow removed, the same probe fails to compile: the
//     bundled-service deny refuses the compiler service lookup, which is what a
//     pod without allow_gpu gets for every bundled service. A profile with neither
//     line (an older daemon's) fails the same way, from the deny the shim appends.
//
// No root needed: the shim runs without a privilege drop.
func TestIntegrationServiceDeny(t *testing.T) {
	shim := buildExecShim(t)

	t.Run("every-shape-applies", func(t *testing.T) {
		posture, dataVol := podVolume(t, "svc-shapes")
		base := func() *runtimev1.SandboxProfile {
			return &runtimev1.SandboxProfile{DataVolumePath: dataVol}
		}
		for name, mut := range map[string]func(*runtimev1.SandboxProfile){
			"plain":   func(*runtimev1.SandboxProfile) {},
			"gpu":     func(sp *runtimev1.SandboxProfile) { sp.AllowGpu = true },
			"network": func(sp *runtimev1.SandboxProfile) { sp.AllowNetwork = true },
			"egress":  func(sp *runtimev1.SandboxProfile) { sp.AllowNetwork, sp.AllowInternetEgress = true, true },
			"all": func(sp *runtimev1.SandboxProfile) {
				sp.AllowGpu, sp.AllowNetwork, sp.AllowInternetEgress = true, true, true
			},
		} {
			sp := base()
			mut(sp)
			prof, err := Generate(sp, GenerateOptions{Posture: posture})
			if err != nil {
				t.Fatalf("%s: Generate: %v", name, err)
			}
			if !nativepolicy.HasDeny(prof) {
				t.Fatalf("%s: generated profile lacks the bundled-service deny", name)
			}
			if out, err := runUnderShim(t, shim, prof, nil, "/usr/bin/true"); err != nil {
				t.Fatalf("%s: the profile did not apply: %v\n%s\n--- profile ---\n%s", name, err, out, prof)
			}
		}
	})

	if !probeMetal().Available() {
		t.Skip("no usable Metal device on this host; the GPU legs need one")
	}
	posture, dataVol := podVolume(t, "svc-gpu")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dataVol, "sandbox.test")
	copyExecutable(t, self, helper)
	gpu, err := Generate(&runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowGpu: true}, GenerateOptions{Posture: posture})
	if err != nil {
		t.Fatal(err)
	}
	allowRule := "(allow mach-lookup (xpc-service-name \"com.apple.MTLCompilerService\"))\n"
	if !strings.Contains(gpu, allowRule) {
		t.Fatalf("GPU profile lacks the compiler service re-allow:\n%s", gpu)
	}
	withoutAllow := strings.Replace(gpu, allowRule, "", 1)
	legacy := strings.Replace(withoutAllow, nativepolicy.DenyBundledServices, "", 1)

	for _, tc := range []struct {
		name, profile, want string
	}{
		{"gpu-compiles", gpu, MetalReasonOK},
		{"deny-refuses-compiler-service", withoutAllow, MetalReasonCompileFailed},
		{"older-profile-gets-the-deny", legacy, MetalReasonCompileFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := append(gpuPodEnv(dataVol), envServiceDenyHelper+"=1")
			out, _ := runUnderShim(t, shim, tc.profile, env, helper, "-test.run=^TestServiceDenyMetalHelper$", "-test.v")
			if !strings.Contains(out, "K3SM-METAL-REASON="+tc.want+"\n") {
				t.Fatalf("Metal probe under the profile: want reason %s\n--- output ---\n%s", tc.want, out)
			}
		})
	}
}

// copyExecutable copies src to dst with mode 0755.
func copyExecutable(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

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
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestPodProfileCarriesNoNeuralEngineGrant pins the ceiling the package doc
// states for Vision text recognition: no pod profile names the Neural Engine
// compile service or lets a pod issue a sandbox extension, and the IOSurface
// user client arrives only with allow_gpu.
//
// It is a tripwire, not a proof: it reads the rules Generate writes, not the ones
// system.sb brings in. The vision-ocr spike (hack/spikes/vision-ocr) measured a
// confined process being refused the service lookup, the extension and the
// IOSurface client; the Neural Engine's own user clients were not probed and are
// listed because a grant could name them instead. (deny default) is what refuses
// all of them, so the test goes red when a rule names one or is broad enough to
// cover one. Such a rule needs its own measurement under the generated profile
// first, the way metalUserClientClasses got one; until then the doc's
// statement of the limit must stay true.
func TestPodProfileCarriesNoNeuralEngineGrant(t *testing.T) {
	const dataVol = "/var/lib/k3sm/pods/pod-ocr123/rootfs"
	cases := []struct {
		name string
		sp   *runtimev1.SandboxProfile
		// wantIOSurface reports whether the profile may open the IOSurface
		// user client, which is part of the Metal grant and nothing else.
		wantIOSurface bool
	}{
		{name: "default", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol}},
		{name: "network", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowNetwork: true}},
		{name: "internet-egress", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowInternetEgress: true}},
		{name: "gpu", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowGpu: true}, wantIOSurface: true},
		{name: "toolchain", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol, XcodeToolchainDir: xcodeDevDir}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile, err := Generate(tc.sp, GenerateOptions{PodUID: "0f0e0d0c-0b0a-4908-8706-050403020100"})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			rules := ruleLines(profile)
			for _, never := range []string{
				"com.apple.appleneuralengine", // the service E5RT asks to compile a model's Neural Engine segment
				"file-issue-extension",        // the operation that hands that service read access to the model
				"H11ANE",                      // the Neural Engine's own IOKit user clients
				// Rules that would cover those without naming them.
				"(allow default)",
				"(allow mach*",
				"(allow mach-lookup)",
				"(allow iokit*",
				"(allow iokit-open)",
				"global-name-prefix",
				"(system-graphics)", // the system.sb macro that opens the IOSurface client
			} {
				if strings.Contains(rules, never) {
					t.Errorf("profile carries %q; a Neural Engine grant needs a measurement under the generated profile first (see the package doc)", never)
				}
			}
			if got := strings.Contains(rules, "IOSurfaceRootUserClient"); got != tc.wantIOSurface {
				t.Errorf("profile opens IOSurfaceRootUserClient = %v, want %v", got, tc.wantIOSurface)
			}
		})
	}
}

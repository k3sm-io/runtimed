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
	"slices"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The whole set of rules a generated profile may carry on the operations a
// Neural Engine grant would use, as sbplNode.String renders them. They are
// spelled out here rather than built from the generator's own constants, so that
// widening one of those goes red.
const (
	// networkStanza (network.go): the DNS resolver, for a networked pod.
	dnsLookupRule = `(allow mach-lookup (global-name "com.apple.dnssd.service") (global-name "com.apple.mDNSResponder"))`
	// metalStanza (metal.go): the Metal user clients, for an allow_gpu pod.
	metalOpenRule = `(allow iokit-open (iokit-registry-entry-class "AGXDeviceUserClient") (iokit-registry-entry-class "IOSurfaceRootUserClient"))`
	// nativepolicy.MetalCompilerServiceAllow: the Metal compiler, for an
	// allow_gpu pod.
	metalCompilerRule = `(allow mach-lookup (xpc-service-name "com.apple.MTLCompilerService"))`
)

// TestPodProfileCarriesNoNeuralEngineGrant pins the ceiling the package doc
// states for Vision text recognition: no pod profile reaches the Neural Engine
// compile service or lets a pod issue a sandbox extension, and the IOSurface
// user client arrives only with allow_gpu.
//
// It is an exact allow-list. Every allow rule on a gated operation
// (coversGatedOperation) must be one of the rules above, in the profiles that
// ask for it and no others, so a prefix, regex or unfiltered form goes red
// without being named here. It reads the rules Generate writes, not the ones
// system.sb brings in.
//
// The vision-ocr spike (hack/spikes/vision-ocr) measured a confined process
// being refused the service lookup, the extension and the IOSurface client. The
// Neural Engine's own user clients were not probed. A new rule needs its own
// measurement under the generated profile first, the way metalUserClientClasses
// got one; until then the doc's statement of the limit must stay true.
func TestPodProfileCarriesNoNeuralEngineGrant(t *testing.T) {
	const dataVol = "/var/lib/k3sm/pods/pod-ocr123/rootfs"
	cases := []struct {
		name string
		sp   *runtimev1.SandboxProfile
		want []string // in the order Generate emits them
	}{
		{name: "default", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol}},
		{
			name: "network",
			sp:   &runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowNetwork: true},
			want: []string{dnsLookupRule},
		},
		{
			name: "internet-egress",
			sp:   &runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowInternetEgress: true},
			want: []string{dnsLookupRule},
		},
		{
			name: "gpu",
			sp:   &runtimev1.SandboxProfile{DataVolumePath: dataVol, AllowGpu: true},
			want: []string{metalOpenRule, metalCompilerRule},
		},
		{name: "toolchain", sp: &runtimev1.SandboxProfile{DataVolumePath: dataVol, XcodeToolchainDir: xcodeDevDir}},
		{
			name: "network-gpu-toolchain",
			sp: &runtimev1.SandboxProfile{
				DataVolumePath: dataVol, AllowNetwork: true, AllowGpu: true, XcodeToolchainDir: xcodeDevDir,
			},
			want: []string{dnsLookupRule, metalOpenRule, metalCompilerRule},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			profile, err := Generate(tc.sp, GenerateOptions{PodUID: "0f0e0d0c-0b0a-4908-8706-050403020100"})
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			got, other := gatedAllows(t, profile)
			if len(other) != 0 {
				t.Errorf("profile carries forms this test cannot vouch for:\n  %s", strings.Join(other, "\n  "))
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("mach, iokit and extension-issuing allow rules differ from the allow-list; a new one needs a measurement under the generated profile first (see the package doc)\n got:\n  %s\nwant:\n  %s",
					strings.Join(got, "\n  "), strings.Join(tc.want, "\n  "))
			}
		})
	}
}

// TestGatedAllowsCatchesBroadGrants proves the allow-list above has teeth: each
// rule here reaches the Neural Engine path without being on the list, most of
// them without naming it, and each must come back as a gated rule or as a form
// the test cannot vouch for.
func TestGatedAllowsCatchesBroadGrants(t *testing.T) {
	const base = "(version 1)\n(deny default)\n(import \"system.sb\")\n(allow file-read* (subpath \"/usr\"))\n"
	if got, other := gatedAllows(t, base); len(got) != 0 || len(other) != 0 {
		t.Fatalf("gatedAllows(base) = %q, %q; want nothing", got, other)
	}
	granted := []string{dnsLookupRule, metalOpenRule, metalCompilerRule}
	for _, rule := range []string{
		`(allow default)`,
		`(allow file*)`,
		`(allow file* (subpath "/"))`,
		`(allow file-issue*)`,
		`(allow file-issue-extension (extension-class "com.apple.app-sandbox.read"))`,
		`(allow file-read* file-issue-extension (subpath "/usr"))`,
		`(allow mach*)`,
		`(allow mach-lookup)`,
		`(allow mach-lookup (with report))`,
		`(allow (with report) mach-lookup)`,
		`(allow mach-lookup (global-name "com.apple.appleneuralengine"))`,
		`(allow mach-lookup (global-name-prefix "com.apple."))`,
		`(allow mach-lookup (global-name-regex #"^com\.apple\.apple"))`,
		"(allow mach-lookup ; a comment with a ) in it\n  (global-name \"com.apple.appleneuralengine\"))",
		`(allow iokit*)`,
		`(allow iokit-open)`,
		`(allow iokit-open (iokit-registry-entry-class-prefix "H11"))`,
		`(allow iokit-open (iokit-registry-entry-class-regex #"^H11ANE"))`,
		`(allow iokit-open-user-client (iokit-user-client-class "IOSurfaceRootUserClient"))`,
		`(system-graphics)`,
		`(import "com.apple.example.sb")`,
		`(when #t (allow mach-lookup))`,
	} {
		t.Run(rule, func(t *testing.T) {
			got, other := gatedAllows(t, base+rule+"\n")
			if caught := append(got, other...); len(caught) != 1 || slices.Contains(granted, caught[0]) {
				t.Errorf("gatedAllows = %q, %q; want exactly this rule, off the allow-list", got, other)
			}
		})
	}
}

// gatedAllows returns, in order, every allow rule in profile that names an
// operation coversGatedOperation accepts. Any top-level form other than the ones
// Generate writes comes back in other, because a macro call, a conditional or
// another import can grant something no allow rule in the text shows.
func gatedAllows(t *testing.T, profile string) (rules, other []string) {
	t.Helper()
	for _, n := range parseSBPL(t, profile) {
		head := ""
		if len(n.list) > 0 {
			head = n.list[0].atom
		}
		switch {
		case head == "version" || head == "deny" || n.String() == `(import "system.sb")`:
		case head == "allow":
			// Every direct atom counts as an operation, wherever it stands, so a
			// modifier list written before the operation does not hide it.
			if slices.ContainsFunc(n.list[1:], func(x sbplNode) bool {
				return !x.isLst && coversGatedOperation(x.atom+x.str)
			}) {
				rules = append(rules, n.String())
			}
		default:
			other = append(other, n.String())
		}
	}
	return rules, other
}

// coversGatedOperation reports whether an allow rule on op could reach a
// service lookup, an IOKit user client or the issuing of a sandbox extension:
// any mach, iokit or issue operation, the default, or a wildcard above one.
func coversGatedOperation(op string) bool {
	return strings.HasPrefix(op, "mach") || strings.HasPrefix(op, "iokit") || strings.Contains(op, "issue") ||
		opMatches(op, "mach-lookup") || opMatches(op, "iokit-open") || opMatches(op, "file-issue-extension")
}

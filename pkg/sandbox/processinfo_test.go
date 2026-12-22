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
	"errors"
	"strings"
	"testing"

	"k3sm.io/runtimed/internal/nativepolicy"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestDecideProcessInfo pins what a host whose libsandbox does not accept the
// process-information rule gets: a profile without it on the older macOS, and no
// profile at all where the rule is expected to compile.
func TestDecideProcessInfo(t *testing.T) {
	all := func(string) bool { return true }
	none := func(string) bool { return false }
	noRule := func(p string) bool { return !strings.Contains(p, "same-sandbox") }
	for _, tc := range []struct {
		name     string
		major    int
		majorErr error
		compiles func(string) bool
		want     string
		wantErr  bool
	}{
		{"accepted on 26", 26, nil, all, podProcessInfo, false},
		{"accepted on 27", 27, nil, all, podProcessInfo, false},
		{"refused on 26", 26, nil, noRule, "", false},
		{"refused on 27", 27, nil, noRule, "", true},
		{"refused on 28", 28, nil, noRule, "", true},
		{"refused on an unknown version", 0, errors.New("no version"), noRule, "", true},
		{"no working libsandbox", 26, nil, none, podProcessInfo, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decideProcessInfo(func() (int, error) { return tc.major, tc.majorErr }, tc.compiles)
			if got != tc.want || errors.Is(err, ErrProcessInfoRule) != tc.wantErr {
				t.Errorf("tier %q, err %v; want tier %q, refused %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

// TestGenerateFollowsTheProcessInfoDecision pins that a rendered profile and its
// shim profile carry the rule and the shim's group rule together or not at all,
// and that a refusal renders nothing.
func TestGenerateFollowsTheProcessInfoDecision(t *testing.T) {
	saved := processInfoTier
	t.Cleanup(func() { processInfoTier = saved })
	sp := &runtimev1.SandboxProfile{DataVolumePath: "/var/lib/k3sm/pods/p1/rootfs"}
	for _, tier := range []string{podProcessInfo, ""} {
		processInfoTier = func() (string, error) { return tier, nil }
		pod, err := Generate(sp, GenerateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		shim, err := ShimProfile(pod, ShimGrant{Dir: "/var/lib/k3sm/run/shim/0a1b2c3d"})
		if err != nil {
			t.Fatal(err)
		}
		want := tier != ""
		if got := strings.Contains(pod, "process-info"); got != want {
			t.Errorf("pod profile carries the rule: %v, want %v", got, want)
		}
		if got := strings.Contains(shim, nativepolicy.ShimGroupRule); got != want {
			t.Errorf("shim profile carries the group rule: %v, want %v", got, want)
		}
		if got, err := ProcessInfoScoped(); got != want || err != nil {
			t.Errorf("ProcessInfoScoped = %v, %v; want %v", got, err, want)
		}
	}
	processInfoTier = func() (string, error) { return "", ErrProcessInfoRule }
	if prof, err := Generate(sp, GenerateOptions{}); !errors.Is(err, ErrProcessInfoRule) || prof != "" {
		t.Errorf("Generate = %q, %v; want ErrProcessInfoRule and no profile", prof, err)
	}
}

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

// TestDecideProcessInfo pins what a host whose libsandbox does not accept both
// halves of the process-information tier gets: on the older macOS each half that
// compiles, and no profile at all where both are expected to compile.
func TestDecideProcessInfo(t *testing.T) {
	refuses := func(tokens ...string) func(string) bool {
		return func(p string) bool {
			for _, tok := range tokens {
				if strings.Contains(p, tok) {
					return false
				}
			}
			return true
		}
	}
	const instance, sysctl = "same-sandbox", "kern.procargs"
	noVersion := errors.New("no version")
	for _, tc := range []struct {
		name     string
		major    int
		majorErr error
		compiles func(string) bool
		want     ProcessInfoScope
		wantErr  bool
	}{
		{"both on 26", 26, nil, refuses(), ProcessInfoEnforced, false},
		{"both on 27", 27, nil, refuses(), ProcessInfoEnforced, false},
		{"both on an unknown version", 0, noVersion, refuses(), ProcessInfoEnforced, false},
		{"process-info only on 26", 26, nil, refuses(sysctl), ProcessInfoInstanceOnly, false},
		{"sysctl-read only on 26", 26, nil, refuses(instance), ProcessInfoSysctlOnly, false},
		{"sysctl-read without the shim's group rule on 26", 26, nil, refuses("kern.proc.pgrp"), ProcessInfoInstanceOnly, false},
		{"neither on 26", 26, nil, refuses(instance, sysctl), ProcessInfoNotEnforced, false},
		{"process-info only on 27", 27, nil, refuses(sysctl), ProcessInfoNotEnforced, true},
		{"sysctl-read only on 27", 27, nil, refuses(instance), ProcessInfoNotEnforced, true},
		{"neither on 28", 28, nil, refuses(instance, sysctl), ProcessInfoNotEnforced, true},
		{"sysctl-read only on an unknown version", 0, noVersion, refuses(instance), ProcessInfoNotEnforced, true},
		{"every compile fails", 26, nil, refuses("(version 1)"), ProcessInfoEnforced, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decideProcessInfo(func() (int, error) { return tc.major, tc.majorErr }, tc.compiles)
			if got != tc.want || errors.Is(err, ErrProcessInfoRule) != tc.wantErr || (err != nil) != tc.wantErr {
				t.Errorf("scope %q, err %v; want scope %q, refused %v", got, err, tc.want, tc.wantErr)
			}
			if tc.majorErr != nil && tc.wantErr && !errors.Is(err, tc.majorErr) {
				t.Errorf("err %v does not carry the version error", err)
			}
		})
	}
}

// TestGenerateFollowsTheProcessInfoDecision pins that a rendered profile carries
// exactly the halves of the host's scope, that its shim profile carries the
// shim's group rule with the sysctl half and never without it, and that a
// refusal renders nothing.
func TestGenerateFollowsTheProcessInfoDecision(t *testing.T) {
	saved := processInfoTier
	t.Cleanup(func() { processInfoTier = saved })
	sp := &runtimev1.SandboxProfile{DataVolumePath: "/var/lib/k3sm/pods/p1/rootfs"}
	for _, tc := range []struct {
		scope            ProcessInfoScope
		name             string
		instance, sysctl bool
	}{
		{ProcessInfoEnforced, "enforced", true, true},
		{ProcessInfoInstanceOnly, "partial: process-info only", true, false},
		{ProcessInfoSysctlOnly, "partial: sysctl-read only", false, true},
		{ProcessInfoNotEnforced, "not enforced", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			processInfoTier = func() (ProcessInfoScope, error) { return tc.scope, nil }
			pod, err := Generate(sp, GenerateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			shim, err := ShimProfile(pod, ShimGrant{Dir: "/var/lib/k3sm/run/shim/0a1b2c3d"})
			if err != nil {
				t.Fatal(err)
			}
			for _, half := range []struct {
				token, rule string
				want        bool
			}{
				{"process-info", processInfoInstanceRule, tc.instance},
				{"kern.proc", processInfoSysctlRule, tc.sysctl},
			} {
				if got := strings.Contains(pod, half.rule); got != half.want {
					t.Errorf("pod profile carries %q: %v, want %v", half.rule, got, half.want)
				}
				// A half that is left out leaves no fragment behind.
				if got := strings.Contains(pod, half.token); got != half.want {
					t.Errorf("pod profile names %s: %v, want %v", half.token, got, half.want)
				}
			}
			if got := strings.Contains(shim, nativepolicy.ShimGroupRule); got != tc.sysctl {
				t.Errorf("shim profile carries the group rule: %v, want %v", got, tc.sysctl)
			}
			if got, err := HostProcessInfoScope(); got != tc.scope || err != nil || got.String() != tc.name {
				t.Errorf("HostProcessInfoScope = %q, %v; want %q", got, err, tc.name)
			}
		})
	}
	processInfoTier = func() (ProcessInfoScope, error) { return ProcessInfoNotEnforced, ErrProcessInfoRule }
	if prof, err := Generate(sp, GenerateOptions{}); !errors.Is(err, ErrProcessInfoRule) || prof != "" {
		t.Errorf("Generate = %q, %v; want ErrProcessInfoRule and no profile", prof, err)
	}
}

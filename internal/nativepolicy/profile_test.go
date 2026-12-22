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

package nativepolicy

import (
	"strings"
	"testing"
)

func TestForApplication(t *testing.T) {
	const (
		legacy = "(version 1)\n(deny default)\n(import \"system.sb\")\n"
		allow  = MetalCompilerServiceAllow
		tail   = "(deny file-write* (subpath \"/k\"))\n"
		// Later mach-lookup allows that re-open bundled services under the deny.
		broad    = "(allow mach-lookup (global-name-prefix \"com.apple.\"))\n"
		byGlobal = "(allow mach-lookup (global-name \"com.apple.MTLCompilerService\"))\n"
		laterDny = "(deny mach-lookup (global-name \"com.apple.tccd\"))\n"
	)
	for _, tc := range []struct {
		name, profile, want string
		wantErr             bool
	}{
		{name: "absent-appended", profile: legacy, want: legacy + "\n" + DenyBundledServices},
		{name: "absent-no-trailing-newline", profile: "(version 1)", want: "(version 1)\n" + DenyBundledServices},
		{name: "present-unchanged", profile: legacy + DenyBundledServices + tail, want: legacy + DenyBundledServices + tail},
		{name: "present-then-allow-unchanged", profile: legacy + DenyBundledServices + allow + tail, want: legacy + DenyBundledServices + allow + tail},
		{name: "present-then-later-deny-unchanged", profile: legacy + DenyBundledServices + laterDny + tail, want: legacy + DenyBundledServices + laterDny + tail},
		// Only the LAST deny line governs: an allow between two deny lines is overridden.
		{name: "allow-between-two-denies-unchanged", profile: legacy + DenyBundledServices + broad + DenyBundledServices + tail, want: legacy + DenyBundledServices + broad + DenyBundledServices + tail},
		// A later mach-lookup allow other than the exact Metal line re-opens bundled
		// services, so the deny is appended after it.
		{name: "present-then-broad-prefix-appended", profile: legacy + DenyBundledServices + broad + tail, want: legacy + DenyBundledServices + broad + tail + "\n" + DenyBundledServices},
		{name: "present-then-global-name-appended", profile: legacy + DenyBundledServices + byGlobal + tail, want: legacy + DenyBundledServices + byGlobal + tail + "\n" + DenyBundledServices},
		// Lines it cannot classify fail closed: a mach-lookup inside a multi-line form,
		// an indented Metal allow, and a deny line that also carries an allow form.
		{name: "present-then-multiline-appended", profile: legacy + DenyBundledServices + "(allow\n  mach-lookup (xpc-service-name-prefix \"\"))\n", want: legacy + DenyBundledServices + "(allow\n  mach-lookup (xpc-service-name-prefix \"\"))\n" + "\n" + DenyBundledServices},
		{name: "present-then-indented-metal-appended", profile: legacy + DenyBundledServices + "  " + allow, want: legacy + DenyBundledServices + "  " + allow + "\n" + DenyBundledServices},
		{name: "present-then-deny-and-allow-on-one-line-appended", profile: legacy + DenyBundledServices + strings.TrimSuffix(laterDny, "\n") + broad, want: legacy + DenyBundledServices + strings.TrimSuffix(laterDny, "\n") + broad + "\n" + DenyBundledServices},
		// Only a whole line counts: the deny inside a comment or another rule does not.
		{name: "commented-appended", profile: legacy + ";; " + DenyBundledServices, want: legacy + ";; " + DenyBundledServices + "\n" + DenyBundledServices},
		{name: "indented-appended", profile: legacy + "  " + DenyBundledServices, want: legacy + "  " + DenyBundledServices + "\n" + DenyBundledServices},
		{name: "nul-refused", profile: legacy + "\x00" + DenyBundledServices, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ForApplication(tc.profile)
			if tc.wantErr {
				if err == nil {
					t.Fatal("profile containing NUL was accepted")
				}
				return
			}
			if err != nil {
				t.Fatalf("ForApplication: %v", err)
			}
			if got != tc.want {
				t.Fatalf("final profile:\n%q\nwant:\n%q", got, tc.want)
			}
			// Whatever the input, the applied profile is one ForApplication leaves
			// unchanged: the deny holds as its last word on bundled services.
			if again, err := ForApplication(got); err != nil || again != got {
				t.Fatalf("applied profile is not stable under ForApplication:\n%q", got)
			}
			// And no mach-lookup allow other than the exact Metal line follows the
			// last deny line.
			lines := strings.Split(got, "\n")
			last := -1
			for i, line := range lines {
				if line+"\n" == DenyBundledServices {
					last = i
				}
			}
			if last < 0 {
				t.Fatal("applied profile carries no deny line")
			}
			for _, line := range lines[last+1:] {
				if strings.Contains(line, "(allow mach-lookup") && line+"\n" != allow {
					t.Fatalf("mach-lookup allow %q follows the last deny line", line)
				}
			}
		})
	}
}

// TestForShimGroup pins that the shim's group rule names exactly the group it is
// given, and names no group until then.
func TestForShimGroup(t *testing.T) {
	const head, tail = "(version 1)\n", "(deny file-write* (subpath \"/k\"))\n"
	if strings.ContainsAny(ShimGroupRule, "0123456789") {
		t.Errorf("the unfilled rule %q names a process group", ShimGroupRule)
	}
	want := head + "(allow sysctl-read (sysctl-name \"kern.proc.pgrp.4242\"))\n" + tail
	if got := ForShimGroup(head+ShimGroupRule+tail, 4242); got != want {
		t.Errorf("ForShimGroup = %q, want %q", got, want)
	}
	if got := ForShimGroup(head+tail, 4242); got != head+tail {
		t.Errorf("a profile without the rule changed: %q", got)
	}
}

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

package image

import (
	"context"
	"errors"
	"os/exec"
	"slices"
	"strconv"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// Descriptions in the form `codesign -dvv` prints them.
const (
	describedAuthority = "Executable=/x\nIdentifier=com.example.x\n" +
		"CodeDirectory v=20400 size=325 flags=0x0(none) hashes=5+2 location=embedded\n" +
		"Signature size=4202\nAuthority=Developer ID Application: Example\n" +
		"Authority=Apple Root CA\nTeamIdentifier=ABCDE12345\n"
	describedAdHoc = "Executable=/x\nIdentifier=x\n" +
		"CodeDirectory v=20400 size=325 flags=0x2(adhoc) hashes=5+2 location=embedded\n" +
		"Signature=adhoc\nTeamIdentifier=not set\n"
	describedNoAuthority = "Executable=/x\nIdentifier=com.example.x\n" +
		"Signature size=4202\nTeamIdentifier=not set\n"
	describedUnavailable = "Executable=/x\nIdentifier=com.example.x\n" +
		"Signature size=4202\nAuthority=(unavailable)\n"
)

// TestSignedOnlyNeedsAPositiveAuthority runs the policy gate over the
// production inspector with a stub codesign whose --verify always passes, so
// only the description of the signature decides. Under the signed-only policy a
// description that failed, or that names no authority, refuses the program;
// under the default policy no row changes the outcome.
func TestSignedOnlyNeedsAPositiveAuthority(t *testing.T) {
	cases := []struct {
		name     string
		describe string // stderr of codesign -d
		exit     int    // exit status of codesign -d
		wantErr  error  // under REQUIRE_SIGNED
	}{
		{name: "authority-admitted", describe: describedAuthority},
		{name: "adhoc-refused", describe: describedAdHoc, wantErr: ErrSignatureRejected},
		{name: "describe-exits-non-zero", describe: "/x: internal error\n", exit: 1, wantErr: ErrSignatureNotInspected},
		{name: "non-zero-exit-with-an-authority-line", describe: describedAuthority, exit: 1, wantErr: ErrSignatureNotInspected},
		{name: "empty-description", wantErr: ErrSignatureNotInspected},
		{name: "unreadable-description", describe: "\x00\xff garbage", wantErr: ErrSignatureNotInspected},
		{name: "no-authority-line", describe: describedNoAuthority, wantErr: ErrSignatureNotInspected},
		{name: "authority-unavailable", describe: describedUnavailable, wantErr: ErrSignatureNotInspected},
		{name: "authority-empty", describe: "Executable=/x\nAuthority=\n", wantErr: ErrSignatureNotInspected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubTools(t, sleeper) // restores the seams when the test ends
			// A generous deadline: these rows are about the output, not the bound.
			checkTimeout = testLongTimeout
			var described [][]string
			commandContext = func(ctx context.Context, _ string, args ...string) *exec.Cmd {
				if slices.Contains(args, "--verify") {
					return exec.CommandContext(ctx, "/usr/bin/true")
				}
				described = append(described, args)
				// %b, so a NUL can be written: an argument cannot hold one.
				return exec.CommandContext(ctx, "/bin/sh", "-c", `printf %b "$1" >&2; exit "$2"`,
					"codesign", escapeForPrintf(tc.describe), strconv.Itoa(tc.exit))
			}

			err := CheckSignaturePolicy(context.Background(), CodesignTool{},
				runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED, "/x")
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("signed-only: err = %v, want %v", err, tc.wantErr)
			}
			// At a lower verbosity codesign prints no Authority line, which
			// would refuse every program.
			if len(described) != 1 || !slices.Equal(described[0], []string{"-dvv", "/x"}) {
				t.Errorf("signed-only: describe runs = %q, want one [-dvv /x]", described)
			}

			described = nil
			if err := CheckSignaturePolicy(context.Background(), CodesignTool{},
				runtimev1.SignaturePolicy_SIGNATURE_POLICY_ADHOC_OK, "/x"); err != nil {
				t.Errorf("default policy: err = %v, want nil", err)
			}
			if len(described) != 0 {
				t.Errorf("default policy: describe runs = %q, want none", described)
			}
		})
	}
}

// escapeForPrintf writes s as octal escapes for printf's %b.
func escapeForPrintf(s string) string {
	var out []byte
	for _, b := range []byte(s) {
		out = append(out, '\\', '0', '0'+b>>6, '0'+b>>3&7, '0'+b&7)
	}
	return string(out)
}

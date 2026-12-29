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

// Package acceptance holds the tests of runtimed's hack/ scripts.
package acceptance

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestDeclaredFlagsAreGated runs hack/lib/flags.sh over small trees: a tag that no
// line declares and a malformed declaration are red, and a flag's packages are the
// ones that hold a file under it. It also pins that hack/ci.sh vets, builds and
// tests (under the race detector) each declared flag.
func TestDeclaredFlagsAreGated(t *testing.T) {
	lib, err := filepath.Abs(filepath.Join("..", "lib", "flags.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const tagged = "//go:build darwin && k3sm_flag_one\n\npackage x\n"
	for _, tc := range []struct {
		name     string
		declared string // "" = no hack/flags.declared
		files    map[string]string
		want     string // the declared ids, then the packages of flag one; "" = red
		wantErr  string
	}{
		{name: "no file, no flag", files: map[string]string{"a/a.go": "package a\n"}, want: "ids: pkgs:"},
		{name: "a declared flag", declared: "one\ntwo\n", files: map[string]string{"a/a.go": tagged, "a/b.go": tagged, "b/c/c_test.go": tagged,
			"d/d.go": "//go:build k3sm_flag_one_more || k3sm_flag_two\n\npackage d\n"}, wantErr: "k3sm_flag_one_more"},
		{name: "its packages", declared: "one\none_more\n", files: map[string]string{"a/a.go": tagged, "a/b.go": tagged, "b/c/c_test.go": tagged,
			"d/d.go": "//go:build k3sm_flag_one_more\n\npackage d\n"}, want: "ids: one one_more pkgs: ./a ./b/c"},
		{name: "a tag nobody declared", files: map[string]string{"a/a.go": tagged}, wantErr: "k3sm_flag_one"},
		{name: "a comment", declared: "# flags\none\n", wantErr: "not one flag id"},
		{name: "a repeated line", declared: "one\none\n", wantErr: "declared twice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(rel, body string) {
				p := filepath.Join(dir, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.declared != "" {
				write("hack/flags.declared", tc.declared)
			}
			for rel, body := range tc.files {
				write(rel, body)
			}
			cmd := exec.Command("bash", "-c", `set -euo pipefail; . "$1"; flags_load || exit 7
echo ids: ${flags_declared[@]+"${flags_declared[@]}"} pkgs: $(flags_packages one || true)`, "-", lib)
			cmd.Dir = dir
			out, err := cmd.CombinedOutput()
			got := strings.TrimSpace(string(out))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(got, tc.wantErr) {
					t.Fatalf("%v, %q; want a red that says %q", err, got, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("%v, %q; want %q", err, got, tc.want)
			}
		})
	}

	raw, err := os.ReadFile(filepath.Join("..", "ci.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`(?m)^\. hack/lib/flags\.sh$`,
		`(?m)^flags_load \|\| \{.*exit 1; \}$`,
		`(?m)^\tfor flag in .*flags_declared`,
		`go vet -tags "\$tag" \./\.\.\.`,
		`go build -tags "\$tag" \./\.\.\.`,
		`(?m)^\t\trun_go_tests -tags "\$tag" `,
		`go test -race -count=1 -json "\$@"`,
	} {
		if !regexp.MustCompile(want).Match(raw) {
			t.Errorf("hack/ci.sh has no line matching %s", want)
		}
	}
}

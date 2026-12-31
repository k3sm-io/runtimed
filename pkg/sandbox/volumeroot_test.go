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

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestVolumeRootEntryStaysInPlace pins the deny on a read-write volume root's own
// directory entry: both firmlink spellings, after every write allow, two
// operations and no more, so the pod keeps full write inside the root and may
// still set the root's own attributes. A read-only volume root has no write
// allow and gets no such deny. It checks the rendered text; it does not apply it.
func TestVolumeRootEntryStaysInPlace(t *testing.T) {
	const (
		dataVol = "/var/lib/k3sm/pods/p1/rootfs"
		rwRoot  = "/var/lib/k3sm/storage/prod/pgdata"
		optRoot = "/opt/k3sm-data/storage/prod/logs"
		roRoot  = "/var/lib/k3sm/storage/prod/config"
		head    = "(deny file-write-unlink file-write-create\n"
	)
	for _, tc := range []struct {
		name string
		sp   *runtimev1.SandboxProfile
		opts GenerateOptions
		want string // the whole rule; empty means none is emitted
	}{
		{
			name: "read-write",
			opts: GenerateOptions{WritePaths: []string{rwRoot}},
			want: head + "  (literal \"" + rwRoot + "\")\n  (literal \"/private" + rwRoot + "\")\n  )\n",
		},
		{
			name: "two read-write, one off the firmlinks",
			opts: GenerateOptions{WritePaths: []string{rwRoot, optRoot}},
			want: head + "  (literal \"" + optRoot + "\")\n  (literal \"" + rwRoot + "\")\n  (literal \"/private" + rwRoot + "\")\n  )\n",
		},
		{
			name: "read-write beside every other write allow",
			sp:   &runtimev1.SandboxProfile{DataVolumePath: dataVol, ExtraWritePaths: []string{"/var/lib/k3sm/storage"}},
			opts: GenerateOptions{
				WritePaths:         []string{rwRoot},
				ReadOnlyPaths:      []string{dataVol + "/app"},
				WritableMountPaths: []string{dataVol + "/app/tmp"},
				HostShares:         []HostShare{{Path: "/Users/dev/Code/app"}},
			},
			want: head + "  (literal \"" + rwRoot + "\")\n  (literal \"/private" + rwRoot + "\")\n  )\n",
		},
		{name: "read-only", opts: GenerateOptions{ReadPaths: []string{roRoot}}},
		{name: "no volume"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sp := tc.sp
			if sp == nil {
				sp = &runtimev1.SandboxProfile{DataVolumePath: dataVol}
			}
			out, err := Generate(sp, tc.opts)
			if err != nil {
				t.Fatalf("Generate: %v", err)
			}
			if tc.want == "" {
				if strings.Contains(out, head) {
					t.Fatalf("the entry deny is emitted with no read-write volume:\n%s", out)
				}
				return
			}
			at := strings.Index(out, tc.want)
			if at < 0 || strings.Count(out, head) != 1 {
				t.Fatalf("want exactly one rule\n%s\nin:\n%s", tc.want, out)
			}
			if last := strings.LastIndex(out, "(allow file-write*"); last < 0 || last > at {
				t.Errorf("the entry deny (at %d) is not after the last file-write* allow (at %d)", at, last)
			}
			if last := strings.LastIndex(out, "(allow file-read* file-write*"); last < 0 || last > at {
				t.Errorf("the entry deny (at %d) is not after the last read-write allow (at %d)", at, last)
			}

			rules := sbplRules(t, out)
			for _, root := range tc.opts.WritePaths {
				for _, form := range firmlinkForms(root) {
					for _, q := range []struct {
						op, path string
						allow    bool
					}{
						{"file-write-unlink", form, false},
						{"file-write-create", form, false},
						{"file-write-mode", form, true},
						{"file-write-owner", form, true},
						{"file-write-flags", form, true},
						{"file-write-xattr", form, true},
						{"file-write-times", form, true},
						{"file-write-create", form + "/f", true},
						{"file-write-data", form + "/f", true},
						{"file-write-unlink", form + "/d/f", true},
					} {
						if ok, by := verdict(t, rules, sbplQuery{op: q.op, path: q.path}); ok != q.allow {
							t.Errorf("%s %s: allowed=%v by %s, want %v", q.op, q.path, ok, by, q.allow)
						}
					}
				}
			}
		})
	}
}

// TestVolumeFileGrantIsLiteral pins the grant of a single file of a volume: that
// path and nothing beside or below it, written in place but not replaced.
func TestVolumeFileGrantIsLiteral(t *testing.T) {
	const (
		dir    = "/var/lib/k3sm/storage/prod/app"
		rwFile = dir + "/rw.conf"
		roFile = dir + "/ro.conf"
	)
	out, err := Generate(&runtimev1.SandboxProfile{DataVolumePath: "/var/lib/k3sm/pods/p1/rootfs"},
		GenerateOptions{WriteFiles: []string{rwFile}, ReadFiles: []string{roFile}})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	rules := sbplRules(t, out)
	for _, q := range []struct {
		op, path string
		allow    bool
	}{
		{"file-read-data", rwFile, true},
		{"file-write-data", rwFile, true},
		{"file-write-unlink", rwFile, false},
		{"file-write-create", rwFile, false},
		{"file-write-create", rwFile + ".tmp", false},
		{"file-write-create", rwFile + "/f", false},
		{"file-read-data", roFile, true},
		{"file-write-data", roFile, false},
		{"file-read-data", dir, false},
		{"file-read-data", dir + "/other", false},
		{"file-read-metadata", dir, true},
	} {
		for _, form := range firmlinkForms(q.path) {
			if ok, by := verdict(t, rules, sbplQuery{op: q.op, path: form}); ok != q.allow {
				t.Errorf("%s %s: allowed=%v by %s, want %v", q.op, form, ok, by, q.allow)
			}
		}
	}

	if _, err := Generate(&runtimev1.SandboxProfile{DataVolumePath: "/var/lib/k3sm/pods/p1/rootfs"},
		GenerateOptions{WriteFiles: []string{"/Users/bob/f"}}); !errors.Is(err, ErrProtectedPath) {
		t.Errorf("a file under a protected path: err = %v, want ErrProtectedPath", err)
	}
}

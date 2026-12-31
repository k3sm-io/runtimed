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

package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestClaimSubPathProfileScope pins, on the rendered profile, what a claim mounted
// by subPath opens: the subdirectories the pod's containers select and not the
// claim, unless one container mounts the whole claim. The grant is the pod's
// union; it does not confine one container to its own mounts.
func TestClaimSubPathProfileScope(t *testing.T) {
	vm := func(path, subPath string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: "data", MountPath: path, SubPath: subPath}
	}
	for _, tc := range []struct {
		name     string
		readOnly bool
		init     *runtimev1.VolumeMount
		main     *runtimev1.VolumeMount
		// granted are the directories of the claim that get their own grant.
		granted []string
		whole   bool
	}{
		{name: "subPaths only", init: vm("/clone", "clone/x"), main: vm("/jobs", "jobs/x"), granted: []string{"clone/x", "jobs/x"}},
		{name: "subPaths only, read-only claim", readOnly: true, init: vm("/clone", "clone/x"), main: vm("/jobs", "jobs/x"), granted: []string{"clone/x", "jobs/x"}},
		{name: "one container mounts the claim", init: vm("/claim", ""), main: vm("/jobs", "jobs/x"), granted: []string{"."}, whole: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			box := hostBinBox(rt, "pod-claimscope")
			claim := pvcVolume()
			claim.PersistentVolumeClaim.ReadOnly = tc.readOnly
			box.Volumes = []*runtimev1.Volume{claim}
			box.InitContainers = []*runtimev1.Container{{Name: "init", Image: "/bin/sleep", VolumeMounts: []*runtimev1.VolumeMount{tc.init}}}
			box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{tc.main}
			dataDir, err := rt.binder.Class().DataDir(box.GetNamespace(), "pgdata")
			if err != nil {
				t.Fatal(err)
			}

			profile, _, err := rt.boxProfile(box)
			if err != nil {
				t.Fatalf("boxProfile: %v", err)
			}
			// subpaths are the trees each operation is allowed on, whatever the
			// order of the rules: a grant this test must not find has none.
			subpaths := map[string][]string{}
			for _, s := range parseStanzas(profile) {
				if !strings.HasPrefix(s.head, "(allow") {
					continue
				}
				for _, op := range []string{"file-read*", "file-write*"} {
					if !strings.Contains(s.head, op) {
						continue
					}
					for _, f := range s.paths {
						if f.kind == "subpath" {
							subpaths[op] = append(subpaths[op], f.path)
						}
					}
				}
			}
			for op, granted := range map[string]bool{"file-read*": true, "file-write*": !tc.readOnly} {
				for _, rel := range tc.granted {
					if dir := filepath.Join(dataDir, rel); slices.Contains(subpaths[op], dir) != granted {
						t.Errorf("%s on %s: granted=%v, want %v\n%s", op, dir, !granted, granted, profile)
					}
				}
				for _, p := range subpaths[op] {
					if !tc.whole && (p == "/" || p == dataDir || strings.HasPrefix(dataDir, p+"/")) {
						t.Errorf("%s is allowed on %s, which covers the whole claim\n%s", op, p, profile)
					}
				}
			}
		})
	}
}

// TestClaimSubPathFileProfileScope pins the grant of a claim subPath that names a
// regular file: the literal path, read and (unless the claim is read-only)
// write, and no tree in the claim. A file replaced by rename leaves the profile
// as it was, so a re-attach still matches the digest of the create.
func TestClaimSubPathFileProfileScope(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("readOnly=%v", readOnly), func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			box := hostBinBox(rt, "pod-claimfile")
			claim := pvcVolume()
			claim.PersistentVolumeClaim.ReadOnly = readOnly
			box.Volumes = []*runtimev1.Volume{claim}
			box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "data", MountPath: "/etc/app.conf", SubPath: "conf/app.conf"}}
			dataDir, err := rt.binder.Class().DataDir(box.GetNamespace(), "pgdata")
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(dataDir, "conf", "app.conf")
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("old"), 0o644); err != nil {
				t.Fatal(err)
			}

			profile, _, err := rt.boxProfile(box)
			if err != nil {
				t.Fatalf("boxProfile: %v", err)
			}
			literal := map[string]bool{}
			for _, s := range parseStanzas(profile) {
				if !strings.HasPrefix(s.head, "(allow") {
					continue
				}
				for _, op := range []string{"file-read*", "file-write*"} {
					if !strings.Contains(s.head, op) {
						continue
					}
					for _, f := range s.paths {
						if f.kind == "literal" && f.path == file {
							literal[op] = true
						}
						if f.kind == "subpath" && (reaches(f, dataDir) || reaches(f, file)) {
							t.Errorf("%s is allowed on the tree %s in or above the claim\n%s", op, f.path, profile)
						}
					}
				}
			}
			if !literal["file-read*"] || literal["file-write*"] == readOnly {
				t.Errorf("literal grants on %s = %v with readOnly=%v\n%s", file, literal, readOnly, profile)
			}

			next := file + ".next"
			if err := os.WriteFile(next, []byte("new"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(next, file); err != nil {
				t.Fatal(err)
			}
			again, _, err := rt.boxProfile(box)
			if err != nil {
				t.Fatalf("boxProfile after the rename: %v", err)
			}
			if again != profile {
				t.Errorf("the profile changed when the file was replaced:\nbefore:\n%s\nafter:\n%s", profile, again)
			}
		})
	}
}

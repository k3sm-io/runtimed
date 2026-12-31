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
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestVolumeShapeRefusalKeepsAnEarlierPodDir pins the rule stated at
// refusedForVolumeShape: a create refused for how the pod mounts its claims, or
// for what a subPath names, leaves the directory an earlier run of the pod left.
// The last rows are the other side: any other refusal removes it, and a refusal
// leaves nothing behind when there was no directory.
func TestVolumeShapeRefusalKeepsAnEarlierPodDir(t *testing.T) {
	vm := func(volume, path, subPath string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: volume, MountPath: path, SubPath: subPath}
	}
	readOnly := func(m *runtimev1.VolumeMount) *runtimev1.VolumeMount {
		m.ReadOnly = true
		return m
	}
	write := func(t *testing.T, path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name          string
		mounts        []*runtimev1.VolumeMount
		claimReadOnly bool
		// setup lays out the claim's directory.
		setup func(t *testing.T, claim string)
		// fresh is a create with no earlier directory.
		fresh   bool
		removed bool
		// generic is a failure whose client reads the fixed sentence alone.
		generic bool
	}{
		{name: "two subPaths at one mount path", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a"), vm("data", "/work", "b")}},
		{name: "mount below a subPath mount", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a"), vm("data", "/work/b", "b")}},
		{name: "mount path of another volume", mounts: []*runtimev1.VolumeMount{vm("scratch", "/work", ""), vm("data", "/work", "a")}},
		{name: "subPath not printable", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a\u200bb")}},
		{name: "subPath with dot-dot", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "../a")}},
		{name: "absolute subPath", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "/a")}},
		{name: "spelling", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "jobs")}, setup: func(t *testing.T, claim string) {
			write(t, filepath.Join(claim, "Jobs", "f"))
			if _, err := os.Lstat(filepath.Join(claim, "jobs")); errors.Is(err, fs.ErrNotExist) {
				t.Skip("the test filesystem keeps Jobs and jobs apart")
			}
		}},
		{name: "missing in a read-only claim", claimReadOnly: true, mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a")}},
		{name: "missing under a read-only mount", mounts: []*runtimev1.VolumeMount{readOnly(vm("data", "/work", "a"))}},
		{name: "subPath crosses a link", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a/b")}, setup: func(t *testing.T, claim string) {
			if err := os.MkdirAll(claim, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), filepath.Join(claim, "a")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "subPath below a file", mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a/b")}, setup: func(t *testing.T, claim string) {
			write(t, filepath.Join(claim, "a"))
		}},
		{name: "subPath component cannot be opened", generic: true, mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a/b")}, setup: func(t *testing.T, claim string) {
			dir := filepath.Join(claim, "a")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) }) // best effort: lets TempDir remove it
			if d, err := os.Open(dir); err == nil {
				d.Close()
				t.Skip("this user can open a directory of mode 0")
			}
		}},

		{name: "another refusal", removed: true, mounts: []*runtimev1.VolumeMount{vm("undefined", "/work", "")}},
		{name: "no earlier directory", fresh: true, removed: true, claimReadOnly: true, mounts: []*runtimev1.VolumeMount{vm("data", "/work", "a")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			const podID = "pod-kept"
			box := hostBinBox(rt, podID)
			claim := pvcVolume()
			claim.PersistentVolumeClaim.ReadOnly = tc.claimReadOnly
			box.Volumes = []*runtimev1.Volume{claim, emptyDirVolume("scratch")}
			box.Containers[0].VolumeMounts = tc.mounts
			dataDir, err := rt.binder.Class().DataDir(box.GetNamespace(), "pgdata")
			if err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, dataDir)
			}
			podDir, err := rt.podDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(derivedRootfs(t, rt, podID), "marker")
			if !tc.fresh {
				write(t, marker)
			}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			if resp.GetError() == nil {
				t.Fatal("the create succeeded, want a refusal")
			}
			if got, want := resp.GetError().GetMessage(), strconv.Quote(stageCreate.sentence()); tc.generic && got != want {
				t.Errorf("message = %s, want %s", got, want)
			}
			if tc.removed {
				if _, err := os.Lstat(podDir); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the pod directory is still there after %q (%v)", resp.GetError().GetMessage(), err)
				}
				return
			}
			if got, err := os.ReadFile(marker); err != nil || string(got) != "x" {
				t.Errorf("the marker = %q (%v) after %q, want it kept", got, err, resp.GetError().GetMessage())
			}
		})
	}
}

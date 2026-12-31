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

package volume

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/image"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestNativeSubPathLinksTheSubdirectory pins the source side of a claim mount's
// subPath: the link at the mount path itself points at the subdirectory or
// regular file of the claim, a missing one is created as a directory with the
// claim directory's permission bits, and a subPath that crosses a link, or a
// file on the way, is refused with nothing created, nothing linked and no host path in the error.
func TestNativeSubPathLinksTheSubdirectory(t *testing.T) {
	const mountPath = "/srv/jobs"
	const claimPerm = 0o750
	for _, tc := range []struct {
		name    string
		subPath string
		// setup lays out the claim; outside is a directory beside it.
		setup func(t *testing.T, claim, outside string)
		// want is what is linked, for a mount that is admitted; file is set when
		// it is a regular file.
		want string
		file bool
		// created are the directories of the claim the bind must have made.
		created []string
		wantErr []error
	}{
		{name: "existing subdirectory", subPath: "jobs/x", want: "jobs/x", setup: func(t *testing.T, claim, _ string) {
			mustMkdirAll(t, filepath.Join(claim, "jobs/x"))
		}},
		{name: "missing subdirectory", subPath: "jobs/x", want: "jobs/x", created: []string{"jobs", "jobs/x"}},
		{name: "missing below an existing one", subPath: "jobs/x", want: "jobs/x", created: []string{"jobs/x"}, setup: func(t *testing.T, claim, _ string) {
			mustMkdirAll(t, filepath.Join(claim, "jobs"))
		}},
		{name: "unclean spelling", subPath: "./jobs//x/", want: "jobs/x", created: []string{"jobs", "jobs/x"}},
		{name: "regular file", subPath: "conf/app.conf", want: "conf/app.conf", file: true, setup: func(t *testing.T, claim, _ string) {
			mustMkdirAll(t, filepath.Join(claim, "conf"))
			mustWriteFile(t, filepath.Join(claim, "conf/app.conf"))
		}},
		{name: "the claim itself", subPath: "./", want: "."},

		{name: "link to a directory outside the claim", subPath: "jobs", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, outside string) {
			mustSymlink(t, outside, filepath.Join(claim, "jobs"))
		}},
		{name: "link upward", subPath: "jobs", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, _ string) {
			mustSymlink(t, "../..", filepath.Join(claim, "jobs"))
		}},
		{name: "link on the way, missing leaf", subPath: "jobs/x", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, outside string) {
			mustSymlink(t, outside, filepath.Join(claim, "jobs"))
		}},
		{name: "dangling link", subPath: "jobs", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, outside string) {
			mustSymlink(t, filepath.Join(outside, "missing"), filepath.Join(claim, "jobs"))
		}},
		{name: "link inside the claim", subPath: "current", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, _ string) {
			mustMkdirAll(t, filepath.Join(claim, "v1"))
			mustSymlink(t, "v1", filepath.Join(claim, "current"))
		}},
		{name: "link to a regular file inside the claim", subPath: "app.conf", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, _ string) {
			mustWriteFile(t, filepath.Join(claim, "real.conf"))
			mustSymlink(t, "real.conf", filepath.Join(claim, "app.conf"))
		}},
		{name: "regular file on the way", subPath: "jobs/x", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, _ string) {
			mustWriteFile(t, filepath.Join(claim, "jobs"))
		}},
		{name: "fifo", subPath: "pipe", wantErr: []error{ErrInvalid, ErrSubPathNotPlain}, setup: func(t *testing.T, claim, _ string) {
			if err := unix.Mkfifo(filepath.Join(claim, "pipe"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "dot-dot", subPath: "../two", wantErr: []error{ErrInvalid}},
		{name: "dot-dot that stays inside", subPath: "jobs/../x", wantErr: []error{ErrInvalid}},
		{name: "absolute", subPath: "/jobs", wantErr: []error{ErrInvalid}},
		{name: "line break", subPath: "jobs\nx", wantErr: []error{ErrInvalid}},
		{name: "zero-width space", subPath: "jobs\u200bx", wantErr: []error{ErrInvalid}},
		{name: "not UTF-8", subPath: "jobs\xff", wantErr: []error{ErrInvalid}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			class := testClass(root)
			rootfs := filepath.Join(root, "rootfs")
			outside := filepath.Join(root, "outside")
			claim, err := class.DataDir("prod", "one")
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{rootfs, outside, claim} {
				mustMkdirAll(t, d)
			}
			if err := os.Chmod(claim, claimPerm); err != nil {
				t.Fatal(err)
			}
			if tc.setup != nil {
				tc.setup(t, claim, outside)
			}
			before := snapshot(t, root)

			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			got, err := b.Bind(context.Background(), claimsBox(claimMount{"one", mountPath, tc.subPath}), rootfs)
			if tc.wantErr != nil {
				for _, want := range tc.wantErr {
					if !errors.Is(err, want) {
						t.Errorf("Bind = %v, want it to wrap %q", err, want)
					}
				}
				if err != nil && strings.Contains(err.Error(), root) {
					t.Errorf("the refusal names a host path: %v", err)
				}
				if after := snapshot(t, root); after != before {
					t.Errorf("a refused bind changed the disk:\nbefore:\n%safter:\n%s", before, after)
				}
				return
			}
			if err != nil {
				t.Fatalf("Bind: %v", err)
			}
			link, want := filepath.Join(rootfs, mountPath), filepath.Join(claim, tc.want)
			if len(got) != 1 || !slices.Equal(got[0].Links, []string{link}) {
				t.Fatalf("bindings = %+v, want one link at %s", got, link)
			}
			if dst, err := os.Readlink(link); err != nil || dst != want {
				t.Errorf("link -> %q (%v), want %q", dst, err, want)
			}
			wantDirs, wantFiles := []string{want}, []string(nil)
			if tc.file {
				wantDirs, wantFiles = wantFiles, wantDirs
			}
			if !slices.Equal(got[0].GrantDirs, wantDirs) || !slices.Equal(got[0].GrantFiles, wantFiles) {
				t.Errorf("grants = dirs %q, files %q; want dirs %q, files %q", got[0].GrantDirs, got[0].GrantFiles, wantDirs, wantFiles)
			}
			if fi, err := os.Lstat(want); err != nil || fi.IsDir() == tc.file || fi.Mode().IsRegular() != tc.file {
				t.Fatalf("%s: file = %v wanted, got %v (%v)", want, tc.file, fi, err)
			}
			for _, d := range tc.created {
				fi, err := os.Lstat(filepath.Join(claim, d))
				if err != nil {
					t.Fatal(err)
				}
				if fi.Mode().Perm() != claimPerm {
					t.Errorf("created %s has mode %v, want the claim's %v", d, fi.Mode().Perm(), os.FileMode(claimPerm))
				}
			}
		})
	}
}

func mustWriteFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestPlanGrantDirs pins what each claim volume adds to the pod's profile, as
// Inspect derives it: the selected subdirectories and files only when every mount of the claim, in
// every container and through every volume that names it, has a subPath.
func TestPlanGrantDirs(t *testing.T) {
	vol := func(name, claim string, ro bool) *runtimev1.Volume {
		return &runtimev1.Volume{Name: name, PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: claim, ReadOnly: ro}}
	}
	vm := func(name, path, subPath string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: name, MountPath: path, SubPath: subPath}
	}
	for _, tc := range []struct {
		name       string
		volumes    []*runtimev1.Volume
		init, main []*runtimev1.VolumeMount
		// want is, per volume, the grants relative to its claim. Claim "one"
		// holds the regular file f; an entry that names it must be a file grant.
		want [][]string
	}{
		{"a file and a directory", []*runtimev1.Volume{vol("a", "one", false)}, nil,
			[]*runtimev1.VolumeMount{vm("a", "/a", "f"), vm("a", "/b", "x")}, [][]string{{"f", "x"}}},
		{"a file, and the whole claim elsewhere", []*runtimev1.Volume{vol("a", "one", false)},
			[]*runtimev1.VolumeMount{vm("a", "/i", "")},
			[]*runtimev1.VolumeMount{vm("a", "/a", "f")}, [][]string{{"."}}},
		{"whole claim", []*runtimev1.Volume{vol("a", "one", false)}, nil,
			[]*runtimev1.VolumeMount{vm("a", "/a", "")}, [][]string{{"."}}},
		{"union over containers, once each", []*runtimev1.Volume{vol("a", "one", false)},
			[]*runtimev1.VolumeMount{vm("a", "/i", "z"), vm("a", "/j", "x/")},
			[]*runtimev1.VolumeMount{vm("a", "/m", "x")}, [][]string{{"x", "z"}}},
		{"init container mounts the whole claim", []*runtimev1.Volume{vol("a", "one", false)},
			[]*runtimev1.VolumeMount{vm("a", "/i", "")},
			[]*runtimev1.VolumeMount{vm("a", "/m", "x")}, [][]string{{"."}}},
		{"another volume mounts the whole claim", []*runtimev1.Volume{vol("a", "one", false), vol("b", "one", true)}, nil,
			[]*runtimev1.VolumeMount{vm("a", "/a", "x"), vm("b", "/b", "")}, [][]string{{"."}, {"."}}},
		{"two volumes of one claim, each its own", []*runtimev1.Volume{vol("a", "one", false), vol("b", "one", true)}, nil,
			[]*runtimev1.VolumeMount{vm("a", "/a", "x"), vm("b", "/b", "y")}, [][]string{{"x"}, {"y"}}},
		{"second volume of the claim not mounted", []*runtimev1.Volume{vol("a", "one", false), vol("b", "one", false)}, nil,
			[]*runtimev1.VolumeMount{vm("a", "/a", "x")}, [][]string{{"x"}, nil}},
		{"claim not mounted", []*runtimev1.Volume{vol("a", "one", false)}, nil, nil, [][]string{{"."}}},
		{"claims are judged apart", []*runtimev1.Volume{vol("a", "one", false), vol("b", "two", false)}, nil,
			[]*runtimev1.VolumeMount{vm("a", "/a", "x"), vm("b", "/b", "")}, [][]string{{"x"}, {"."}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			class := testClass(t.TempDir())
			one, err := class.DataDir("prod", "one")
			if err != nil {
				t.Fatal(err)
			}
			mustMkdirAll(t, one)
			mustWriteFile(t, filepath.Join(one, "f"))
			before := snapshot(t, class.BasePath)
			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			got, err := b.Inspect(&runtimev1.PodBox{
				Namespace:      "prod",
				Volumes:        tc.volumes,
				InitContainers: []*runtimev1.Container{{Name: "init", VolumeMounts: tc.init}},
				Containers:     []*runtimev1.Container{{Name: "main", VolumeMounts: tc.main}},
			})
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("Inspect = %+v, want %d bindings", got, len(tc.want))
			}
			if after := snapshot(t, class.BasePath); after != before {
				t.Errorf("Inspect changed the claims:\nbefore:\n%safter:\n%s", before, after)
			}
			for i, bd := range got {
				var dirs, files []string
				for _, rel := range tc.want[i] {
					if rel == "f" {
						files = append(files, filepath.Join(bd.DataDir, rel))
					} else {
						dirs = append(dirs, filepath.Join(bd.DataDir, rel))
					}
				}
				if !slices.Equal(bd.GrantDirs, dirs) || !slices.Equal(bd.GrantFiles, files) {
					t.Errorf("volume %s grants dirs %q, files %q; want dirs %q, files %q", bd.VolumeName, bd.GrantDirs, bd.GrantFiles, dirs, files)
				}
			}
		})
	}
}

// TestSubPathSpelling pins that a subPath the filesystem resolves to an entry of
// another spelling is refused: the profile would name a path that is not there.
func TestSubPathSpelling(t *testing.T) {
	for _, tc := range []struct {
		name, onDisk, asked string
		file                bool
	}{
		{"letter case", "Jobs", "jobs", false},
		{"letter case of a file", "App.conf", "app.conf", true},
		{"composed on disk", "donn\u00e9es", "donne\u0301es", false},
		{"decomposed on disk", "donne\u0301es", "donn\u00e9es", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !sameName(t, tc.onDisk, tc.asked) {
				t.Skipf("the test filesystem keeps %+q and %+q apart", tc.onDisk, tc.asked)
			}
			root := t.TempDir()
			class := testClass(root)
			claim := filepath.Join(class.BasePath, "prod", "one")
			mustMkdirAll(t, claim)
			if tc.file {
				mustWriteFile(t, filepath.Join(claim, tc.onDisk))
			} else {
				mustMkdirAll(t, filepath.Join(claim, tc.onDisk))
			}
			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			for _, sub := range []string{tc.onDisk, tc.asked} {
				_, err := b.Bind(context.Background(), claimsBox(claimMount{"one", "/data", sub}), filepath.Join(root, "rootfs"))
				if sub == tc.onDisk {
					if err != nil {
						t.Errorf("Bind with the spelling on disk: %v", err)
					}
					continue
				}
				if !errors.Is(err, ErrSubPathSpelling) || !errors.Is(err, ErrInvalid) {
					t.Errorf("Bind = %v, want ErrSubPathSpelling and ErrInvalid", err)
				}
			}
		})
	}
}

// TestReadOnlySubPathIsNotCreated pins that a read-only claim or mount makes no
// directory in the claim, whatever the order of the containers.
func TestReadOnlySubPathIsNotCreated(t *testing.T) {
	for _, tc := range []struct {
		name          string
		claimReadOnly bool
		mountReadOnly []bool // one container for each
		created       bool
	}{
		{"read-only claim", true, []bool{false}, false},
		{"read-only mount", false, []bool{true}, false},
		{"read-only mount before a writable one", false, []bool{true, false}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			class := testClass(root)
			var mounts []claimMount
			for range tc.mountReadOnly {
				mounts = append(mounts, claimMount{"one", "/data", "jobs/x"})
			}
			box := claimsBox(mounts...)
			box.Volumes[0].PersistentVolumeClaim.ReadOnly = tc.claimReadOnly
			for i, ro := range tc.mountReadOnly {
				box.Containers[i].VolumeMounts[0].ReadOnly = ro
			}
			_, err := NewBinder(class, image.ByteCopier{}, nil, nil).Bind(context.Background(), box, filepath.Join(root, "rootfs"))
			_, statErr := os.Lstat(filepath.Join(class.BasePath, "prod", "one", "jobs"))
			if tc.created {
				if err != nil || statErr != nil {
					t.Errorf("Bind = %v, subdirectory: %v; want it created", err, statErr)
				}
				return
			}
			if !errors.Is(err, ErrSubPathMissing) || !errors.Is(err, ErrInvalid) {
				t.Errorf("Bind = %v, want ErrSubPathMissing and ErrInvalid", err)
			}
			if !errors.Is(statErr, os.ErrNotExist) {
				t.Errorf("the refused bind left the subdirectory (%v)", statErr)
			}
		})
	}
}

// TestCheckMounts pins the check of a later start: what another pod on the claim
// did to the subPath since the create is refused, and nothing is created.
func TestCheckMounts(t *testing.T) {
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		file bool // the subPath is a file when the pod is created
		// whole adds a mount of the whole claim, so either kind is granted.
		whole  bool
		change func(t *testing.T, path, outside string)
		want   error
	}{
		{name: "unchanged directory", change: func(*testing.T, string, string) {}},
		{name: "file replaced by rename", file: true, change: func(t *testing.T, path, _ string) {
			mustWriteFile(t, path+".next")
			if err := os.Rename(path+".next", path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "directory replaced by a link", want: ErrSubPathNotPlain, change: func(t *testing.T, path, outside string) {
			remove(t, path)
			mustSymlink(t, outside, path)
		}},
		{name: "parent replaced by a link", want: ErrSubPathNotPlain, change: func(t *testing.T, path, outside string) {
			remove(t, path)
			remove(t, filepath.Dir(path))
			mustMkdirAll(t, filepath.Join(outside, filepath.Base(path)))
			mustSymlink(t, outside, filepath.Dir(path))
		}},
		{name: "file replaced by a link", file: true, want: ErrSubPathNotPlain, change: func(t *testing.T, path, outside string) {
			remove(t, path)
			mustWriteFile(t, filepath.Join(outside, "f"))
			mustSymlink(t, filepath.Join(outside, "f"), path)
		}},
		{name: "removed", want: ErrSubPathMissing, change: func(t *testing.T, path, _ string) { remove(t, path) }},
		{name: "directory replaced by a file", want: ErrSubPathChanged, change: func(t *testing.T, path, _ string) {
			remove(t, path)
			mustWriteFile(t, path)
		}},
		{name: "file replaced by a directory", file: true, want: ErrSubPathChanged, change: func(t *testing.T, path, _ string) {
			remove(t, path)
			mustMkdirAll(t, path)
		}},
		{name: "directory replaced by a file, whole claim granted", whole: true, change: func(t *testing.T, path, _ string) {
			remove(t, path)
			mustWriteFile(t, path)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			class := testClass(root)
			claim, outside := filepath.Join(class.BasePath, "prod", "one"), filepath.Join(root, "outside")
			path := filepath.Join(claim, "jobs", "x")
			mustMkdirAll(t, filepath.Dir(path))
			mustMkdirAll(t, outside)
			if tc.file {
				mustWriteFile(t, path)
			}
			mounts := []claimMount{{"one", "/jobs", "jobs/x"}}
			if tc.whole {
				mounts = append(mounts, claimMount{"one", "/claim", ""})
			}
			box := claimsBox(mounts...)
			bindings, err := NewBinder(class, image.ByteCopier{}, nil, nil).Bind(context.Background(), box, filepath.Join(root, "rootfs"))
			if err != nil {
				t.Fatalf("Bind: %v", err)
			}
			tc.change(t, path, outside)
			before := snapshot(t, root)

			err = CheckMounts(bindings, box.GetContainers()[0])
			if tc.want == nil {
				if err != nil {
					t.Errorf("CheckMounts = %v, want nil", err)
				}
			} else if !errors.Is(err, tc.want) || !errors.Is(err, ErrInvalid) {
				t.Errorf("CheckMounts = %v, want %v and ErrInvalid", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), root) {
				t.Errorf("the refusal names a host path: %v", err)
			}
			if after := snapshot(t, root); after != before {
				t.Errorf("the check changed the disk:\nbefore:\n%safter:\n%s", before, after)
			}
		})
	}
}

// TestSpellingCheckIsBounded pins that the spelling check reads a bounded number
// of entries, and says so when it could not find the name among them.
func TestSpellingCheckIsBounded(t *testing.T) {
	dir := t.TempDir()
	const entries = 5
	for i := range entries {
		mustWriteFile(t, filepath.Join(dir, fmt.Sprintf("f%d", i)))
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	for _, tc := range []struct {
		name, entry string
		limit       int
		want        error
	}{
		{"present, within the limit", "f3", entries, nil},
		{"absent, within the limit", "F3", entries, ErrSubPathSpelling},
		{"absent, one entry over the limit", "F3", entries - 1, ErrSubPathDirTooLarge},
		{"absent, far over the limit", "F3", 1, ErrSubPathDirTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkEntryName(fd, tc.entry, tc.entry, tc.limit)
			if tc.want == nil {
				if err != nil {
					t.Errorf("checkEntryName = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || !errors.Is(err, ErrInvalid) {
				t.Errorf("checkEntryName = %v, want %v and ErrInvalid", err, tc.want)
			}
		})
	}
}

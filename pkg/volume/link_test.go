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
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/pathsafe"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// claimMount is one container's mount of a claim.
type claimMount struct{ claim, path, subPath string }

// claimsBox is a pod in namespace prod with one container per mount, in order,
// and one volume per claim, named as the claim.
func claimsBox(mounts ...claimMount) *runtimev1.PodBox {
	box := &runtimev1.PodBox{PodId: "pod-1", Namespace: "prod", Name: "demo"}
	seen := map[string]bool{}
	for i, m := range mounts {
		if !seen[m.claim] {
			seen[m.claim] = true
			box.Volumes = append(box.Volumes, &runtimev1.Volume{
				Name:                  m.claim,
				PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: m.claim},
			})
		}
		box.Containers = append(box.Containers, &runtimev1.Container{
			Name:         "c" + string(rune('a'+i)),
			VolumeMounts: []*runtimev1.VolumeMount{{Name: m.claim, MountPath: m.path, SubPath: m.subPath}},
		})
	}
	return box
}

// snapshot lists every entry under root with its type, and a link's target,
// without following links.
func snapshot(t *testing.T, root string) string {
	t.Helper()
	var out strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out.WriteString(d.Type().String() + " " + p)
		if d.Type()&fs.ModeSymlink != 0 {
			dst, err := os.Readlink(p)
			if err != nil {
				return err
			}
			out.WriteString(" -> " + dst)
		}
		out.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func mustMkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// sameName reports whether the test filesystem treats the names a and b as one.
// It probes in a temp directory of its own.
func sameName(t *testing.T, a, b string) bool {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, a), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := os.Lstat(filepath.Join(dir, b))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// TestNestedMountDoesNotFollowALinkInClaimContent pins that Bind places a mount's
// link through plain directories only: a mount whose path leads through another
// claim's link is refused, and neither the claims nor a directory that a link in
// a claim points at is changed.
func TestNestedMountDoesNotFollowALinkInClaimContent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mounts []claimMount
		// spellings, when set, are two names the row needs the filesystem to
		// treat as one; it is skipped where they are distinct.
		spellings [2]string
	}{
		{name: "same mount path, deeper subPath", mounts: []claimMount{{"one", "/data", ""}, {"one", "/data", "x/y"}}},
		{name: "same mount path, deeper subPath, another claim", mounts: []claimMount{{"one", "/data", ""}, {"two", "/data", "x/y"}}},
		{name: "subPath names the link itself", mounts: []claimMount{{"one", "/data", ""}, {"one", "/data", "x"}}},
		{name: "subPath below a missing directory of the link", mounts: []claimMount{{"one", "/data", ""}, {"one", "/data", "x/new/y"}}},
		{name: "case-variant mount path", spellings: [2]string{"data", "DATA"}, mounts: []claimMount{{"one", "/data", ""}, {"one", "/DATA/x/y", ""}}},
		{name: "case-variant mount path with subPath", spellings: [2]string{"data", "DATA"}, mounts: []claimMount{{"one", "/data", ""}, {"two", "/DATA", "x/y"}}},
		{name: "composed, then decomposed accent", spellings: [2]string{"donn\u00e9es", "donne\u0301es"},
			mounts: []claimMount{{"one", "/donn\u00e9es", ""}, {"one", "/donne\u0301es/x/y", ""}}},
		{name: "decomposed, then composed accent", spellings: [2]string{"donne\u0301es", "donn\u00e9es"},
			mounts: []claimMount{{"one", "/donne\u0301es", ""}, {"two", "/donn\u00e9es/x/y", ""}}},
		{name: "nested mount path", mounts: []claimMount{{"one", "/data", ""}, {"two", "/data/x/y", ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if a, b := tc.spellings[0], tc.spellings[1]; a != "" && !sameName(t, a, b) {
				t.Skipf("the test filesystem keeps %+q and %+q apart", a, b)
			}
			root := t.TempDir()
			class := testClass(root)
			rootfs := filepath.Join(root, "rootfs")
			outside := filepath.Join(root, "outside")
			one := filepath.Join(class.BasePath, "prod", "one")
			for _, d := range []string{rootfs, outside, one, filepath.Join(class.BasePath, "prod", "two")} {
				mustMkdirAll(t, d)
			}
			// The claims must be the class's own dirs, or nothing is planted.
			if dir, err := class.DataDir("prod", "one"); err != nil || dir != one {
				t.Fatalf("DataDir = %q, %v; want %q", dir, err, one)
			}
			mustSymlink(t, outside, filepath.Join(one, "x"))
			beforeOutside, beforeClaims := snapshot(t, outside), snapshot(t, class.BasePath)

			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			_, err := b.Bind(context.Background(), claimsBox(tc.mounts...), rootfs)
			for _, want := range []error{ErrInvalid, ErrMountPathNotPlain, pathsafe.ErrSymlinkedPath} {
				if !errors.Is(err, want) {
					t.Errorf("Bind = %v, want it to wrap %q", err, want)
				}
			}
			if err != nil && strings.Contains(err.Error(), root) {
				t.Errorf("the refusal names a host path: %v", err)
			}
			if after := snapshot(t, outside); after != beforeOutside {
				t.Errorf("the directory outside the claim changed:\nbefore:\n%safter:\n%s", beforeOutside, after)
			}
			if after := snapshot(t, class.BasePath); after != beforeClaims {
				t.Errorf("the claims changed:\nbefore:\n%safter:\n%s", beforeClaims, after)
			}
		})
	}
}

// TestBindExistingEntryAtMountPath pins what Bind does with an entry already at,
// or on the way to, a mount path: a link at the path is replaced without
// touching what it points at, and anything else is refused and kept.
func TestBindExistingEntryAtMountPath(t *testing.T) {
	const mountPath = "/srv/data"
	for _, tc := range []struct {
		name string
		// setup lays out rootfs; other is a directory outside it holding "keep".
		setup   func(t *testing.T, rootfs, other, dataDir string)
		wantErr []error // nil means the link is placed
	}{
		{name: "nothing there", setup: func(*testing.T, string, string, string) {}},
		{name: "link to the same claim", setup: func(t *testing.T, rootfs, _, dataDir string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv"))
			mustSymlink(t, dataDir, filepath.Join(rootfs, "srv/data"))
		}},
		{name: "link to another directory", setup: func(t *testing.T, rootfs, other, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv"))
			mustSymlink(t, other, filepath.Join(rootfs, "srv/data"))
		}},
		{name: "dangling link", setup: func(t *testing.T, rootfs, other, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv"))
			mustSymlink(t, filepath.Join(other, "missing"), filepath.Join(rootfs, "srv/data"))
		}},
		{name: "empty directory", wantErr: []error{ErrInvalid}, setup: func(t *testing.T, rootfs, _, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/data"))
		}},
		{name: "regular file", wantErr: []error{ErrInvalid}, setup: func(t *testing.T, rootfs, _, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv"))
			if err := os.WriteFile(filepath.Join(rootfs, "srv/data"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "parent is a link", wantErr: []error{ErrInvalid, ErrMountPathNotPlain}, setup: func(t *testing.T, rootfs, other, _ string) {
			mustSymlink(t, other, filepath.Join(rootfs, "srv"))
		}},
		{name: "parent is a regular file", wantErr: []error{ErrInvalid, ErrMountPathNotPlain}, setup: func(t *testing.T, rootfs, _, _ string) {
			if err := os.WriteFile(filepath.Join(rootfs, "srv"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "rootfs is a link", wantErr: []error{ErrInvalid, ErrMountPathNotPlain}, setup: func(t *testing.T, rootfs, other, _ string) {
			if err := os.Remove(rootfs); err != nil {
				t.Fatal(err)
			}
			mustSymlink(t, other, rootfs)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			class := testClass(root)
			rootfs := filepath.Join(root, "rootfs")
			other := filepath.Join(root, "other")
			dataDir, err := class.DataDir("prod", "one")
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range []string{rootfs, filepath.Join(other, "keep"), dataDir} {
				mustMkdirAll(t, d)
			}
			tc.setup(t, rootfs, other, dataDir)
			before, beforeOther := snapshot(t, root), snapshot(t, other)

			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			got, err := b.Bind(context.Background(), claimsBox(claimMount{"one", mountPath, ""}), rootfs)
			if after := snapshot(t, other); after != beforeOther {
				t.Errorf("the other directory changed:\nbefore:\n%safter:\n%s", beforeOther, after)
			}
			if tc.wantErr != nil {
				for _, want := range tc.wantErr {
					if !errors.Is(err, want) {
						t.Errorf("Bind = %v, want it to wrap %q", err, want)
					}
				}
				if after := snapshot(t, root); after != before {
					t.Errorf("a refused bind changed the disk:\nbefore:\n%safter:\n%s", before, after)
				}
				return
			}
			if err != nil {
				t.Fatalf("Bind: %v", err)
			}
			link := filepath.Join(rootfs, mountPath)
			if len(got) != 1 || len(got[0].Links) != 1 || got[0].Links[0] != link {
				t.Fatalf("bindings = %+v, want one link at %s", got, link)
			}
			if dst, err := os.Readlink(link); err != nil || dst != dataDir {
				t.Errorf("link -> %q (%v), want %q", dst, err, dataDir)
			}
		})
	}
}

// TestBindTwoClaimsAtOnePath records the current behaviour, not a promise: two
// claims mounted at one path by different containers are not refused, and the
// link of the last mount is the one every container gets.
func TestBindTwoClaimsAtOnePath(t *testing.T) {
	root := t.TempDir()
	class := testClass(root)
	rootfs := filepath.Join(root, "rootfs")
	mustMkdirAll(t, rootfs)
	last, err := class.DataDir("prod", "two")
	if err != nil {
		t.Fatal(err)
	}
	b := NewBinder(class, image.ByteCopier{}, nil, nil)
	got, err := b.Bind(context.Background(), claimsBox(claimMount{"one", "/data", ""}, claimMount{"two", "/data", ""}), rootfs)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	link := filepath.Join(rootfs, "data")
	if dst, err := os.Readlink(link); err != nil || dst != last {
		t.Errorf("link -> %q (%v), want the last claim's %q", dst, err, last)
	}
	if len(got) != 2 {
		t.Fatalf("bindings = %+v, want two", got)
	}
	for _, bd := range got {
		if len(bd.Links) != 1 || bd.Links[0] != link {
			t.Errorf("claim %s links = %q, want [%s]", bd.ClaimName, bd.Links, link)
		}
	}
}

// TestBindExposuresRefusesALinkedMountParent pins that an exposure's link is
// placed under the same rule as a claim's.
func TestBindExposuresRefusesALinkedMountParent(t *testing.T) {
	dataRoot, rootfs := exposeEnv(t)
	outside := t.TempDir()
	mustSymlink(t, outside, filepath.Join(rootfs, "var"))
	_, err := BindExposures(context.Background(), &fakeACL{}, exposeBox(), rootfs, dataRoot, authorized(t, dataRoot))
	if !errors.Is(err, ErrInvalid) || !errors.Is(err, ErrMountPathNotPlain) {
		t.Fatalf("BindExposures = %v, want ErrInvalid and ErrMountPathNotPlain", err)
	}
	if ents, err := os.ReadDir(outside); err != nil || len(ents) != 0 {
		t.Errorf("the linked directory holds %v (%v), want nothing", ents, err)
	}
}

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
	"os"
	"path/filepath"
	"testing"

	"k3sm.io/runtimed/pkg/image"
)

// TestMaterializeRefusesALinkedClaimDir pins that a claim is bound only when its
// namespace dir and its data dir are plain directories: a link (dangling or not)
// or a file at either is refused and left as it was, and nothing is created
// through it. A plain directory is reused, a missing one is created, and a linked
// storage root, which is the daemon's own configuration, stays allowed.
func TestMaterializeRefusesALinkedClaimDir(t *testing.T) {
	const ns, claim = "prod", "pgdata"
	mkdir := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, target, name string) {
		t.Helper()
		mkdir(t, filepath.Dir(name))
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	file := func(t *testing.T, name string) {
		t.Helper()
		mkdir(t, filepath.Dir(name))
		if err := os.WriteFile(name, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name string
		// setup lays out the storage root base; other is an existing directory
		// outside it.
		setup   func(t *testing.T, base, other string)
		refused bool
	}{
		{name: "linked claim dir", refused: true, setup: func(t *testing.T, base, other string) {
			link(t, other, filepath.Join(base, ns, claim))
		}},
		{name: "claim dir linked to another claim", refused: true, setup: func(t *testing.T, base, _ string) {
			mkdir(t, filepath.Join(base, ns, "other"))
			link(t, "other", filepath.Join(base, ns, claim))
		}},
		{name: "linked namespace dir, claim missing", refused: true, setup: func(t *testing.T, base, other string) {
			link(t, other, filepath.Join(base, ns))
		}},
		{name: "linked namespace dir, claim present", refused: true, setup: func(t *testing.T, base, other string) {
			mkdir(t, filepath.Join(other, claim))
			link(t, other, filepath.Join(base, ns))
		}},
		{name: "dangling link at the claim dir", refused: true, setup: func(t *testing.T, base, other string) {
			link(t, filepath.Join(other, "missing"), filepath.Join(base, ns, claim))
		}},
		{name: "regular file at the claim dir", refused: true, setup: func(t *testing.T, base, _ string) {
			file(t, filepath.Join(base, ns, claim))
		}},
		{name: "regular file at the namespace dir", refused: true, setup: func(t *testing.T, base, _ string) {
			file(t, filepath.Join(base, ns))
		}},
		{name: "plain claim dir", setup: func(t *testing.T, base, _ string) {
			mkdir(t, filepath.Join(base, ns, claim))
		}},
		{name: "missing claim dir", setup: func(*testing.T, string, string) {}},
		{name: "linked storage root", setup: func(t *testing.T, base, other string) {
			link(t, other, base)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			class := testClass(root)
			other := filepath.Join(root, "other")
			mkdir(t, other)
			tc.setup(t, class.BasePath, other)
			before := treeOf(t, root)

			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			got, err := b.Provision(context.Background(), pvcBox(ns, "data", claim, "/data", false))
			if !tc.refused {
				if err != nil {
					t.Fatalf("Provision: %v", err)
				}
				if len(got) != 1 {
					t.Fatalf("Provision = %+v, want one binding", got)
				}
				if fi, err := os.Lstat(got[0].DataDir); err != nil || !fi.IsDir() {
					t.Fatalf("the data dir %s is not a plain directory (err %v)", got[0].DataDir, err)
				}
				return
			}
			if !errors.Is(err, ErrClaimDirNotPlain) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("Provision = %+v, %v; want ErrClaimDirNotPlain and ErrInvalid", got, err)
			}
			if after := treeOf(t, root); after != before {
				t.Errorf("a refused claim changed the disk:\nbefore:\n%s\nafter:\n%s", before, after)
			}
		})
	}
}

// treeOf lists every entry under root with its type, without following links.
func treeOf(t *testing.T, root string) string {
	t.Helper()
	var out string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out += d.Type().String() + " " + p + "\n"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

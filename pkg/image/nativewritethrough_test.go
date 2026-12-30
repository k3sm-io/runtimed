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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// canaryBytes is the content of the file an outsideCanary guards.
const canaryBytes = "canary: must never change\n"

// outsideCanary is an empty unpack root with a canary file beside it, at
// "../outside/canary" from the root, so a layer entry that leaves the root can
// name the canary with a short relative path.
type outsideCanary struct {
	base string // holds exactly "outside" and "rootfs"
	tree string // the unpack root
	dir  os.FileInfo
	file os.FileInfo
}

func newOutsideCanary(t *testing.T) *outsideCanary {
	t.Helper()
	base := t.TempDir()
	c := &outsideCanary{base: base, tree: filepath.Join(base, "rootfs")}
	for _, dir := range []string{c.tree, filepath.Dir(c.path())} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(c.path(), []byte(canaryBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if c.dir, err = os.Lstat(filepath.Dir(c.path())); err != nil {
		t.Fatal(err)
	}
	if c.file, err = os.Lstat(c.path()); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *outsideCanary) path() string { return filepath.Join(c.base, "outside", "canary") }

// applyNative applies layers in order into the tree under the native policy and
// returns the first refusal.
func (c *outsideCanary) applyNative(t *testing.T, layers ...[]tarSpec) error {
	t.Helper()
	root, err := os.OpenRoot(c.tree)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	a, err := NewLayerApplier(root, NativeUnpackPolicy(), ApplyLimits{})
	if err != nil {
		t.Fatalf("NewLayerApplier: %v", err)
	}
	for _, specs := range layers {
		if err := a.Apply(context.Background(), bytes.NewReader(buildTar(t, specs))); err != nil {
			return err
		}
	}
	return nil
}

// assertIntact fails if anything outside the tree was created, removed,
// replaced, re-moded, written or hard-linked. The link count is what shows a
// hard link made INSIDE the tree to the canary, which changes no byte outside.
func (c *outsideCanary) assertIntact(t *testing.T) {
	t.Helper()
	if got, err := os.ReadFile(c.path()); err != nil || string(got) != canaryBytes {
		t.Errorf("canary = %q, %v; want it unchanged", got, err)
	}
	for _, want := range []struct {
		path string
		info os.FileInfo
	}{{c.path(), c.file}, {filepath.Dir(c.path()), c.dir}} {
		got, err := os.Lstat(want.path)
		if err != nil {
			t.Errorf("outside the root: %v", err)
			continue
		}
		if !os.SameFile(got, want.info) || got.Mode() != want.info.Mode() {
			t.Errorf("%s was replaced or re-moded (mode %v, want %v)", want.path, got.Mode(), want.info.Mode())
		}
		if got.Mode().IsRegular() {
			if n := got.Sys().(*syscall.Stat_t).Nlink; n != 1 {
				t.Errorf("canary has %d hard links, want 1: the layer linked to it", n)
			}
		}
	}
	for dir, want := range map[string]int{c.base: 2, filepath.Dir(c.path()): 1} {
		if ents, err := os.ReadDir(dir); err != nil || len(ents) != want {
			t.Errorf("%s holds %v (err %v), want %d entries: a layer wrote outside the root", dir, ents, err, want)
		}
	}
}

// TestNativeLayerNeverWritesThroughAContainedLink pins what the native unpack
// policy does when a later layer names a path through a CONTAINED link an
// earlier layer planted (l -> d, up -> .). Such a link is admitted, so the
// entry resolves through it: it must land inside the unpack root or be refused,
// and nothing outside the root may be created, linked or altered.
func TestNativeLayerNeverWritesThroughAContainedLink(t *testing.T) {
	links := []tarSpec{
		{name: "d", typ: tar.TypeDir, mode: 0o755},
		{name: "d/orig", mode: 0o644, data: "inside"},
		{name: "l", typ: tar.TypeSymlink, link: "d"},
		{name: "up", typ: tar.TypeSymlink, link: "."},
	}
	const climb = "up/../outside/canary"

	for _, tc := range []struct {
		name  string
		entry tarSpec
		// wantErr is the refusal; nil means the entry applies and check runs.
		wantErr error
		check   func(t *testing.T, tree string)
	}{
		{
			name:  "file_through_link",
			entry: tarSpec{name: "l/f", mode: 0o644, data: "x"},
			check: func(t *testing.T, tree string) {
				if got, err := os.ReadFile(filepath.Join(tree, "d", "f")); err != nil || string(got) != "x" {
					t.Errorf("d/f = %q, %v; want the entry's content", got, err)
				}
			},
		},
		{
			name:  "dir_through_link",
			entry: tarSpec{name: "l/sub", typ: tar.TypeDir, mode: 0o755},
			check: func(t *testing.T, tree string) {
				if fi, err := os.Lstat(filepath.Join(tree, "d", "sub")); err != nil || !fi.IsDir() {
					t.Errorf("d/sub = %v, %v; want a directory", fi, err)
				}
			},
		},
		{
			name:  "hardlink_target_through_link",
			entry: tarSpec{name: "hl", typ: tar.TypeLink, link: "l/orig"},
			check: func(t *testing.T, tree string) {
				want, err := os.Lstat(filepath.Join(tree, "d", "orig"))
				if err != nil {
					t.Fatal(err)
				}
				if got, err := os.Lstat(filepath.Join(tree, "hl")); err != nil || !os.SameFile(got, want) {
					t.Errorf("hl = %v, %v; want a hard link to d/orig", got, err)
				}
			},
		},
		{
			name:    "hardlink_target_climbs_out",
			entry:   tarSpec{name: "hl", typ: tar.TypeLink, link: climb},
			wantErr: ErrLayerEscapes,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newOutsideCanary(t)
			if err := c.applyNative(t, links); err != nil {
				t.Fatalf("apply the links: %v", err)
			}
			// The kernel really does reach the canary by this path, so the
			// refusal below is not a refusal of a name that leads nowhere.
			// Concatenated because filepath.Join would clean the ".." away.
			if fi, err := os.Stat(c.tree + "/" + climb); err != nil || !os.SameFile(fi, c.file) {
				t.Fatalf("%s = %v, %v; want it to reach the canary", climb, fi, err)
			}

			err := c.applyNative(t, []tarSpec{tc.entry})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Apply error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if _, err := os.Lstat(filepath.Join(c.tree, tc.entry.name)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("Lstat(%s) error = %v, want not-exist: a refused entry created something", tc.entry.name, err)
				}
			} else {
				tc.check(t, c.tree)
			}
			assertReadlink(t, c.tree, "l", "d")
			assertReadlink(t, c.tree, "up", ".")
			c.assertIntact(t)
		})
	}
}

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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestMaterializeTreeNeverWritesThroughADestinationLink gates the destination
// side of MaterializeTree: a link already present in the destination (one a pod
// planted in its own rootfs before the next re-materialize) is never followed.
// A link that leaves the destination is refused with ErrDestinationLink where
// the tree needs a directory and where it lands a file, an in-root link at a
// file is kept unopened, and the link's target is left untouched; a second
// materialize into the walk's own output still succeeds; and the tree's own
// symlink entries land verbatim. Each case runs with every shipped Cloner.
func TestMaterializeTreeNeverWritesThroughADestinationLink(t *testing.T) {
	cloners := map[string]Cloner{"byte": ByteCopier{}, "apfs": APFSCloner{}}

	// src: a/b/c/file, a/top, link -> ../outside, dirlink -> a
	newSrc := func(t *testing.T) string {
		t.Helper()
		src := t.TempDir()
		mustWrite(t, filepath.Join(src, "a", "b", "c", "file"), "deep", 0o644)
		mustWrite(t, filepath.Join(src, "a", "top"), "top", 0o644)
		if err := os.Symlink("../outside", filepath.Join(src, "link")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("a", filepath.Join(src, "dirlink")); err != nil {
			t.Fatal(err)
		}
		return src
	}
	// assertVictimEmpty fails if anything landed in victim.
	assertVictimEmpty := func(t *testing.T, victim string) {
		t.Helper()
		ents, err := os.ReadDir(victim)
		if err != nil || len(ents) != 0 {
			t.Fatalf("victim holds %d entries (err %v), want none: a write went through the destination link", len(ents), err)
		}
	}

	for cname, c := range cloners {
		t.Run(cname, func(t *testing.T) {
			t.Run("intermediate_directory_link", func(t *testing.T) {
				src, dst, victim := newSrc(t), t.TempDir(), t.TempDir()
				if err := os.MkdirAll(filepath.Join(dst, "a"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victim, filepath.Join(dst, "a", "b")); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("err = %v, want ErrDestinationLink", err)
				}
				assertVictimEmpty(t, victim)
			})

			t.Run("in_root_directory_link_composes", func(t *testing.T) {
				src, dst := t.TempDir(), t.TempDir()
				mustWrite(t, filepath.Join(src, "lib", "x"), "x", 0o644)
				if err := os.MkdirAll(filepath.Join(dst, "usr", "lib"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("usr/lib", filepath.Join(dst, "lib")); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); err != nil {
					t.Fatalf("materialize through an in-root link: %v", err)
				}
				if got, err := os.ReadFile(filepath.Join(dst, "usr", "lib", "x")); err != nil || string(got) != "x" {
					t.Fatalf("usr/lib/x = %q, %v; want x", got, err)
				}
				if fi, err := os.Lstat(filepath.Join(dst, "lib")); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
					t.Fatalf("lib = %v, %v; want the link left in place", fi, err)
				}
			})

			t.Run("relative_link_escaping_root_refused", func(t *testing.T) {
				src, base := t.TempDir(), t.TempDir()
				mustWrite(t, filepath.Join(src, "etc", "passwd"), "root", 0o644)
				dst := filepath.Join(base, "pod", "rootfs")
				victim := filepath.Join(base, "victim")
				for _, d := range []string{dst, victim} {
					if err := os.MkdirAll(d, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Symlink("../../victim", filepath.Join(dst, "etc")); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("err = %v, want ErrDestinationLink", err)
				}
				assertVictimEmpty(t, victim)
			})

			t.Run("leaf_link_where_source_has_file", func(t *testing.T) {
				src, dst, victim := newSrc(t), t.TempDir(), t.TempDir()
				target := filepath.Join(victim, "target")
				if err := os.MkdirAll(filepath.Join(dst, "a"), 0o755); err != nil {
					t.Fatal(err)
				}
				// Both a dangling link (where a follow would create the
				// target) and a link to an existing file outside are refused.
				if err := os.Symlink(target, filepath.Join(dst, "a", "top")); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("dangling leaf link: err = %v, want ErrDestinationLink", err)
				}
				assertVictimEmpty(t, victim)

				mustWrite(t, target, "victim", 0o644)
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("leaf link to a file: err = %v, want ErrDestinationLink", err)
				}
				if got, err := os.ReadFile(target); err != nil || string(got) != "victim" {
					t.Fatalf("victim target = %q, %v; want it unchanged", got, err)
				}
				if got, err := os.Readlink(filepath.Join(dst, "a", "top")); err != nil || got != target {
					t.Fatalf("a/top -> %q, %v; want the link left in place", got, err)
				}
			})

			t.Run("in_root_leaf_link_kept_unopened", func(t *testing.T) {
				// The shape of a projected volume's key link, and of a name an
				// earlier image of the pod shipped as a link.
				src, dst := newSrc(t), t.TempDir()
				mustWrite(t, filepath.Join(dst, "a", "..data", "top"), "volume", 0o644)
				leaf := filepath.Join(dst, "a", "top")
				if err := os.Symlink("..data/top", leaf); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); err != nil {
					t.Fatalf("in-root leaf link: %v", err)
				}
				if got, err := os.Readlink(leaf); err != nil || got != "..data/top" {
					t.Fatalf("a/top -> %q, %v; want the link left in place", got, err)
				}
				if got, err := os.ReadFile(leaf); err != nil || string(got) != "volume" {
					t.Fatalf("a/top reads %q, %v; want its target unchanged", got, err)
				}

				// The same link with nothing behind it is refused.
				if err := os.Remove(filepath.Join(dst, "a", "..data", "top")); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("dangling in-root leaf link: err = %v, want ErrDestinationLink", err)
				}
			})

			t.Run("destination_itself_a_link", func(t *testing.T) {
				src, victim := newSrc(t), t.TempDir()
				dst := filepath.Join(t.TempDir(), "rootfs")
				if err := os.Symlink(victim, dst); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("err = %v, want ErrDestinationLink", err)
				}
				assertVictimEmpty(t, victim)
			})

			t.Run("leaf_link_where_source_has_directory", func(t *testing.T) {
				src, dst, victim := newSrc(t), t.TempDir(), t.TempDir()
				if err := os.MkdirAll(filepath.Join(dst, "a", "b"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victim, filepath.Join(dst, "a", "b", "c")); err != nil {
					t.Fatal(err)
				}
				if _, err := MaterializeTree(c, src, dst); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("err = %v, want ErrDestinationLink", err)
				}
				assertVictimEmpty(t, victim)

				// A regular file where the tree needs a directory is refused too.
				dst2 := t.TempDir()
				mustWrite(t, filepath.Join(dst2, "a"), "not a dir", 0o644)
				if _, err := MaterializeTree(c, src, dst2); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("file where a directory belongs: err = %v, want ErrDestinationLink", err)
				}
			})

			t.Run("second_materialize_into_own_output", func(t *testing.T) {
				src := newSrc(t)
				dst := filepath.Join(t.TempDir(), "rootfs")
				if _, err := MaterializeTree(c, src, dst); err != nil {
					t.Fatalf("first materialize: %v", err)
				}
				if _, err := MaterializeTree(c, src, dst); err != nil {
					t.Fatalf("second materialize into its own output: %v", err)
				}
				if got, err := os.ReadFile(filepath.Join(dst, "a", "b", "c", "file")); err != nil || string(got) != "deep" {
					t.Fatalf("a/b/c/file = %q, %v; want deep", got, err)
				}
			})

			t.Run("tree_symlinks_land_verbatim", func(t *testing.T) {
				src := newSrc(t)
				dst := filepath.Join(t.TempDir(), "rootfs")
				if _, err := MaterializeTree(c, src, dst); err != nil {
					t.Fatalf("materialize: %v", err)
				}
				for name, want := range map[string]string{"link": "../outside", "dirlink": "a"} {
					p := filepath.Join(dst, name)
					fi, err := os.Lstat(p)
					if err != nil || fi.Mode()&fs.ModeSymlink == 0 {
						t.Fatalf("%s = %v, %v; want a symlink", name, fi, err)
					}
					if got, err := os.Readlink(p); err != nil || got != want {
						t.Fatalf("%s -> %q, %v; want %q", name, got, err, want)
					}
				}
				if _, err := os.Lstat(filepath.Join(filepath.Dir(dst), "outside")); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("link target outside the rootfs exists (err %v); want nothing created there", err)
				}
			})
		})
	}
}

// TestClonerAtRefusesADanglingLeafLink gates the descriptor-relative copy
// itself, below the walk's lstat: a dangling link at the destination name (one
// a follow would create the target of) fails the copy with EEXIST and nothing
// is created at its target. Each shipped Cloner runs it.
func TestClonerAtRefusesADanglingLeafLink(t *testing.T) {
	for cname, c := range map[string]cloneAter{"byte": ByteCopier{}, "apfs": APFSCloner{}} {
		t.Run(cname, func(t *testing.T) {
			srcDir, dstDir, victim := t.TempDir(), t.TempDir(), t.TempDir()
			src := filepath.Join(srcDir, "file")
			mustWrite(t, src, "payload", 0o644)
			target := filepath.Join(victim, "target")
			if err := os.Symlink(target, filepath.Join(dstDir, "leaf")); err != nil {
				t.Fatal(err)
			}
			dir, err := os.Open(dstDir)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			if _, err := c.cloneAt(src, dir, "leaf"); !errors.Is(err, fs.ErrExist) {
				t.Fatalf("cloneAt over a dangling link: err = %v, want EEXIST", err)
			}
			if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("link target exists (err %v); want nothing written through the link", err)
			}
		})
	}
}

// TestMaterializeTreeSkipsAMountedLink pins the volume case: the daemon links a
// volume out of the rootfs before the image lands, so the image's own content
// at that path is skipped. Nothing is written through the link, the rest of the
// tree lands, and a link the caller did not name as a mount is still refused.
func TestMaterializeTreeSkipsAMountedLink(t *testing.T) {
	for cname, c := range map[string]Cloner{"byte": ByteCopier{}, "apfs": APFSCloner{}} {
		t.Run(cname, func(t *testing.T) {
			src, dst, volume := t.TempDir(), t.TempDir(), t.TempDir()
			mustWrite(t, filepath.Join(src, "var", "data", "sub", "seed"), "seed", 0o644)
			mustWrite(t, filepath.Join(src, "var", "keep"), "keep", 0o644)
			mustWrite(t, filepath.Join(src, "token"), "image", 0o644)
			if err := os.MkdirAll(filepath.Join(dst, "var"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, l := range []string{"var/data", "token"} {
				if err := os.Symlink(volume, filepath.Join(dst, l)); err != nil {
					t.Fatal(err)
				}
			}
			for pass := 1; pass <= 2; pass++ {
				if _, err := MaterializeTree(c, src, dst, "/Var/data/", "token"); err != nil {
					t.Fatalf("pass %d: %v", pass, err)
				}
			}
			if ents, err := os.ReadDir(volume); err != nil || len(ents) != 0 {
				t.Fatalf("volume holds %d entries (err %v), want none", len(ents), err)
			}
			if got, err := os.ReadFile(filepath.Join(dst, "var", "keep")); err != nil || string(got) != "keep" {
				t.Fatalf("var/keep = %q, %v; want keep", got, err)
			}
			for name, mounted := range map[string]string{"directory": "token", "file": "var/data"} {
				if _, err := MaterializeTree(c, src, dst, mounted); !errors.Is(err, ErrDestinationLink) {
					t.Fatalf("unnamed %s link: err = %v, want ErrDestinationLink", name, err)
				}
			}
		})
	}
}

// pathOnlyCloner has only the exported Clone method, the shape a Cloner from
// another package takes. It counts its calls and copies by path.
type pathOnlyCloner struct{ calls int }

func (c *pathOnlyCloner) Clone(src, dst string) (bool, error) {
	c.calls++
	return ByteCopier{}.Clone(src, dst)
}

// TestMaterializeTreeRefusesAPathOnlyCloner gates the descriptor-only copy: a
// Cloner without the descriptor clone method would copy by a joined path after
// its parent was checked, so MaterializeTree refuses it with ErrPathOnlyCloner
// before it creates the destination or calls the Cloner.
func TestMaterializeTreeRefusesAPathOnlyCloner(t *testing.T) {
	src := t.TempDir()
	mustWrite(t, filepath.Join(src, "a", "file"), "payload", 0o644)
	dst := filepath.Join(t.TempDir(), "dst")
	c := &pathOnlyCloner{}

	_, err := MaterializeTree(c, src, dst)
	if !errors.Is(err, ErrPathOnlyCloner) {
		t.Fatalf("MaterializeTree with a path-only Cloner: err = %v, want ErrPathOnlyCloner", err)
	}
	if c.calls != 0 {
		t.Errorf("the path-only Cloner was called %d times, want 0", c.calls)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("destination exists (err %v), want nothing written", err)
	}
}

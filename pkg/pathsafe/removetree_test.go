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

package pathsafe

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// openFDs counts the descriptors this process has open.
func openFDs(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(ents) - 1 // the one ReadDir itself held
}

// withFDLimit runs fn with the soft RLIMIT_NOFILE at the descriptors open now
// plus spare, so fn fails with EMFILE if it ever holds more than spare more.
func withFDLimit(t *testing.T, spare int, fn func()) {
	t.Helper()
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	lim := old
	lim.Cur = uint64(openFDs(t) + spare)
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &old); err != nil {
			t.Fatal(err)
		}
	}()
	fn()
}

// plantChain makes name under dir and depth-1 directories "d" nested below
// it, through descriptors (the chain is longer than PATH_MAX).
func plantChain(t *testing.T, dir, name string, depth int) {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < depth; i++ {
		n := "d"
		if i == 0 {
			n = name
		}
		if err := unix.Mkdirat(fd, n, 0o755); err != nil {
			t.Fatal(err)
		}
		next, err := unix.Openat(fd, n, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		unix.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		fd = next
	}
	unix.Close(fd)
}

// plantWide makes name under dir holding n files.
func plantWide(t *testing.T, dir, name string, n int) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(dir, name, strconv.Itoa(i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestRemoveTreeAtHoldsConstantDescriptors: a tree far deeper than the
// descriptors it is allowed is still removed, because RemoveTreeAt re-opens
// its way down from dirfd rather than holding one descriptor per level, and
// it leaves none open.
func TestRemoveTreeAtHoldsConstantDescriptors(t *testing.T) {
	base := t.TempDir()
	const depth, spare = 200, 16
	plantChain(t, base, "deep", depth)
	dfd, err := unix.Open(base, DirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	before := openFDs(t)
	withFDLimit(t, spare, func() {
		err = RemoveTreeAt(dfd, "deep", TreeBounds{Depth: depth + 1})
	})
	after := openFDs(t)
	t.Logf("a %d-deep chain under a limit of %d spare descriptors: err=%v, open descriptors %d before, %d after", depth, spare, err, before, after)
	if err != nil {
		t.Fatalf("RemoveTreeAt = %v, want the chain removed", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "deep")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("deep is still there (lstat err %v)", err)
	}
	if after != before {
		t.Errorf("open descriptors went from %d to %d", before, after)
	}
}

// TestRemoveTreeAtStopsAtItsBounds: a tree deeper or wider than its bounds
// stops the removal with ErrTreeTooLarge and is left on disk, partly.
func TestRemoveTreeAtStopsAtItsBounds(t *testing.T) {
	base := t.TempDir()
	plantChain(t, base, "deep", 100)
	plantWide(t, base, "wide", 1000)
	dfd, err := unix.Open(base, DirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dfd)
	if err := RemoveTreeAt(dfd, "deep", TreeBounds{Depth: 50}); !errors.Is(err, ErrTreeTooLarge) {
		t.Errorf("deep: RemoveTreeAt = %v, want ErrTreeTooLarge", err)
	}
	if _, err := os.Lstat(filepath.Join(base, "deep")); err != nil {
		t.Errorf("deep was removed past its bound: %v", err)
	}
	if err := RemoveTreeAt(dfd, "wide", TreeBounds{Depth: 2, Entries: 100}); !errors.Is(err, ErrTreeTooLarge) {
		t.Errorf("wide: RemoveTreeAt = %v, want ErrTreeTooLarge", err)
	}
	if ents, err := os.ReadDir(filepath.Join(base, "wide")); err != nil || len(ents) < 900 {
		t.Errorf("wide holds %d entries (err %v), want at least 900 left", len(ents), err)
	}
	if err := RemoveTreeAt(dfd, "wide", TreeBounds{}); err == nil {
		t.Error("RemoveTreeAt with no depth bound succeeded")
	}
}

// relaxTree undoes what the Unlock fixtures lock, so a failed case still
// leaves a tree the test's temp dir cleanup can remove.
func relaxTree(t *testing.T, root string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			switch {
			case d.IsDir():
				_ = unix.Chflags(p, 0)
				_ = os.Chmod(p, 0o700)
			case d.Type().IsRegular():
				_ = unix.Chflags(p, 0)
			}
			return nil
		})
	})
}

// TestRemoveTreeAtUnlock pins TreeBounds.Unlock: a tree its owner made
// read-only, unreadable or immutable is removed whole, while what a link in
// it reaches, and a file it shares with the outside through a second link,
// keep their modes and flags.
func TestRemoveTreeAtUnlock(t *testing.T) {
	cases := []struct {
		name string
		// plant builds the tree at tree, using outside for anything that must
		// survive the removal, and returns a check of what must survive.
		plant func(t *testing.T, tree, outside string) func(t *testing.T)
		// wantErr is a removal that must fail, leaving the shared file.
		wantErr bool
	}{
		{"read-only directory", func(t *testing.T, tree, _ string) func(t *testing.T) {
			mkdir(t, filepath.Join(tree, "x"))
			plantFile(t, filepath.Join(tree, "x", "y"))
			chmod(t, filepath.Join(tree, "x"), 0o555)
			chmod(t, tree, 0o555)
			return nil
		}, false},
		{"unreadable directory", func(t *testing.T, tree, _ string) func(t *testing.T) {
			mkdir(t, filepath.Join(tree, "x"))
			plantFile(t, filepath.Join(tree, "x", "y"))
			chmod(t, filepath.Join(tree, "x"), 0o000)
			return nil
		}, false},
		{"immutable file", func(t *testing.T, tree, _ string) func(t *testing.T) {
			plantFile(t, filepath.Join(tree, "f"))
			chflags(t, filepath.Join(tree, "f"), unix.UF_IMMUTABLE)
			return nil
		}, false},
		{"immutable directory", func(t *testing.T, tree, _ string) func(t *testing.T) {
			mkdir(t, filepath.Join(tree, "d"))
			plantFile(t, filepath.Join(tree, "d", "f"))
			chflags(t, filepath.Join(tree, "d"), unix.UF_IMMUTABLE|unix.UF_APPEND)
			return nil
		}, false},
		{"link to a read-only directory outside", func(t *testing.T, tree, outside string) func(t *testing.T) {
			target := filepath.Join(outside, "ro")
			mkdir(t, target)
			plantFile(t, filepath.Join(target, "kept"))
			chmod(t, target, 0o555)
			if err := os.Symlink(target, filepath.Join(tree, "link")); err != nil {
				t.Fatal(err)
			}
			chmod(t, tree, 0o555)
			return func(t *testing.T) {
				fi, err := os.Lstat(target)
				if err != nil || fi.Mode().Perm() != 0o555 {
					t.Errorf("the link's target = %v (err %v), want it kept at 0555", fi, err)
				}
				if _, err := os.Lstat(filepath.Join(target, "kept")); err != nil {
					t.Errorf("the link's target lost its entry: %v", err)
				}
			}
		}, false},
		{"immutable file shared with the outside", func(t *testing.T, tree, outside string) func(t *testing.T) {
			shared := filepath.Join(outside, "shared")
			plantFile(t, shared)
			if err := os.Link(shared, filepath.Join(tree, "hard")); err != nil {
				t.Fatal(err)
			}
			chflags(t, shared, unix.UF_IMMUTABLE)
			return func(t *testing.T) {
				var st unix.Stat_t
				if err := unix.Lstat(shared, &st); err != nil || st.Flags&unix.UF_IMMUTABLE == 0 {
					t.Errorf("the shared file's flags = %#x (err %v), want uchg kept", st.Flags, err)
				}
			}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			outside := filepath.Join(base, "outside")
			tree := filepath.Join(base, "tree")
			mkdir(t, outside)
			mkdir(t, tree)
			relaxTree(t, base)
			keep := tc.plant(t, tree, outside)

			dfd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(dfd)
			// Non-vacuity: without Unlock the fixture stops the removal.
			if err := RemoveTreeAt(dfd, "tree", TreeBounds{Depth: 8}); err == nil {
				t.Fatalf("precondition: the fixture was removed without Unlock; it locks nothing")
			}
			err = RemoveTreeAt(dfd, "tree", TreeBounds{Depth: 8, Unlock: true})
			if tc.wantErr {
				if err == nil {
					t.Errorf("RemoveTreeAt removed a file shared with the outside")
				}
			} else {
				if err != nil {
					t.Fatalf("RemoveTreeAt with Unlock: %v", err)
				}
				if _, err := os.Lstat(tree); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the tree survived: %v", err)
				}
			}
			if keep != nil {
				keep(t)
			}
		})
	}
}

func mkdir(t *testing.T, p string) {
	t.Helper()
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
}

func plantFile(t *testing.T, p string) {
	t.Helper()
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func chmod(t *testing.T, p string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func chflags(t *testing.T, p string, flags int) {
	t.Helper()
	if err := unix.Chflags(p, flags); err != nil {
		t.Fatal(err)
	}
}

// TestOpenDirForRemovalRefusesASwappedEntry pins the identity checks behind
// Unlock: when the name the walk recorded as a directory is swapped before
// it is unlocked, nothing is chmodded or unflagged and the step is refused.
// The unreadable-directory row reaches the name-based fchmodat fallback, the
// read-only row the descriptor path (unlockDir).
func TestOpenDirForRemovalRefusesASwappedEntry(t *testing.T) {
	cases := []struct {
		name string
		// swap puts something else at leaf and returns it.
		swap         func(t *testing.T, base, leaf string)
		wantSymlinky bool // the refusal is ErrSymlinkedPath
	}{
		{"an unreadable directory", func(t *testing.T, _, leaf string) {
			mkdir(t, leaf)
			chmod(t, leaf, 0o000)
		}, true},
		{"a read-only directory", func(t *testing.T, _, leaf string) {
			mkdir(t, leaf)
			chmod(t, leaf, 0o555)
		}, true},
		{"a hard link to an unreadable file outside", func(t *testing.T, base, leaf string) {
			outside := filepath.Join(base, "outside")
			plantFile(t, outside)
			chmod(t, outside, 0o000)
			if err := os.Link(outside, leaf); err != nil {
				t.Fatal(err)
			}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			relaxTree(t, base)
			leaf := filepath.Join(base, "d")
			mkdir(t, leaf)
			pfd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(pfd)
			var st unix.Stat_t
			if err := unix.Fstatat(pfd, "d", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				t.Fatal(err)
			}
			// The swap: the recorded directory moves aside and the name now
			// means something else.
			if err := os.Rename(leaf, filepath.Join(base, "aside")); err != nil {
				t.Fatal(err)
			}
			tc.swap(t, base, leaf)
			var before unix.Stat_t
			if err := unix.Lstat(leaf, &before); err != nil {
				t.Fatal(err)
			}

			fd, err := openDirForRemoval(pfd, "d", &st, true)
			if err == nil {
				unix.Close(fd)
				t.Fatal("openDirForRemoval accepted an entry that is not the recorded directory")
			}
			if tc.wantSymlinky && !errors.Is(err, ErrSymlinkedPath) {
				t.Errorf("err = %v, want ErrSymlinkedPath", err)
			}
			var after unix.Stat_t
			if err := unix.Lstat(leaf, &after); err != nil {
				t.Fatal(err)
			}
			if after.Mode != before.Mode || after.Flags != before.Flags {
				t.Errorf("the swapped-in entry changed: mode %o -> %o, flags %#x -> %#x", before.Mode, after.Mode, before.Flags, after.Flags)
			}
		})
	}
}

// TestRemoveTreeAtStopsAtAnotherDevice pins Unlock's device guard through its
// seam (a mount point is not a unit-test fixture): a directory reporting
// another device than the tree's root is neither entered nor removed, and the
// removal stops with ErrCrossDevice naming it.
func TestRemoveTreeAtStopsAtAnotherDevice(t *testing.T) {
	cases := []struct {
		name    string
		foreign string // the directory, under the tree, on another device
	}{
		{"a mount right under the root", "mnt"},
		{"a mount further down", "a/b/mnt"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			tree := filepath.Join(base, "tree")
			foreign := filepath.Join(tree, tc.foreign)
			if err := os.MkdirAll(foreign, 0o755); err != nil {
				t.Fatal(err)
			}
			plantFile(t, filepath.Join(foreign, "data"))
			plantFile(t, filepath.Join(tree, "f"))
			var fst unix.Stat_t
			if err := unix.Lstat(foreign, &fst); err != nil {
				t.Fatal(err)
			}
			b := TreeBounds{Depth: 8, Unlock: true, devOf: func(st *unix.Stat_t) uint64 {
				if st.Dev == fst.Dev && st.Ino == fst.Ino {
					return uint64(st.Dev) + 1
				}
				return uint64(st.Dev)
			}}
			dfd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(dfd)

			err = RemoveTreeAt(dfd, "tree", b)
			if !errors.Is(err, ErrCrossDevice) {
				t.Fatalf("RemoveTreeAt = %v, want ErrCrossDevice", err)
			}
			if !strings.Contains(err.Error(), "mnt") {
				t.Errorf("err does not name the directory on another device: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(foreign, "data")); err != nil {
				t.Errorf("the directory on another device was entered: %v", err)
			}
		})
	}
}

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
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOpenDirFrom pins what the descriptor walk refuses and creates: a symlink
// component (ELOOP, even though Darwin answers ENOTDIR for it), a file
// component (ENOTDIR), a ".." (outside the root), and a missing component
// (not-exist, or created when asked). Nothing is created through a link.
func TestOpenDirFrom(t *testing.T) {
	base := t.TempDir()
	outside := t.TempDir()
	for _, d := range []string{"a/b", "real"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	bfd, err := unix.Open(base, DirFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(bfd)
	for _, tc := range []struct {
		rel    string
		create bool
		want   []error
	}{
		{"a/b", false, nil},
		{"link/x", true, []error{ErrSymlinkedPath, unix.ELOOP}},
		{"file/x", true, []error{ErrSymlinkedPath, unix.ENOTDIR}},
		{"a/../..", false, []error{ErrPathOutsideRoot}},
		{"missing/x", false, []error{fs.ErrNotExist}},
		{"real/new/deeper", true, nil},
	} {
		fd, err := OpenDirFrom(bfd, base, tc.rel, tc.create, 0o755)
		if fd >= 0 {
			unix.Close(fd)
		}
		if tc.want == nil && err != nil {
			t.Errorf("OpenDirFrom(%q) = %v, want nil", tc.rel, err)
		}
		for _, w := range tc.want {
			if !errors.Is(err, w) {
				t.Errorf("OpenDirFrom(%q) = %v, want it to wrap %v", tc.rel, err, w)
			}
		}
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Errorf("something was created through the link: %v", ents)
	}
	if fi, err := os.Stat(filepath.Join(base, "real/new/deeper")); err != nil || !fi.IsDir() {
		t.Errorf("the missing components were not created: %v", err)
	}
}

func TestRemoveVerifiedTreeAt(t *testing.T) {
	for _, tc := range []string{"within limit", "growth", "replacement", "cancelled", "wrong volume"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "pod")
			sub := filepath.Join(dir, "sub")
			if err := os.MkdirAll(sub, 0700); err != nil {
				t.Fatal(err)
			}
			canary := filepath.Join(root, "outside")
			if err := os.WriteFile(canary, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(canary, filepath.Join(dir, "link")); err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(sub, "data")
			if err := os.WriteFile(file, []byte("1234"), 0600); err != nil {
				t.Fatal(err)
			}
			fd, err := unix.Open(root, DirFlags, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			var st unix.Stat_t
			if err := unix.Fstatat(fd, "pod", &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var want error
			switch tc {
			case "growth":
				if err := os.WriteFile(file, []byte("12345"), 0600); err != nil {
					t.Fatal(err)
				}
				want = ErrTreeTooLarge
			case "replacement":
				if err := os.Rename(dir, dir+"-old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				file = filepath.Join(dir, "replacement")
				if err := os.WriteFile(file, nil, 0600); err != nil {
					t.Fatal(err)
				}
				want = ErrSymlinkedPath
			case "cancelled":
				cancel()
				want = context.Canceled
			case "wrong volume":
				st.Dev++
				want = ErrCrossDevice
			}
			err = RemoveVerifiedTreeAt(ctx, fd, "pod", st, 4, TreeBounds{Depth: 8, Unlock: true})
			if !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			if _, err := os.Stat(canary); err != nil {
				t.Fatal(err)
			}
			if want == nil {
				if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("directory remained: %v", err)
				}
			} else if _, err := os.Stat(file); err != nil {
				t.Fatal(err)
			}
		})
	}
}

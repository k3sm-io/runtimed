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
	"testing"
)

// TestOpenRootNoFollow pins that the root handed back is the directory at the
// name itself: a link there is refused, and so is one, or another directory,
// swapped in between the two opens the function makes.
func TestOpenRootNoFollow(t *testing.T) {
	mkdir := func(t *testing.T, p string) {
		t.Helper()
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(t *testing.T, target, p string) {
		t.Helper()
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	moveAside := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.Rename(dir, dir+".orig"); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, dir, victim string)
		between func(t *testing.T, dir, victim string)
		want    error
	}{
		{name: "directory", setup: func(t *testing.T, dir, _ string) { mkdir(t, dir) }},
		{name: "missing", want: fs.ErrNotExist},
		{name: "link", setup: func(t *testing.T, dir, victim string) { link(t, victim, dir) }, want: ErrSymlinkedPath},
		{
			name:  "link_swapped_in_between_the_opens",
			setup: func(t *testing.T, dir, _ string) { mkdir(t, dir) },
			between: func(t *testing.T, dir, victim string) {
				moveAside(t, dir)
				link(t, victim, dir)
			},
			want: ErrSymlinkedPath,
		},
		{
			name:  "directory_swapped_in_between_the_opens",
			setup: func(t *testing.T, dir, _ string) { mkdir(t, dir) },
			between: func(t *testing.T, dir, _ string) {
				moveAside(t, dir)
				mkdir(t, dir)
			},
			want: ErrSymlinkedPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, victim := filepath.Join(t.TempDir(), "rootfs"), t.TempDir()
			if tc.setup != nil {
				tc.setup(t, dir, victim)
			}
			var hook func()
			if tc.between != nil {
				hook = func() { tc.between(t, dir, victim) }
			}
			root, err := openRootNoFollow(dir, hook)
			if root != nil {
				defer func() { _ = root.Close() }()
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("openRootNoFollow = %v, want %v", err, tc.want)
			}
			if (root == nil) != (tc.want != nil) {
				t.Fatalf("root = %v with err %v", root, err)
			}
		})
	}
}

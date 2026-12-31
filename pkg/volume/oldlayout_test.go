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

// TestClearOldSubPathLinks pins the upgrade of a kept rootfs: the link an earlier
// version placed at mountPath/subPath, with the directories that led to it,
// makes way for the new link, and anything else at a mount path is refused with
// nothing removed.
func TestClearOldSubPathLinks(t *testing.T) {
	for _, tc := range []struct {
		name string
		// setup lays out rootfs; claim is the claim's directory.
		setup   func(t *testing.T, rootfs, claim string)
		refused bool
	}{
		{name: "no old layout", setup: func(*testing.T, string, string) {}},
		{name: "old link", setup: func(t *testing.T, rootfs, claim string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/a"))
			mustSymlink(t, claim, filepath.Join(rootfs, "srv/jobs/a/b"))
		}},
		{name: "empty directory", setup: func(t *testing.T, rootfs, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs"))
		}},
		{name: "chain without its link", setup: func(t *testing.T, rootfs, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/a"))
		}},
		{name: "new link", setup: func(t *testing.T, rootfs, claim string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv"))
			mustSymlink(t, filepath.Join(claim, "a/b"), filepath.Join(rootfs, "srv/jobs"))
		}},
		{name: "file beside the chain", refused: true, setup: func(t *testing.T, rootfs, claim string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/a"))
			mustSymlink(t, claim, filepath.Join(rootfs, "srv/jobs/a/b"))
			mustWriteFile(t, filepath.Join(rootfs, "srv/jobs/result"))
		}},
		{name: "file beside the link", refused: true, setup: func(t *testing.T, rootfs, claim string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/a"))
			mustSymlink(t, claim, filepath.Join(rootfs, "srv/jobs/a/b"))
			mustWriteFile(t, filepath.Join(rootfs, "srv/jobs/a/result"))
		}},
		{name: "directory in the link's place", refused: true, setup: func(t *testing.T, rootfs, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/a/b"))
		}},
		{name: "link elsewhere", refused: true, setup: func(t *testing.T, rootfs, claim string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/a"))
			mustSymlink(t, claim+"-other", filepath.Join(rootfs, "srv/jobs/a/b"))
		}},
		{name: "another name", refused: true, setup: func(t *testing.T, rootfs, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv/jobs/z"))
		}},
		{name: "file at the mount path", refused: true, setup: func(t *testing.T, rootfs, _ string) {
			mustMkdirAll(t, filepath.Join(rootfs, "srv"))
			mustWriteFile(t, filepath.Join(rootfs, "srv/jobs"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			class := testClass(root)
			rootfs, claim := filepath.Join(root, "rootfs"), filepath.Join(class.BasePath, "prod", "one")
			mustMkdirAll(t, claim)
			mustWriteFile(t, filepath.Join(claim, "kept"))
			// Another mount in the old layout, before the judged one: a refusal
			// must leave it too.
			mustMkdirAll(t, filepath.Join(rootfs, "first"))
			mustSymlink(t, claim, filepath.Join(rootfs, "first/c"))
			tc.setup(t, rootfs, claim)
			before := snapshot(t, root)

			b := NewBinder(class, image.ByteCopier{}, nil, nil)
			// The last two containers share a mount, which is cleared once.
			box := claimsBox(claimMount{"one", "/first", "c"}, claimMount{"one", "/srv/jobs", "a/b"}, claimMount{"one", "/srv/jobs", "a/b"})
			err := b.ClearOldSubPathLinks(box, rootfs)
			if tc.refused {
				if !errors.Is(err, ErrOldSubPathLayout) {
					t.Errorf("ClearOldSubPathLinks = %v, want ErrOldSubPathLayout", err)
				}
				if after := snapshot(t, root); after != before {
					t.Errorf("a refusal changed the disk:\nbefore:\n%safter:\n%s", before, after)
				}
				return
			}
			if err != nil {
				t.Fatalf("ClearOldSubPathLinks: %v", err)
			}
			if _, err := b.Bind(context.Background(), box, rootfs); err != nil {
				t.Fatalf("Bind after the clear: %v", err)
			}
			for link, want := range map[string]string{"first": "c", "srv/jobs": "a/b"} {
				if dst, err := os.Readlink(filepath.Join(rootfs, link)); err != nil || dst != filepath.Join(claim, want) {
					t.Errorf("link %s -> %q (%v), want the claim's %s", link, dst, err, want)
				}
			}
			if _, err := os.Stat(filepath.Join(claim, "kept")); err != nil {
				t.Errorf("the claim's content is gone: %v", err)
			}
		})
	}
}

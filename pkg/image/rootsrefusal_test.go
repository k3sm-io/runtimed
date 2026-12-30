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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRootsRefusalsNameNoHostPath pins that no refusal of the root set carries
// the store's host path, because the text reaches clients through the image
// RPCs, and that a reclaim it stops logs that path beside the refusal, so the
// daemon log still says which store to look at.
func TestRootsRefusalsNameNoHostPath(t *testing.T) {
	t.Parallel()

	mkdir := func(t *testing.T, dir string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Chmod, since the umask narrows the mode MkdirAll is given.
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, path, body string) {
		t.Helper()
		mkdir(t, filepath.Dir(path), 0o700)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, cache *Cache)
		// want is what the refusal must still name.
		want string
	}{
		{
			name:  "pods root is a file",
			plant: func(t *testing.T, cache *Cache) { write(t, cache.PodsRoot(), "") },
			want:  "read the pods root",
		},
		{
			name:  "stray file in the pods root",
			plant: func(t *testing.T, cache *Cache) { write(t, filepath.Join(cache.PodsRoot(), "stray"), "") },
			want:  `"stray" in the pods root is not a pod directory`,
		},
		{
			name:  "pod with no record",
			plant: func(t *testing.T, cache *Cache) { mkdir(t, filepath.Join(cache.PodsRoot(), "pod-a"), 0o755) },
			want:  `pod "pod-a"`,
		},
		{
			name: "undecodable pod record",
			plant: func(t *testing.T, cache *Cache) {
				write(t, filepath.Join(cache.PodsRoot(), "pod-a", PodReferencesName), "{")
			},
			want: `pod "pod-a"`,
		},
		{
			name:  "undecodable operator record",
			plant: func(t *testing.T, cache *Cache) { write(t, cache.operatorRecordPath(), "{") },
			want:  "operator image roots",
		},
		{
			name:  "index is a file",
			plant: func(t *testing.T, cache *Cache) { write(t, cache.IndexRoot(), "") },
			want:  "open image index",
		},
		{
			name:  "index is group-writable",
			plant: func(t *testing.T, cache *Cache) { mkdir(t, cache.IndexRoot(), 0o770) },
			want:  "writable by group or other",
		},
		{
			name: "artifact namespace is group-writable",
			plant: func(t *testing.T, cache *Cache) {
				mkdir(t, cache.IndexRoot(), 0o700)
				mkdir(t, filepath.Join(cache.IndexRoot(), ArtifactIndexSubdir), 0o770)
			},
			want: filepath.Join(IndexSubdir, ArtifactIndexSubdir),
		},
		{
			name: "artifact holds are group-writable",
			plant: func(t *testing.T, cache *Cache) {
				mkdir(t, cache.IndexRoot(), 0o700)
				mkdir(t, filepath.Join(cache.IndexRoot(), ArtifactHoldIndexSubdir), 0o770)
			},
			want: ArtifactHoldIndexSubdir,
		},
		{
			name: "undecodable artifact hold",
			plant: func(t *testing.T, cache *Cache) {
				write(t, filepath.Join(cache.IndexRoot(), ArtifactHoldIndexSubdir, "pod-a.json"), "{")
			},
			want: "pod-a.json",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache, err := NewCache(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			tc.plant(t, cache)

			var logged bytes.Buffer
			free := &fakeFree{free: []uint64{0}}
			_, rootsErr := cache.Roots()
			_, reclaimErr := cache.ReclaimUnderPressure(context.Background(), ReclaimConfig{
				Force: true, FreeBytes: free.sample, Log: slog.New(slog.NewTextHandler(&logged, nil)),
			})
			for caller, err := range map[string]error{"Roots": rootsErr, "ReclaimUnderPressure": reclaimErr} {
				if !errors.Is(err, ErrRootsIncomplete) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s = %v, want ErrRootsIncomplete naming %q", caller, err, tc.want)
				}
				if err != nil && strings.Contains(err.Error(), cache.Root()) {
					t.Errorf("%s = %q, which names the store's host path", caller, err)
				}
			}
			refusal := ""
			for line := range strings.Lines(logged.String()) {
				if strings.Contains(line, "image reclaim refused") {
					refusal = line
				}
			}
			if !strings.Contains(refusal, cache.Root()) {
				t.Errorf("logged refusal = %q, want it to name the store %s", refusal, cache.Root())
			}
		})
	}
}

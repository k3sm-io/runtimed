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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"k3sm.io/runtimed/pkg/pathsafe"
)

// TestPodRecordWithoutAnImagesKeyIsRefused pins that every reader of a pod's
// reachability record refuses a document with no images list, instead of
// reading it as a pod with no images: that reading would leave the pod's blobs
// named by no root, and a prune would collect them. An explicit empty list,
// which is what the writer emits, is still the empty record.
func TestPodRecordWithoutAnImagesKeyIsRefused(t *testing.T) {
	t.Parallel()

	overCount := `{"images":[` + strings.Repeat(`{},`, maxRecordImages) + `{}]}`
	atCount := `{"images":[` + strings.Repeat(`{},`, maxRecordImages-1) + `{}]}`
	for _, tc := range []struct {
		name string
		body string
		// wantCause is the refusal's cause, "" for a record that is accepted.
		wantCause string
		// want is how many images an accepted record holds.
		want int
	}{
		{name: "null", body: `null`, wantCause: "no images list"},
		{name: "empty object", body: `{}`, wantCause: "no images list"},
		{name: "only an unknown field", body: `{"schema":2,"roots":[{"config":"x"}]}`, wantCause: "no images list"},
		{name: "null images", body: `{"images":null}`, wantCause: "no images list"},
		{name: "images of another type", body: `{"images":{}}`, wantCause: "cannot unmarshal"},
		{name: "one image over the count limit", body: overCount, wantCause: "over the limit"},
		{name: "control: at the count limit", body: atCount, want: maxRecordImages},
		{name: "control: empty images", body: `{"images":[]}`},
		{name: "control: unknown field beside images", body: `{"schema":2,"images":[]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache, pid := cacheWithPodDir(t)
			record := filepath.Join(cache.PodDir(pid), PodReferencesName)
			if err := os.WriteFile(record, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}

			ensureErr := cache.EnsurePodReferences(pid)
			podRoots, podErr := cache.PodImageRoots(pid)
			roots, rootsErr := cache.Roots()
			if tc.wantCause == "" {
				if ensureErr != nil || podErr != nil || rootsErr != nil {
					t.Fatalf("EnsurePodReferences, PodImageRoots, Roots = %v, %v, %v; want the record accepted", ensureErr, podErr, rootsErr)
				}
				if len(podRoots) != tc.want || len(roots) != tc.want {
					t.Errorf("PodImageRoots and Roots hold %d and %d images, want %d", len(podRoots), len(roots), tc.want)
				}
				return
			}
			if !errors.Is(ensureErr, ErrPodReferencesInvalid) {
				t.Errorf("EnsurePodReferences = %v, want ErrPodReferencesInvalid", ensureErr)
			}
			if !errors.Is(rootsErr, ErrRootsIncomplete) || roots != nil {
				t.Errorf("Roots = (%d images, %v), want none and ErrRootsIncomplete", len(roots), rootsErr)
			}
			if podErr == nil || podRoots != nil {
				t.Errorf("PodImageRoots = (%d images, %v), want none and a refusal", len(podRoots), podErr)
			}
			// Recording an image must not replace the unrecognised record either.
			recordErr := cache.RecordPodImage(pid, ImageRoot{Reference: "a:v1", Config: opDigest("a")})
			for reader, err := range map[string]error{
				"EnsurePodReferences": ensureErr, "PodImageRoots": podErr, "Roots": rootsErr, "RecordPodImage": recordErr,
			} {
				if err == nil || !strings.Contains(err.Error(), tc.wantCause) {
					t.Errorf("%s = %v, want it to carry %q", reader, err, tc.wantCause)
				}
			}
			if b, err := os.ReadFile(record); err != nil || string(b) != tc.body {
				t.Errorf("record after the refusals = (%d bytes, %v), want it left as found", len(b), err)
			}
		})
	}
}

// TestPodRecordReadsRefuseALinkedPodDir pins that the ensure step and the
// per-pod read open the pod's directory itself without following a link, as
// Roots does: nothing is read from, or written into, the directory a link
// planted at the pod's name points at.
func TestPodRecordReadsRefuseALinkedPodDir(t *testing.T) {
	t.Parallel()

	body, err := json.Marshal(podReferences{Images: []ImageRoot{{Reference: "linked:v1", Config: opDigest("linked")}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		// target returns the directory the link names.
		target func(t *testing.T, cache *Cache) string
		// record is the target's record, nil for none.
		record []byte
	}{
		{
			name:   "outside the pods root, holding a record",
			target: func(t *testing.T, _ *Cache) string { return t.TempDir() },
			record: body,
		},
		{
			// Followed, this one reads as an absent record and is written.
			name:   "outside the pods root, holding none",
			target: func(t *testing.T, _ *Cache) string { return t.TempDir() },
		},
		{
			name: "a sibling pod's directory",
			target: func(t *testing.T, cache *Cache) string {
				dir := filepath.Join(cache.PodsRoot(), "pod-b")
				if err := os.Mkdir(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				return dir
			},
			record: body,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache, pid := cacheWithPodDir(t)
			target := tc.target(t, cache)
			record := filepath.Join(target, PodReferencesName)
			if tc.record != nil {
				if err := os.WriteFile(record, tc.record, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Remove(cache.PodDir(pid)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, cache.PodDir(pid)); err != nil {
				t.Fatal(err)
			}

			ensureErr := cache.EnsurePodReferences(pid)
			if !errors.Is(ensureErr, ErrPodReferencesInvalid) {
				t.Errorf("EnsurePodReferences = %v, want ErrPodReferencesInvalid", ensureErr)
			}
			roots, readErr := cache.PodImageRoots(pid)
			if !errors.Is(readErr, pathsafe.ErrSymlinkedPath) || roots != nil {
				t.Errorf("PodImageRoots = (%v, %v), want none and ErrSymlinkedPath", roots, readErr)
			}
			for _, err := range []error{ensureErr, readErr} {
				if err != nil && (strings.Contains(err.Error(), cache.Root()) || strings.Contains(err.Error(), target)) {
					t.Errorf("err %q names a host path", err)
				}
			}
			got, err := os.ReadFile(record)
			if tc.record == nil {
				if !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("the link's target holds a record (%q, %v), want none written through the link", got, err)
				}
			} else if err != nil || !bytes.Equal(got, tc.record) {
				t.Errorf("the link target's record = (%q, %v), want it untouched", got, err)
			}
		})
	}
}

// TestPodRecordWriteFailuresKeepTheirCause pins what a caller of the pod record
// writer relies on. A failed file operation keeps its cause and its host path,
// which the daemon log reports, and matches neither record refusal, so a reply
// adds no refusal text to its fixed sentence. A record the writer refuses
// matches its own refusal sentinel, whose constant text is what a reply adds.
func TestPodRecordWriteFailuresKeepTheirCause(t *testing.T) {
	t.Parallel()

	refusals := []error{ErrPodReferencesInvalid, ErrPodReferencesTooLarge}
	for _, tc := range []struct {
		name string
		// seed makes the write fail; nil when roots is what is refused.
		seed  func(t *testing.T, cache *Cache, podDir string)
		roots []ImageRoot
		step  string
		want  error
		// wantPath is set when the error must name the store's host path.
		wantPath bool
	}{
		{
			name: "pod dir cannot be created",
			seed: func(t *testing.T, cache *Cache, podDir string) {
				if err := os.Remove(podDir); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(cache.PodsRoot()); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(cache.PodsRoot(), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			},
			step:     "create pod dir",
			want:     syscall.ENOTDIR,
			wantPath: true,
		},
		{
			name: "temp file cannot be created",
			seed: func(t *testing.T, _ *Cache, podDir string) {
				if os.Geteuid() == 0 {
					t.Skip("root writes into a mode-0555 directory")
				}
				if err := os.Chmod(podDir, 0o555); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(podDir, 0o755) })
			},
			step:     "temp pod references",
			want:     fs.ErrPermission,
			wantPath: true,
		},
		{
			// os.Rename reports both of its paths, in an *os.LinkError.
			name: "record name is taken by a directory",
			seed: func(t *testing.T, _ *Cache, podDir string) {
				if err := os.Mkdir(filepath.Join(podDir, PodReferencesName), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			step:     "commit pod references",
			want:     fs.ErrExist,
			wantPath: true,
		},
		{
			name:  "digest no reader can parse",
			roots: []ImageRoot{{Reference: "bad:v1", Config: "sha256:not-hex"}},
			step:  "write pod references",
			want:  ErrPodReferencesInvalid,
		},
		{
			name:  "one image over the count limit",
			roots: make([]ImageRoot, maxRecordImages+1),
			step:  "write pod references",
			want:  ErrPodReferencesTooLarge,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache, pid := cacheWithPodDir(t)
			if tc.seed != nil {
				tc.seed(t, cache, cache.PodDir(pid))
			}
			err := cache.writePodReferences(pid, tc.roots)
			if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.step) {
				t.Fatalf("writePodReferences = %v, want a %q failure carrying %v", err, tc.step, tc.want)
			}
			for _, refusal := range refusals {
				if got, want := errors.Is(err, refusal), tc.want == refusal; got != want {
					t.Errorf("errors.Is(%v, %v) = %v, want %v", err, refusal, got, want)
				}
			}
			if got := strings.Contains(err.Error(), cache.PodsRoot()); got != tc.wantPath {
				t.Errorf("err %q names the pods root = %v, want %v", err, got, tc.wantPath)
			}
		})
	}
}

// TestPodRecordWriterRefusesTooManyImages pins that the writer refuses a record
// its readers would refuse for its image count, leaving nothing on disk.
func TestPodRecordWriterRefusesTooManyImages(t *testing.T) {
	t.Parallel()

	cache, pid := cacheWithPodDir(t)
	err := cache.writePodReferences(pid, make([]ImageRoot, maxRecordImages+1))
	if !errors.Is(err, ErrPodReferencesTooLarge) {
		t.Fatalf("writePodReferences = %v, want ErrPodReferencesTooLarge", err)
	}
	entries, err := os.ReadDir(cache.PodDir(pid))
	if err != nil || len(entries) != 0 {
		t.Errorf("pod dir after the refusal = (%v, %v), want it empty", entries, err)
	}
}

// TestOperatorRecordReadIsBounded pins the operator record's read: it is
// bounded in bytes and images, never through a link at the record or its
// directory, and never blocked by a FIFO. Each refusal is ErrRootsIncomplete,
// for the record's own reader and for the GC's enumerator.
func TestOperatorRecordReadIsBounded(t *testing.T) {
	t.Parallel()

	const valid = `{"schema":1,"images":[]}`
	write := func(t *testing.T, path string, body []byte) {
		t.Helper()
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		// plant fills the operator dir, which exists and is empty.
		plant func(t *testing.T, dir string)
		// wantCause is the refusal's cause, "" for a record that is accepted.
		wantCause string
	}{
		{
			name: "control: at the byte cap",
			plant: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, OperatorReferencesName), padJSON(t, valid, maxOperatorReferencesBytes))
			},
		},
		{
			name: "one byte over the cap",
			plant: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, OperatorReferencesName), padJSON(t, valid, maxOperatorReferencesBytes+1))
			},
			wantCause: fmt.Sprintf("exceeds %d bytes", maxOperatorReferencesBytes),
		},
		{
			name: "one image over the count limit",
			plant: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, OperatorReferencesName),
					[]byte(`{"schema":1,"images":[`+strings.Repeat(`{},`, maxRecordImages)+`{}]}`))
			},
			wantCause: "over the limit",
		},
		{
			name: "record is a link to a valid record",
			plant: func(t *testing.T, dir string) {
				write(t, filepath.Join(dir, "other.json"), []byte(valid))
				if err := os.Symlink("other.json", filepath.Join(dir, OperatorReferencesName)); err != nil {
					t.Fatal(err)
				}
			},
			wantCause: syscall.ELOOP.Error(),
		},
		{
			name: "directory is a link to one holding a valid record",
			plant: func(t *testing.T, dir string) {
				target := t.TempDir()
				write(t, filepath.Join(target, OperatorReferencesName), []byte(valid))
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, dir); err != nil {
					t.Fatal(err)
				}
			},
			wantCause: pathsafe.ErrSymlinkedPath.Error(),
		},
		{
			// Followed, this one reads as an absent record: no images.
			name: "record is a dangling link",
			plant: func(t *testing.T, dir string) {
				if err := os.Symlink("gone.json", filepath.Join(dir, OperatorReferencesName)); err != nil {
					t.Fatal(err)
				}
			},
			wantCause: syscall.ELOOP.Error(),
		},
		{
			name: "directory is a dangling link",
			plant: func(t *testing.T, dir string) {
				if err := os.Remove(dir); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("gone", dir); err != nil {
					t.Fatal(err)
				}
			},
			wantCause: pathsafe.ErrSymlinkedPath.Error(),
		},
		{
			// Read directly below: a regression that blocks is caught by the go test timeout.
			name: "fifo",
			plant: func(t *testing.T, dir string) {
				if err := syscall.Mkfifo(filepath.Join(dir, OperatorReferencesName), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			wantCause: "not a regular file",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache, err := NewCache(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(cache.OperatorRootDir(), 0o700); err != nil {
				t.Fatal(err)
			}
			tc.plant(t, cache.OperatorRootDir())

			_, operatorErr := cache.OperatorImageRoots()
			_, rootsErr := cache.Roots()
			for reader, err := range map[string]error{"OperatorImageRoots": operatorErr, "Roots": rootsErr} {
				if tc.wantCause == "" {
					if err != nil {
						t.Errorf("%s = %v, want the record accepted", reader, err)
					}
					continue
				}
				if !errors.Is(err, ErrRootsIncomplete) || !strings.Contains(err.Error(), tc.wantCause) {
					t.Errorf("%s = %v, want ErrRootsIncomplete carrying %q", reader, err, tc.wantCause)
				}
				if err != nil && strings.Contains(err.Error(), cache.Root()) {
					t.Errorf("%s = %q, which names a host path", reader, err)
				}
			}
		})
	}
}

// TestOperatorRecordWriterRefusesAnOversizedRecord pins that the writer refuses
// a record its reader would refuse, by size or by image count: on disk it would
// fail Roots for the whole node. The existing record is left byte for byte.
func TestOperatorRecordWriterRefusesAnOversizedRecord(t *testing.T) {
	t.Parallel()

	// A digest serializes to over 70 bytes, so these alone pass the byte cap.
	layers := make([]string, maxOperatorReferencesBytes/70+1)
	for i := range layers {
		layers[i] = fmt.Sprintf("sha256:%064x", i)
	}
	for _, tc := range []struct {
		name    string
		entries []operatorRootEntry
	}{
		{name: "bytes", entries: []operatorRootEntry{{Reference: "huge:v1", Layers: layers}}},
		{name: "images", entries: make([]operatorRootEntry, maxRecordImages+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache, err := NewCache(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := cache.RecordOperatorImage("small:v1", darwinPlatform, ImageRoot{Config: opDigest("small")}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(cache.operatorRecordPath())
			if err != nil {
				t.Fatal(err)
			}
			if err := cache.writeOperatorRecord(tc.entries, operatorLimits); !errors.Is(err, ErrOperatorReferencesTooLarge) {
				t.Fatalf("writeOperatorRecord = %v, want ErrOperatorReferencesTooLarge", err)
			}
			after, err := os.ReadFile(cache.operatorRecordPath())
			if err != nil || !bytes.Equal(before, after) {
				t.Errorf("record after the refusal = (%d bytes, %v), want the %d bytes it held", len(after), err, len(before))
			}
		})
	}
}

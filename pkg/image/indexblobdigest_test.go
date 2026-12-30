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
	"encoding/json"
	"errors"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestIndexRefusesNonCanonicalBlobDigests pins that the index holds no config
// or layer digest outside the canonical form parseBlobDigest accepts: Record
// refuses to write one, and an entry on disk that carries one (written by an
// older daemon, or damaged) reads back as ErrIndexEntryCorrupt through both
// decode callers, Get and List. The digests become lease keys compared as plain
// strings, so another spelling would lease a key that protects nothing.
func TestIndexRefusesNonCanonicalBlobDigests(t *testing.T) {
	const ref = "example.com/app:v1"
	ctx := context.Background()
	p := Platform{OS: "darwin", Architecture: "arm64"}
	hex64 := strings.Repeat("ab", 32)
	other := "sha256:" + strings.Repeat("cd", 32)
	// placeholder is recorded at the position under test and then replaced in
	// the entry file by the digest under test; it appears nowhere else.
	placeholder := "sha256:" + strings.Repeat("ef", 32)

	digests := []struct {
		name   string
		digest string
		// want is the sentinel Record must return; nil means accepted.
		want error
	}{
		{"canonical", "sha256:" + hex64, nil},
		{"upper-case hex", "sha256:" + strings.ToUpper(hex64), ErrInvalidDigest},
		{"missing algorithm", hex64, ErrInvalidDigest},
		{"short", "sha256:" + hex64[2:], ErrInvalidDigest},
		{"long", "sha256:" + hex64 + "ab", ErrInvalidDigest},
		{"oversized", "sha256:" + strings.Repeat("ab", 32<<10), ErrInvalidDigest},
		{"trailing newline", "sha256:" + hex64 + "\n", ErrInvalidDigest},
		{"leading space in the body", "sha256: " + hex64[1:], ErrInvalidDigest},
		{"separator only", ":", ErrInvalidDigest},
		{"empty", "", ErrInvalidDigest},
		{"upper-case algorithm", "SHA256:" + hex64, ErrUnsupportedDigestAlgorithm},
		{"unlisted algorithm", "sha512:" + hex64 + hex64, ErrUnsupportedDigestAlgorithm},
	}
	positions := []struct {
		name  string
		build func(d string) *runtimev1.ImageManifest
	}{
		{"config", func(d string) *runtimev1.ImageManifest {
			return &runtimev1.ImageManifest{
				Reference: ref,
				Config:    &runtimev1.Descriptor{Digest: d, Size: 1},
				Layers:    []*runtimev1.Descriptor{{Digest: other, Size: 1}},
			}
		}},
		// The second layer, so a check of the first alone does not pass.
		{"layer 1", func(d string) *runtimev1.ImageManifest {
			return &runtimev1.ImageManifest{
				Reference: ref,
				Config:    &runtimev1.Descriptor{Digest: other, Size: 1},
				Layers:    []*runtimev1.Descriptor{{Digest: other, Size: 1}, {Digest: d, Size: 1}},
			}
		}},
	}

	for _, pos := range positions {
		for _, tc := range digests {
			t.Run("record/"+pos.name+"/"+tc.name, func(t *testing.T) {
				_, idx := newIndexedCache(t)
				err := idx.Record(ctx, IndexEntry{Reference: ref, Platform: p, Manifest: pos.build(tc.digest)})
				if !errors.Is(err, tc.want) {
					t.Fatalf("Record = %v, want %v", err, tc.want)
				}
				_, ok, gerr := idx.Get(ctx, ref, p)
				if gerr != nil || ok != (tc.want == nil) {
					t.Fatalf("Get after Record = (%v, %v), want present %v", ok, gerr, tc.want == nil)
				}
				if tc.want == nil {
					return
				}
				if errors.Is(err, ErrIndexEntryCorrupt) {
					t.Errorf("Record = %v; a refused write must not read as a corrupt entry", err)
				}
				if !strings.Contains(err.Error(), pos.name) {
					t.Errorf("Record = %v, want it to name %q", err, pos.name)
				}
			})

			t.Run("decode/"+pos.name+"/"+tc.name, func(t *testing.T) {
				cache, idx := newIndexedCache(t)
				if err := idx.Record(ctx, IndexEntry{Reference: ref, Platform: p, Manifest: pos.build(placeholder)}); err != nil {
					t.Fatalf("Record: %v", err)
				}
				name := entryName(ref, p)
				buf := readEntryFile(t, cache, name)
				quoted, err := json.Marshal(placeholder)
				if err != nil {
					t.Fatal(err)
				}
				planted, err := json.Marshal(tc.digest)
				if err != nil {
					t.Fatal(err)
				}
				if n := bytes.Count(buf, quoted); n != 1 {
					t.Fatalf("the entry names the placeholder digest %d times, want 1", n)
				}
				writeEntryFile(t, cache, name, bytes.Replace(buf, quoted, planted, 1))

				_, ok, getErr := idx.Get(ctx, ref, p)
				list, listErr := idx.List(ctx)
				if tc.want == nil {
					if getErr != nil || !ok {
						t.Errorf("Get = (%v, %v), want the entry", ok, getErr)
					}
					if listErr != nil || len(list) != 1 {
						t.Errorf("List = (%d entries, %v), want the one entry", len(list), listErr)
					}
					return
				}
				for op, err := range map[string]error{"Get": getErr, "List": listErr} {
					if !errors.Is(err, ErrIndexEntryCorrupt) {
						t.Errorf("%s = %v, want ErrIndexEntryCorrupt", op, err)
						continue
					}
					// A damaged entry is not the caller's malformed request.
					if errors.Is(err, ErrInvalidDigest) || errors.Is(err, ErrUnsupportedDigestAlgorithm) {
						t.Errorf("%s = %v; a corrupt entry must not match a digest sentinel", op, err)
					}
					// An operator must be able to find the entry from the error.
					for _, want := range []string{ref, p.String(), pos.name} {
						if !strings.Contains(err.Error(), want) {
							t.Errorf("%s = %v, want it to name %q", op, err, want)
						}
					}
					if n := len(err.Error()); n > 4096 {
						t.Errorf("%s error is %d bytes; on-disk content must be bounded", op, n)
					}
				}
			})
		}
	}
}

// TestIndexBoundsRecordedReferenceInDigestError pins that the refusal of a
// non-canonical blob digest does not echo an oversized on-disk reference.
func TestIndexBoundsRecordedReferenceInDigestError(t *testing.T) {
	long := "example.com/" + strings.Repeat("a", 64<<10)
	manifest, err := json.Marshal(map[string]any{
		"reference": long,
		"layers":    []map[string]any{{"digest": "sha256:" + strings.Repeat("AB", 32)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := Platform{OS: "darwin", Architecture: "arm64"}
	buf, err := json.Marshal(indexEntry{Schema: indexSchema, Reference: long, Platform: toIndexPlatform(p), Manifest: manifest})
	if err != nil {
		t.Fatal(err)
	}
	cache, idx := newIndexedCache(t)
	writeEntryFile(t, cache, entryName(long, p), buf)

	_, err = idx.List(context.Background())
	if !errors.Is(err, ErrIndexEntryCorrupt) || !strings.Contains(err.Error(), "layer 0") {
		t.Fatalf("List = %.300v, want ErrIndexEntryCorrupt naming layer 0", err)
	}
	if n := len(err.Error()); n > 4096 {
		t.Errorf("error is %d bytes; the recorded reference must be bounded", n)
	}
}

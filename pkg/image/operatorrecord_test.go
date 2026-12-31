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
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// cacheWithOperatorRecord returns a cache whose operator record holds body.
func cacheWithOperatorRecord(t *testing.T, body []byte) *Cache {
	t.Helper()
	cache, err := NewCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cache.OperatorRootDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cache.operatorRecordPath(), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return cache
}

// TestOperatorRecordWithoutAnImagesKeyIsRefused pins that every reader of the
// operator record refuses a document in a shape the writer never produces, a
// missing images list above all, instead of reading it as "no operator named
// any image": that reading would let a prune collect every operator-pinned
// blob. An explicit empty list, which the writer emits, is the empty record.
func TestOperatorRecordWithoutAnImagesKeyIsRefused(t *testing.T) {
	t.Parallel()

	const noList = "no images list"
	pinned := fmt.Sprintf(`{"reference":"a:v1","platform":{"os":"darwin","architecture":"arm64"},"config":%q,"layers":null}`, opDigest("a"))
	const platform = `"platform":{"os":"darwin","architecture":"arm64"}`
	digest := opDigest("a")
	// entry is a record of one image holding fields.
	entry := func(fields ...string) string {
		return `{"schema":1,"images":[{` + strings.Join(fields, ",") + `}]}`
	}
	config, layers := `"config":"`+digest+`"`, `"layers":["`+digest+`"]`
	for _, tc := range []struct {
		name string
		body string
		// wantCause is the refusal's cause, "" for a record that is accepted.
		wantCause string
		// want is how many images an accepted record holds.
		want int
	}{
		{name: "schema only", body: `{"schema":1}`, wantCause: noList},
		{name: "null images", body: `{"schema":1,"images":null}`, wantCause: noList},
		{name: "images is an object", body: `{"schema":1,"images":{}}`, wantCause: noList},
		{name: "images is a string", body: `{"schema":1,"images":"a:v1"}`, wantCause: noList},
		{name: "null", body: `null`, wantCause: "schema 0"},
		{name: "empty object", body: `{}`, wantCause: "schema 0"},
		{name: "images key in another case", body: `{"schema":1,"Images":[]}`, wantCause: "unknown field"},
		{name: "unknown field beside images", body: `{"schema":1,"images":[],"roots":[]}`, wantCause: "unknown field"},
		{name: "unknown field in an image", body: `{"schema":1,"images":[{"digest":"x"}]}`, wantCause: "unknown field"},
		{name: "second images key", body: `{"schema":1,"images":[` + pinned + `],"images":[]}`, wantCause: "repeated field"},
		{name: "repeated schema key", body: `{"schema":2,"images":[],"schema":1}`, wantCause: "repeated field"},
		{name: "null image", body: `{"schema":1,"images":[null]}`, wantCause: "not an object"},
		{name: "empty image", body: `{"schema":1,"images":[{}]}`, wantCause: "missing field"},
		{name: "repeated config key", body: entry(`"reference":"a:v1"`, platform, config, layers, `"config":""`), wantCause: "repeated field"},
		{name: "repeated layers key", body: entry(`"reference":"a:v1"`, platform, config, layers, `"layers":null`), wantCause: "repeated field"},
		{name: "config key in another case", body: entry(`"reference":"a:v1"`, platform, config, layers, `"Config":""`), wantCause: "unknown field"},
		{name: "layers key in another case", body: entry(`"reference":"a:v1"`, platform, config, `"Layers":["`+digest+`"]`), wantCause: "unknown field"},
		{name: "no layers key", body: entry(`"reference":"a:v1"`, platform, config), wantCause: "missing field"},
		{name: "null config", body: entry(`"reference":"a:v1"`, platform, `"config":null`, layers), wantCause: "not a string"},
		{name: "null layer", body: entry(`"reference":"a:v1"`, platform, config, `"layers":[null]`), wantCause: "not a string"},
		{name: "null platform", body: entry(`"reference":"a:v1"`, `"platform":null`, config, layers), wantCause: "not an object"},
		{name: "repeated platform key", body: entry(`"reference":"a:v1"`, `"platform":{"os":"darwin","architecture":"arm64","os":"linux"}`, config, layers), wantCause: "repeated field"},
		{name: "data after the record", body: `{"schema":1,"images":[]}{}`, wantCause: "after top-level value"},
		{name: "control: empty images", body: `{"schema":1,"images":[]}`},
		{name: "control: images before schema", body: `{"images":[` + pinned + `],"schema":1}`, want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := cacheWithOperatorRecord(t, []byte(tc.body))

			operator, operatorErr := cache.OperatorImageRoots()
			roots, rootsErr := cache.Roots()
			if tc.wantCause == "" {
				if operatorErr != nil || rootsErr != nil {
					t.Fatalf("OperatorImageRoots, Roots = %v, %v; want the record accepted", operatorErr, rootsErr)
				}
				if len(operator) != tc.want || len(roots) != tc.want {
					t.Errorf("OperatorImageRoots and Roots hold %d and %d images, want %d", len(operator), len(roots), tc.want)
				}
				return
			}
			if operator != nil || roots != nil {
				t.Errorf("OperatorImageRoots and Roots hold %d and %d images beside a refusal, want none", len(operator), len(roots))
			}
			// Neither writer may replace the unrecognised record.
			recordErr := cache.RecordOperatorImage("b:v1", darwinPlatform, ImageRoot{Config: opDigest("b")})
			_, removeErr := cache.RemoveOperatorImage("a:v1", darwinPlatform)
			for caller, err := range map[string]error{
				"OperatorImageRoots": operatorErr, "Roots": rootsErr,
				"RecordOperatorImage": recordErr, "RemoveOperatorImage": removeErr,
			} {
				if !errors.Is(err, ErrRootsIncomplete) || !strings.Contains(err.Error(), tc.wantCause) {
					t.Errorf("%s = %v, want ErrRootsIncomplete carrying %q", caller, err, tc.wantCause)
				}
				if err != nil && strings.Contains(err.Error(), cache.Root()) {
					t.Errorf("%s = %q, which names a host path", caller, err)
				}
			}
			if b, err := os.ReadFile(cache.operatorRecordPath()); err != nil || string(b) != tc.body {
				t.Errorf("record after the refusals = (%q, %v), want it left as found", b, err)
			}
		})
	}
}

// minimalOperatorEntry is the smallest image the writer emits.
const minimalOperatorEntry = `{"reference":"a:v1","platform":{"os":"darwin","architecture":"arm64"},"config":"","layers":null}`

// operatorLayers returns n distinct layer digests.
func operatorLayers(n int) []string {
	layers := make([]string, n)
	for i := range layers {
		layers[i] = fmt.Sprintf("sha256:%064x", i)
	}
	return layers
}

// oversizedOperatorEntries returns pins "huge:v0", "huge:v1" and so on, each at
// the layer limit, that are over maxOperatorReferencesBytes together and within
// it with any one of them gone.
func oversizedOperatorEntries() []operatorRootEntry {
	layers := operatorLayers(MaxManifestLayers)
	// A layer serializes to 74 bytes: a 71-byte digest, two quotes and a comma.
	entries := make([]operatorRootEntry, maxOperatorReferencesBytes/(74*MaxManifestLayers)+1)
	for i := range entries {
		entries[i] = operatorRootEntry{Reference: fmt.Sprintf("huge:v%d", i), Platform: toIndexPlatform(darwinPlatform), Layers: layers}
	}
	return entries
}

// oversizedOperatorRecord returns the record of oversizedOperatorEntries.
func oversizedOperatorRecord(t *testing.T) []byte {
	t.Helper()
	return marshalOperatorRecord(t, oversizedOperatorEntries())
}

// marshalOperatorRecord encodes entries as an older daemon, which had no limit,
// wrote them.
func marshalOperatorRecord(t *testing.T, entries []operatorRootEntry) []byte {
	t.Helper()
	buf, err := json.Marshal(operatorRecord{Schema: operatorSchema, Images: entries})
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

// TestOversizedOperatorRecordCanBeShrunk pins that removing a pin works on a
// record over the limits every other reader enforces, keeps the other pins, and
// brings the record back within reach of the GC once enough is removed.
func TestOversizedOperatorRecordCanBeShrunk(t *testing.T) {
	t.Parallel()

	many := make([]operatorRootEntry, maxRecordImages+2)
	for i := range many {
		many[i] = operatorRootEntry{Reference: fmt.Sprintf("app:v%d", i), Platform: toIndexPlatform(darwinPlatform)}
	}
	for _, tc := range []struct {
		name string
		body []byte
		// remove is removed in order; the record is refused until the last one.
		remove []string
		// want is how many pins remain.
		want int
	}{
		{name: "over the byte limit", body: oversizedOperatorRecord(t), remove: []string{"huge:v0"}, want: len(oversizedOperatorEntries()) - 1},
		{name: "over the image limit", body: marshalOperatorRecord(t, many), remove: []string{"app:v0", "app:v1"}, want: maxRecordImages},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := cacheWithOperatorRecord(t, tc.body)
			for _, ref := range tc.remove {
				if _, err := cache.Roots(); !errors.Is(err, ErrRootsIncomplete) || !errors.Is(err, ErrOperatorReferencesTooLarge) {
					t.Fatalf("Roots before removing %s = %v, want ErrRootsIncomplete and ErrOperatorReferencesTooLarge", ref, err)
				}
				if removed, err := cache.RemoveOperatorImage(ref, darwinPlatform); err != nil || !removed {
					t.Fatalf("RemoveOperatorImage(%s) = (%v, %v), want (true, nil)", ref, removed, err)
				}
			}
			roots, err := cache.OperatorImageRoots()
			if err != nil || len(roots) != tc.want {
				t.Fatalf("OperatorImageRoots after the removals = (%d pins, %v), want %d", len(roots), err, tc.want)
			}
			if _, err := cache.Roots(); err != nil {
				t.Errorf("Roots after the removals = %v, want the record accepted", err)
			}
		})
	}
}

// TestOversizedOperatorRecordKeepsItsBounds pins what the repair path does not
// loosen: an oversized record cannot be added to, a removal that matches nothing
// leaves it alone, and a record over the repair limits is refused there too.
func TestOversizedOperatorRecordKeepsItsBounds(t *testing.T) {
	t.Parallel()

	overRepairCount := []byte(`{"schema":1,"images":[` + strings.Repeat(minimalOperatorEntry+`,`, operatorRepairLimits.images) + minimalOperatorEntry + `]}`)
	for _, tc := range []struct {
		name string
		body []byte
		call func(*Cache) error
		// wantErr is whether call is refused as too large.
		wantErr bool
	}{
		{
			name: "adding a pin",
			body: oversizedOperatorRecord(t),
			call: func(c *Cache) error {
				return c.RecordOperatorImage("new:v1", darwinPlatform, ImageRoot{Config: opDigest("new")})
			},
			wantErr: true,
		},
		{
			name: "removing an absent pin",
			body: oversizedOperatorRecord(t),
			call: func(c *Cache) error {
				removed, err := c.RemoveOperatorImage("absent:v1", darwinPlatform)
				if removed {
					return errors.New("an absent pin was reported removed")
				}
				return err
			},
		},
		{
			name: "removing from a record over the repair image limit",
			body: overRepairCount,
			call: func(c *Cache) error {
				_, err := c.RemoveOperatorImage("a:v1", darwinPlatform)
				return err
			},
			wantErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := cacheWithOperatorRecord(t, tc.body)
			err := tc.call(cache)
			if tc.wantErr && !errors.Is(err, ErrOperatorReferencesTooLarge) {
				t.Errorf("err = %v, want ErrOperatorReferencesTooLarge", err)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("err = %v, want none", err)
			}
			if b, err := os.ReadFile(cache.operatorRecordPath()); err != nil || !bytes.Equal(b, tc.body) {
				t.Errorf("record after the call = (%d bytes, %v), want the %d bytes it held", len(b), err, len(tc.body))
			}
		})
	}
}

// TestOperatorRecordLayersAreCounted pins the layer limits of one image: the one
// of a normal read, the larger one a removal reads with, and the one of what a
// removal writes back, which is the normal one. So an image over the normal
// limit can be removed, and nothing else can be removed beside it.
func TestOperatorRecordLayersAreCounted(t *testing.T) {
	t.Parallel()

	image := func(ref string, layers int) operatorRootEntry {
		return operatorRootEntry{Reference: ref, Platform: toIndexPlatform(darwinPlatform), Layers: operatorLayers(layers)}
	}
	for _, tc := range []struct {
		name    string
		entries []operatorRootEntry
		remove  string
		// wantRead is whether a normal read is refused as too large.
		wantRead bool
		// wantRemove is what the refusal of the removal says, "" when it works.
		wantRemove string
	}{
		{name: "at the limit", entries: []operatorRootEntry{image("deep:v1", MaxManifestLayers)}, remove: "deep:v1"},
		{name: "one over", entries: []operatorRootEntry{image("deep:v1", MaxManifestLayers+1)}, remove: "deep:v1", wantRead: true},
		{
			name:    "one over, removing another image",
			entries: []operatorRootEntry{image("deep:v1", MaxManifestLayers+1), image("small:v1", 1)}, remove: "small:v1",
			wantRead: true, wantRemove: fmt.Sprintf("exceeds the limit of %d", MaxManifestLayers),
		},
		{
			name:    "one over the removal's limit",
			entries: []operatorRootEntry{image("deep:v1", operatorRepairLimits.layers+1)}, remove: "deep:v1",
			wantRead: true, wantRemove: fmt.Sprintf("image \"deep:v1\" (darwin/arm64/v8) in the record is over the limit of %d layers", operatorRepairLimits.layers),
		},
		{name: "oversized record, at the limit", entries: append(oversizedOperatorEntries(), image("deep:v1", MaxManifestLayers)), remove: "deep:v1", wantRead: true},
		{name: "oversized record, one over", entries: append(oversizedOperatorEntries(), image("deep:v1", MaxManifestLayers+1)), remove: "deep:v1", wantRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			body := marshalOperatorRecord(t, tc.entries)
			cache := cacheWithOperatorRecord(t, body)

			_, readErr := cache.OperatorImageRoots()
			if !tc.wantRead && readErr != nil {
				t.Errorf("OperatorImageRoots = %v, want the record accepted", readErr)
			}
			if tc.wantRead && (!errors.Is(readErr, ErrOperatorReferencesTooLarge) || !errors.Is(readErr, ErrRootsIncomplete)) {
				t.Errorf("OperatorImageRoots = %v, want ErrRootsIncomplete and ErrOperatorReferencesTooLarge", readErr)
			}

			removed, err := cache.RemoveOperatorImage(tc.remove, darwinPlatform)
			if tc.wantRemove == "" {
				if err != nil || !removed {
					t.Errorf("RemoveOperatorImage = (%v, %v), want (true, nil)", removed, err)
				}
				return
			}
			if removed || !errors.Is(err, ErrOperatorReferencesTooLarge) || !strings.Contains(err.Error(), tc.wantRemove) {
				t.Errorf("RemoveOperatorImage = (%v, %v), want ErrOperatorReferencesTooLarge saying %q", removed, err, tc.wantRemove)
			}
			if b, err := os.ReadFile(cache.operatorRecordPath()); err != nil || !bytes.Equal(b, body) {
				t.Errorf("record after the refusal = (%d bytes, %v), want the %d bytes it held", len(b), err, len(body))
			}
		})
	}
}

// TestOversizedOperatorRecordCanBeMovedAside pins the recovery the refusal
// itself names: with the record moved out of the store the root set is complete
// again, and it still holds what a pod's own record names.
func TestOversizedOperatorRecordCanBeMovedAside(t *testing.T) {
	t.Parallel()

	cache := cacheWithOperatorRecord(t, oversizedOperatorRecord(t))
	pid, err := ParsePodID("pod-a")
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.RecordPodImage(pid, ImageRoot{Reference: "pod:v1", Config: opDigest("pod")}); err != nil {
		t.Fatal(err)
	}

	_, err = cache.Roots()
	named := filepath.Join(OperatorSubdir, OperatorReferencesName)
	if !errors.Is(err, ErrOperatorReferencesTooLarge) || !strings.Contains(err.Error(), "move "+named+" out of the image store") {
		t.Fatalf("Roots = %v, want ErrOperatorReferencesTooLarge naming the recovery", err)
	}
	if strings.Contains(err.Error(), cache.Root()) {
		t.Errorf("Roots = %q, which names a host path", err)
	}

	if err := os.Rename(filepath.Join(cache.Root(), named), filepath.Join(t.TempDir(), "images.json")); err != nil {
		t.Fatal(err)
	}
	roots, err := cache.Roots()
	if err != nil || len(roots) != 1 || roots[0].Reference != "pod:v1" {
		t.Errorf("Roots with the record moved aside = (%v, %v), want only the pod's image", roots, err)
	}
}

// FuzzDecodeOperatorRecord asserts that the operator record's decoder either
// refuses a document with ErrRootsIncomplete and no images, or accepts one that
// really holds an images list within the limit, reads as encoding/json reads it,
// and re-encodes to the same number of pins.
func FuzzDecodeOperatorRecord(f *testing.F) {
	const maxImages = 4
	f.Add([]byte(`{"schema":1,"images":[]}`))
	f.Add([]byte(`{"schema":1}`))
	f.Add([]byte(`{"schema":1,"images":null}`))
	f.Add([]byte(`{"schema":1,"images":[` + strings.Repeat(minimalOperatorEntry+`,`, maxImages) + minimalOperatorEntry + `]}`))
	limits := operatorRecordLimits{images: maxImages, layers: MaxManifestLayers}
	f.Fuzz(func(t *testing.T, buf []byte) {
		images, err := decodeOperatorRecord(buf, limits)
		if err != nil {
			if !errors.Is(err, ErrRootsIncomplete) || images != nil {
				t.Fatalf("refusal = (%v, %v), want no images and ErrRootsIncomplete", images, err)
			}
			return
		}
		if images == nil || len(images) > maxImages {
			t.Fatalf("accepted %q as %d images (nil: %v)", buf, len(images), images == nil)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(buf, &doc); err != nil {
			t.Fatalf("accepted %q, which is not an object: %v", buf, err)
		}
		if list := doc["images"]; len(list) == 0 || list[0] != '[' {
			t.Fatalf("accepted %q, whose images value is %q", buf, list)
		}
		var plain operatorRecord
		if err := json.Unmarshal(buf, &plain); err != nil || !reflect.DeepEqual(plain.Images, images) {
			t.Fatalf("accepted %q as %+v, encoding/json reads (%+v, %v)", buf, images, plain.Images, err)
		}
		out, err := json.Marshal(operatorRecord{Schema: operatorSchema, Images: images})
		if err != nil {
			t.Fatal(err)
		}
		again, err := decodeOperatorRecord(out, limits)
		if err != nil || len(again) != len(images) {
			t.Fatalf("re-encoded record = (%d images, %v), want %d", len(again), err, len(images))
		}
	})
}

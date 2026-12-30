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

package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/image"
)

// operatorPin is one image of an operator pin record, as the daemon writes it.
type operatorPin struct {
	Reference string            `json:"reference"`
	Platform  map[string]string `json:"platform"`
	Config    string            `json:"config"`
	Layers    []string          `json:"layers"`
}

// newOperatorPin returns a pin of ref for os on arm64 with n layers.
func newOperatorPin(ref, os string, n int) operatorPin {
	layers := make([]string, n)
	for i := range layers {
		layers[i] = fmt.Sprintf("sha256:%064x", i)
	}
	return operatorPin{
		Reference: ref,
		Platform:  map[string]string{"os": os, "architecture": "arm64", "variant": "v8"},
		Config:    "sha256:" + hexOf(ref),
		Layers:    layers,
	}
}

// operatorPinRecord encodes pins as an operator pin record.
func operatorPinRecord(t *testing.T, pins ...operatorPin) []byte {
	t.Helper()
	buf, err := json.Marshal(map[string]any{"schema": 1, "images": pins})
	if err != nil {
		t.Fatal(err)
	}
	return buf
}

// TestUntagImageRemovesOneOperatorPin pins the removal of an operator pin: it
// drops the one pin the request names and keeps every other, also from a record
// too large for every other reader, and it changes nothing when it refuses. No
// status it, a prune or a pull answers with repeats the record, the decoder or
// the store's path; the daemon log has them.
func TestUntagImageRemovesOneOperatorPin(t *testing.T) {
	const (
		refA = "example.com/pins:a"
		refB = "example.com/pins:b"
	)
	two := operatorPinRecord(t, newOperatorPin(refA, "darwin", 1), newOperatorPin(refB, "darwin", 1))
	multi := operatorPinRecord(t, newOperatorPin(refA, "darwin", 1), newOperatorPin(refA, "linux", 1))

	// Each pin is at the layer limit and serializes to over 74 bytes a layer, so
	// together they are over the 8 MiB limit of a normal read, and within it
	// with any one of them gone.
	var huge []operatorPin
	var hugeLeft []string
	for i := range (8<<20)/(74*image.MaxManifestLayers) + 1 {
		ref := fmt.Sprintf("example.com/huge:v%02d", i)
		huge = append(huge, newOperatorPin(ref, "darwin", image.MaxManifestLayers))
		if i > 0 {
			hugeLeft = append(hugeLeft, ref+" darwin")
		}
	}
	deep := operatorPinRecord(t, newOperatorPin(refA, "darwin", image.MaxManifestLayers+1), newOperatorPin(refB, "darwin", 1))

	for _, tc := range []struct {
		name   string
		record []byte // nil: no record
		req    *runtimev1.UntagImageRequest
		want   codes.Code
		// wantPins are the pins left after a removal.
		wantPins []string
		// wantLog is set for a record the normal read refuses: the detail that
		// must be in the daemon log and in no reply.
		wantLog string
		// tooLarge is whether that refusal is one of size.
		tooLarge bool
	}{
		{
			name: "one of two pins", record: two,
			req:  &runtimev1.UntagImageRequest{Reference: refA, Platform: &runtimev1.Platform{Os: "darwin", Architecture: "arm64"}},
			want: codes.OK, wantPins: []string{refB + " darwin"},
		},
		{
			name: "no platform selects the single pin", record: two,
			req:  &runtimev1.UntagImageRequest{Reference: refB},
			want: codes.OK, wantPins: []string{refA + " darwin"},
		},
		{
			name: "one platform of two", record: multi,
			req:  &runtimev1.UntagImageRequest{Reference: refA, Platform: &runtimev1.Platform{Os: "linux", Architecture: "arm64"}},
			want: codes.OK, wantPins: []string{refA + " darwin"},
		},
		{
			name: "no platform and two pins", record: multi,
			req:  &runtimev1.UntagImageRequest{Reference: refA},
			want: codes.FailedPrecondition,
		},
		{
			name: "a pin not present", record: two,
			req:  &runtimev1.UntagImageRequest{Reference: "example.com/pins:absent"},
			want: codes.NotFound,
		},
		{
			name: "a platform not pinned", record: two,
			req:  &runtimev1.UntagImageRequest{Reference: refA, Platform: &runtimev1.Platform{Os: "linux", Architecture: "arm64"}},
			want: codes.NotFound,
		},
		{
			name: "no record",
			req:  &runtimev1.UntagImageRequest{Reference: refA},
			want: codes.NotFound,
		},
		{
			name: "no reference", record: two,
			req:  &runtimev1.UntagImageRequest{},
			want: codes.InvalidArgument,
		},
		{
			name: "a digest condition", record: two,
			req:  &runtimev1.UntagImageRequest{Reference: refA, Digest: "sha256:" + hexOf(refA)},
			want: codes.FailedPrecondition,
		},
		{
			name: "one pin of an oversized record", record: operatorPinRecord(t, huge...),
			req:  &runtimev1.UntagImageRequest{Reference: huge[0].Reference},
			want: codes.OK, wantPins: hugeLeft, wantLog: "exceeds 8388608 bytes", tooLarge: true,
		},
		{
			name: "the pin over the layer limit", record: deep,
			req:  &runtimev1.UntagImageRequest{Reference: refA},
			want: codes.OK, wantPins: []string{refB + " darwin"}, wantLog: "limit of 4096 layers", tooLarge: true,
		},
		{
			name: "a pin beside one over the layer limit", record: deep,
			req:  &runtimev1.UntagImageRequest{Reference: refB},
			want: codes.FailedPrecondition, wantLog: "limit of 4096", tooLarge: true,
		},
		{
			name: "a truncated record", record: two[:len(two)-1],
			req:  &runtimev1.UntagImageRequest{Reference: refA},
			want: codes.FailedPrecondition, wantLog: "unexpected end of JSON input",
		},
		{
			name: "an unknown field", record: []byte(`{"schema":1,"images":[],"bogusField":1}`),
			req:  &runtimev1.UntagImageRequest{Reference: refA},
			want: codes.FailedPrecondition, wantLog: "bogusField",
		},
		{
			name: "a repeated list", record: []byte(strings.Replace(string(two), `{"images":`, `{"images":[],"images":`, 1)),
			req:  &runtimev1.UntagImageRequest{Reference: refA},
			want: codes.FailedPrecondition, wantLog: "repeated field",
		},
		{
			name:   "an unusable digest",
			record: operatorPinRecord(t, operatorPin{Reference: "private.example/app:v1", Platform: map[string]string{"os": "darwin", "architecture": "arm64"}, Config: "bogus"}),
			req:    &runtimev1.UntagImageRequest{Reference: refA},
			want:   codes.FailedPrecondition, wantLog: "private.example/app:v1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			rt := newTestRuntimeCfg(t, Config{Logger: slog.New(slog.NewTextHandler(logs, nil))}, Deps{})
			svc := &imagesService{rt: rt}
			path := filepath.Join(rt.cache.OperatorRootDir(), image.OperatorReferencesName)
			if tc.record != nil {
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, tc.record, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// clean asserts that a client reads nothing of the record or the store
			// in err. The names are the record's own, quoted or not.
			clean := func(call string, err error) {
				t.Helper()
				msg := status.Convert(err).Message()
				for _, leak := range []string{
					rt.cache.Root(), image.OperatorReferencesName, "bogusField", "private.example", "field",
					"schema", "images", "config", "layers", "JSON", "invalid character", "unexpected", "digest: ",
				} {
					if strings.Contains(msg, leak) {
						t.Errorf("%s answered %q, which holds %q", call, msg, leak)
					}
				}
			}

			// What the other callers answer while the record is refused.
			_, readErr := rt.cache.OperatorImageRoots()
			if refused := tc.wantLog != ""; (readErr != nil) != refused {
				t.Fatalf("OperatorImageRoots = %v, want a refusal: %v", readErr, refused)
			}
			if got := errors.Is(readErr, image.ErrOperatorReferencesTooLarge); got != tc.tooLarge {
				t.Fatalf("OperatorImageRoots = %v, too large: %v, want %v", readErr, got, tc.tooLarge)
			}
			if readErr != nil {
				_, err := svc.PruneImages(context.Background(), &runtimev1.PruneImagesRequest{DryRun: true})
				if status.Code(err) != codes.FailedPrecondition {
					t.Errorf("PruneImages = %v, want FailedPrecondition", err)
				}
				clean("PruneImages", err)
				if !strings.Contains(logs.String(), tc.wantLog) {
					t.Errorf("the daemon log of the prune does not say %q:\n%s", tc.wantLog, logs)
				}
				pull := fmt.Errorf("%w: reclaim: %w", image.ErrPullRefusedDiskPressure, readErr)
				if err := pullStatusError(pull); status.Code(err) != codes.ResourceExhausted {
					t.Errorf("pullStatusError = %v, want ResourceExhausted", err)
				} else {
					clean("PullImage", err)
				}
				clean("PullArtifact", artifactStatus(codes.ResourceExhausted, pull))
			}

			before := logs.String()
			_, err := svc.UntagImage(context.Background(), tc.req)
			if status.Code(err) != tc.want {
				t.Fatalf("UntagImage = %v, want %v", err, tc.want)
			}
			if err != nil {
				clean("UntagImage", err)
				if tc.wantLog != "" && !strings.Contains(strings.TrimPrefix(logs.String(), before), tc.wantLog) {
					t.Errorf("the daemon log of the untag does not say %q:\n%s", tc.wantLog, logs)
				}
				got, rerr := os.ReadFile(path)
				if tc.record == nil {
					if !os.IsNotExist(rerr) {
						t.Errorf("reading the record after the refusal = %v, want it still absent", rerr)
					}
					return
				}
				if rerr != nil || !bytes.Equal(got, tc.record) {
					t.Errorf("record after the refusal = (%d bytes, %v), want the %d bytes it held", len(got), rerr, len(tc.record))
				}
				return
			}

			roots, err := rt.cache.OperatorImageRoots()
			if err != nil {
				t.Fatalf("OperatorImageRoots after the removal: %v", err)
			}
			var pins []string
			for _, r := range roots {
				pins = append(pins, r.Reference+" "+r.Platform.OS)
			}
			if !slices.Equal(pins, tc.wantPins) {
				t.Errorf("pins after the removal = %v, want %v", pins, tc.wantPins)
			}
		})
	}
}

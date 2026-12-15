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

package files

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k3sm.io/runtimed/pkg/image"
)

// writeSized creates path (and its parents) holding n bytes.
func writeSized(t *testing.T, path string, n int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat("x", n)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestScanClassifiesPodRoots builds a data root with two pod directories, a
// dot-entry, a name that is no pod ID, a symlink under a valid pod ID, a
// symlink inside a pod that points out of the tree, and one tree per class,
// and checks the class totals, the records, the skip count, and that nothing
// behind a symlink is counted.
func TestScanClassifiesPodRoots(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	root := filepath.Join(base, "data")
	outside := filepath.Join(base, "outside")
	logs := filepath.Join(base, "logs")

	// A large tree outside the root that two symlinks point at.
	writeSized(t, filepath.Join(outside, "big"), 10000)

	pods := filepath.Join(root, image.PodsSubdir)
	const podA, podB = "0b1e6a2c-1111-4c3e-9a55-000000000001", "0b1e6a2c-2222-4c3e-9a55-000000000002"
	writeSized(t, filepath.Join(pods, podA, "rootfs", "file1"), 100)
	writeSized(t, filepath.Join(pods, podA, image.PodReferencesName), 10)
	if err := os.Symlink(outside, filepath.Join(pods, podA, "rootfs", "escape")); err != nil {
		t.Fatal(err)
	}
	writeSized(t, filepath.Join(pods, podB, "rootfs", "x"), 50)
	writeSized(t, filepath.Join(pods, ".Spotlight-V100", "junk"), 7)
	writeSized(t, filepath.Join(pods, "Not_A_UID", "f"), 3)
	if err := os.Symlink(outside, filepath.Join(pods, "0b1e6a2c-3333-4c3e-9a55-000000000003")); err != nil {
		t.Fatal(err)
	}

	writeSized(t, filepath.Join(root, "blobs", "sha256", "abc"), 1000)
	writeSized(t, filepath.Join(root, image.UnpackedSubdir, "u"), 200)
	writeSized(t, filepath.Join(root, "storage", "ns", "claim", "data"), 300)
	writeSized(t, filepath.Join(root, "vmreap", "r.json"), 5)
	writeSized(t, filepath.Join(root, "misc", "z"), 9)
	if err := os.Symlink(outside, filepath.Join(root, "storage", "link")); err != nil {
		t.Fatal(err)
	}
	writeSized(t, filepath.Join(logs, "ns_pod_uid", "c", "0.log"), 40)

	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(pods, podA), mtime, mtime); err != nil {
		t.Fatal(err)
	}

	rep, err := Scan(root, Options{LogsDir: logs})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	wantBytes := map[Class]int64{
		ClassPodRoot: 100 + 10 + 50 + 7 + 3,
		ClassImages:  1000 + 200,
		ClassStorage: 300,
		ClassLogs:    40,
		ClassVM:      5,
		ClassOther:   9,
	}
	if len(rep.Classes) != len(Classes()) {
		t.Fatalf("classes = %d, want %d", len(rep.Classes), len(Classes()))
	}
	for i, c := range Classes() {
		if rep.Classes[i].Class != c {
			t.Errorf("classes[%d] = %s, want %s", i, rep.Classes[i].Class, c)
		}
		if got := rep.Usage(c).Bytes; got != wantBytes[c] {
			t.Errorf("%s bytes = %d, want %d", c, got, wantBytes[c])
		}
		if rep.Usage(c).Entries == 0 {
			t.Errorf("%s entries = 0, want some", c)
		}
	}

	if len(rep.PodRoots) != 2 {
		t.Fatalf("pod roots = %+v, want two", rep.PodRoots)
	}
	a, b := rep.PodRoots[0], rep.PodRoots[1]
	if a.UID != podA || b.UID != podB {
		t.Errorf("UIDs = %s, %s, want %s, %s (sorted)", a.UID, b.UID, podA, podB)
	}
	if a.Bytes != 110 || b.Bytes != 50 {
		t.Errorf("pod bytes = %d, %d, want 110, 50 (the escape symlink's target is not counted)", a.Bytes, b.Bytes)
	}
	if !a.HasImagesJSON || b.HasImagesJSON {
		t.Errorf("hasImagesJSON = %v, %v, want true, false", a.HasImagesJSON, b.HasImagesJSON)
	}
	if !a.Complete || !b.Complete {
		t.Errorf("complete = %v, %v, want both", a.Complete, b.Complete)
	}
	if !a.ModTime.Equal(mtime) {
		t.Errorf("modTime = %v, want %v", a.ModTime, mtime)
	}
	if rep.Skipped != 3 {
		t.Errorf("skipped = %d, want 3 (the dot-entry, the non-UID name, the symlink)", rep.Skipped)
	}
	if rep.Truncated || rep.Unreadable != 0 || rep.CrossDevice != 0 {
		t.Errorf("truncated %v unreadable %d crossDevice %d, want none", rep.Truncated, rep.Unreadable, rep.CrossDevice)
	}
}

// TestScanStopsAtEntryLimit proves the walk is bounded: a tiny entry limit
// ends the scan with Truncated set, and the pod roots it saw are still listed,
// marked incomplete.
func TestScanStopsAtEntryLimit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pod := "0b1e6a2c-1111-4c3e-9a55-000000000001"
	for i := 0; i < 50; i++ {
		writeSized(t, filepath.Join(root, image.PodsSubdir, pod, "rootfs", strings.Repeat("f", i+1)), 1)
	}
	rep, err := Scan(root, Options{MaxEntries: 10})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "entry limit" {
		t.Errorf("truncated %v (%q), want true (entry limit)", rep.Truncated, rep.TruncatedReason)
	}
	if len(rep.PodRoots) != 1 || rep.PodRoots[0].Complete {
		t.Errorf("pod roots = %+v, want the one pod, incomplete", rep.PodRoots)
	}
}

// TestScanStopsAtTimeLimit proves the duration bound: a clock that jumps past
// the deadline ends the walk with Truncated set.
func TestScanStopsAtTimeLimit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for i := 0; i < 2*readBatch; i++ {
		writeSized(t, filepath.Join(root, "misc", strings.Repeat("f", i%200+1)+string(rune('a'+i/200))), 1)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	calls := 0
	now := func() time.Time {
		calls++
		if calls == 1 {
			return start
		}
		return start.Add(time.Hour)
	}
	rep, err := Scan(root, Options{MaxDuration: time.Minute, Now: now})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !rep.Truncated || rep.TruncatedReason != "time limit" {
		t.Errorf("truncated %v (%q), want true (time limit)", rep.Truncated, rep.TruncatedReason)
	}
}

// TestScanRefusesSymlinkRoot proves the root itself is never followed.
func TestScanRefusesSymlinkRoot(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	target := filepath.Join(base, "real")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Scan(link, Options{}); !errors.Is(err, ErrNotDirectory) {
		t.Errorf("Scan(symlink) = %v, want ErrNotDirectory", err)
	}
}

// TestScanMissingPodsRoot proves a root with no pods directory scans clean.
func TestScanMissingPodsRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeSized(t, filepath.Join(root, "misc", "z"), 4)
	rep, err := Scan(root, Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.PodRoots) != 0 || rep.Usage(ClassOther).Bytes != 4 || rep.Truncated {
		t.Errorf("report = %+v, want no pod roots and 4 bytes of other", rep)
	}
}

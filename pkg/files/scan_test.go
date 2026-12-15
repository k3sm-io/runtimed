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
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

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
	if rep.PodRootsNotExamined != "" {
		t.Errorf("podRootsNotExamined = %q, want the pods root listed", rep.PodRootsNotExamined)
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

// TestAddSaturates proves byte sums stop at math.MaxInt64 instead of
// wrapping, and that a negative operand counts as zero.
func TestAddSaturates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b, want int64
	}{
		{1, 2, 3},
		{math.MaxInt64 - 1, 1, math.MaxInt64},
		{math.MaxInt64 - 1, 2, math.MaxInt64},
		{1 << 62, 1 << 62, math.MaxInt64},
		{math.MaxInt64, math.MaxInt64, math.MaxInt64},
		{-5, 7, 7},
	}
	for _, c := range cases {
		if got := addSat(c.a, c.b); got != c.want {
			t.Errorf("addSat(%d, %d) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestScanSaturatesHugeSparseFiles proves two sparse files whose sizes sum
// past 2^63 saturate the pod record and the class instead of wrapping
// negative.
func TestScanSaturatesHugeSparseFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pod := filepath.Join(root, image.PodsSubdir, "0b1e6a2c-1111-4c3e-9a55-000000000001")
	if err := os.MkdirAll(pod, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		f, err := os.Create(filepath.Join(pod, name))
		if err != nil {
			t.Fatal(err)
		}
		terr := f.Truncate(1 << 62)
		_ = f.Close() // nothing was written; the size is all that matters
		if terr != nil {
			t.Skipf("this volume cannot hold a sparse 2^62-byte file: %v", terr)
		}
	}
	rep, err := Scan(root, Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(rep.PodRoots) != 1 || rep.PodRoots[0].Bytes != math.MaxInt64 {
		t.Errorf("pod roots = %+v, want one at math.MaxInt64", rep.PodRoots)
	}
	if got := rep.Usage(ClassPodRoot).Bytes; got != math.MaxInt64 {
		t.Errorf("pod-root bytes = %d, want math.MaxInt64", got)
	}
}

// TestScanReportsPodsRootNotExamined proves a pods root that cannot be
// listed is reported as not examined rather than as zero pod roots, while a
// missing one is an ordinary empty listing.
func TestScanReportsPodsRootNotExamined(t *testing.T) {
	t.Parallel()

	t.Run("symlink", func(t *testing.T) {
		t.Parallel()
		base := t.TempDir()
		root := filepath.Join(base, "data")
		writeSized(t, filepath.Join(base, "elsewhere", "0b1e6a2c-1111-4c3e-9a55-000000000001", "f"), 1)
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(base, "elsewhere"), filepath.Join(root, image.PodsSubdir)); err != nil {
			t.Fatal(err)
		}
		rep, err := Scan(root, Options{})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		if rep.PodRootsNotExamined == "" || len(rep.PodRoots) != 0 {
			t.Errorf("report = %+v, want the pods root not examined and no records", rep)
		}
	})

	t.Run("file", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		writeSized(t, filepath.Join(root, image.PodsSubdir), 3)
		rep, err := Scan(root, Options{})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		if rep.PodRootsNotExamined == "" {
			t.Error("a file at the pods root was reported as examined")
		}
	})

	t.Run("missing", func(t *testing.T) {
		t.Parallel()
		rep, err := Scan(t.TempDir(), Options{})
		if err != nil {
			t.Fatalf("Scan: %v", err)
		}
		if rep.PodRootsNotExamined != "" {
			t.Errorf("podRootsNotExamined = %q, want empty for a missing pods root", rep.PodRootsNotExamined)
		}
	})
}

func TestReclaimIdentityAndGrace(t *testing.T) {
	root := t.TempDir()
	pods := filepath.Join(root, image.PodsSubdir)
	dir := filepath.Join(pods, "pod-one")
	writeSized(t, filepath.Join(dir, "file"), 3)
	old := time.Unix(1, 0)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	rep, err := Scan(root, Options{})
	if err != nil || len(rep.PodRoots) != 1 {
		t.Fatalf("scan: %+v %v", rep, err)
	}
	p := rep.PodRoots[0]
	id, err := image.ParsePodID(p.UID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := image.ParsePodID(p.ReclaimID()); err == nil {
		t.Fatal("reclaim request could name a live pod")
	}
	matches := func(now time.Time) bool {
		var st unix.Stat_t
		if err := unix.Lstat(dir, &st); err != nil {
			t.Fatal(err)
		}
		n, ok := CheckReclaim(id, &st, p.ReclaimID(), now)
		return ok && n == 3
	}
	now := p.Changed.Add(ReclaimGrace)
	if !p.Changed.After(old) || matches(now.Add(-1)) || !matches(now) {
		t.Fatal("grace must use status change time")
	}
	if err := os.Rename(dir, dir+"-saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+"-saved", dir); err != nil {
		t.Fatal(err)
	}
	if matches(now) {
		t.Fatal("followed replacement link")
	}
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if matches(now.Add(time.Hour)) {
		t.Fatal("accepted a replacement")
	}
}

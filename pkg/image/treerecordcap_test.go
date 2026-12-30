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
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// TestTreeRecordWriterRefusesWhatItsReaderRefuses pins one size cap for a tree
// record at its writer (writeTreeRecord) and both readers (readTreeRecord,
// Unpacker.openCommitted). treeRecordLimit is lowered to the size of a real
// record rather than building a 5 MiB one, so the boundary is exact: a record
// at the cap round-trips, one byte over is refused before anything is written,
// and an over-cap record planted on disk is refused by both readers. The
// symlink and FIFO rows prove openCommitted's open does not follow a final
// symlink and does not block on a FIFO, and the symlinked-directory row proves
// both readers, anchored at the store, refuse a tree directory that leads out
// of it. The sibling rows link to another tree of the same store, whose record
// is valid for this key: os.Root alone follows such a link, so only the
// no-follow opens refuse it.
func TestTreeRecordWriterRefusesWhatItsReaderRefuses(t *testing.T) {
	key := treeDigest("a")
	policy := NativeUnpackPolicy()
	rec := treeRecord{
		Version: treeRecordVersion,
		Key:     key,
		Policy:  policy,
		Config:  treeDigest("c"),
		Layers:  []string{treeDigest("1"), treeDigest("2")},
	}
	buf, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(buf))

	tests := []struct {
		name string
		// limit is the treeRecordLimit the row runs under.
		limit int64
		// place puts the record at path: "write" through writeTreeRecord,
		// "plant" with os.WriteFile, "symlink" as a link to a valid record,
		// "fifo" as a named pipe, "symlinkdir" as a valid record (and rootfs)
		// in a directory outside the store, the tree directory a link to it,
		// "sibling" as a relative link to a sibling tree's valid record, and
		// "siblingdir" as the tree directory a relative link to that sibling.
		place string
		// wantWriteErr is the sentinel writeTreeRecord must return ("write" rows).
		wantWriteErr error
		// wantOK is whether both readers accept what is at path.
		wantOK bool
	}{
		{name: "at the cap is written and read", limit: size, place: "write", wantOK: true},
		{name: "one byte over is refused by the writer", limit: size - 1, place: "write", wantWriteErr: ErrTreeRecordTooLarge},
		{name: "planted over the cap is refused by both readers", limit: size - 1, place: "plant"},
		{name: "symlink at the record path is refused", limit: size, place: "symlink"},
		{name: "fifo at the record path is refused without blocking", limit: size, place: "fifo"},
		{name: "symlinked tree directory out of the store is refused", limit: size, place: "symlinkdir"},
		{name: "symlink to a sibling tree's record is refused", limit: size, place: "sibling"},
		{name: "symlinked tree directory to a sibling tree is refused", limit: size, place: "siblingdir"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			saved := treeRecordLimit
			treeRecordLimit = tc.limit
			t.Cleanup(func() { treeRecordLimit = saved })

			tmp := t.TempDir()
			store := filepath.Join(tmp, "store")
			dir := filepath.Join(store, "tree")
			if tc.place == "sibling" || tc.place == "siblingdir" {
				sibling := filepath.Join(store, "sibling")
				if err := os.MkdirAll(filepath.Join(sibling, TreeRootfsName), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writeTreeRecord(filepath.Join(sibling, TreeRecordName), rec); err != nil {
					t.Fatal(err)
				}
			}
			if tc.place == "siblingdir" {
				if err := os.Symlink("sibling", dir); err != nil {
					t.Fatal(err)
				}
			} else if tc.place == "symlinkdir" {
				outside := filepath.Join(tmp, "outside")
				if err := os.MkdirAll(filepath.Join(outside, TreeRootfsName), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writeTreeRecord(filepath.Join(outside, TreeRecordName), rec); err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(store, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(outside, dir); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(filepath.Join(dir, TreeRootfsName), 0o755); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, TreeRecordName)

			switch tc.place {
			case "write":
				err := writeTreeRecord(path, rec)
				if tc.wantWriteErr != nil {
					if !errors.Is(err, tc.wantWriteErr) {
						t.Fatalf("writeTreeRecord = %v, want %v", err, tc.wantWriteErr)
					}
					if _, serr := os.Lstat(path); !errors.Is(serr, fs.ErrNotExist) {
						t.Fatalf("refused record left something on disk: Lstat = %v", serr)
					}
					return
				}
				if err != nil {
					t.Fatalf("writeTreeRecord = %v, want nil", err)
				}
			case "plant":
				if err := os.WriteFile(path, buf, 0o644); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				target := filepath.Join(tmp, "elsewhere.json")
				if err := os.WriteFile(target, buf, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "sibling":
				if err := os.Symlink(filepath.Join("..", "sibling", TreeRecordName), path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			if tc.place == "sibling" || tc.place == "siblingdir" {
				// The link resolves to a valid record, so only the refusal to
				// follow it can fail the reads below.
				if b, err := os.ReadFile(path); err != nil || !bytes.Equal(b, buf) {
					t.Fatalf("read through the planted link = (%q, %v), want the sibling's record", b, err)
				}
			}

			root, err := os.OpenRoot(store)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			_, rerr := readTreeRecord(root, filepath.Join("tree", TreeRecordName), key)
			if (rerr == nil) != tc.wantOK {
				t.Errorf("readTreeRecord = %v, want ok=%v", rerr, tc.wantOK)
			}

			// Called directly: the open is non-blocking, and a regression that blocks is caught by the go test timeout.
			u := &Unpacker{}
			_, ok, err := u.openCommitted(treeLocation{dir: dir, storeRoot: store, key: key, recordName: TreeRecordName}, policy)
			if tc.wantOK {
				if err != nil || !ok {
					t.Fatalf("openCommitted = (%v, %v), want a hit", ok, err)
				}
				return
			}
			if !errors.Is(err, ErrTreeInconsistent) {
				t.Fatalf("openCommitted = (%v, %v), want ErrTreeInconsistent", ok, err)
			}
		})
	}
}

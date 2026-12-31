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
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
)

// TestStartupReapStoreReadIsBoundedAndFollowsNoLink pins that the startup reap
// reads the reap store under the create guard's limits, and takes a record's pod
// and process group from its place in the store. In every row the planted entry
// leads to live processes that match it exactly, so reading it through would
// signal them. It must instead be left on disk and named in one Warn, and the
// good record of another pod must still be reaped, its survivor included. A
// directory over the entry limit is read up to the limit, and what was read is
// acted on.
func TestStartupReapStoreReadIsBoundedAndFollowsNoLink(t *testing.T) {
	const (
		badPod       = "pod-planted"
		goodPod      = "pod-good"
		badPgid      = 4242
		altPgid      = 4243
		goodPgid     = 5151
		survivor     = 9191
		goodSurvivor = 9292
		manyPgid     = 10000
		start        = int64(777)
	)
	record := func(podID string, pgid int) []byte {
		return fmt.Appendf(nil, `{"podId":%q,"container":"main","pgid":%d,"startUnixNano":%d,"survivors":[{"pid":%d,"startUnixNano":1,"sid":%d}]}`,
			podID, pgid, start, survivor, survivor)
	}
	mkdir := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// recordFile plants data as the record file badPgid.json.
	recordFile := func(data []byte) func(t *testing.T, dir string) string {
		return func(t *testing.T, dir string) string {
			t.Helper()
			mkdir(t, dir)
			path := filepath.Join(dir, strconv.Itoa(badPgid)+".json")
			write(t, path, data)
			return path
		}
	}
	// misnamed plants a record of pgid, a live group, in the file name.
	misnamed := func(name string, pgid int) func(t *testing.T, dir string) string {
		return func(t *testing.T, dir string) string {
			t.Helper()
			mkdir(t, dir)
			path := filepath.Join(dir, name)
			write(t, path, record(badPod, pgid))
			return path
		}
	}

	for _, tc := range []struct {
		name string
		// plant puts the entry in place of dir, badPod's record directory, or
		// in it, and returns the path the Warn must name.
		plant func(t *testing.T, dir string) string
		// why is what the Warn gives as the reason. It is empty where the
		// refusal is the kernel's and its errno depends on the open's flags.
		why string
	}{
		{"symlinked entry", func(t *testing.T, dir string) string {
			target := filepath.Join(t.TempDir(), "record")
			write(t, target, record(badPod, badPgid))
			mkdir(t, dir)
			path := filepath.Join(dir, strconv.Itoa(badPgid)+".json")
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
			return path
		}, unix.ELOOP.Error()},
		{"symlinked directory", func(t *testing.T, dir string) string {
			target := t.TempDir()
			write(t, filepath.Join(target, strconv.Itoa(badPgid)+".json"), record(badPod, badPgid))
			if err := os.Symlink(target, dir); err != nil {
				t.Fatal(err)
			}
			return dir
		}, ""},
		// Nothing ever opens these pipes for writing, so an open that waits
		// for a writer never returns.
		{"fifo entry", func(t *testing.T, dir string) string {
			mkdir(t, dir)
			path := filepath.Join(dir, strconv.Itoa(badPgid)+".json")
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}, "not a regular file"},
		{"fifo in place of the directory", func(t *testing.T, dir string) string {
			if err := unix.Mkfifo(dir, 0o600); err != nil {
				t.Fatal(err)
			}
			return dir
		}, ""},
		{"directory with a record name", func(t *testing.T, dir string) string {
			path := filepath.Join(dir, strconv.Itoa(badPgid)+".json")
			mkdir(t, path)
			return path
		}, "not a regular file"},
		{"oversized entry", recordFile(append(record(badPod, badPgid), bytes.Repeat([]byte(" "), maxPodReapRecordBytes)...)), "larger than"},
		{"record of another pod than its directory", recordFile(record("pod-elsewhere", badPgid)), "names another pod"},
		{"record of another group than its file name", recordFile(record(badPod, altPgid)), "names process group"},
		// 2^32+1 would wrap to group 1 in the kernel, and 2^31 to a negative
		// number.
		{"pgid that wraps to 1", misnamed("4294967297.json", 4294967297), "from 2 to"},
		{"pgid one over the range", misnamed("2147483648.json", 2147483648), "from 2 to"},
		{"pgid of eleven digits", misnamed("42949672970.json", 42949672970), "not a process group number"},
		{"file name with a leading zero", misnamed("04242.json", badPgid), "not a process group number"},
		{"file name with a plus sign", misnamed("+4242.json", badPgid), "not a process group number"},
		{"file name of group 0", misnamed("0.json", badPgid), "not a process group number"},
		{"file name of group 1", misnamed("1.json", badPgid), "from 2 to"},
		{"directory name that is not a pod id", func(t *testing.T, dir string) string {
			other := filepath.Join(filepath.Dir(dir), "Pod_Planted")
			mkdir(t, other)
			write(t, filepath.Join(other, strconv.Itoa(badPgid)+".json"), record(badPod, badPgid))
			return other
		}, "invalid pod id"},
		{"unknown name", func(t *testing.T, dir string) string {
			mkdir(t, dir)
			path := filepath.Join(dir, strconv.Itoa(badPgid)+".json.bak")
			write(t, path, record(badPod, badPgid))
			return path
		}, "unrecognised entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuardFixture(t, goodPod)
			var killed []int
			f.rt.killProcess = func(pid int, _ syscall.Signal) error {
				killed = append(killed, pid)
				f.procs.exit(pid)
				return nil
			}
			// Every survivor is alive in its recorded session, so one a record
			// names is killed unless the record is refused.
			f.rt.procSession = func(pid int) (int, bool) { return pid, true }
			for _, pgid := range []int{badPgid, altPgid, goodPgid, 2147483648, 4294967297, 42949672970} {
				f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start})
			}
			good := podProcRecord{PodID: goodPod, Container: "main", Pgid: goodPgid, StartUnixNano: start,
				Survivors: []ReapSurvivor{{Pid: goodSurvivor, StartUnixNano: 1, Sid: goodSurvivor}}}
			if err := f.rt.writePodProcRecord(good); err != nil {
				t.Fatal(err)
			}
			dir, err := f.rt.podReapDir(badPod)
			if err != nil {
				t.Fatal(err)
			}
			planted := tc.plant(t, dir)
			before, err := os.Lstat(planted)
			if err != nil {
				t.Fatal(err)
			}
			count := dirEntryCount(t, planted, before)

			records, quarantine, err := f.rt.listPodProcRecords()
			if err != nil {
				t.Fatalf("listPodProcRecords: %v", err)
			}
			if want := []podProcRecord{good}; !reflect.DeepEqual(records, want) {
				t.Errorf("records = %+v, want only %+v", records, want)
			}
			if len(quarantine) != 0 {
				t.Errorf("quarantine = %v, want none: the reap removes what is in it", quarantine)
			}

			if err := f.rt.ReapOrphanedPods(); err != nil {
				t.Fatalf("ReapOrphanedPods: %v", err)
			}
			f.sigs.mu.Lock()
			sent := append([]sentSignal(nil), f.sigs.sent...)
			f.sigs.mu.Unlock()
			if len(sent) != 1 || sent[0].pid != goodPgid {
				t.Errorf("signalled %v, want only the good record's group %d", sent, goodPgid)
			}
			if !slices.Equal(killed, []int{goodSurvivor}) {
				t.Errorf("killed %v, want only the good record's survivor %d", killed, goodSurvivor)
			}
			if reapDirExists(t, f.rt, goodPod) {
				t.Error("the good record's directory is left after its group was reaped")
			}

			after, err := os.Lstat(planted)
			if err != nil {
				t.Fatalf("the refused entry was removed: %v", err)
			}
			if after.Mode() != before.Mode() || dirEntryCount(t, planted, after) != count {
				t.Error("the refused entry was changed")
			}
			var warned []string
			for line := range strings.Lines(f.logs.String()) {
				if strings.Contains(line, "refusing a reap record") {
					warned = append(warned, line)
				}
			}
			if len(warned) != 1 || !strings.Contains(warned[0], planted) || !strings.Contains(warned[0], tc.why) {
				t.Errorf("refusals logged = %q, want one naming %q with %q", warned, planted, tc.why)
			}
		})
	}

	// Over the limit, what was read is acted on and what was not is kept. The
	// descendant sweep runs whether or not a record was read.
	for _, tc := range []struct {
		name, suffix string
		signals      int
	}{
		{"too many records", ".json", maxPodReapDirEntries},
		{"too many tmp files", podReapTmpSuffix, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const descendant = 8888
			f := newGuardFixture(t, badPod)
			dir, err := f.rt.podReapDir(badPod)
			if err != nil {
				t.Fatal(err)
			}
			mkdir(t, dir)
			for i := range maxPodReapDirEntries + 1 {
				pgid := manyPgid + i
				f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start})
				write(t, filepath.Join(dir, strconv.Itoa(pgid)+tc.suffix),
					fmt.Appendf(nil, `{"podId":%q,"container":"main","pgid":%d,"startUnixNano":%d}`, badPod, pgid, start))
			}
			var killed []int
			f.rt.killProcess = func(pid int, _ syscall.Signal) error {
				killed = append(killed, pid)
				f.procs.exit(pid)
				return nil
			}
			f.rt.procTable = func() ([]supervisor.ProcEntry, bool) {
				if _, ok := f.procs.procStart(descendant); !ok {
					return nil, true
				}
				return []supervisor.ProcEntry{{Pid: descendant, Pgid: descendant, StartUnixNano: 1}}, true
			}
			podDir, err := f.rt.podDir(badPod)
			if err != nil {
				t.Fatal(err)
			}
			// The policy of the pod: its own dir is allowed, the canaries not.
			f.rt.policyProbe = func(_ int, _ sandbox.PolicyOp, path string) (sandboxed, allowed, ok bool) {
				return true, path == podDir, true
			}

			if err := f.rt.ReapOrphanedPods(); err != nil {
				t.Fatalf("ReapOrphanedPods: %v", err)
			}
			f.sigs.mu.Lock()
			sent := append([]sentSignal(nil), f.sigs.sent...)
			f.sigs.mu.Unlock()
			signalled := map[int]bool{}
			for _, s := range sent {
				signalled[s.pid] = true
			}
			if len(sent) != tc.signals || len(signalled) != tc.signals {
				t.Errorf("%d signals to %d groups, want one to each of the %d that were read", len(sent), len(signalled), tc.signals)
			}
			if !slices.Equal(killed, []int{descendant}) {
				t.Errorf("the descendant sweep killed %v, want [%d]", killed, descendant)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("the directory over the limit was removed: %v", err)
			}
			if want := maxPodReapDirEntries + 1 - tc.signals; len(entries) != want {
				t.Errorf("%d entries left, want %d", len(entries), want)
			}
			for _, e := range entries {
				if pgid, err := parsePodReapPgid(e.Name()); err == nil && signalled[pgid] {
					t.Errorf("record %s is left though its group was signalled", e.Name())
				}
			}
			if n := strings.Count(f.logs.String(), "holds more entries than the limit"); n != 1 {
				t.Errorf("the entry limit was logged %d times, want once", n)
			}
		})
	}

	t.Run("a pod over the entry limit is not attached", func(t *testing.T) {
		f := newGuardFixture(t, badPod)
		for i := range maxPodReapDirEntries + 1 {
			if err := f.rt.writePodProcRecord(podProcRecord{PodID: badPod, Container: "main", Pgid: manyPgid + i, StartUnixNano: start}); err != nil {
				t.Fatal(err)
			}
		}
		_, err := f.rt.AttachPod(context.Background(), hostBinBox(f.rt, badPod))
		if !errors.Is(err, ErrNothingToAttach) || !strings.Contains(err.Error(), "reap record entries") {
			t.Errorf("AttachPod = %v, want ErrNothingToAttach over the entry limit", err)
		}
	})

	t.Run("the daemon's own process group is not signalled", func(t *testing.T) {
		f := newGuardFixture(t, goodPod)
		f.rt.selfPgid = goodPgid
		f.procs.set(goodPgid, supervisor.ProcMember{Pid: goodPgid, StartUnixNano: start})
		if err := f.rt.writePodProcRecord(podProcRecord{PodID: goodPod, Container: "main", Pgid: goodPgid, StartUnixNano: start}); err != nil {
			t.Fatal(err)
		}
		if err := f.rt.ReapOrphanedPods(); err != nil {
			t.Fatalf("ReapOrphanedPods: %v", err)
		}
		if n := len(f.sigs.signals()); n != 0 {
			t.Errorf("%d signals sent to the daemon's own group, want none", n)
		}
		if !reapDirExists(t, f.rt, goodPod) {
			t.Error("the refused record was removed")
		}
		if logs := f.logs.String(); !strings.Contains(logs, "refusing to signal a recorded process group") {
			t.Errorf("the refusal was not logged:\n%s", logs)
		}
	})

	t.Run("symlinked store root", func(t *testing.T) {
		f := newGuardFixture(t, goodPod)
		f.procs.set(goodPgid, supervisor.ProcMember{Pid: goodPgid, StartUnixNano: start})
		if err := f.rt.writePodProcRecord(podProcRecord{PodID: goodPod, Container: "main", Pgid: goodPgid, StartUnixNano: start}); err != nil {
			t.Fatal(err)
		}
		root := f.rt.podReapRoot()
		target := filepath.Join(t.TempDir(), "store")
		if err := os.Rename(root, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, root); err != nil {
			t.Fatal(err)
		}
		if records, _, err := f.rt.listPodProcRecords(); err == nil {
			t.Errorf("read %+v through a symlinked store root, want an error", records)
		}
		if err := f.rt.ReapOrphanedPods(); err != nil {
			t.Fatalf("ReapOrphanedPods: %v", err)
		}
		if n := len(f.sigs.signals()); n != 0 {
			t.Errorf("%d signals sent over a symlinked store root, want none", n)
		}
		if logs := f.logs.String(); !strings.Contains(logs, "startup pod reap skipped") {
			t.Errorf("the skipped reap was not logged:\n%s", logs)
		}
	})

	t.Run("good records at the entry limit are read", func(t *testing.T) {
		rt := newTestRuntime(t, Deps{})
		for i := range maxPodReapDirEntries - 1 {
			if err := rt.writePodProcRecord(podProcRecord{PodID: goodPod, Pgid: manyPgid + i, StartUnixNano: start}); err != nil {
				t.Fatal(err)
			}
		}
		dir, err := rt.podReapDir(goodPod)
		if err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "1234.json.tmp"), []byte("{"))
		logs := &lockedBuffer{}
		store, err := readPodReapStore(rt.podReapRoot(), slog.New(slog.NewTextHandler(logs, nil)))
		if err != nil || len(store.records) != maxPodReapDirEntries-1 || len(store.quarantine) != 0 || len(store.overLimit) != 0 || store.refused != 0 {
			t.Errorf("read %d records, quarantine %v, over the limit %v, refused %d, err %v, want %d records only",
				len(store.records), store.quarantine, store.overLimit, store.refused, err, maxPodReapDirEntries-1)
		}
		if out := logs.String(); out != "" {
			t.Errorf("a store the daemon wrote was warned about:\n%s", out)
		}
	})

	t.Run("a record that names no pod is its directory's", func(t *testing.T) {
		rt := newTestRuntime(t, Deps{})
		dir, err := rt.podReapDir(goodPod)
		if err != nil {
			t.Fatal(err)
		}
		mkdir(t, dir)
		write(t, filepath.Join(dir, strconv.Itoa(goodPgid)+".json"), fmt.Appendf(nil, `{"pgid":%d,"startUnixNano":%d}`, goodPgid, start))
		records, _, err := rt.listPodProcRecords()
		if err != nil {
			t.Fatal(err)
		}
		if want := []podProcRecord{{PodID: goodPod, Pgid: goodPgid, StartUnixNano: start}}; !reflect.DeepEqual(records, want) {
			t.Errorf("records = %+v, want %+v", records, want)
		}
	})
}

// dirEntryCount is how many entries the directory path holds, 0 when fi says it
// is not a directory.
func dirEntryCount(t *testing.T, path string, fi fs.FileInfo) int {
	t.Helper()
	if !fi.IsDir() {
		return 0
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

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
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/supervisor"
)

// reapLimitSentence is what a pod's owner reads when a container is not started
// because the pod's reap records are at the limit.
const reapLimitSentence = `container "main" could not be started: too many earlier processes of the pod may still be running; the daemon log has the cause`

// reapEntryNames is the sorted entry names of podID's reap record directory.
func reapEntryNames(t *testing.T, rt *Runtime, podID string) []string {
	t.Helper()
	dir, err := rt.podReapDir(podID)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

// TestReapRecordWriterPrunesBelowTheLimit pins that recording a new process
// group first removes the pod's records that name nothing alive, keeps every
// record it has a doubt about, and never takes the directory over the limit the
// readers accept: with nothing to remove it refuses, and the container it could
// not record is killed and its start fails.
func TestReapRecordWriterPrunesBelowTheLimit(t *testing.T) {
	const (
		podID     = "pod-crashloop"
		newPgid   = 4242
		firstPgid = 10000
		start     = int64(1) // guardProcTable's start for every live pid
		// survivorOffset is added to a record's pgid for its survivor's pid.
		survivorOffset = 50000
	)
	// kind is a sort of entry already in the directory.
	type kind int
	const (
		empty        kind = iota // a record of an empty group
		live                     // a record of a group with a live member
		broken                   // a record of a group that cannot be inspected
		survivor                 // a record of an empty group, its survivor alive
		survivorGone             // a record of an empty group, its survivor gone
		damaged                  // a record that does not parse
		misplaced                // a record that names another group than its file
		debris                   // the tmp file of an interrupted write
		unknown                  // a file the daemon does not write
	)
	kept := map[kind]bool{live: true, broken: true, survivor: true, damaged: true, misplaced: true, unknown: true}

	for _, tc := range []struct {
		name string
		have map[kind]int
		// again plants an older record under the new group's own number.
		again   bool
		refused bool
	}{
		{name: "no record yet"},
		{name: "records of empty groups are pruned", have: map[kind]int{empty: 10}},
		{name: "a directory full of empty groups is pruned", have: map[kind]int{empty: maxPodReapDirEntries}},
		{name: "a directory over the limit is pruned to its end", have: map[kind]int{empty: 2*maxPodReapDirEntries + 3, live: 2}},
		{name: "a live group is kept", have: map[kind]int{live: 3, empty: 2}},
		{name: "a group that cannot be inspected is kept", have: map[kind]int{broken: 3, empty: 2}},
		{name: "a live survivor keeps its record", have: map[kind]int{survivor: 2, survivorGone: 2}},
		{name: "an entry that cannot be judged is kept", have: map[kind]int{damaged: 1, misplaced: 1, unknown: 1, empty: 1}},
		{name: "debris is removed", have: map[kind]int{debris: 2, live: 1}},
		{name: "the last free entry is used", have: map[kind]int{live: maxPodReapDirEntries - 1}},
		{name: "one empty group at the limit makes room", have: map[kind]int{live: maxPodReapDirEntries - 1, empty: 1}},
		{name: "a record of the same number is replaced at the limit", have: map[kind]int{live: maxPodReapDirEntries - 1}, again: true},
		{name: "live groups at the limit refuse", have: map[kind]int{live: maxPodReapDirEntries}, refused: true},
		{name: "groups that cannot be inspected refuse at the limit", have: map[kind]int{broken: maxPodReapDirEntries}, refused: true},
		{name: "live groups over the limit refuse", have: map[kind]int{live: maxPodReapDirEntries + 1}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuardFixture(t, podID)
			dir, err := f.rt.podReapDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			write := func(name, data string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var want []string
			pgid := firstPgid
			for _, k := range []kind{empty, live, broken, survivor, survivorGone, damaged, misplaced, debris, unknown} {
				for range tc.have[k] {
					pgid++
					name := strconv.Itoa(pgid) + ".json"
					rec := podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: start}
					switch k {
					case empty:
					case live:
						f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start})
					case broken:
						f.procs.breakGroup(pgid)
					case survivor, survivorGone:
						rec.Survivors = []ReapSurvivor{{Pid: pgid + survivorOffset, StartUnixNano: start, Sid: pgid + survivorOffset}}
						if k == survivorGone {
							f.procs.exit(pgid + survivorOffset)
						}
					case damaged:
						write(name, "{not json")
					case misplaced:
						write(name, `{"pgid":9,"startUnixNano":1}`)
					case debris:
						name += ".tmp"
						write(name, "{")
					case unknown:
						name += ".bak"
						write(name, "{}")
					}
					switch k {
					case empty, live, broken, survivor, survivorGone:
						if err := f.rt.writePodProcRecord(rec); err != nil {
							t.Fatal(err)
						}
					case damaged, misplaced, debris, unknown:
					}
					if kept[k] {
						want = append(want, name)
					}
				}
			}
			if tc.again {
				if err := f.rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "older", Pgid: newPgid, StartUnixNano: 99}); err != nil {
					t.Fatal(err)
				}
			}
			f.procs.set(newPgid, supervisor.ProcMember{Pid: newPgid, StartUnixNano: start})
			if !tc.refused {
				want = append(want, strconv.Itoa(newPgid)+".json")
			}
			slices.Sort(want)

			// Twice, as a container that keeps failing is started again.
			for range 2 {
				_, err := f.rt.recordPodProc(podID, "main", newPgid, "", "")
				if got := errors.Is(err, errPodReapRecordLimit); got != tc.refused || (err != nil) != tc.refused {
					t.Fatalf("recordPodProc = %v, want refused at the limit: %v", err, tc.refused)
				}
				if tc.refused {
					quoted := strconv.Quote(reapLimitSentence)
					startErr := procRecordStartError("main", err)
					if got := boundedFailureMessage(stageStart, startErr); got != quoted {
						t.Errorf("Waiting message = %s, want exactly %s", got, quoted)
					}
					if got := startErrorReply(stageStart, startErr); got != quoted {
						t.Errorf("reply = %s, want exactly %s", got, quoted)
					}
				}
				if got := reapEntryNames(t, f.rt, podID); !slices.Equal(got, want) {
					t.Fatalf("%d entries %v, want %d entries %v", len(got), got, len(want), want)
				}
			}
			if !tc.refused {
				data, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(newPgid)+".json"))
				if err != nil || !strings.Contains(string(data), `"container":"main"`) {
					t.Errorf("the new record reads (%q, %v), want container main", data, err)
				}
			}
			wantWarns := 0
			if tc.refused {
				wantWarns = 1
			}
			logs := f.logs.String()
			if got := strings.Count(logs, "as many process records as the limit allows"); got != wantWarns {
				t.Errorf("the refusal was logged %d times, want %d:\n%s", got, wantWarns, logs)
			}
			if tc.refused && !strings.Contains(logs, dir) {
				t.Errorf("the daemon log does not name %s:\n%s", dir, logs)
			}
			if n := len(f.sigs.signals()); n != 0 {
				t.Errorf("%d signals sent; the writer must never signal", n)
			}
		})
	}

	// The whole path: the group that could not be recorded does not run on.
	t.Run("a restart refused at the limit kills the new group", func(t *testing.T) {
		const oldPID, newPID = 1001, 1002 // the fake spawner's first two
		logs := &lockedBuffer{}
		procs := &guardProcTable{groups: map[int][]supervisor.ProcMember{}}
		sigs := &recordingSignalGroup{}
		wt := newBlockingWaiter()
		rt := newTestRuntimeCfg(t,
			Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))},
			Deps{Waiter: wt, ProcGroup: procs.procGroup, ProcStartTime: procs.procStart, SignalGroup: sigs.signal})
		mustCreatePod(t, rt, hostBinBox(rt, podID))
		for i := range maxPodReapDirEntries {
			pgid := firstPgid + i
			procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start})
			if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: start}); err != nil {
				t.Fatal(err)
			}
		}

		go wt.release(oldPID) // the old instance exits when the restart stops it
		resp, err := rt.RestartContainer(context.Background(), &runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetError() == nil {
			t.Fatal("RestartContainer succeeded with the pod's records at the limit")
		}
		if got := resp.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_SPAWN {
			t.Errorf("failure_reason = %v, want SPAWN", got)
		}
		want := "restart " + podID + "/main: " + strconv.Quote(reapLimitSentence)
		if got := resp.GetError().GetMessage(); got != want {
			t.Errorf("reply = %q, want exactly %q", got, want)
		}
		if sent := sigs.sentSignals(); !slices.Contains(sent, sentSignal{newPID, killSignal}) {
			t.Errorf("signals = %v, want a SIGKILL to group %d, which has no record", sent, newPID)
		}
		if name := strconv.Itoa(newPID) + ".json"; slices.Contains(reapEntryNames(t, rt, podID), name) {
			t.Errorf("the refused record %s was written", name)
		}
	})

	t.Run("deleting the pod's records ends the once-only log", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		for range 2 {
			for i := range maxPodReapDirEntries {
				pgid := firstPgid + i
				f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start})
				if err := f.rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: start}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.rt.recordPodProc(podID, "main", newPgid, "", ""); !errors.Is(err, errPodReapRecordLimit) {
				t.Fatalf("recordPodProc = %v, want errPodReapRecordLimit", err)
			}
			f.rt.retirePodReapRecords(podID, nil)
			if n := len(f.rt.reapLimitWarned); n != 0 {
				t.Errorf("%d pods remembered after the records were removed, want none", n)
			}
		}
		if got := strings.Count(f.logs.String(), "as many process records as the limit allows"); got != 2 {
			t.Errorf("the refusal was logged %d times, want once for each life of the pod's records", got)
		}
	})
}

// TestReapRecordChangesFollowNoLink pins that no write or removal under the reap
// store reaches through a symlink put in the place of a pod's directory, of the
// store root, or of a tmp file.
func TestReapRecordChangesFollowNoLink(t *testing.T) {
	const (
		podID = "pod-linked"
		pgid  = 4242
		body  = "not the daemon's"
	)
	rec := podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: 1}
	name := strconv.Itoa(pgid) + ".json"

	for _, tc := range []struct {
		name string
		// link puts a symlink to target in the place it names.
		link func(rt *Runtime, dir, target string) error
	}{
		{"pod directory", func(rt *Runtime, dir, target string) error {
			if err := os.MkdirAll(rt.podReapRoot(), 0o700); err != nil {
				return err
			}
			return os.Symlink(target, dir)
		}},
		{"store root", func(rt *Runtime, _, target string) error {
			// The pod's directory is a real one below the link.
			sub := filepath.Join(target, podID)
			if err := os.Mkdir(sub, 0o700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(sub, name), []byte(body), 0o600); err != nil {
				return err
			}
			return os.Symlink(target, rt.podReapRoot())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			dir, err := rt.podReapDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			target := t.TempDir()
			victim := filepath.Join(target, name)
			if err := os.WriteFile(victim, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := tc.link(rt, dir, target); err != nil {
				t.Fatal(err)
			}
			// What the link leads to, by the path the store would use.
			through := filepath.Join(dir, name)

			if err := rt.writePodProcRecord(rec); err == nil {
				t.Error("writePodProcRecord wrote through the link")
			}
			if _, err := rt.recordPodProc(podID, "main", pgid, "", ""); err == nil {
				t.Error("recordPodProc wrote through the link")
			}
			rt.removePodProcRecord(podID, pgid)
			rt.retirePodReapRecords(podID, map[int]keptSurvivors{
				pgid + 1: {container: "main", survivors: []ReapSurvivor{{Pid: 4321, StartUnixNano: 1}}},
			})
			rt.sweepEmptyPodReapDirs()
			for _, path := range []string{victim, through} {
				if got, err := os.ReadFile(path); err != nil || string(got) != body {
					t.Errorf("%s = (%q, %v), want it untouched", path, got, err)
				}
			}
		})
	}

	t.Run("tmp file", func(t *testing.T) {
		rt := newTestRuntime(t, Deps{})
		dir, err := rt.podReapDir(podID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(t.TempDir(), "victim")
		if err := os.WriteFile(victim, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(dir, name+".tmp")); err != nil {
			t.Fatal(err)
		}
		if err := rt.writePodProcRecord(rec); err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(victim); err != nil || string(got) != body {
			t.Errorf("the link's target = (%q, %v), want it untouched", got, err)
		}
		if fi, err := os.Lstat(filepath.Join(dir, name)); err != nil || !fi.Mode().IsRegular() {
			t.Errorf("the record = (%v, %v), want a regular file", fi, err)
		}
	})
}

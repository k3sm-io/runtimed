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
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
)

// TestRetainedReapRecordKeepsTheLeaderStart pins that a reap record kept for
// the survivors of a container's process tree carries the start time of the
// group's leader, also when the record written at spawn was removed first (its
// group was seen empty before the survivors were found).
//
// The leader start is what tells a recycled process group id from the pod's own
// group. Without it, an unrelated process that later leads a group under that
// number makes the create guard refuse the pod id until that process exits.
func TestRetainedReapRecordKeepsTheLeaderStart(t *testing.T) {
	t.Run("a deleted pod's record", func(t *testing.T) {
		const (
			podID    = "pod-kept"
			pgid     = 3001 // liveGroups' first spawn
			survivor = 4001
			// liveGroups lists every process with start 1.
			leaderStart   = int64(1)
			recycledStart = int64(99)
		)
		cases := []struct {
			name string
			// start brings the pod up with its one container leading pgid.
			start func(t *testing.T, rt *Runtime, g *liveGroups)
		}{
			{"created by this daemon", func(t *testing.T, rt *Runtime, _ *liveGroups) {
				mustCreatePod(t, rt, hostBinBox(rt, podID))
			}},
			{"re-attached from an earlier daemon", func(t *testing.T, rt *Runtime, g *liveGroups) {
				g.mu.Lock()
				g.exit[pgid] = make(chan struct{})
				g.live[pgid] = true
				g.mu.Unlock()
				seedPodProcRecord(t, rt, attachableRecord(t, rt, podProcRecord{
					PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: leaderStart,
				}))
				if _, err := rt.AttachPod(context.Background(), hostBinBox(rt, podID)); err != nil {
					t.Fatalf("AttachPod: %v", err)
				}
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				g := newLiveGroups(t)
				// A child of the leader in a session of its own that ignores
				// every signal, so the tree sweeps report it as a survivor.
				g.escapees[survivor] = pgid
				// recycled: the survivor has exited, and an unrelated process
				// leads a new group under the container's old pgid.
				var recycled atomic.Bool
				rt := newTestRuntime(t, Deps{
					Spawner:       g,
					Waiter:        g,
					AdoptedWaiter: g,
					SignalGroup:   g.signal,
					ProcTable:     g.procTable,
					KillProcess:   g.killProcess,
					ProcGroup: func(id int) ([]supervisor.ProcMember, bool) {
						if id == pgid && recycled.Load() {
							return []supervisor.ProcMember{mem(pgid, recycledStart)}, true
						}
						return g.procGroup(id)
					},
					ProcStartTime: func(pid int) (int64, bool) {
						if !recycled.Load() {
							return leaderStart, true
						}
						return recycledStart, pid == pgid
					},
				})
				rt.drainGrace = 50 * time.Millisecond
				// Both the stop's wait for the exit and the sweeps' budget: above the
				// unit default, so a slow reaper still reports the exit in time.
				rt.exitObsGrace = 200 * time.Millisecond
				// Registered after the runtime, so it runs before rt.Close.
				t.Cleanup(g.exitAll)

				tc.start(t, rt, g)
				// The exit watcher removes the record once the group is empty.
				// Removed here instead, so the delete always finds it gone.
				rt.removePodProcRecord(podID, pgid)
				if has, ok := rt.podHasReapRecord(podID); has || !ok {
					t.Fatalf("podHasReapRecord = (%v, %v), want no record before the delete", has, ok)
				}
				if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
					t.Fatalf("DeletePod: %v", err)
				}

				records, _, err := rt.listPodProcRecords()
				if err != nil {
					t.Fatal(err)
				}
				wantSurvivors := []ReapSurvivor{{Pid: survivor, StartUnixNano: 1, Sid: survivor}}
				if len(records) != 1 || records[0].PodID != podID || records[0].Pgid != pgid ||
					!reflect.DeepEqual(records[0].Survivors, wantSurvivors) {
					t.Fatalf("records after the delete = %+v, want one for pgid %d naming %+v", records, pgid, wantSurvivors)
				}
				if got := records[0].StartUnixNano; got != leaderStart {
					t.Errorf("retained leader start = %d, want %d, the one recorded at spawn", got, leaderStart)
				}

				// The survivor still blocks the pod id; a stranger that took
				// over the number of the emptied group does not.
				if err := rt.refuseBesideLiveNativeGroup(podID); !errors.Is(err, ErrPodGroupStillAlive) {
					t.Errorf("guard beside the live survivor = %v, want ErrPodGroupStillAlive", err)
				}
				recycled.Store(true)
				if err := rt.refuseBesideLiveNativeGroup(podID); err != nil {
					t.Errorf("guard beside a recycled pgid = %v, want nil", err)
				}
			})
		}
	})

	t.Run("which start is kept", func(t *testing.T) {
		const (
			podID = "pod-retain"
			pgid  = 4242
		)
		survivors := []ReapSurvivor{{Pid: 5001, StartUnixNano: 11, Sid: 5001}}
		cases := []struct {
			name string
			// file is the record on disk before the call, "" for none.
			file        string
			leaderStart int64
			want        int64
		}{
			{"no record", "", 777, 777},
			{"a record that does not parse", "{", 777, 777},
			{"a record without a leader start", `{"podId":"pod-retain","container":"main","pgid":4242,"startUnixNano":0}`, 777, 777},
			{"a record with a leader start", `{"podId":"pod-retain","container":"main","pgid":4242,"startUnixNano":555}`, 777, 555},
			{"a record naming another container", `{"podId":"pod-retain","container":"other","pgid":4242,"startUnixNano":555}`, 777, 555},
			{"a record naming no pod", `{"container":"main","pgid":4242,"startUnixNano":555}`, 777, 555},
			{"no record and no known start", "", 0, 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rt := newTestRuntime(t, Deps{ProcStartTime: func(int) (int64, bool) {
					t.Error("the leader start was read from the process table, where the pid may name another process")
					return 0, false
				}})
				if tc.file != "" {
					dir, err := rt.podReapDir(podID)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.MkdirAll(dir, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(pgid)+".json"), []byte(tc.file), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := rt.retainPodProcRecord(podID, "main", pgid, tc.leaderStart, survivors); err != nil {
					t.Fatal(err)
				}
				records, _, err := rt.listPodProcRecords()
				if err != nil {
					t.Fatal(err)
				}
				want := []podProcRecord{{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: tc.want, Survivors: survivors}}
				if !reflect.DeepEqual(records, want) {
					t.Fatalf("records = %+v, want %+v", records, want)
				}
			})
		}
	})
}

// TestRetainedStartIsWrittenOnEachDeletePath pins each of the two writes that
// keep a record for a container's survivors on its own: the exit watcher's, and
// the one DeletePod makes. In each row the record is gone before the write under
// test and nothing else writes it afterwards, so a write that drops the leader
// start cannot be covered by the other one. The kept record must then stop
// refusing the pod id once its survivor is gone and a stranger's group, itself
// without a leader, has the recycled number.
func TestRetainedStartIsWrittenOnEachDeletePath(t *testing.T) {
	const (
		podID    = "pod-kept"
		pgid     = 3001 // liveGroups' first spawn
		survivor = 4001
		stranger = 5001
		// liveGroups lists every process with start 1.
		leaderStart   = int64(1)
		strangerStart = int64(99)
	)
	for _, tc := range []struct {
		name string
		// deleted: drop the record the exit watcher wrote, then delete the pod.
		deleted bool
	}{
		{"the container exits by itself", false},
		{"the pod is deleted after its container exited", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLiveGroups(t)
			// A child of the leader in a session of its own that ignores every
			// signal, so the tree sweeps report it as a survivor.
			g.escapees[survivor] = pgid
			var recycled atomic.Bool
			rt := newTestRuntime(t, Deps{
				Spawner:     g,
				Waiter:      g,
				SignalGroup: g.signal,
				ProcTable: func() ([]supervisor.ProcEntry, bool) {
					entries, ok := g.procTable()
					if recycled.Load() {
						entries = append(entries, supervisor.ProcEntry{Pid: stranger, Ppid: 1, Pgid: pgid, Sid: pgid, StartUnixNano: strangerStart})
					}
					return entries, ok
				},
				KillProcess: g.killProcess,
				ProcGroup: func(id int) ([]supervisor.ProcMember, bool) {
					if id == pgid && recycled.Load() {
						return []supervisor.ProcMember{mem(stranger, strangerStart)}, true
					}
					return g.procGroup(id)
				},
				ProcStartTime: func(pid int) (int64, bool) {
					if !recycled.Load() {
						return leaderStart, true
					}
					return strangerStart, pid == stranger
				},
				// Only the stranger answers, as an unsandboxed process does.
				PolicyProbe: func(pid int, _ sandbox.PolicyOp, _ string) (bool, bool, bool) {
					return false, pid == stranger, pid == stranger
				},
			})
			rt.drainGrace = 50 * time.Millisecond
			rt.exitObsGrace = 50 * time.Millisecond
			// Registered after the runtime, so it runs before rt.Close.
			t.Cleanup(g.exitAll)

			dropRecord := func() {
				t.Helper()
				rt.removePodProcRecord(podID, pgid)
				if has, ok := rt.podHasReapRecord(podID); has || !ok {
					t.Fatalf("podHasReapRecord = (%v, %v), want no record before the write under test", has, ok)
				}
			}

			mustCreatePod(t, rt, hostBinBox(rt, podID))
			dropRecord()
			events, cancel := rt.broker.subscribe(podID)
			defer cancel()
			g.mu.Lock()
			g.exitLocked(pgid)
			g.mu.Unlock()
			// The watcher writes the record before it publishes the exit, and
			// never writes again.
			timeout := time.NewTimer(5 * time.Second)
			defer timeout.Stop()
			for exited := false; !exited; {
				select {
				case ev := <-events:
					for _, cs := range ev.GetStatus().GetContainerStatuses() {
						exited = exited || cs.GetState().GetTerminated() != nil
					}
				case <-timeout.C:
					t.Fatal("timed out waiting for the container's exit to be published")
				}
			}
			if tc.deleted {
				dropRecord()
				if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
					t.Fatalf("DeletePod: %v", err)
				}
			}

			records, _, err := rt.listPodProcRecords()
			if err != nil {
				t.Fatal(err)
			}
			want := []podProcRecord{{
				PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: leaderStart,
				Survivors: []ReapSurvivor{{Pid: survivor, StartUnixNano: 1, Sid: survivor}},
			}}
			if !reflect.DeepEqual(records, want) {
				t.Fatalf("kept records = %+v, want %+v", records, want)
			}

			if _, alive := rt.recordedGroupAlive(records[0], false); !alive {
				t.Error("the kept record does not count as alive beside its live survivor")
			}
			recycled.Store(true)
			if got, alive := rt.recordedGroupAlive(records[0], false); alive {
				t.Errorf("the kept record counts as alive (%s) beside a stranger's leaderless group", got.why)
			}
		})
	}
}

// TestLeaderlessRecordEndsOnceItsGroupIsProvenAStrangers pins the bound on a
// record whose group has members but no leader: the create guard stops refusing
// over it, and the startup reap drops it, only when every member is proven not
// to be the pod's, and each says so in one log line. Every doubt keeps both, as
// does a recorded survivor alive outside the group, and no row ever signals the
// group.
func TestLeaderlessRecordEndsOnceItsGroupIsProvenAStrangers(t *testing.T) {
	const (
		podID    = "pod-leaderless"
		pgid     = 4242
		first    = 5001
		second   = 5002
		survivor = 6001
		dropLine = "dropping a record whose process group is not the pod's"
		passLine = "creating a pod beside a recorded process group that is not the pod's"
	)
	type answer struct{ sandboxed, ok bool }
	free, confined, failed := answer{false, true}, answer{true, true}, answer{false, false}
	survivors := []ReapSurvivor{{Pid: survivor, StartUnixNano: 3, Sid: survivor}}
	for _, tc := range []struct {
		name string
		rec  podProcRecord
		// second is the policy answer of the group's second member; the first
		// is never sandboxed.
		second  answer
		noProbe bool
		// zombie: the second member has exited and awaits its reap.
		zombie bool
		// survivorSid is the survivor's session now, 0 when it has exited.
		survivorSid int
		// kept: the guard refuses and the reap keeps the record.
		kept bool
		// wantKills are the pids signalled one by one.
		wantKills []int
	}{
		{name: "no member is sandboxed", second: free},
		{name: "one member is sandboxed", second: confined, kept: true},
		{name: "one member cannot be probed", second: failed, kept: true},
		{name: "one member is a zombie", second: free, zombie: true, kept: true},
		{name: "no policy probe", second: free, noProbe: true, kept: true},
		{name: "a shim's container was never recorded", rec: podProcRecord{ShimDir: "/nonexistent/shim"}, second: free, kept: true},
		{name: "a shim's recorded container has exited", rec: podProcRecord{ShimDir: "/nonexistent/shim", ChildPid: 7001, ChildStartUnixNano: 8}, second: free},
		{name: "a recorded survivor has exited", rec: podProcRecord{Survivors: survivors}, second: free},
		{name: "a recorded survivor ignores its kill", rec: podProcRecord{Survivors: survivors}, second: free,
			survivorSid: survivor, kept: true, wantKills: []int{survivor}},
		{name: "a recorded survivor called setsid again", rec: podProcRecord{Survivors: survivors}, second: free,
			survivorSid: survivor + 1, kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sigs := &recordingSignalGroup{}
			logs := &lockedBuffer{}
			answers := map[int]answer{first: free, second: tc.second}
			var kills []int
			deps := Deps{
				ProcGroup: fakeGroups{members: map[int][]supervisor.ProcMember{pgid: {mem(first, 11), mem(second, 12)}}}.inspect,
				ProcTable: func() ([]supervisor.ProcEntry, bool) {
					return []supervisor.ProcEntry{
						{Pid: first, Pgid: pgid, StartUnixNano: 11},
						{Pid: second, Pgid: pgid, StartUnixNano: 12, Zombie: tc.zombie},
					}, true
				},
				ProcStartTime: func(pid int) (int64, bool) { return 3, pid == survivor && tc.survivorSid != 0 },
				ProcSession: func(pid int) (int, bool) {
					if pid == survivor {
						return tc.survivorSid, tc.survivorSid != 0
					}
					return pid, true
				},
				KillProcess: func(pid int, _ syscall.Signal) error {
					kills = append(kills, pid)
					return nil
				},
				SignalGroup: sigs.signal,
			}
			if !tc.noProbe {
				deps.PolicyProbe = func(pid int, _ sandbox.PolicyOp, _ string) (bool, bool, bool) {
					a := answers[pid]
					return a.sandboxed, !a.sandboxed, a.ok
				}
			}
			rt := newTestRuntimeCfg(t, Config{Logger: slog.New(slog.NewTextHandler(logs, nil))}, deps)
			rt.exitObsGrace = time.Millisecond
			rec := tc.rec
			rec.PodID, rec.Container, rec.Pgid, rec.StartUnixNano = podID, "main", pgid, 7
			if err := rt.writePodProcRecord(rec); err != nil {
				t.Fatal(err)
			}
			checkGuard := func(when string) {
				t.Helper()
				err := rt.refuseBesideLiveNativeGroup(podID)
				if tc.kept && !errors.Is(err, ErrPodGroupStillAlive) || !tc.kept && err != nil {
					t.Errorf("create guard %s the startup reap = %v, want a refusal: %v", when, err, tc.kept)
				}
			}
			// logged returns the log lines carrying msg.
			logged := func(msg string) []string {
				var out []string
				for _, line := range strings.Split(logs.String(), "\n") {
					if strings.Contains(line, msg) {
						out = append(out, line)
					}
				}
				return out
			}

			checkGuard("before")
			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			checkGuard("after")

			records, _, err := rt.listPodProcRecords()
			if err != nil {
				t.Fatal(err)
			}
			if tc.kept {
				if len(records) != 1 || !reflect.DeepEqual(records[0].Survivors, rec.Survivors) {
					t.Errorf("records after the startup reap = %+v, want the one record with survivors %+v", records, rec.Survivors)
				}
			} else if len(records) != 0 {
				t.Errorf("records after the startup reap = %+v, want none", records)
			}
			// The guard's second call finds no record, so it adds no line.
			for _, msg := range []string{dropLine, passLine} {
				lines := logged(msg)
				if tc.kept {
					if len(lines) != 0 {
						t.Errorf("a kept record logged %q", lines)
					}
					continue
				}
				if len(lines) != 1 {
					t.Errorf("%d log lines say %q, want 1:\n%s", len(lines), msg, logs.String())
					continue
				}
				for _, want := range []string{"pod=" + podID, "pgid=4242", notPodsReason, `members="[5001 5002]"`, "memberCount=2"} {
					if !strings.Contains(lines[0], want) {
						t.Errorf("log line lacks %q: %s", want, lines[0])
					}
				}
			}
			if got := sigs.signals(); len(got) != 0 {
				t.Errorf("signals to the group = %v, want none", got)
			}
			if !equalInts(kills, tc.wantKills) {
				t.Errorf("processes signalled = %v, want %v", kills, tc.wantKills)
			}
		})
	}
}

// TestLeaderlessGroupNotPods pins the proof itself: every member unsandboxed and
// running, and the group listed again with exactly the same processes. A change
// while the members are probed is a doubt, never a proof.
func TestLeaderlessGroupNotPods(t *testing.T) {
	const (
		pgid   = 4242
		first  = 5001
		second = 5002
		third  = 5003
	)
	a, b := mem(first, 11), mem(second, 12)
	entry := func(pid int, start int64) supervisor.ProcEntry {
		return supervisor.ProcEntry{Pid: pid, Pgid: pgid, StartUnixNano: start}
	}
	ea, eb := entry(first, 11), entry(second, 12)
	zombie := eb
	zombie.Zombie = true
	other := supervisor.ProcEntry{Pid: 9001, Pgid: 9001, StartUnixNano: 1, Zombie: true}
	both := []supervisor.ProcMember{a, b}
	running := []supervisor.ProcEntry{other, ea, eb}
	child := podProcRecord{ShimDir: "/nonexistent/shim", ChildPid: second, ChildStartUnixNano: 12}
	exitedChild := podProcRecord{ShimDir: "/nonexistent/shim", ChildPid: 7001, ChildStartUnixNano: 8}
	for _, tc := range []struct {
		name    string
		rec     podProcRecord
		members []supervisor.ProcMember
		// table is the process table read after the probes, nil for a failed read.
		table []supervisor.ProcEntry
		// again is the second listing of the group, nil for a failed one.
		again []supervisor.ProcMember
		want  bool
	}{
		{name: "nothing changed", members: both, table: running, again: both, want: true},
		{name: "listed again in another order", members: both, table: running, again: []supervisor.ProcMember{b, a}, want: true},
		{name: "a member exits while it is probed", members: both, table: []supervisor.ProcEntry{ea}, again: []supervisor.ProcMember{a}},
		{name: "a member exits after the table read", members: both, table: running, again: []supervisor.ProcMember{a}},
		{name: "a member is replaced between the listings", members: both, table: running, again: []supervisor.ProcMember{a, mem(second, 13)}},
		{name: "a member is replaced before the table read", members: both, table: []supervisor.ProcEntry{ea, entry(second, 13)}, again: both},
		{name: "a child appears between the listings", members: both, table: running, again: []supervisor.ProcMember{a, b, mem(third, 13)}},
		{name: "a member is a zombie", members: both, table: []supervisor.ProcEntry{ea, zombie}, again: both},
		{name: "the process table cannot be read", members: both, again: both},
		{name: "the group cannot be listed again", members: both, table: running},
		{name: "the recorded shim child is a member", rec: child, members: both, table: running, again: both},
		{name: "the recorded shim child has exited", rec: exitedChild, members: both, table: running, again: both, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{
				ProcTable:   func() ([]supervisor.ProcEntry, bool) { return tc.table, tc.table != nil },
				ProcGroup:   func(int) ([]supervisor.ProcMember, bool) { return tc.again, tc.again != nil },
				PolicyProbe: func(int, sandbox.PolicyOp, string) (bool, bool, bool) { return false, true, true },
			})
			rec := tc.rec
			rec.PodID, rec.Pgid, rec.StartUnixNano = "pod-leaderless", pgid, 7
			if got := rt.leaderlessGroupNotPods(rec, tc.members); got != tc.want {
				t.Errorf("leaderlessGroupNotPods = %v, want %v", got, tc.want)
			}
		})
	}

	t.Run("the logged pids are bounded", func(t *testing.T) {
		var members []supervisor.ProcMember
		for i := range maxLoggedMembers + 5 {
			members = append(members, mem(first+i, 1))
		}
		if got := loggedMembers(members); len(got) != maxLoggedMembers || got[0] != first {
			t.Errorf("loggedMembers = %v, want the first %d pids", got, maxLoggedMembers)
		}
	})
}

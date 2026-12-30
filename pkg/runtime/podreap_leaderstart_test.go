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
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	runtimev1 "k3sm.io/apis/runtime/v1"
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

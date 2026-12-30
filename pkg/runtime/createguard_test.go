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
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/supervisor"
)

// guardProcTable is a fake process-group table the create guard reads
// through the procGroup seam.
type guardProcTable struct {
	mu     sync.Mutex
	groups map[int][]supervisor.ProcMember
	// broken names the groups that cannot be inspected (ok=false).
	broken map[int]bool
	// exited names the pids procStart reports gone; every other pid has
	// start 1, as testDeps' default.
	exited map[int]bool
}

func (g *guardProcTable) exit(pid int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exited == nil {
		g.exited = map[int]bool{}
	}
	g.exited[pid] = true
}

func (g *guardProcTable) procStart(pid int) (int64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.exited[pid] {
		return 0, false
	}
	return 1, true
}

func (g *guardProcTable) breakGroup(pgid int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken == nil {
		g.broken = map[int]bool{}
	}
	g.broken[pgid] = true
}

func (g *guardProcTable) set(pgid int, members ...supervisor.ProcMember) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.groups[pgid] = members
}

func (g *guardProcTable) procGroup(pgid int) ([]supervisor.ProcMember, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.broken[pgid] {
		return nil, false
	}
	return append([]supervisor.ProcMember(nil), g.groups[pgid]...), true
}

// guardNetwork counts the pod network setups still in place.
type guardNetwork struct {
	mu    sync.Mutex
	setup map[string]int
}

func (n *guardNetwork) Setup(_ context.Context, podID string) (string, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.setup[podID]++
	return "10.1.2.3", nil
}

func (n *guardNetwork) Teardown(podID string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.setup, podID)
	return nil
}

func (n *guardNetwork) count(podID string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.setup[podID]
}

type guardFixture struct {
	rt     *Runtime
	procs  *guardProcTable
	net    *guardNetwork
	sigs   *recordingSignalGroup
	logs   *lockedBuffer
	marker string
}

func newGuardFixture(t *testing.T, podID string) *guardFixture {
	t.Helper()
	f := &guardFixture{
		procs: &guardProcTable{groups: map[int][]supervisor.ProcMember{}},
		net:   &guardNetwork{setup: map[string]int{}},
		sigs:  &recordingSignalGroup{},
		logs:  &lockedBuffer{},
	}
	cfg := Config{Logger: slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	f.rt = newTestRuntimeCfg(t, cfg, Deps{Network: f.net, ProcGroup: f.procs.procGroup, ProcStartTime: f.procs.procStart, SignalGroup: f.sigs.signal})
	podDir, err := f.rt.podDir(podID)
	if err != nil {
		t.Fatal(err)
	}
	rootfs := filepath.Join(podDir, "rootfs")
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		t.Fatal(err)
	}
	f.marker = filepath.Join(rootfs, "survivor-marker")
	if err := os.WriteFile(f.marker, []byte("live"), 0o644); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *guardFixture) create(podID string) (*runtimev1.CreatePodResponse, error) {
	return f.rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(f.rt, podID)})
}

// assertDetailsOnlyInLog checks that what the guard found reaches the daemon
// log and not the caller, who may publish the error in the pod's status.
func (f *guardFixture) assertDetailsOnlyInLog(t *testing.T, err error, details ...string) {
	t.Helper()
	logs := f.logs.String()
	for _, d := range details {
		if strings.Contains(err.Error(), d) {
			t.Errorf("refusal %q discloses %q", err, d)
		}
		if !strings.Contains(logs, d) {
			t.Errorf("daemon log does not name %q:\n%s", d, logs)
		}
	}
}

// assertRefused checks a refusal says only which pod was refused, and left
// everything about the pod as it was.
func (f *guardFixture) assertRefused(t *testing.T, podID string, resp *runtimev1.CreatePodResponse, err error) {
	t.Helper()
	if !errors.Is(err, ErrPodGroupStillAlive) {
		t.Fatalf("CreatePod = (%v, %v), want ErrPodGroupStillAlive", resp, err)
	}
	if want := "create pod " + podID + ": " + ErrPodGroupStillAlive.Error(); err.Error() != want {
		t.Errorf("refusal = %q, want exactly %q", err, want)
	}
	if _, ok := f.rt.lookupPod(podID); ok {
		t.Error("the refused pod was registered")
	}
	if f.marker != "" {
		if b, err := os.ReadFile(f.marker); err != nil || string(b) != "live" {
			t.Errorf("rootfs marker = (%q, %v), want it intact", b, err)
		}
	}
	if n := f.net.count(podID); n != 0 {
		t.Errorf("%d network setups remain for the refused pod", n)
	}
	f.sigs.mu.Lock()
	n := len(f.sigs.sent)
	f.sigs.mu.Unlock()
	if n != 0 {
		t.Errorf("%d signals sent; the guard must never signal", n)
	}
}

func assertCreated(t *testing.T, resp *runtimev1.CreatePodResponse, err error) {
	t.Helper()
	if err != nil || resp.GetError() != nil {
		t.Fatalf("CreatePod = (%v, %v), want success", resp, err)
	}
}

// TestCreatePodRefusesBesideALiveNativeGroup pins that a create for a pod id
// whose recorded process group is still alive, left by an earlier run or by a
// delete in this run, is refused before anything about the pod is touched,
// and is re-evaluated on every create.
func TestCreatePodRefusesBesideALiveNativeGroup(t *testing.T) {
	const (
		podID = "pod-survivor"
		pgid  = 4242
		start = int64(777)
	)
	seed := func(t *testing.T, f *guardFixture, rec podProcRecord) {
		t.Helper()
		rec.PodID = podID
		if rec.Container == "" {
			rec.Container = "main"
		}
		if err := f.rt.writePodProcRecord(rec); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("live leader with the recorded start refuses, then the group empties and the create succeeds", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start}, supervisor.ProcMember{Pid: pgid + 1, StartUnixNano: start + 1})
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)

		// Re-evaluated on every create: still alive, still refused.
		resp, err = f.create(podID)
		f.assertRefused(t, podID, resp, err)

		f.procs.set(pgid)
		resp, err = f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("recycled pgid allows", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start + 99})
		resp, err := f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("recycled pgid with the recorded container alive refuses", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start, ShimDir: "/nonexistent/shim", ChildPid: pgid + 5, ChildStartUnixNano: start + 5})
		f.procs.set(pgid,
			supervisor.ProcMember{Pid: pgid, StartUnixNano: start + 99},
			supervisor.ProcMember{Pid: pgid + 5, StartUnixNano: start + 5})
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
	})

	t.Run("leaderless non-empty group refuses", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		f.procs.set(pgid, supervisor.ProcMember{Pid: pgid + 3, StartUnixNano: start + 3})
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)

		f.procs.set(pgid)
		resp, err = f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("unexpired recorded survivor of an empty group refuses", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		// testDeps' procStart reports start 1 for every pid.
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start, Survivors: []ReapSurvivor{{Pid: pgid + 7, StartUnixNano: 1, Sid: pgid}}})
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
	})

	t.Run("expired recorded survivor of an empty group allows", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start, Survivors: []ReapSurvivor{{Pid: pgid + 7, StartUnixNano: 2, Sid: pgid}}})
		resp, err := f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("owned pod does not refuse", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		resp, err := f.create(podID)
		assertCreated(t, resp, err)
		p, ok := f.rt.lookupPod(podID)
		if !ok {
			t.Fatal("created pod not registered")
		}
		pgids := p.containerPgids()
		if len(pgids) == 0 {
			t.Fatal("created pod owns no process group")
		}
		// The pod's own record names its group, and the group is alive under
		// the recorded leader start (testDeps' procStart reports 1).
		for _, g := range pgids {
			f.procs.set(g, supervisor.ProcMember{Pid: g, StartUnixNano: 1})
		}
		if has, ok := f.rt.podHasReapRecord(podID); !has || !ok {
			t.Fatalf("podHasReapRecord = (%v, %v), want the owned pod's record", has, ok)
		}
		if err := f.rt.refuseBesideLiveNativeGroup(podID); err != nil {
			t.Fatalf("guard refused an owned pod: %v", err)
		}
		resp, err = f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("unreadable record directory refuses for this id only", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("a mode-000 directory is readable by root")
		}
		const other = "pod-other"
		f := newGuardFixture(t, podID)
		unreadable := func(id string) {
			t.Helper()
			dir, err := f.rt.podReapDir(id)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		}
		unreadable(podID)
		unreadable(other)
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)

		// Neither unreadable directory is this id's: the create proceeds.
		third, err := f.create("pod-third")
		assertCreated(t, third, err)
	})

	t.Run("a group that cannot be inspected refuses", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		f.procs.breakGroup(pgid)
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
	})

	t.Run("unreadable record file in a readable directory refuses", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("a mode-000 file is readable by root")
		}
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		dir, err := f.rt.podReapDir(podID)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, "4242.json")
		if err := os.Chmod(file, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(file, 0o600) })
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
		f.assertDetailsOnlyInLog(t, err, dir, "4242.json", "permission denied")
	})

	// None of these would refuse if it were skipped or read through: every
	// group is empty.
	t.Run("an entry the daemon does not write refuses", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			entry string
			// data is the file's content; "" makes the entry a directory.
			data string
			why  string
		}{
			{"record that does not parse", "4242.json", "{not json", "parse reap record"},
			{"record with trailing data", "4242.json", `{"pgid":4242} {}`, "parse reap record"},
			{"record without a pgid", "4242.json", `{"podId":"pod-survivor"}`, "names process group 0"},
			{"record of pgid 1", "1.json", `{"pgid":1}`, "names process group 1"},
			{"record of another group than its name", "4242.json", `{"pgid":4243,"startUnixNano":777}`, "names process group 4243"},
			{"record of another pod", "4242.json", `{"podId":"pod-elsewhere","pgid":4242,"startUnixNano":777}`, "names another pod"},
			{"unknown name", "4242.json.bak", `{"pgid":4242}`, "unrecognised entry"},
			{"directory with an unknown name", "nested", "", "unrecognised entry"},
			{"directory with a record name", "4242.json", "", "not a regular file"},
			{"directory with a tmp name", "4242.json.tmp", "", "unrecognised entry"},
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
				path := filepath.Join(dir, tc.entry)
				if tc.data == "" {
					err = os.Mkdir(path, 0o700)
				} else {
					err = os.WriteFile(path, []byte(tc.data), 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
				resp, err := f.create(podID)
				f.assertRefused(t, podID, resp, err)
				f.assertDetailsOnlyInLog(t, err, dir, tc.entry, tc.why)
			})
		}
	})

	t.Run("the tmp file of an interrupted write and an unknown field allow", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		dir, err := f.rt.podReapDir(podID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{
			"4242.json.tmp": "{",
			"4243.json":     `{"pgid":4243,"startUnixNano":777,"addedLater":true}`,
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		resp, err := f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("a symlinked record directory refuses", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		// The target holds a record of an empty group: read through, it
		// would allow the create.
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		dir, err := f.rt.podReapDir(podID)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(t.TempDir(), "records")
		if err := os.Rename(dir, target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, dir); err != nil {
			t.Fatal(err)
		}
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
		f.assertDetailsOnlyInLog(t, err, dir, "open reap record dir")
	})

	t.Run("zero-start record with a live leader refuses", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: 0})
		f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start + 99})
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
	})

	t.Run("two records where only the second is alive refuses", func(t *testing.T) {
		const second = pgid + 100
		f := newGuardFixture(t, podID)
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		seed(t, f, podProcRecord{Pgid: second, StartUnixNano: start, Container: "sidecar"})
		f.procs.set(second, supervisor.ProcMember{Pid: second, StartUnixNano: start})
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)
		dir, derr := f.rt.podReapDir(podID)
		if derr != nil {
			t.Fatal(derr)
		}
		f.assertDetailsOnlyInLog(t, err, dir, strconv.Itoa(second), "recorded leader alive")
	})

	t.Run("a survivor refuses though a registered pod owns its recycled pgid", func(t *testing.T) {
		const (
			owner    = "pod-owner"
			survivor = 9191
		)
		f := newGuardFixture(t, podID)
		resp, err := f.create(owner)
		assertCreated(t, resp, err)
		p, ok := f.rt.lookupPod(owner)
		if !ok {
			t.Fatal("created pod not registered")
		}
		pgids := p.containerPgids()
		if len(pgids) != 1 {
			t.Fatalf("owner pod has process groups %v, want one", pgids)
		}
		// With no recorded leader start, the live leader would refuse too were
		// the group not owned, so the create that succeeds below pins the skip.
		f.procs.set(pgids[0], supervisor.ProcMember{Pid: pgids[0], StartUnixNano: 1})
		seed(t, f, podProcRecord{Pgid: pgids[0], Survivors: []ReapSurvivor{{Pid: survivor, StartUnixNano: 1}}})
		resp, err = f.create(podID)
		f.assertRefused(t, podID, resp, err)

		f.procs.exit(survivor)
		resp, err = f.create(podID)
		assertCreated(t, resp, err)
	})

	// Each entry would allow the create if it were read through: the record it
	// holds or leads to names an empty group.
	t.Run("a record that is not a bounded regular file refuses", func(t *testing.T) {
		data, err := json.Marshal(podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: start})
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name  string
			plant func(t *testing.T, path string)
			why   string
		}{
			{"symlink", func(t *testing.T, path string) {
				target := filepath.Join(t.TempDir(), "record")
				if err := os.WriteFile(target, data, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			}, unix.ELOOP.Error()},
			{"fifo", func(t *testing.T, path string) {
				if err := unix.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			}, "not a regular file"},
			{"oversized", func(t *testing.T, path string) {
				padded := append(bytes.Clone(data), bytes.Repeat([]byte(" "), maxPodReapRecordBytes)...)
				if err := os.WriteFile(path, padded, 0o600); err != nil {
					t.Fatal(err)
				}
			}, "larger than"},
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
				tc.plant(t, filepath.Join(dir, "4242.json"))
				resp, err := f.create(podID)
				f.assertRefused(t, podID, resp, err)
				f.assertDetailsOnlyInLog(t, err, dir, "4242.json", tc.why)
			})
		}
	})

	t.Run("a recreate beside survivors kept after a delete refuses, then succeeds once they exit", func(t *testing.T) {
		const survivor = 9191
		f := newGuardFixture(t, podID)
		resp, err := f.create(podID)
		assertCreated(t, resp, err)
		if _, err := f.rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
			t.Fatal(err)
		}
		// Seeded, not driven: the fakes cannot make a container's tree sweep
		// leave survivors, so write the record DeletePod keeps for one
		// through the same call it uses. The group is empty; only the
		// survivor lives, under its recorded start. It is filed under pgid,
		// not the deleted container's own group, whose record that
		// container's exit watcher may still be removing.
		if err := f.rt.retainPodProcRecord(podID, "main", pgid, start, []ReapSurvivor{{Pid: survivor, StartUnixNano: 1, Sid: pgid}}); err != nil {
			t.Fatal(err)
		}
		// DeletePod removed the pod dir, so there is no rootfs marker left,
		// and its own teardown signals are not the guard's.
		f.marker = ""
		f.sigs.mu.Lock()
		f.sigs.sent = nil
		f.sigs.mu.Unlock()
		resp, err = f.create(podID)
		f.assertRefused(t, podID, resp, err)

		f.procs.exit(survivor)
		resp, err = f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("a live record no registered pod owns refuses until it is retired", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		// Record present, group alive, no registered pod and no create in
		// flight, which would be refused with ErrPodCreateInFlight instead.
		seed(t, f, podProcRecord{Pgid: pgid, StartUnixNano: start})
		f.procs.set(pgid, supervisor.ProcMember{Pid: pgid, StartUnixNano: start})
		if _, ok := f.rt.lookupPod(podID); ok {
			t.Fatal("pod registered before the create")
		}
		resp, err := f.create(podID)
		f.assertRefused(t, podID, resp, err)

		f.rt.removePodReapRecords(podID)
		f.procs.set(pgid)
		resp, err = f.create(podID)
		assertCreated(t, resp, err)
	})

	t.Run("malformed pod id is not reported as a live group", func(t *testing.T) {
		f := newGuardFixture(t, podID)
		err := f.rt.refuseBesideLiveNativeGroup("../escape")
		if err == nil || errors.Is(err, ErrPodGroupStillAlive) {
			t.Fatalf("guard(malformed id) = %v, want a non-retryable error without ErrPodGroupStillAlive", err)
		}
	})
}

// TestCreateGuardCapsTheRecordEntryCount pins the bound on how many entries of
// a pod's record directory the create guard accepts. Every record names an
// empty group, so only the count can refuse the create.
func TestCreateGuardCapsTheRecordEntryCount(t *testing.T) {
	const (
		podID     = "pod-many-records"
		firstPgid = 10000
	)
	for _, tc := range []struct {
		name string
		// records and debris are how many committed records and tmp files of
		// interrupted writes the directory holds.
		records, debris int
		refused         bool
	}{
		{"records at the cap", maxPodReapDirEntries, 0, false},
		{"one record over the cap", maxPodReapDirEntries + 1, 0, true},
		{"records and debris at the cap", maxPodReapDirEntries - 1, 1, false},
		{"debris counts toward the cap", maxPodReapDirEntries, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newGuardFixture(t, podID)
			dir, err := f.rt.podReapDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			for i := range tc.records {
				rec := podProcRecord{PodID: podID, Container: "main", Pgid: firstPgid + i, StartUnixNano: 777}
				if err := f.rt.writePodProcRecord(rec); err != nil {
					t.Fatal(err)
				}
			}
			for i := range tc.debris {
				name := strconv.Itoa(firstPgid+tc.records+i) + podReapTmpSuffix
				if err := os.WriteFile(filepath.Join(dir, name), []byte("{"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			resp, err := f.create(podID)
			if !tc.refused {
				assertCreated(t, resp, err)
				return
			}
			f.assertRefused(t, podID, resp, err)
			f.assertDetailsOnlyInLog(t, err, dir, "more than "+strconv.Itoa(maxPodReapDirEntries)+" entries")
		})
	}
}

// TestRetainPodProcRecordReadsUnderTheGuardLimits pins that keeping a record
// for its survivors reads the one on disk as strictly as the create guard
// does, and leaves one it refuses in place, where the guard refuses it too.
func TestRetainPodProcRecordReadsUnderTheGuardLimits(t *testing.T) {
	const (
		podID = "pod-retain-limits"
		pgid  = 4242
	)
	record := []byte(`{"podId":"pod-retain-limits","container":"main","pgid":4242,"startUnixNano":777}`)
	// regular plants data as the record file itself.
	regular := func(data string) func(t *testing.T, dir string) string {
		return func(t *testing.T, dir string) string {
			t.Helper()
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "4242.json")
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}
	}
	for _, tc := range []struct {
		name string
		// plant puts the entry in place of dir or of the record in it, and
		// returns the file that must be left as it was.
		plant func(t *testing.T, dir string) string
	}{
		{"symlinked record", func(t *testing.T, dir string) string {
			target := filepath.Join(t.TempDir(), "record")
			if err := os.WriteFile(target, record, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "4242.json")); err != nil {
				t.Fatal(err)
			}
			return target
		}},
		{"oversized record", func(t *testing.T, dir string) string {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "4242.json")
			padded := append(bytes.Clone(record), bytes.Repeat([]byte(" "), maxPodReapRecordBytes)...)
			if err := os.WriteFile(path, padded, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
		{"symlinked record directory", func(t *testing.T, dir string) string {
			target := t.TempDir()
			if err := os.WriteFile(filepath.Join(target, "4242.json"), record, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, dir); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(target, "4242.json")
		}},
		{"record of another pod", regular(`{"podId":"pod-elsewhere","container":"main","pgid":4242,"startUnixNano":777}`)},
		{"record of another group", regular(`{"podId":"pod-retain-limits","container":"main","pgid":4243,"startUnixNano":777}`)},
		{"record without a pgid", regular(`{"podId":"pod-retain-limits","container":"main","startUnixNano":777}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			dir, err := rt.podReapDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			kept := tc.plant(t, dir)
			before, err := os.ReadFile(kept)
			if err != nil {
				t.Fatal(err)
			}
			survivors := []ReapSurvivor{{Pid: 5001, StartUnixNano: 11, Sid: 5001}}
			if err := rt.retainPodProcRecord(podID, "main", pgid, 777, survivors); err == nil {
				t.Error("retainPodProcRecord accepted a record it must not read")
			}
			after, err := os.ReadFile(kept)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Error("the refused record was rewritten")
			}
			if err := rt.refuseBesideLiveNativeGroup(podID); !errors.Is(err, ErrPodGroupStillAlive) {
				t.Errorf("guard over the refused record = %v, want ErrPodGroupStillAlive", err)
			}
		})
	}
}

// TestStartupReapClearsOnlyDamagedRefusedRecords pins how a refusal over an
// entry of a pod's record directory ends. The next daemon start removes a
// record that does not parse or names a pgid <= 1, signalling nothing, and the
// create then succeeds. It leaves a record that names another group or pod and
// an entry with an unknown name, and the create stays refused.
// docs/runbook-leaked-process-groups.md tells an operator which is which.
func TestStartupReapClearsOnlyDamagedRefusedRecords(t *testing.T) {
	const podID = "pod-damaged-record"
	for _, tc := range []struct {
		name    string
		entry   string
		data    string
		cleared bool
	}{
		{"record that does not parse", "4242.json", "{not json", true},
		{"empty record", "4242.json", "", true},
		{"record without a pgid", "4242.json", `{"podId":"pod-damaged-record","startUnixNano":777}`, true},
		{"record of pgid 0", "0.json", `{"podId":"pod-damaged-record","pgid":0,"startUnixNano":777}`, true},
		{"record of pgid 1", "1.json", `{"podId":"pod-damaged-record","pgid":1,"startUnixNano":777}`, true},
		{"record of a negative pgid", "-1.json", `{"podId":"pod-damaged-record","pgid":-1,"startUnixNano":777}`, true},
		{"record of another group", "4242.json", `{"podId":"pod-damaged-record","pgid":4243,"startUnixNano":777}`, false},
		{"record of another pod", "4242.json", `{"podId":"pod-elsewhere","pgid":4242,"startUnixNano":777}`, false},
		{"unknown name", "4242.json.bak", "{", false},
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
			path := filepath.Join(dir, tc.entry)
			if err := os.WriteFile(path, []byte(tc.data), 0o600); err != nil {
				t.Fatal(err)
			}
			resp, err := f.create(podID)
			f.assertRefused(t, podID, resp, err)

			if err := f.rt.ReapOrphanedPods(); err != nil {
				t.Fatalf("ReapOrphanedPods: %v", err)
			}
			f.sigs.mu.Lock()
			signals := len(f.sigs.sent)
			f.sigs.mu.Unlock()
			if signals != 0 {
				t.Errorf("the startup reap sent %d signals over the record, want none", signals)
			}
			_, serr := os.Lstat(path)
			resp, err = f.create(podID)
			if tc.cleared {
				if !errors.Is(serr, os.ErrNotExist) {
					t.Errorf("Lstat(record) after the startup reap = %v, want it removed", serr)
				}
				assertCreated(t, resp, err)
				return
			}
			if serr != nil {
				t.Errorf("Lstat(entry) after the startup reap = %v, want it left in place", serr)
			}
			f.assertRefused(t, podID, resp, err)
		})
	}
}

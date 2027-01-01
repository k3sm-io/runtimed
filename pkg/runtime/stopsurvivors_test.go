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
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"k3sm.io/runtimed/pkg/supervisor"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// scriptedStopVM is a fakeVMBackend whose StopVM returns err, and ends the
// helper only when exits is set.
type scriptedStopVM struct {
	*fakeVMBackend
	err   error
	exits bool
}

func (b *scriptedStopVM) StopVM(ctx context.Context, podID string, grace time.Duration) error {
	if b.exits {
		_ = b.fakeVMBackend.StopVM(ctx, podID, grace)
	}
	return b.err
}

// assertDeleteReply deletes podID with grace 0 and checks the reply: a plain
// success when wantMsg is empty, else the structured error with exactly that
// message, which therefore names no pid, host path or uid.
func assertDeleteReply(t *testing.T, rt *Runtime, podID, wantMsg string) {
	t.Helper()
	resp, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID})
	if err != nil {
		t.Fatalf("DeletePod: %v, want no gRPC error: the teardown ran to its end", err)
	}
	wantCode, wantReason := codes.OK, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED
	if wantMsg != "" {
		wantCode, wantReason = codes.Internal, runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS
	}
	if got := codes.Code(resp.GetError().GetCode()); got != wantCode {
		t.Errorf("reply error code = %v, want %v", got, wantCode)
	}
	if got := resp.GetError().GetMessage(); got != wantMsg {
		t.Errorf("reply error message = %q, want %q", got, wantMsg)
	}
	if got := resp.GetFailureReason(); got != wantReason {
		t.Errorf("reply failure_reason = %v, want %v", got, wantReason)
	}
	if _, ok := rt.lookupPod(podID); ok {
		t.Error("the pod is still registered after the delete")
	}
}

// TestStopWithSurvivorsIsNotPlainSuccess pins DeletePod's reply: a stop after
// which a process or the guest of the pod may still run answers with a
// structured error, and one after which nothing is left stays a plain success.
//
// No row depends on the clock: a process here stops at once or never, so the
// stop's real bounds, shrunk below, only set how long a row takes. The host rows
// cannot run in a synctest bubble. A tree sweep holds the tree's mutex while it
// sleeps, the container's exit watcher waits for that mutex to read the
// survivors, and a bubble's clock does not advance past a mutex wait.
func TestStopWithSurvivorsIsNotPlainSuccess(t *testing.T) {
	const (
		leader  = 3001 // liveGroups' first spawn
		escapee = 7001
		oneLeft = "the pod was deleted, but 1 of its processes may still be running"
	)
	for _, tc := range []struct {
		name string
		// deaf: the leader ignores SIGKILL.
		deaf bool
		// untracked: no process table is wired, so nothing but the exit
		// observation says whether the leader is gone.
		untracked bool
		// unobserved: the leader's exit is never reported.
		unobserved bool
		// escapeeParent, when set, adds a process that ignores every signal, in
		// its own session, as a child of that pid.
		escapeeParent int
		// podPolicy: the escapee runs under the pod's Seatbelt policy.
		podPolicy bool
		// unreadable: the process table cannot be read from the delete on.
		unreadable bool
		want       string
	}{
		{name: "everything stops"},
		{name: "exit not observed but the process table shows it gone", unobserved: true},
		{name: "an unrelated process is not counted", escapeeParent: 1},
		{name: "the leader ignores SIGKILL and is counted once", deaf: true, want: oneLeft},
		{name: "the leader ignores SIGKILL and is not tracked", deaf: true, untracked: true, want: oneLeft},
		{name: "a child in its own session survives", escapeeParent: leader, want: oneLeft},
		{name: "a reparented process under the pod's policy survives", escapeeParent: 1, podPolicy: true, want: oneLeft},
		{name: "the process table cannot be read for the descendant sweep", podPolicy: true, unreadable: true, want: oneLeft},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const podID = "pod-left"
			g := newLiveGroups(t)
			g.deaf = tc.deaf
			if tc.escapeeParent != 0 {
				g.escapees[escapee] = tc.escapeeParent
			}
			deps := Deps{
				Spawner:     g,
				Waiter:      g,
				SignalGroup: g.signal,
				ProcGroup:   g.procGroup,
				KillProcess: g.killProcess,
				Footprinter: runtimeFakeFootprinter{bytes: 1 << 20},
			}
			if !tc.untracked {
				deps.ProcTable = g.procTable
			}
			if tc.unobserved {
				deps.Waiter = newBlockingWaiter()
			}
			rt := newTestRuntime(t, deps)
			rt.drainGrace = 50 * time.Millisecond
			rt.exitObsGrace = 50 * time.Millisecond
			// Registered after the runtime, so it runs before rt.Close.
			t.Cleanup(g.exitAll)
			mustCreatePod(t, rt, hostBinBox(rt, podID))
			if tc.podPolicy {
				id, ok := rt.podIdentityFor(podID)
				if !ok {
					t.Fatal("no policy identity for a created pod")
				}
				rt.policyProbe = fakeProbe(id, map[int]policyAnswer{escapee: podPolicy})
			}
			if tc.unreadable {
				rt.procTable = func() ([]supervisor.ProcEntry, bool) { return nil, false }
			}

			assertDeleteReply(t, rt, podID, tc.want)
		})
	}

	const guestLeft = "the pod was deleted, but its virtual machine may still be running"
	errStop := errors.New("signal /private/run/helper: operation not permitted")
	for _, tc := range []struct {
		name  string
		err   error
		exits bool
		want  string
	}{
		{name: "vm: the helper exits", exits: true},
		{name: "vm: the stop fails but the helper exits", err: errStop, exits: true},
		{name: "vm: the stop fails and the helper lives", err: errStop, want: guestLeft},
		{name: "vm: the stop returns nil with no exit seen", want: guestLeft},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const podID = "pod-vm-left"
			rt := newTestRuntime(t, Deps{
				VMBackend: &scriptedStopVM{
					fakeVMBackend: &fakeVMBackend{available: true, bootOK: true},
					err:           tc.err,
					exits:         tc.exits,
				},
				Network:  &guestNetworkerNetwork{cfg: testGuestNetwork(), ok: true},
				Resolver: fakeResolver{},
			})
			mustCreatePod(t, rt, vmPodBox(rt, podID, 9))

			assertDeleteReply(t, rt, podID, tc.want)
		})
	}
}

// TestDeleteReplyWithSurvivorsCarriesTheSurvivorsReason pins the pair a caller
// reads off the reply, for a process and for a vm helper left behind: the reason
// STOP_SURVIVORS with the code Internal, and no gRPC error.
func TestDeleteReplyWithSurvivorsCarriesTheSurvivorsReason(t *testing.T) {
	const podID = "pod-reason"
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) (*Runtime, *runtimev1.PodBox)
	}{
		{name: "a process survives", setup: func(t *testing.T) (*Runtime, *runtimev1.PodBox) {
			g := newLiveGroups(t)
			g.deaf = true
			rt := newTestRuntime(t, Deps{
				Spawner:     g,
				Waiter:      g,
				SignalGroup: g.signal,
				ProcGroup:   g.procGroup,
				KillProcess: g.killProcess,
				ProcTable:   g.procTable,
				Footprinter: runtimeFakeFootprinter{bytes: 1 << 20},
			})
			rt.drainGrace = 50 * time.Millisecond
			rt.exitObsGrace = 50 * time.Millisecond
			// Registered after the runtime, so it runs before rt.Close.
			t.Cleanup(g.exitAll)
			return rt, hostBinBox(rt, podID)
		}},
		{name: "the vm helper survives", setup: func(t *testing.T) (*Runtime, *runtimev1.PodBox) {
			rt := newTestRuntime(t, Deps{
				VMBackend: &scriptedStopVM{fakeVMBackend: &fakeVMBackend{available: true, bootOK: true}},
				Network:   &guestNetworkerNetwork{cfg: testGuestNetwork(), ok: true},
				Resolver:  fakeResolver{},
			})
			return rt, vmPodBox(rt, podID, 9)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, box := tc.setup(t)
			mustCreatePod(t, rt, box)

			resp, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID})
			if err != nil {
				t.Fatalf("DeletePod: %v, want no gRPC error", err)
			}
			reason, code := resp.GetFailureReason(), codes.Code(resp.GetError().GetCode())
			if reason != runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS || code != codes.Internal {
				t.Errorf("reply reason and code = %v, %v, want FAILURE_REASON_STOP_SURVIVORS, Internal", reason, code)
			}
		})
	}
}

// TestDeleteKeepsAReapRecordForEverySurvivorKind pins that every kind of process
// DeletePod counts as a survivor of a host pod is still named by a reap record
// once the reply is out, and that the startup reap signals it from that record
// although the pod dir is gone. A vm helper has its own store, which the vm
// backend keeps (pkg/sandbox).
func TestDeleteKeepsAReapRecordForEverySurvivorKind(t *testing.T) {
	const (
		podID      = "pod-kinds"
		leader     = 3001 // liveGroups' first spawn
		child      = 7001
		descendant = 7002
	)
	named := func(pids ...int) []ReapSurvivor {
		var out []ReapSurvivor
		for _, pid := range pids {
			// liveGroups lists every process with start 1.
			out = append(out, ReapSurvivor{Pid: pid, StartUnixNano: 1, Sid: pid})
		}
		return out
	}
	for _, tc := range []struct {
		name string
		// deaf: the leader ignores SIGKILL.
		deaf bool
		// untracked: no process table is wired, so the leader's unobserved exit
		// is the only evidence against it.
		untracked bool
		// escapees are processes that ignore every signal, by their parent.
		escapees map[int]int
		// policy are the pids that run under the pod's Seatbelt policy.
		policy []int
		// unreadable: the process table cannot be read from the delete on, so the
		// record is kept though it can name no survivor.
		unreadable bool
		// want are the survivors the one record names; wantKilled are the pids
		// or groups the startup reap signals. Both empty: no record is left,
		// unless unreadable.
		want       []ReapSurvivor
		wantKilled []int
	}{
		{name: "nothing survives"},
		{name: "a member of a container's tree", escapees: map[int]int{child: leader},
			want: named(child), wantKilled: []int{child}},
		{name: "a leader whose exit was not observed", deaf: true, untracked: true,
			wantKilled: []int{leader}},
		{name: "a reparented descendant in its own session", escapees: map[int]int{descendant: 1}, policy: []int{descendant},
			want: named(descendant), wantKilled: []int{descendant}},
		{name: "a tree member and a reparented descendant", escapees: map[int]int{child: leader, descendant: 1}, policy: []int{child, descendant},
			want: named(child, descendant), wantKilled: []int{child, descendant}},
		{name: "a descendant the sweep could not look for", escapees: map[int]int{descendant: 1}, policy: []int{descendant}, unreadable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newLiveGroups(t)
			g.deaf = tc.deaf
			for pid, parent := range tc.escapees {
				g.escapees[pid] = parent
			}
			deps := Deps{
				Spawner:     g,
				Waiter:      g,
				SignalGroup: g.signal,
				ProcGroup:   g.procGroup,
				KillProcess: g.killProcess,
				ProcSession: func(pid int) (int, bool) { return pid, true },
				Footprinter: runtimeFakeFootprinter{bytes: 1 << 20},
			}
			if !tc.untracked {
				deps.ProcTable = g.procTable
			}
			rt := newTestRuntime(t, deps)
			rt.drainGrace = 50 * time.Millisecond
			rt.exitObsGrace = 50 * time.Millisecond
			// Registered after the runtime, so it runs before rt.Close.
			t.Cleanup(g.exitAll)
			mustCreatePod(t, rt, hostBinBox(rt, podID))
			if len(tc.policy) > 0 {
				id, ok := rt.podIdentityFor(podID)
				if !ok {
					t.Fatal("no policy identity for a created pod")
				}
				answers := map[int]policyAnswer{}
				for _, pid := range tc.policy {
					answers[pid] = podPolicy
				}
				rt.policyProbe = fakeProbe(id, answers)
			}
			if tc.unreadable {
				rt.procTable = func() ([]supervisor.ProcEntry, bool) { return nil, false }
			}

			resp, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID})
			if err != nil {
				t.Fatalf("DeletePod: %v", err)
			}
			survived := len(tc.wantKilled) > 0 || tc.unreadable
			if got := resp.GetFailureReason() == runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS; got != survived {
				t.Fatalf("reply reports survivors = %v, want %v", got, survived)
			}
			records, _, err := rt.listPodProcRecords()
			if err != nil {
				t.Fatal(err)
			}
			if !survived {
				if len(records) != 0 {
					t.Fatalf("records after a clean delete = %+v, want none", records)
				}
				return
			}
			if len(records) != 1 {
				t.Fatalf("records after the reply = %+v, want one", records)
			}
			rec := records[0]
			if rec.PodID != podID || rec.Container != "main" || rec.Pgid != leader || rec.StartUnixNano != 1 {
				t.Errorf("record = %+v, want pod %s, container main, pgid %d, start 1", rec, podID, leader)
			}
			if !slices.Equal(rec.Survivors, tc.want) {
				t.Errorf("recorded survivors = %+v, want %+v", rec.Survivors, tc.want)
			}

			before := map[int]int{}
			for _, pid := range tc.wantKilled {
				before[pid] = len(g.signalsTo(pid))
			}
			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			for _, pid := range tc.wantKilled {
				if sigs := g.signalsTo(pid)[before[pid]:]; !slices.Contains(sigs, killSignal) {
					t.Errorf("the startup reap sent %d %v, want a SIGKILL", pid, sigs)
				}
			}
		})
	}
}

// TestStopKeepsTheSamplerUntilTheProcessesStop pins that a delete cancels the
// pod's memory sampler only once no container of it runs, so the pod's limit
// holds through the grace, and that the sampler does end.
func TestStopKeepsTheSamplerUntilTheProcessesStop(t *testing.T) {
	t.Run("the delete cancels it after the last stop", func(t *testing.T) {
		const podID = "pod-metered"
		g := newLiveGroups(t)
		rt := newTestRuntime(t, Deps{
			Spawner:     g,
			Waiter:      g,
			SignalGroup: g.signal,
			ProcGroup:   g.procGroup,
			Footprinter: runtimeFakeFootprinter{bytes: 1 << 20},
		})
		t.Cleanup(g.exitAll)
		box := sidecarBox(rt, podID, "sc")
		box.MemoryLimitBytes = 100 << 20
		mustCreatePod(t, rt, box)
		if got := g.livePIDs(); len(got) != 2 {
			t.Fatalf("live groups = %v, want the main and its sidecar", got)
		}
		p, ok := rt.lookupPod(podID)
		if !ok {
			t.Fatal("the created pod is not registered")
		}

		var cancels atomic.Int32
		p.mu.Lock()
		sampler, cancel := p.memSampler, p.memCancel
		if sampler == nil || cancel == nil {
			p.mu.Unlock()
			t.Fatal("no memory sampler was armed")
		}
		p.memCancel = func() {
			cancels.Add(1)
			if live := g.livePIDs(); len(live) != 0 {
				t.Errorf("the sampler was cancelled while %v still ran", live)
			}
			cancel()
		}
		p.mu.Unlock()

		if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID, GracePeriodSeconds: 30}); err != nil {
			t.Fatalf("DeletePod: %v", err)
		}
		if got := cancels.Load(); got != 1 {
			t.Errorf("the sampler was cancelled %d times, want once, by the delete", got)
		}
		<-sampler.Done()
	})

	t.Run("a main's exit during the stop does not claim it", func(t *testing.T) {
		p := &pod{
			box:        &runtimev1.PodBox{PodId: "p"},
			containers: []*containerProc{testCP("main", exited(0), false, false)},
			phase:      runtimev1.PodPhase_POD_PHASE_SUCCEEDED,
			memCancel:  func() {},
		}
		for _, tc := range []struct {
			stopping, want bool
		}{{false, true}, {true, false}} {
			p.mu.Lock()
			p.stopping = tc.stopping
			got := claimTerminalTeardownLocked(p).cancel != nil
			p.mu.Unlock()
			if got != tc.want {
				t.Errorf("stopping=%v: the exit claims the sampler's cancel = %v, want %v", tc.stopping, got, tc.want)
			}
		}
	})
}

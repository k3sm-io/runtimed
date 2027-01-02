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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// policyAnswer is a fake process's Seatbelt policy: whether it is sandboxed,
// whether it allows a stat of the pod's dir, a stat of the reap store root and
// a write to the pods root, and which query fails.
type policyAnswer struct {
	sandboxed, anchor, statCanary, writeCanary bool
	failOn                                     string
}

// The four policies the identity must tell apart.
var (
	podPolicy        = policyAnswer{sandboxed: true, anchor: true}
	otherPodPolicy   = policyAnswer{sandboxed: true}
	unsandboxed      = policyAnswer{anchor: true, statCanary: true, writeCanary: true}
	permissivePolicy = policyAnswer{sandboxed: true, anchor: true, statCanary: true, writeCanary: true}
	// appSandboxPolicy stats the whole filesystem and writes none of it.
	appSandboxPolicy = policyAnswer{sandboxed: true, anchor: true, statCanary: true}
)

func fakeProbe(id podIdentity, answers map[int]policyAnswer) podPolicyProbe {
	return func(pid int, op sandbox.PolicyOp, path string) (bool, bool, bool) {
		a, known := answers[pid]
		if !known {
			return false, false, false
		}
		switch {
		case path == id.anchor && op == sandbox.PolicyReadMetadata:
			return a.sandboxed, a.anchor, a.failOn != "anchor"
		case path == id.statCanary && op == sandbox.PolicyReadMetadata:
			return a.sandboxed, a.statCanary, a.failOn != "statCanary"
		case path == id.writeCanary && op == sandbox.PolicyWriteData:
			return a.sandboxed, a.writeCanary, a.failOn != "writeCanary"
		}
		// The identity asks nothing else; an unexpected query fails.
		return false, false, false
	}
}

// TestPodIdentityHolds pins the identity rule case by case: only a sandboxed
// process whose policy allows a stat of the pod's own dir AND denies both
// canaries is the pod's, and every doubt answers "not the pod's".
func TestPodIdentityHolds(t *testing.T) {
	id := podIdentity{anchor: "/r/pods/a", statCanary: "/r/podreap", writeCanary: "/r/pods"}
	withFail := func(a policyAnswer, on string) policyAnswer { a.failOn = on; return a }
	for _, tc := range []struct {
		name string
		a    policyAnswer
		pid  int
		want bool
	}{
		{"the pod's process", podPolicy, 10, true},
		{"unsandboxed same-user process (allows everything)", unsandboxed, 10, false},
		{"permissive sandbox (allows everything)", permissivePolicy, 10, false},
		{"app sandbox (stats everything, writes nothing here)", appSandboxPolicy, 10, false},
		{"sandbox that stats only the pod dir but may write the pods root", policyAnswer{sandboxed: true, anchor: true, writeCanary: true}, 10, false},
		{"another pod's process (denied this pod dir)", otherPodPolicy, 10, false},
		{"anchor query failed", withFail(podPolicy, "anchor"), 10, false},
		{"stat canary query failed", withFail(podPolicy, "statCanary"), 10, false},
		{"write canary query failed", withFail(podPolicy, "writeCanary"), 10, false},
		{"launchd", podPolicy, 1, false},
		{"pid zero", podPolicy, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probe := fakeProbe(id, map[int]policyAnswer{tc.pid: tc.a})
			if got := id.classify(probe, tc.pid); (got == probeMember) != tc.want {
				t.Errorf("classify = %d, want the pod's (probeMember): %v", got, tc.want)
			}
		})
	}
	t.Run("degenerate identities never hold", func(t *testing.T) {
		// A probe that would vouch for anything: allowed where the identity
		// wants allowed, denied where it wants denied.
		probe := func(_ int, op sandbox.PolicyOp, path string) (bool, bool, bool) {
			return true, op == sandbox.PolicyReadMetadata && path == "/x", true
		}
		for _, bad := range []podIdentity{
			{}, {anchor: "/x"}, {anchor: "/x", statCanary: "/y"},
			{anchor: "/x", statCanary: "/x", writeCanary: "/z"},
			{anchor: "/x", statCanary: "/y", writeCanary: "/x"},
			{anchor: "/x", statCanary: "/y", writeCanary: "/y"},
		} {
			if got := bad.classify(probe, 10); got == probeMember {
				t.Errorf("%+v took a process for the pod's", bad)
			}
		}
		if got := id.classify(nil, 10); got == probeMember {
			t.Error("a nil probe took a process for the pod's")
		}
	})
}

// TestPodIdentityNamesOnlyNodesAPodCannotReplace: the probe resolves symlinks,
// so the identity must name the pod dir, the reap store root and the pods
// root, and never the pod's rootfs, which the pod may replace with a link.
func TestPodIdentityNamesOnlyNodesAPodCannotReplace(t *testing.T) {
	rt := newTestRuntime(t, Deps{Spawner: &mcProbeSpawner{}, Waiter: newBlockingWaiter()})
	const podID = "pod-idn"
	rootfs := derivedRootfs(t, rt, podID)
	if _, ok := rt.podIdentityFor(podID); ok {
		t.Fatal("an identity was derived for a pod with no dir")
	}
	for _, dir := range []string{rootfs, rt.podReapRoot()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	id, ok := rt.podIdentityFor(podID)
	if !ok {
		t.Fatal("no identity for a pod whose dir exists")
	}
	want := podIdentity{anchor: filepath.Dir(rootfs), statCanary: rt.podReapRoot(), writeCanary: rt.cache.PodsRoot()}
	if id != want {
		t.Errorf("identity = %+v, want %+v", id, want)
	}
	// A pod that replaced its rootfs with a link to another pod's changes
	// nothing the identity names.
	if err := os.Remove(rootfs); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), rootfs); err != nil {
		t.Fatal(err)
	}
	if again, ok := rt.podIdentityFor(podID); !ok || again != want {
		t.Errorf("identity after the rootfs became a link = %+v (ok %v), want %+v", again, ok, want)
	}
	// A pod dir that is itself a link is refused.
	if err := os.RemoveAll(filepath.Dir(rootfs)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), filepath.Dir(rootfs)); err != nil {
		t.Fatal(err)
	}
	if _, ok := rt.podIdentityFor(podID); ok {
		t.Error("an identity was derived through a symlinked pod dir")
	}
	if _, ok := rt.podIdentityFor("../escape"); ok {
		t.Error("an identity was derived for an illegal pod id")
	}
}

func TestStartupSweepPodIDs(t *testing.T) {
	records := []podProcRecord{
		{PodID: "a", Pgid: 1}, {PodID: "b", Pgid: 2}, {PodID: "a", Pgid: 3}, {PodID: ""}, {PodID: "c", Pgid: 4},
	}
	got := startupSweepPodIDs(records, []string{"b", "c", "d"}, map[string]bool{"b": true})
	if want := []string{"a", "c", "d"}; !slices.Equal(got, want) {
		t.Errorf("startupSweepPodIDs = %v, want %v (adopted b skipped, a and c once, empty id dropped, d over the entry limit)", got, want)
	}
}

// fakeHost is a process table whose processes die on the signals the test says.
type fakeHost struct {
	mu      sync.Mutex
	procs   map[int]int64 // pid -> start time
	ignores map[int]bool  // ignores SIGTERM
	// immortal survives SIGKILL too (a process stuck in the kernel).
	immortal map[int]bool
	sent     []pidSignal
}

type pidSignal struct {
	pid int
	sig syscall.Signal
}

func (h *fakeHost) table() ([]supervisor.ProcEntry, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]supervisor.ProcEntry, 0, len(h.procs))
	for pid, st := range h.procs {
		out = append(out, supervisor.ProcEntry{Pid: pid, StartUnixNano: st})
	}
	return out, true
}

func (h *fakeHost) start(pid int) (int64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.procs[pid]
	return st, ok
}

func (h *fakeHost) kill(pid int, sig syscall.Signal) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sent = append(h.sent, pidSignal{pid, sig})
	if !h.immortal[pid] && (sig == syscall.SIGKILL || !h.ignores[pid]) {
		delete(h.procs, pid)
	}
	return nil
}

// session gives every fake process a session of its own, as a setsid
// descendant has, and the test process (the daemon) its own too.
func (h *fakeHost) session(pid int) (int, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.procs[pid]
	return pid, ok || pid == os.Getpid()
}

func (h *fakeHost) signals() []pidSignal {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.sent)
}

// sweepRig is a runtime whose sweep sees only fakeHost, with the pod's rootfs
// on disk so its identity can be derived.
func sweepRig(t *testing.T, podID string, h *fakeHost, answers func(podIdentity) map[int]policyAnswer) (*Runtime, podIdentity) {
	t.Helper()
	rt, id, _ := sweepRigLogged(t, podID, h, answers)
	return rt, id
}

// sweepRigLogged is sweepRig plus everything the runtime logged, Debug included.
func sweepRigLogged(t *testing.T, podID string, h *fakeHost, answers func(podIdentity) map[int]policyAnswer) (*Runtime, podIdentity, *lockedBuffer) {
	t.Helper()
	logs := &lockedBuffer{}
	cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	rt := newTestRuntimeCfg(t, cfg, Deps{
		Spawner:       &mcProbeSpawner{},
		Waiter:        newBlockingWaiter(),
		ProcTable:     h.table,
		ProcStartTime: h.start,
		ProcSession:   h.session,
		KillProcess:   h.kill,
	})
	for _, dir := range []string{derivedRootfs(t, rt, podID), rt.podReapRoot()} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	id, ok := rt.podIdentityFor(podID)
	if !ok {
		t.Fatal("podIdentityFor: no identity for a pod whose dir exists")
	}
	rt.policyProbe = fakeProbe(id, answers(id))
	return rt, id, logs
}

// podMix: 100 and 101 are the pod's (101 ignores SIGTERM), 200 is another
// pod's, 300 is an unsandboxed same-user process, 400 sits under a permissive
// sandbox, 500 under an app sandbox.
func podMix(podIdentity) map[int]policyAnswer {
	return map[int]policyAnswer{
		100: podPolicy,
		101: podPolicy,
		200: otherPodPolicy,
		300: unsandboxed,
		400: permissivePolicy,
		500: appSandboxPolicy,
	}
}

func newMixHost() *fakeHost {
	return &fakeHost{
		procs:   map[int]int64{100: 10, 101: 11, 200: 20, 300: 30, 400: 40, 500: 50},
		ignores: map[int]bool{101: true},
	}
}

func alive(h *fakeHost, pids ...int) []int {
	var out []int
	for _, p := range pids {
		if _, ok := h.start(p); ok {
			out = append(out, p)
		}
	}
	return out
}

func TestSweepPodDescendantsKillsOnlyThePods(t *testing.T) {
	t.Run("grace escalates SIGTERM to SIGKILL for an ignorer only", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, _ := sweepRig(t, "pod-sw", h, podMix)
			if res := rt.sweepPodDescendants(context.Background(), "pod-sw", podSweep{grace: time.Second}); res.signalled != 2 || len(res.survivors) != 0 {
				t.Errorf("signalled %d processes with survivors %v, want 2 and none", res.signalled, res.survivors)
			}
			if got := alive(h, 100, 101); len(got) != 0 {
				t.Errorf("pod processes %v survived", got)
			}
			if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
				t.Errorf("only %v of the non-pod processes 200, 300, 400, 500 survived", got)
			}
			want := []pidSignal{{100, syscall.SIGTERM}, {101, syscall.SIGTERM}, {101, syscall.SIGKILL}}
			got := h.signals()
			slices.SortFunc(got[:2], func(a, b pidSignal) int { return a.pid - b.pid })
			if !slices.Equal(got, want) {
				t.Errorf("signals = %v, want %v", got, want)
			}
		})
	})
	t.Run("grace zero is SIGKILL at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, _ := sweepRig(t, "pod-sw0", h, podMix)
			rt.sweepPodDescendants(context.Background(), "pod-sw0", podSweep{})
			for _, s := range h.signals() {
				if s.sig != syscall.SIGKILL || (s.pid != 100 && s.pid != 101) {
					t.Errorf("unexpected signal %v", s)
				}
			}
			if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
				t.Errorf("only %v of the non-pod processes survived", got)
			}
		})
	})
	t.Run("bornBefore spares a process started after the daemon", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, _ := sweepRig(t, "pod-swb", h, podMix)
			rt.sweepPodDescendants(context.Background(), "pod-swb", podSweep{bornBefore: 11})
			if got := alive(h, 100, 101); !slices.Equal(got, []int{101}) {
				t.Errorf("alive pod processes = %v, want [101] (started at the cutoff)", got)
			}
		})
	})
	t.Run("a pod id registered again aborts the sweep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, _ := sweepRig(t, "pod-swr", h, podMix)
			res := rt.sweepPodDescendants(context.Background(), "pod-swr", podSweep{mayProceed: func() bool { return false }})
			if s := h.signals(); len(s) != 0 {
				t.Errorf("signals %v sent although the sweep may not proceed", s)
			}
			// The processes left are the new instance's: never recorded as survivors.
			if len(res.survivors) != 0 {
				t.Errorf("an aborted sweep reported survivors %v", res.survivors)
			}
		})
	})
	t.Run("a pod id registered again after the last signal records no survivor", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			h.immortal = map[int]bool{101: true}
			rt, _ := sweepRig(t, "pod-swl", h, podMix)
			// Every SIGKILL round may proceed; the id is registered again
			// before the final read, which can then name the new instance.
			rounds := 0
			res := rt.sweepPodDescendants(context.Background(), "pod-swl", podSweep{mayProceed: func() bool {
				rounds++
				return rounds <= podSweepRounds
			}})
			if rounds != podSweepRounds+1 {
				t.Errorf("mayProceed was asked %d times, want %d: once per round and once for the final read", rounds, podSweepRounds+1)
			}
			if len(res.survivors) != 0 {
				t.Errorf("survivors %v reported although the pod id was registered again", res.survivors)
			}
		})
	})
	t.Run("a reused pid is not signalled", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, id := sweepRig(t, "pod-swp", h, podMix)
			// The member was read as pid 100 started at 9; pid 100 now names
			// the instance started at 10, so it is a different process.
			if rt.signalMember(id, podMember{pid: 100, start: 9}, syscall.SIGKILL) {
				t.Error("signalMember signalled a pid whose start time changed")
			}
			if s := h.signals(); len(s) != 0 {
				t.Errorf("signals %v sent to a reused pid", s)
			}
		})
	})
	t.Run("a pod without a dir is not swept", func(t *testing.T) {
		h := newMixHost()
		rt, _ := sweepRig(t, "pod-swn", h, podMix)
		if res := rt.sweepPodDescendants(context.Background(), "pod-gone", podSweep{}); res.signalled != 0 || len(h.signals()) != 0 {
			t.Errorf("swept %d processes of a pod with no dir (signals %v)", res.signalled, h.signals())
		}
	})
	t.Run("an unwired probe turns the sweep off", func(t *testing.T) {
		h := newMixHost()
		rt, _ := sweepRig(t, "pod-swo", h, podMix)
		rt.policyProbe = nil
		if res := rt.sweepPodDescendants(context.Background(), "pod-swo", podSweep{}); res.signalled != 0 || len(h.signals()) != 0 {
			t.Errorf("an unwired sweep signalled %d processes", res.signalled)
		}
	})
}

// TestSweepThatCannotReadTheTable: a process table that cannot be read shows
// nothing. A failed read is tried again, and a sweep that gets its answer that
// way is like any other. One that fails podTableReads times in a row ends the
// sweep, which says once that it could not look and names what an earlier read
// had found.
func TestSweepThatCannotReadTheTable(t *testing.T) {
	const term, kill = syscall.SIGTERM, syscall.SIGKILL
	never := func(int) bool { return false }
	firstOnly := func(n int) bool { return n == 1 }
	for _, tc := range []struct {
		name  string
		grace time.Duration
		// readable says whether the n-th read, counted from 1, succeeds.
		readable func(n int) bool
		// immortal: 101 survives SIGKILL.
		immortal      bool
		reregistered  bool
		wantReads     int
		wantUnread    bool
		wantSurvivors []podMember
		wantSignals   []pidSignal
	}{
		{name: "two failed reads, then a normal sweep", readable: func(n int) bool { return n > 2 },
			wantReads: 5, wantSignals: []pidSignal{{100, kill}, {101, kill}}},
		{name: "two failed reads after the SIGTERM, then a normal sweep", grace: time.Second,
			readable:  func(n int) bool { return n != 2 && n != 3 },
			wantReads: 6, wantSignals: []pidSignal{{100, term}, {101, term}, {101, kill}}},
		{name: "every read fails", readable: never, wantReads: podTableReads, wantUnread: true},
		{name: "every read fails, with a grace", grace: time.Second, readable: never, wantReads: podTableReads, wantUnread: true},
		{name: "every read after the first signals fails", readable: firstOnly, immortal: true,
			wantReads: 1 + podTableReads, wantUnread: true,
			wantSurvivors: []podMember{{pid: 101, start: 11}}, wantSignals: []pidSignal{{100, kill}, {101, kill}}},
		{name: "the reads fail and the pod id was registered again", readable: firstOnly, immortal: true, reregistered: true,
			wantReads: 1 + podTableReads, wantUnread: true, wantSignals: []pidSignal{{100, kill}, {101, kill}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newMixHost()
				h.immortal = map[int]bool{101: tc.immortal}
				rt, _, logs := sweepRigLogged(t, "pod-unread", h, podMix)
				reads := 0
				rt.procTable = func() ([]supervisor.ProcEntry, bool) {
					reads++
					if !tc.readable(reads) {
						return nil, false
					}
					return h.table()
				}
				res := rt.sweepPodDescendants(context.Background(), "pod-unread", podSweep{grace: tc.grace, mayProceed: func() bool {
					return !tc.reregistered || reads == 1
				}})
				if reads != tc.wantReads {
					t.Errorf("the process table was read %d times, want %d", reads, tc.wantReads)
				}
				if res.unread != tc.wantUnread {
					t.Errorf("unread = %v, want %v", res.unread, tc.wantUnread)
				}
				if !slices.Equal(res.survivors, tc.wantSurvivors) {
					t.Errorf("survivors = %v, want %v", res.survivors, tc.wantSurvivors)
				}
				got := h.signals()
				slices.SortStableFunc(got, func(a, b pidSignal) int { return a.pid - b.pid })
				if !slices.Equal(got, tc.wantSignals) {
					t.Errorf("signals = %v, want %v", got, tc.wantSignals)
				}
				wantLogged := 0
				if tc.wantUnread {
					wantLogged = 1
				}
				if n := strings.Count(logs.String(), "could not read the process table"); n != wantLogged {
					t.Errorf("the doubt was logged %d times, want %d:\n%s", n, wantLogged, logs.String())
				}
			})
		})
	}
}

// TestPodIdentityClassify pins what the sweep counts: each verdict is told from
// the others, so "nothing found" can be told from "the probe saw nothing".
func TestPodIdentityClassify(t *testing.T) {
	id := podIdentity{anchor: "/r/pods/a", statCanary: "/r/podreap", writeCanary: "/r/pods"}
	withFail := func(a policyAnswer, on string) policyAnswer { a.failOn = on; return a }
	for _, tc := range []struct {
		name string
		a    policyAnswer
		want podProbeVerdict
	}{
		{"the pod's process", podPolicy, probeMember},
		{"unsandboxed", unsandboxed, probeNotSandboxed},
		{"another pod", otherPodPolicy, probeOtherPolicy},
		{"permissive sandbox", permissivePolicy, probeOtherPolicy},
		{"app sandbox", appSandboxPolicy, probeOtherPolicy},
		{"anchor query failed", withFail(podPolicy, "anchor"), probeFailed},
		{"stat canary query failed", withFail(podPolicy, "statCanary"), probeFailedLate},
		{"write canary query failed", withFail(podPolicy, "writeCanary"), probeFailedLate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := id.classify(fakeProbe(id, map[int]policyAnswer{10: tc.a}), 10); got != tc.want {
				t.Errorf("classify = %d, want %d", got, tc.want)
			}
		})
	}
	if got := id.classify(fakeProbe(id, nil), 10); got != probeFailed {
		t.Errorf("classify of an unknown pid = %d, want probeFailed", got)
	}
}

// missingPathProbe answers as libsandbox does (measured): a path that does not
// exist is "denied" whatever the policy says.
func missingPathProbe(inner podPolicyProbe, before func()) podPolicyProbe {
	return func(pid int, op sandbox.PolicyOp, path string) (bool, bool, bool) {
		if before != nil {
			before()
		}
		sb, allowed, ok := inner(pid, op, path)
		if _, err := os.Lstat(path); err != nil {
			allowed = false
		}
		return sb, allowed, ok
	}
}

// TestSweepRechecksTheNodesWhereTheyAreProbed: the probe reads a missing path
// as denied, so a canary that disappears DURING a sweep would make a process
// whose policy stats the whole filesystem (an app sandbox) read as the pod's.
// The nodes are re-checked after every matching answer, and the sweep stops
// without a signal.
func TestSweepRechecksTheNodesWhereTheyAreProbed(t *testing.T) {
	t.Run("a vanished canary alone would pass an app-sandboxed process for the pod's", func(t *testing.T) {
		h := newMixHost()
		rt, id := sweepRig(t, "pod-can", h, podMix)
		rt.policyProbe = missingPathProbe(fakeProbe(id, podMix(id)), nil)
		if got := rt.memberVerdict(id, 500); got != probeOtherPolicy {
			t.Fatalf("app-sandboxed process with every node present = %d, want probeOtherPolicy", got)
		}
		if err := os.RemoveAll(id.statCanary); err != nil {
			t.Fatal(err)
		}
		// The hazard is real: the answers alone now match the pod's.
		if got := id.classify(rt.policyProbe, 500); got != probeMember {
			t.Fatalf("classify with the stat canary gone = %d, want probeMember (the hazard this test is about)", got)
		}
		if got := rt.memberVerdict(id, 500); got != probeNodesGone {
			t.Errorf("memberVerdict with the stat canary gone = %d, want probeNodesGone", got)
		}
		if rt.signalMember(id, podMember{pid: 500, start: 50}, syscall.SIGKILL) || len(h.signals()) != 0 {
			t.Errorf("a process was signalled on answers a missing canary gave (signals %v)", h.signals())
		}
	})
	t.Run("a canary removed mid-sweep stops the sweep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, id, logs := sweepRigLogged(t, "pod-mid", h, podMix)
			// The store goes away at the first policy query of the sweep, after
			// the sweep derived the identity with every node present.
			var once sync.Once
			rt.policyProbe = missingPathProbe(fakeProbe(id, podMix(id)), func() {
				once.Do(func() {
					if err := os.RemoveAll(id.statCanary); err != nil {
						t.Error(err)
					}
				})
			})
			res := rt.sweepPodDescendants(context.Background(), "pod-mid", podSweep{grace: time.Second})
			if res.signalled != 0 || len(res.survivors) != 0 || len(h.signals()) != 0 {
				t.Errorf("sweep with a vanished canary: signalled %d, survivors %v, signals %v; want nothing",
					res.signalled, res.survivors, h.signals())
			}
			if got := alive(h, 100, 101, 200, 300, 400, 500); len(got) != 6 {
				t.Errorf("only %v survived a sweep that could no longer identify anything", got)
			}
			if !strings.Contains(logs.String(), "went away while its processes were being identified") {
				t.Errorf("the stopped sweep left no warning:\n%s", logs.String())
			}
			if n := strings.Count(logs.String(), "pod descendant sweep stopped"); n != 1 {
				t.Errorf("the stopped sweep warned %d times, want once:\n%s", n, logs.String())
			}
		})
	})
	t.Run("a sweep with no grace stops once too", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, id, logs := sweepRigLogged(t, "pod-mid0", h, podMix)
			var once sync.Once
			rt.policyProbe = missingPathProbe(fakeProbe(id, podMix(id)), func() {
				once.Do(func() {
					if err := os.RemoveAll(id.statCanary); err != nil {
						t.Error(err)
					}
				})
			})
			rt.sweepPodDescendants(context.Background(), "pod-mid0", podSweep{})
			if n := strings.Count(logs.String(), "pod descendant sweep stopped"); n != 1 || len(h.signals()) != 0 {
				t.Errorf("%d stop warnings and signals %v, want one warning and no signal:\n%s", n, h.signals(), logs.String())
			}
		})
	})
}

// TestPodProbeStatsBlind: a sweep that finds nothing must say so when the probe
// could not have found anything (a libsandbox change after a macOS update).
func TestPodProbeStatsBlind(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   podProbeStats
		want string
	}{
		{"an empty table says nothing", podProbeStats{}, ""},
		{"a healthy host", podProbeStats{examined: 400, sandboxed: 120}, ""},
		{"one running process could not be judged", podProbeStats{examined: 400, sandboxed: 120, failed: 1}, "the policy query failed for some running processes"},
		{"every query failed", podProbeStats{examined: 400, failed: 400}, "every policy query failed"},
		{"one process, its query failed", podProbeStats{examined: 1, failed: 1}, "every policy query failed"},
		{"nothing answers as sandboxed", podProbeStats{examined: 400, failed: 10}, "no process on the host answers as sandboxed"},
		{"too few processes to judge", podProbeStats{examined: podProbeBlindFloor - 1}, ""},
		{"exactly the floor", podProbeStats{examined: podProbeBlindFloor}, "no process on the host answers as sandboxed"},
		{"one sandboxed process is enough", podProbeStats{examined: 400, sandboxed: 1}, ""},
		{"everything answers as sandboxed", podProbeStats{examined: 400, sandboxed: 400}, "every process on the host answers as sandboxed"},
		{"all but one sandboxed", podProbeStats{examined: 400, sandboxed: 399}, ""},
		{"every process that answered is sandboxed", podProbeStats{examined: 400, sandboxed: 390, failed: 10}, "every process on the host answers as sandboxed"},
		{"all but one that answered are sandboxed", podProbeStats{examined: 400, sandboxed: 389, failed: 10}, "the policy query failed for some running processes"},
		{"a later query failed", podProbeStats{examined: 400, sandboxed: 120, failed: 1, failedLate: 1}, "a policy query failed for a process that may be the pod's"},
		{"a few processes, all sandboxed", podProbeStats{examined: 6, sandboxed: 6, members: 2}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.st.blind(); got != tc.want {
				t.Errorf("blind() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestPodProbeStatsBroken: a probe whose first query failed for some processes is
// blind and not broken; one that answered for none, or the same for all that
// answered, or that failed at a later query, is both.
func TestPodProbeStatsBroken(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   podProbeStats
		want bool
	}{
		{"an empty table", podProbeStats{}, false},
		{"a healthy host", podProbeStats{examined: 400, sandboxed: 120}, false},
		{"one query failed", podProbeStats{examined: 400, sandboxed: 120, failed: 1}, false},
		{"all but one query failed", podProbeStats{examined: 400, sandboxed: 1, failed: 399}, true},
		{"few answers on a large host, all sandboxed", podProbeStats{examined: 400, sandboxed: 15, failed: 385}, true},
		{"every query failed", podProbeStats{examined: 400, failed: 400}, true},
		{"nothing answers as sandboxed", podProbeStats{examined: podProbeBlindFloor}, true},
		{"everything answers as sandboxed", podProbeStats{examined: podProbeBlindFloor, sandboxed: podProbeBlindFloor}, true},
		{"too few processes to judge", podProbeStats{examined: podProbeBlindFloor - 1}, false},
		{"every process that answered is sandboxed", podProbeStats{examined: podProbeBlindFloor + 3, sandboxed: podProbeBlindFloor, failed: 3}, true},
		{"all but one that answered are sandboxed", podProbeStats{examined: podProbeBlindFloor + 3, sandboxed: podProbeBlindFloor - 1, failed: 3}, false},
		{"one answer short of the floor", podProbeStats{examined: podProbeBlindFloor, sandboxed: podProbeBlindFloor - 1, failed: 1}, true},
		{"too few processes to judge the answers", podProbeStats{examined: podProbeBlindFloor - 1, sandboxed: podProbeBlindFloor - 2, failed: 1}, false},
		{"a later query failed for one process", podProbeStats{examined: 400, sandboxed: 120, failed: 1, failedLate: 1}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			why := tc.st.broken()
			if got := why != ""; got != tc.want {
				t.Errorf("broken() = %q, want a reason: %v", why, tc.want)
			}
			if why != "" && tc.st.blind() != why {
				t.Errorf("blind() = %q, want the reason broken() gives, %q", tc.st.blind(), why)
			}
		})
	}
}

// TestSweepReportsABlindProbe: the sweep itself warns when the probe went
// dark, and stays quiet (one Debug line with the counts) when it did not.
func TestSweepReportsABlindProbe(t *testing.T) {
	const blindWarning = "pod descendant sweep is blind"
	manyProcs := func() *fakeHost {
		h := &fakeHost{procs: map[int]int64{}}
		for pid := 1000; pid < 1000+2*podProbeBlindFloor; pid++ {
			h.procs[pid] = int64(pid)
		}
		return h
	}
	t.Run("every query fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := manyProcs()
			rt, _, logs := sweepRigLogged(t, "pod-dark", h, func(podIdentity) map[int]policyAnswer { return nil })
			if res := rt.sweepPodDescendants(context.Background(), "pod-dark", podSweep{}); res.signalled != 0 {
				t.Errorf("a blind sweep signalled %d processes", res.signalled)
			}
			out := logs.String()
			if !strings.Contains(out, blindWarning) || !strings.Contains(out, "every policy query failed") || !strings.Contains(out, "level=WARN") {
				t.Errorf("a sweep whose every query failed did not warn:\n%s", out)
			}
		})
	})
	t.Run("nothing answers as sandboxed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := manyProcs()
			rt, _, logs := sweepRigLogged(t, "pod-none", h, func(podIdentity) map[int]policyAnswer {
				m := map[int]policyAnswer{}
				for pid := range h.procs {
					m[pid] = unsandboxed
				}
				return m
			})
			rt.sweepPodDescendants(context.Background(), "pod-none", podSweep{})
			if out := logs.String(); !strings.Contains(out, blindWarning) || !strings.Contains(out, "no process on the host answers as sandboxed") {
				t.Errorf("a sweep on a host where nothing reads as sandboxed did not warn:\n%s", out)
			}
		})
	})
	t.Run("every process that answers is sandboxed and one query fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := manyProcs()
			rt, _, logs := sweepRigLogged(t, "pod-same", h, func(podIdentity) map[int]policyAnswer {
				m := map[int]policyAnswer{}
				for pid := range h.procs {
					m[pid] = otherPodPolicy
				}
				m[1000] = policyAnswer{failOn: "anchor"}
				return m
			})
			if res := rt.sweepPodDescendants(context.Background(), "pod-same", podSweep{}); !res.inDoubt() {
				t.Error("the sweep is not in doubt although every answer was the same")
			}
			n := 2 * podProbeBlindFloor
			counts := fmt.Sprintf("examined=%d sandboxed=%d failed=1", n, n-1)
			if out := logs.String(); !strings.Contains(out, "every process on the host answers as sandboxed") || !strings.Contains(out, counts) {
				t.Errorf("the warning does not give the reason and the counts %q:\n%s", counts, out)
			}
		})
	})
	// 999 is listed in the table and has exited by the time it is asked about.
	const exited = 999
	for _, tc := range []struct {
		name   string
		answer policyAnswer
		// exitedAnswer is what the probe says of the exited pid, and dark a
		// running pid whose query fails, 0 for none.
		exitedAnswer policyAnswer
		dark         int
		want         string // "" means no warning
	}{
		{"an exited pid does not hide that nothing else reads as sandboxed", unsandboxed, otherPodPolicy, 0, "no process on the host answers as sandboxed"},
		{"an exited pid does not hide that every other query failed", policyAnswer{failOn: "anchor"}, otherPodPolicy, 0, "every policy query failed"},
		{"one running process that cannot be judged warns", otherPodPolicy, otherPodPolicy, 1000, "the policy query failed for some running processes"},
		{"a query that failed because the process exited does not warn", otherPodPolicy, policyAnswer{failOn: "anchor"}, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := manyProcs()
				h.procs[2000] = 2000
				rt, _, logs := sweepRigLogged(t, "pod-exit", h, func(podIdentity) map[int]policyAnswer {
					m := map[int]policyAnswer{exited: tc.exitedAnswer}
					for pid := range h.procs {
						m[pid] = tc.answer
					}
					if tc.want == "" || tc.dark != 0 {
						m[2000] = unsandboxed // a healthy host has both kinds
					}
					if tc.dark != 0 {
						m[tc.dark] = policyAnswer{failOn: "anchor"}
					}
					return m
				})
				rt.procTable = func() ([]supervisor.ProcEntry, bool) {
					entries, ok := h.table()
					return append(entries, supervisor.ProcEntry{Pid: exited, StartUnixNano: 9}), ok
				}
				rt.sweepPodDescendants(context.Background(), "pod-exit", podSweep{})
				out := logs.String()
				if got := strings.Count(out, blindWarning); tc.want == "" && got != 0 || tc.want != "" && got != 1 {
					t.Errorf("%d blind warnings, want one only when a reason is expected (%q):\n%s", got, tc.want, out)
				}
				if !strings.Contains(out, tc.want) {
					t.Errorf("the warning does not say %q:\n%s", tc.want, out)
				}
			})
		})
	}
	t.Run("a working probe is reported at Debug, once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newMixHost()
			rt, _, logs := sweepRigLogged(t, "pod-ok", h, podMix)
			rt.sweepPodDescendants(context.Background(), "pod-ok", podSweep{grace: time.Second})
			out := logs.String()
			if strings.Contains(out, blindWarning) {
				t.Errorf("a working probe was reported blind:\n%s", out)
			}
			const line = "pod descendant sweep probed the process table"
			if n := strings.Count(out, line); n != 1 {
				t.Errorf("%d %q lines, want exactly 1:\n%s", n, line, out)
			}
			if !strings.Contains(out, "examined=6") || !strings.Contains(out, "sandboxed=5") || !strings.Contains(out, "members=2") {
				t.Errorf("the probe report does not carry the counts examined=6 sandboxed=5 members=2:\n%s", out)
			}
		})
	})
}

// TestSweepCountsALateQueryFailureAsBroken: the probe asks a process up to three
// questions. One that keeps failing after the policy allowed the pod's dir leaves a
// process that may be the pod's unconfirmed and alive, so the sweep is in doubt,
// whichever later question it was. One that is answered when asked again tells the
// process like any other. A failed first question, or one that failed because the
// process exited, a zombie included, is not that.
func TestSweepCountsALateQueryFailureAsBroken(t *testing.T) {
	const podID = "pod-late"
	for _, tc := range []struct {
		name   string
		failOn string
		// recovers, when set, is how many times failOn fails before it is answered.
		recovers int
		// exited: the process is gone when its instance is read again.
		exited bool
		// zombie: the process is one in every read of the table but the first.
		zombie    bool
		wantDoubt bool
	}{
		{name: "the stat canary query fails", failOn: "statCanary", wantDoubt: true},
		{name: "the write canary query fails", failOn: "writeCanary", wantDoubt: true},
		{name: "the anchor query fails", failOn: "anchor"},
		{name: "the stat canary query fails once", failOn: "statCanary", recovers: 1},
		{name: "the write canary query is answered at the last try", failOn: "writeCanary", recovers: podTableReads - 1},
		{name: "a later query fails because the process exited", failOn: "writeCanary", exited: true},
		{name: "a later query fails for a process that is a zombie by then", failOn: "writeCanary", zombie: true},
		{name: "every query is answered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const late = 600
				h := newMixHost()
				if !tc.exited {
					h.procs[late] = 60
				}
				rt, id, logs := sweepRigLogged(t, podID, h, func(id podIdentity) map[int]policyAnswer {
					m := podMix(id)
					m[late] = podPolicy
					if tc.failOn != "" {
						m[late] = policyAnswer{sandboxed: true, anchor: true, failOn: tc.failOn}
					}
					return m
				})
				if tc.recovers > 0 {
					broken, healthy := rt.policyProbe, fakeProbe(id, map[int]policyAnswer{late: podPolicy})
					failures := 0
					rt.policyProbe = func(pid int, op sandbox.PolicyOp, path string) (bool, bool, bool) {
						if pid == late && failures >= tc.recovers {
							return healthy(pid, op, path)
						}
						sandboxed, allowed, ok := broken(pid, op, path)
						if pid == late && !ok {
							failures++
						}
						return sandboxed, allowed, ok
					}
				}
				reads := 0
				rt.procTable = func() ([]supervisor.ProcEntry, bool) {
					reads++
					entries, ok := h.table()
					if tc.exited {
						entries = append(entries, supervisor.ProcEntry{Pid: late, StartUnixNano: 60})
					}
					for i := range entries {
						if entries[i].Pid == late {
							entries[i].Zombie = tc.zombie && reads > 1
						}
					}
					return entries, ok
				}

				res := rt.sweepPodDescendants(context.Background(), podID, podSweep{})

				if res.probeBroken != tc.wantDoubt || res.inDoubt() != tc.wantDoubt {
					t.Errorf("probeBroken = %v, inDoubt = %v, want both %v", res.probeBroken, res.inDoubt(), tc.wantDoubt)
				}
				if got := strings.Contains(logs.String(), "a policy query failed for a process that may be the pod's"); got != tc.wantDoubt {
					t.Errorf("the log names the late failure = %v, want %v:\n%s", got, tc.wantDoubt, logs.String())
				}
				if got := alive(h, 100, 101); len(got) != 0 {
					t.Errorf("identified processes %v of the pod survived", got)
				}
				if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
					t.Errorf("only %v of the processes that are not the pod's survived", got)
				}
				// It is stopped once its policy was read to the end, and never before.
				confirmed := tc.failOn == "" || tc.recovers > 0
				if got := slices.ContainsFunc(h.signals(), func(s pidSignal) bool { return s.pid == late }); got != confirmed {
					t.Errorf("the process was signalled = %v, want %v (signals %v)", got, confirmed, h.signals())
				}
			})
		})
	}
}

// TestSweepCutoffPrefersTheMonotonicStart: the startup sweep spares what this
// run started. The kernel's wall-clock start time against a wall-clock reading
// taken in the daemon is wrong after a clock step, so the monotonic start
// decides whenever it can be read, in both directions.
func TestSweepCutoffPrefersTheMonotonicStart(t *testing.T) {
	const wallCutoff, monoCutoff = 1000, 5000
	// Wall-clock starts: 100 looks older than the cutoff, 101 looks newer.
	host := func() *fakeHost { return &fakeHost{procs: map[int]int64{100: 900, 101: 1100}} }
	members := func(podIdentity) map[int]policyAnswer { return map[int]policyAnswer{100: podPolicy, 101: podPolicy} }
	for _, tc := range []struct {
		name      string
		mono      map[int]uint64 // unreadable when absent
		sweep     podSweep
		wantAlive []int
	}{
		{"no cutoff sweeps both", nil, podSweep{}, nil},
		{"wall clock alone", nil, podSweep{bornBefore: wallCutoff}, []int{101}},
		{"monotonic start unreadable: the wall clock decides", map[int]uint64{}, podSweep{bornBefore: wallCutoff, bornBeforeMono: monoCutoff}, []int{101}},
		{
			"clock stepped back after the daemon started: a new process looks old, and is spared",
			map[int]uint64{100: 6000, 101: 6001},
			podSweep{bornBefore: wallCutoff, bornBeforeMono: monoCutoff}, []int{100, 101},
		},
		{
			"clock stepped back before the daemon started: an old process looks new, and is swept",
			map[int]uint64{100: 4000, 101: 4001},
			podSweep{bornBefore: wallCutoff, bornBeforeMono: monoCutoff}, nil,
		},
		{
			"started exactly at the cutoff is spared",
			map[int]uint64{100: monoCutoff, 101: monoCutoff - 1},
			podSweep{bornBefore: wallCutoff, bornBeforeMono: monoCutoff}, []int{100},
		},
		{
			"no monotonic cutoff: the monotonic starts are not consulted",
			map[int]uint64{100: 6000, 101: 4000},
			podSweep{bornBefore: wallCutoff}, []int{101},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := host()
				rt, _ := sweepRig(t, "pod-cut", h, members)
				if tc.mono != nil {
					rt.procStartMono = func(pid int) (uint64, bool) {
						st, ok := tc.mono[pid]
						return st, ok
					}
				}
				rt.sweepPodDescendants(context.Background(), "pod-cut", tc.sweep)
				if got := alive(h, 100, 101); !slices.Equal(got, tc.wantAlive) {
					t.Errorf("alive after the sweep = %v, want %v", got, tc.wantAlive)
				}
			})
		})
	}
}

// TestSweepSurvivorsAreRecordedForTheNextStart: once the pod dir is gone,
// nothing identifies a pod's process by policy. A process the startup sweep
// could not kill is therefore recorded by exact instance, and the next startup
// reap kills it from the record. TestDeleteKeepsAReapRecordForEverySurvivorKind
// covers the same for DeletePod.
func TestSweepSurvivorsAreRecordedForTheNextStart(t *testing.T) {
	const podID = "pod-surv"
	// 101 holds the pod's policy and survives SIGKILL; 100 dies.
	newHost := func() *fakeHost {
		h := newMixHost()
		h.immortal = map[int]bool{101: true}
		return h
	}
	want := []ReapSurvivor{{Pid: 101, StartUnixNano: 11, Sid: 101}}
	recorded := func(t *testing.T, rt *Runtime) []podProcRecord {
		t.Helper()
		records, _, err := rt.listPodProcRecords()
		if err != nil {
			t.Fatal(err)
		}
		return records
	}

	t.Run("the sweep reports who is left", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newHost()
			rt, _ := sweepRig(t, podID, h, podMix)
			res := rt.sweepPodDescendants(context.Background(), podID, podSweep{})
			if !slices.Equal(res.survivors, []podMember{{pid: 101, start: 11}}) {
				t.Errorf("survivors = %v, want pid 101 started at 11", res.survivors)
			}
		})
	})
	t.Run("the startup sweep keeps a record, and the next start kills from it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newHost()
			rt, _ := sweepRig(t, podID, h, podMix)
			rec := podProcRecord{PodID: podID, Container: "main", Pgid: 4242}
			res := rt.sweepPodDescendants(context.Background(), podID, podSweep{})
			rt.recordStartupSurvivors(rec, res)
			recs := recorded(t, rt)
			if len(recs) != 1 || recs[0].Pgid != 4242 || !slices.Equal(recs[0].Survivors, want) {
				t.Fatalf("records after the startup sweep = %+v, want one naming %+v", recs, want)
			}
			// The next start: the pod dir is gone, so the policy cannot name
			// the process any more, and it is no longer unkillable.
			if err := os.RemoveAll(filepath.Dir(derivedRootfs(t, rt, podID))); err != nil {
				t.Fatal(err)
			}
			if _, ok := rt.podIdentityFor(podID); ok {
				t.Fatal("the pod still has an identity without its dir")
			}
			h.mu.Lock()
			h.immortal = nil
			h.mu.Unlock()
			left, pinned := rt.reapRecordedSurvivors(recs)
			if got := alive(h, 101); len(got) != 0 {
				t.Errorf("the recorded survivor %v outlived the next startup reap", got)
			}
			if len(pinned) != 0 || len(left) != 1 || len(left[0].Survivors) != 0 {
				t.Errorf("after the reap: records %+v pinned %v, want the record with no survivors and nothing pinned", left, pinned)
			}
			// Nothing but the recorded instance was signalled by the reap.
			for _, s := range h.signals() {
				if s.pid != 100 && s.pid != 101 {
					t.Errorf("unexpected signal %v", s)
				}
			}
		})
	})
	t.Run("a survivor whose session cannot be read is recorded with none", func(t *testing.T) {
		h := newHost()
		rt, _ := sweepRig(t, podID, h, podMix)
		rt.procSession = func(pid int) (int, bool) { return pid, pid == os.Getpid() }
		// The recorded group itself is gone.
		rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
		rt.recordStartupSurvivors(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1}, podSweepResult{survivors: []podMember{{pid: 101, start: 11}}})
		recs := recorded(t, rt)
		if len(recs) != 1 || !slices.Equal(recs[0].Survivors, []ReapSurvivor{{Pid: 101, StartUnixNano: 11}}) {
			t.Fatalf("records = %+v, want one naming pid 101 with no session", recs)
		}
		if err := rt.refuseBesideLiveNativeGroup(podID); !errors.Is(err, ErrPodGroupStillAlive) {
			t.Errorf("create guard beside the survivor = %v, want ErrPodGroupStillAlive", err)
		}
		rt.reapRecordedSurvivors(recs)
		if s := h.signals(); len(s) != 0 {
			t.Errorf("signals %v sent to a survivor recorded without a session", s)
		}
	})
}

// TestStartupReapSweepsByTheMonotonicCutoff drives the startup reap itself: of
// three processes under a recorded pod's policy, all older than the daemon by
// the wall clock, the one that started after it by the monotonic clock is
// spared, and the one that cannot be killed is recorded for the next start.
func TestStartupReapSweepsByTheMonotonicCutoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const podID = "pod-start"
		h := &fakeHost{procs: map[int]int64{100: 10, 101: 11, 102: 12}, immortal: map[int]bool{101: true}}
		rt, _ := sweepRig(t, podID, h, func(podIdentity) map[int]policyAnswer {
			return map[int]policyAnswer{100: podPolicy, 101: podPolicy, 102: podPolicy}
		})
		mono := map[int]uint64{100: 4000, 101: 4001, 102: 6000}
		rt.startedAtMono = 5000
		rt.procStartMono = func(pid int) (uint64, bool) {
			st, ok := mono[pid]
			return st, ok
		}
		// The recorded group itself is gone.
		rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
		if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1}); err != nil {
			t.Fatal(err)
		}
		if err := rt.ReapOrphanedPods(); err != nil {
			t.Fatal(err)
		}
		if got := alive(h, 100, 101, 102); !slices.Equal(got, []int{101, 102}) {
			t.Errorf("alive after the startup reap = %v, want the unkillable 101 and the newer 102", got)
		}
		for _, s := range h.signals() {
			if s.pid == 102 {
				t.Errorf("signal %v sent to a process that started after the daemon", s)
			}
		}
		recs, _, err := rt.listPodProcRecords()
		if err != nil {
			t.Fatal(err)
		}
		want := []ReapSurvivor{{Pid: 101, StartUnixNano: 11, Sid: 101}}
		if len(recs) != 1 || !slices.Equal(recs[0].Survivors, want) {
			t.Fatalf("records after the startup reap = %+v, want one naming %+v", recs, want)
		}
		// The gone group's record is kept to name the survivor.
		if recs[0].Pgid != 4242 || recs[0].StartUnixNano != 1 {
			t.Errorf("record = %+v, want group 4242 with the leader start 1", recs[0])
		}
		if err := rt.refuseBesideLiveNativeGroup(podID); !errors.Is(err, ErrPodGroupStillAlive) {
			t.Errorf("create guard beside the recorded survivor = %v, want ErrPodGroupStillAlive", err)
		}
	})
}

// TestStartupReapSaysWhenSurvivorsCannotBeRecorded: a pod whose record
// directory is over the entry limit is swept even when none of the entries read
// is a record. A survivor then has no record to be named in, which must be
// logged, and nothing is written.
func TestStartupReapSaysWhenSurvivorsCannotBeRecorded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const podID = "pod-norec"
		h := newMixHost()
		h.immortal = map[int]bool{101: true}
		rt, _, logs := sweepRigLogged(t, podID, h, podMix)
		dir, err := rt.podReapDir(podID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Debris of interrupted writes, which is no record.
		for i := range maxPodReapDirEntries + 1 {
			name := fmt.Sprintf("%d%s", 10000+i, podReapTmpSuffix)
			if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := rt.ReapOrphanedPods(); err != nil {
			t.Fatal(err)
		}
		if got := alive(h, 100, 101); !slices.Equal(got, []int{101}) {
			t.Errorf("alive after the startup reap = %v, want only the unkillable 101", got)
		}
		warned := 0
		for _, line := range strings.Split(logs.String(), "\n") {
			if strings.Contains(line, "survived the startup sweep and are not recorded") {
				warned++
				if !strings.Contains(line, "level=WARN") || !strings.Contains(line, "pod="+podID) || !strings.Contains(line, "count=1") {
					t.Errorf("warning = %q, want level WARN, the pod id and count=1", line)
				}
			}
		}
		if warned != 1 {
			t.Errorf("%d warnings about the unrecorded survivor, want 1:\n%s", warned, logs.String())
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != maxPodReapDirEntries+1 {
			t.Errorf("%d entries in the record directory, want the %d it had", len(entries), maxPodReapDirEntries+1)
		}
	})
}

// TestStartupSweepThatCouldNotLookIsRepeated: a pod whose startup sweep could
// not read the process table keeps a record, though its recorded group is gone,
// so the next start sweeps it again and then drops the record. The create guard
// alone does not refuse the pod id over the kept record: CreatePod sweeps again
// before it asks (TestCreateOverAnUnreadRecordSweepsAgain).
func TestStartupSweepThatCouldNotLookIsRepeated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const podID = "pod-again"
		h := newMixHost()
		rt, _, logs := sweepRigLogged(t, podID, h, podMix)
		readable := false
		rt.procTable = func() ([]supervisor.ProcEntry, bool) {
			if !readable {
				return nil, false
			}
			return h.table()
		}
		rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
		if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1}); err != nil {
			t.Fatal(err)
		}
		records := func() []podProcRecord {
			t.Helper()
			recs, _, err := rt.listPodProcRecords()
			if err != nil {
				t.Fatal(err)
			}
			return recs
		}

		if err := rt.ReapOrphanedPods(); err != nil {
			t.Fatal(err)
		}
		if s := h.signals(); len(s) != 0 {
			t.Errorf("signals %v sent by a sweep that could not look", s)
		}
		if n := strings.Count(logs.String(), "could not read the process table"); n != 1 {
			t.Errorf("the doubt was logged %d times, want once:\n%s", n, logs.String())
		}
		recs := records()
		if len(recs) != 1 || recs[0].Pgid != 4242 || recs[0].StartUnixNano != 1 || len(recs[0].Survivors) != 0 {
			t.Fatalf("records after the first start = %+v, want the pod's one, naming no survivor", recs)
		}
		if err := rt.refuseBesideLiveNativeGroup(podID); err != nil {
			t.Errorf("create guard over the kept record = %v, want no refusal: its group is empty", err)
		}

		// The next start. ReapOrphanedPods runs this once per Runtime.
		readable = true
		if err := rt.reapOrphanedPodsOnce(); err != nil {
			t.Fatal(err)
		}
		if got := alive(h, 100, 101, 200, 300, 400, 500); !slices.Equal(got, []int{200, 300, 400, 500}) {
			t.Errorf("alive after the second start = %v, want every process but the pod's", got)
		}
		if recs := records(); len(recs) != 0 {
			t.Errorf("records after the second start = %+v, want none", recs)
		}
	})
}

// TestStartupReapKeepsOldRecordsUntilTheSweepEnds: the record of a group that
// needs nothing more is still on disk whenever the descendant sweep reads the
// process table, so a daemon that dies there has not lost the pod id. It goes
// once the sweep has found nothing left, and stays as it was when the sweep
// could not look, even if the rewrite fails.
func TestStartupReapKeepsOldRecordsUntilTheSweepEnds(t *testing.T) {
	const (
		podID = "pod-order"
		pgid  = 4242
		start = int64(77)
	)
	for _, tc := range []struct {
		name string
		// leaderAlive: the recorded group still runs, so the reap kills it.
		leaderAlive bool
		readable    bool
		// blockWrite makes every write of the record fail.
		blockWrite bool
		wantKept   bool
	}{
		{name: "an empty group, and the sweep gets its answer", readable: true},
		{name: "a killed group, and the sweep gets its answer", leaderAlive: true, readable: true},
		{name: "an empty group, and the sweep cannot look", wantKept: true},
		{name: "a killed group, and the sweep cannot look", leaderAlive: true, wantKept: true},
		{name: "the sweep cannot look and the record cannot be written", blockWrite: true, wantKept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newMixHost()
				rt, _ := sweepRig(t, podID, h, podMix)
				rt.procGroup = func(int) ([]supervisor.ProcMember, bool) {
					if !tc.leaderAlive {
						return nil, true
					}
					return []supervisor.ProcMember{{Pid: pgid, StartUnixNano: start}}, true
				}
				killed := 0
				rt.signalGroup = func(int, os.Signal) error {
					killed++
					return nil
				}
				rec := podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: start, RuntimeVersion: "old-build", ShimDir: "/nonexistent/shim"}
				if err := rt.writePodProcRecord(rec); err != nil {
					t.Fatal(err)
				}
				if tc.blockWrite {
					// A directory in the tmp file's place.
					dir, err := rt.podReapDir(podID)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Mkdir(filepath.Join(dir, fmt.Sprintf("%d%s", pgid, podReapTmpSuffix)), 0o700); err != nil {
						t.Fatal(err)
					}
				}
				records := func() []podProcRecord {
					t.Helper()
					recs, _, err := rt.listPodProcRecords()
					if err != nil {
						t.Fatal(err)
					}
					return recs
				}
				reads := 0
				rt.procTable = func() ([]supervisor.ProcEntry, bool) {
					reads++
					if recs := records(); len(recs) != 1 {
						t.Errorf("read %d of the process table: %d records on disk, want the pod's one", reads, len(recs))
					}
					if !tc.readable {
						return nil, false
					}
					return h.table()
				}

				if err := rt.ReapOrphanedPods(); err != nil {
					t.Fatal(err)
				}
				if reads == 0 {
					t.Error("the process table was never read")
				}
				if tc.leaderAlive != (killed == 1) {
					t.Errorf("the recorded group was signalled %d times, leader alive = %v", killed, tc.leaderAlive)
				}
				recs := records()
				if !tc.wantKept {
					if len(recs) != 0 {
						t.Errorf("records after the reap = %+v, want none", recs)
					}
					return
				}
				if len(recs) != 1 {
					t.Fatalf("records after the reap = %+v, want the pod's one", recs)
				}
				got := recs[0]
				if got.Pgid != rec.Pgid || got.StartUnixNano != rec.StartUnixNano || got.RuntimeVersion != rec.RuntimeVersion || got.ShimDir != rec.ShimDir {
					t.Errorf("the kept record = %+v, want the fields of %+v", got, rec)
				}
			})
		})
	}
}

// TestCreateOverAnUnreadRecordSweepsAgain: a create of a pod id whose startup
// sweep could not read the process table sweeps again before it touches the pod.
// It is refused while the table still cannot be read, and when a process
// outlives the second sweep; otherwise the pod's old processes are gone before
// the new pod exists.
func TestCreateOverAnUnreadRecordSweepsAgain(t *testing.T) {
	const podID = "pod-recreate"
	for _, tc := range []struct {
		name string
		// readable: the process table can be read at the create.
		readable bool
		immortal bool
		// wantErr is the refusal, nil when the create succeeds.
		wantErr error
		// wantAlive are the pod's old processes left after the create.
		wantAlive []int
		// wantMark: the record still says that the pod is to be swept.
		wantMark      bool
		wantSurvivors []ReapSurvivor
	}{
		{name: "the table still cannot be read", wantErr: ErrPodNotSwept, wantAlive: []int{100, 101}, wantMark: true},
		{name: "the table can be read", readable: true},
		{name: "a process outlives the second sweep", readable: true, immortal: true, wantErr: ErrPodGroupStillAlive, wantAlive: []int{101},
			wantSurvivors: []ReapSurvivor{{Pid: 101, StartUnixNano: 11, Sid: 101}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMixHost()
			h.immortal = map[int]bool{101: tc.immortal}
			rt, _, logs := sweepRigLogged(t, podID, h, podMix)
			readable := false
			rt.procTable = func() ([]supervisor.ProcEntry, bool) {
				if !readable {
					return nil, false
				}
				return h.table()
			}
			rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
			if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1}); err != nil {
				t.Fatal(err)
			}
			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			if s := h.signals(); len(s) != 0 {
				t.Fatalf("signals %v sent by a startup sweep that could not look", s)
			}

			readable = tc.readable
			ctx := context.Background()
			if tc.immortal {
				// The sweep waits between its passes for as long as a process
				// lives. An ended context makes that wait return at once.
				ended, cancel := context.WithCancel(ctx)
				cancel()
				ctx = ended
			}
			resp, err := rt.CreatePod(ctx, &runtimev1.CreatePodRequest{Pod: hostBinBox(rt, podID)})

			if got := alive(h, 100, 101); !slices.Equal(got, tc.wantAlive) {
				t.Errorf("the pod's old processes alive after the create = %v, want %v", got, tc.wantAlive)
			}
			if got := alive(h, 200, 300, 400, 500); !slices.Equal(got, []int{200, 300, 400, 500}) {
				t.Errorf("other processes alive after the create = %v, want all of them", got)
			}
			if tc.wantErr == nil {
				assertCreated(t, resp, err)
				if names := reapEntryNames(t, rt, podID); slices.Contains(names, "4242.json") {
					t.Errorf("reap records = %v, want the old group's pruned once the sweep had its answer", names)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CreatePod = (%v, %v), want %v", resp, err, tc.wantErr)
			}
			// Nothing but the pod id and the fixed text: a pod's owner reads it.
			if want := "create pod " + podID + ": " + tc.wantErr.Error(); err.Error() != want {
				t.Errorf("refusal = %q, want exactly %q", err, want)
			}
			// Every refusal is one to wait on, and only the blind one says that
			// nothing could be looked for.
			if !errors.Is(err, ErrPodGroupStillAlive) {
				t.Errorf("refusal %v does not match ErrPodGroupStillAlive", err)
			}
			if got, want := errors.Is(err, ErrPodNotSwept), !tc.readable; got != want {
				t.Errorf("refusal matches ErrPodNotSwept = %v, want %v", got, want)
			}
			if _, ok := rt.lookupPod(podID); ok {
				t.Error("the refused pod was registered")
			}
			if _, ok := rt.podIdentityFor(podID); !ok {
				t.Error("the refused create removed the pod dir that identifies the pod's processes")
			}
			recs, _, err := rt.listPodProcRecords()
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 1 || recs[0].Pgid != 4242 || recs[0].StartUnixNano != 1 {
				t.Fatalf("records after the refusal = %+v, want the pod's one\n%s", recs, logs.String())
			}
			if recs[0].Unswept != tc.wantMark || !slices.Equal(recs[0].Survivors, tc.wantSurvivors) {
				t.Errorf("record = %+v, want unswept %v and survivors %+v", recs[0], tc.wantMark, tc.wantSurvivors)
			}
		})
	}
}

// failWritesOn makes every reap record write of rt fail while on is set, with
// nothing left on disk, as a full disk does. The create guard sees no trace of
// such a failure.
func failWritesOn(rt *Runtime, on *atomic.Bool) {
	write := rt.writeReapRecord
	rt.writeReapRecord = func(d *os.File, rec podProcRecord) error {
		if on.Load() {
			return errors.New("no space left on device")
		}
		return write(d, rec)
	}
}

// TestCreateAfterAFailedMarkWriteSweepsAgain: when the startup sweep could not
// read the process table and the mark that says so could not be written either,
// the record on disk looks like any other, and the create guard alone would let
// the pod id through. A create sweeps first all the same, for as long as the
// daemon has not had its answer.
func TestCreateAfterAFailedMarkWriteSweepsAgain(t *testing.T) {
	const podID = "pod-unmarked"
	for _, tc := range []struct {
		name string
		// readable and writable: what works again at the first create.
		readable, writable bool
		// wantErr is the first create's refusal, nil when it succeeds.
		wantErr error
		// wantAlive are the pod's old processes left after the first create.
		wantAlive []int
		// wantMark: the first create could write the mark.
		wantMark bool
	}{
		{name: "both work again", readable: true, writable: true},
		{name: "the table still cannot be read", writable: true, wantErr: ErrPodNotSwept, wantAlive: []int{100, 101}, wantMark: true},
		{name: "the record still cannot be written", readable: true, wantErr: ErrPodGroupStillAlive},
		{name: "neither works yet", wantErr: ErrPodNotSwept, wantAlive: []int{100, 101}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMixHost()
			rt, _ := sweepRig(t, podID, h, podMix)
			var unreadable, failWrites atomic.Bool
			rt.procTable = func() ([]supervisor.ProcEntry, bool) {
				if unreadable.Load() {
					return nil, false
				}
				return h.table()
			}
			failWritesOn(rt, &failWrites)
			rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
			if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1}); err != nil {
				t.Fatal(err)
			}
			marked := func() bool {
				t.Helper()
				recs, _, err := rt.listPodProcRecords()
				if err != nil {
					t.Fatal(err)
				}
				if len(recs) != 1 || recs[0].Pgid != 4242 {
					t.Fatalf("records = %+v, want the pod's one", recs)
				}
				return recs[0].Unswept
			}
			create := func() (*runtimev1.CreatePodResponse, error) {
				return rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(rt, podID)})
			}

			unreadable.Store(true)
			failWrites.Store(true)
			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			// The premise: nothing on disk tells the create to look again.
			if marked() {
				t.Fatal("the record was marked although its write failed")
			}
			if err := rt.refuseBesideLiveNativeGroup(podID); err != nil {
				t.Fatalf("create guard = %v, want no refusal of its own", err)
			}
			if s := h.signals(); len(s) != 0 {
				t.Fatalf("signals %v sent by a startup sweep that could not look", s)
			}

			unreadable.Store(!tc.readable)
			failWrites.Store(!tc.writable)
			resp, err := create()
			if got := alive(h, 100, 101); !slices.Equal(got, tc.wantAlive) {
				t.Errorf("the pod's old processes alive after the create = %v, want %v", got, tc.wantAlive)
			}
			if tc.wantErr == nil {
				assertCreated(t, resp, err)
			} else {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("CreatePod = (%v, %v), want %v", resp, err, tc.wantErr)
				}
				if want := "create pod " + podID + ": " + tc.wantErr.Error(); err.Error() != want {
					t.Errorf("refusal = %q, want exactly %q", err, want)
				}
				if _, ok := rt.podIdentityFor(podID); !ok {
					t.Error("the refused create removed the pod dir that identifies the pod's processes")
				}
				if got := marked(); got != tc.wantMark {
					t.Errorf("record marked = %v, want %v", got, tc.wantMark)
				}
				// Once both work, the next create sweeps and goes ahead.
				unreadable.Store(false)
				failWrites.Store(false)
				resp, err = create()
				assertCreated(t, resp, err)
			}
			if got := alive(h, 100, 101, 200, 300, 400, 500); !slices.Equal(got, []int{200, 300, 400, 500}) {
				t.Errorf("alive once the pod is created = %v, want every process but the pod's old ones", got)
			}
			if rt.unsweptRemembered(podID) {
				t.Error("the pod is still remembered as unswept after a sweep that had its answer")
			}
		})
	}
}

// TestSecondCreateDuringTheRepeatedSweepIsRefused: the sweep before a create has
// no cutoff, so it would take the processes of a pod created meanwhile under the
// same id for the old pod's. The create that sweeps holds the create claim of the
// id throughout: a second create is refused with ErrPodCreateInFlight, without
// waiting and without a sweep of its own.
func TestSecondCreateDuringTheRepeatedSweepIsRefused(t *testing.T) {
	const podID = "pod-two-creates"
	h := newMixHost()
	rt, _ := sweepRig(t, podID, h, podMix)
	rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
	// The startup reap is over and left the pod's record marked.
	if err := rt.ReapOrphanedPods(); err != nil {
		t.Fatal(err)
	}
	if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1, Unswept: true}); err != nil {
		t.Fatal(err)
	}

	// The first read of the process table is the sweep's. It is held until the
	// second create has been answered.
	var reads atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	rt.procTable = func() ([]supervisor.ProcEntry, bool) {
		if reads.Add(1) == 1 {
			close(entered)
			<-release
		}
		return h.table()
	}
	letGo := sync.OnceFunc(func() { close(release) })
	t.Cleanup(letGo)
	create := func() (*runtimev1.CreatePodResponse, error) {
		return rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(rt, podID)})
	}
	first := make(chan inFlightResult, 1)
	go func() {
		resp, err := create()
		first <- inFlightResult{resp, err}
	}()
	// The go test timeout is the guard against a create that does neither.
	select {
	case <-entered:
	case r := <-first:
		t.Fatalf("first CreatePod = (%v, %v) before its sweep", r.resp, r.err)
	}

	resp, err := create()
	if !errors.Is(err, ErrPodCreateInFlight) {
		t.Fatalf("second CreatePod = (%v, %v), want ErrPodCreateInFlight", resp, err)
	}
	if n := reads.Load(); n != 1 {
		t.Errorf("the process table was read %d times before the sweep went on, want only the first create's read", n)
	}
	if s := h.signals(); len(s) != 0 {
		t.Errorf("signals %v sent while the sweep was held", s)
	}
	if _, ok := rt.lookupPod(podID); ok {
		t.Error("the pod was registered while the sweep was held")
	}

	letGo()
	r := <-first
	assertCreated(t, r.resp, r.err)
	if got := alive(h, 100, 101, 200, 300, 400, 500); !slices.Equal(got, []int{200, 300, 400, 500}) {
		t.Errorf("alive once the pod is created = %v, want every process but the pod's old ones", got)
	}
}

// TestDeleteOfAnUnsweptPodSaysSo: a delete of a pod that was not re-attached,
// whose last sweep could not read the process table, sweeps again first. With an
// answer and nothing left it is an ordinary delete. While the table still cannot
// be read, or when something of the pod lives on, it does not answer plain
// success: it says so, logs one warning with the pod id, and keeps the pod dir
// and the record a later sweep needs.
func TestDeleteOfAnUnsweptPodSaysSo(t *testing.T) {
	const (
		podID   = "pod-undeleted"
		pgid    = 4242
		unswept = "the pod was deleted, but its processes could not be looked for and may still be running"
		running = "the pod was deleted, but some of its processes may still be running"
	)
	both := []int{100, 101}
	for _, tc := range []struct {
		name string
		// record: the pod has a reap record, marked when marked is set.
		record, marked bool
		// remembered: the daemon's memory says that the pod is unswept.
		remembered bool
		// readable: the process table can be read at the delete.
		readable bool
		// immortal: 101 outlives SIGKILL. groupAlive: the recorded leader runs.
		immortal, groupAlive bool
		wantMsg              string
		// wantAlive are the pod's processes left after the delete.
		wantAlive []int
		// wantKept: the pod dir, and the record if there was one, stay.
		wantKept bool
	}{
		{name: "a marked record, still unreadable", record: true, marked: true, wantMsg: unswept, wantAlive: both, wantKept: true},
		{name: "a record whose mark could not be written, still unreadable", record: true, remembered: true, wantMsg: unswept, wantAlive: both, wantKept: true},
		{name: "remembered with no record, still unreadable", remembered: true, wantMsg: unswept, wantAlive: both, wantKept: true},
		{name: "a marked record, readable again", record: true, marked: true, readable: true},
		{name: "a record whose mark could not be written, readable again", record: true, remembered: true, readable: true},
		{name: "remembered with no record, readable again", remembered: true, readable: true},
		{name: "a process outlives the sweep", record: true, marked: true, readable: true, immortal: true, wantMsg: running, wantAlive: []int{101}, wantKept: true},
		{name: "the recorded group is alive", record: true, marked: true, readable: true, groupAlive: true, wantMsg: running, wantKept: true},
		{name: "an ordinary record", record: true, readable: true, wantAlive: both, wantKept: true},
		{name: "nothing is known of the pod", readable: true, wantAlive: both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The sweep waits between its passes while a process lives.
			synctest.Test(t, func(t *testing.T) {
				h := newMixHost()
				h.immortal = map[int]bool{101: tc.immortal}
				rt, _, logs := sweepRigLogged(t, podID, h, podMix)
				rt.procGroup = func(int) ([]supervisor.ProcMember, bool) {
					if tc.groupAlive {
						return []supervisor.ProcMember{{Pid: pgid, StartUnixNano: 1}}, true
					}
					return nil, true
				}
				// Before the reap runs, every pod is held without a doubt.
				if err := rt.ReapOrphanedPods(); err != nil {
					t.Fatal(err)
				}
				if tc.record {
					if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: 1, Unswept: tc.marked}); err != nil {
						t.Fatal(err)
					}
				}
				if tc.remembered {
					rt.rememberUnswept(podID)
				}
				if !tc.readable {
					rt.procTable = func() ([]supervisor.ProcEntry, bool) { return nil, false }
				}

				// A repeated delete looks again, and finds the same.
				for range 2 {
					assertDeleteReply(t, rt, podID, tc.wantMsg)
				}

				if got := alive(h, both...); !slices.Equal(got, tc.wantAlive) {
					t.Errorf("the pod's processes alive after the delete = %v, want %v", got, tc.wantAlive)
				}
				if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
					t.Errorf("other processes alive after the delete = %v, want all of them", got)
				}
				warned := 0
				for _, line := range strings.Split(logs.String(), "\n") {
					if strings.Contains(line, "level=WARN") && strings.Contains(line, "pod="+podID) && strings.Contains(line, "not removing a deleted pod's dir") {
						warned++
					}
				}
				wantWarned := 0
				if tc.wantMsg != "" {
					wantWarned = 2 // one for each delete
				}
				if warned != wantWarned {
					t.Errorf("%d warnings name the pod and the doubt, want %d:\n%s", warned, wantWarned, logs.String())
				}
				if _, ok := rt.podIdentityFor(podID); ok != tc.wantKept {
					t.Errorf("pod dir kept = %v, want %v", ok, tc.wantKept)
				}
				recs, _, err := rt.listPodProcRecords()
				if err != nil {
					t.Fatal(err)
				}
				if got, want := len(recs) == 1, tc.record && tc.wantKept; got != want {
					t.Errorf("records after the delete = %+v, want the pod's kept: %v", recs, want)
				}
				if tc.immortal && len(recs) == 1 {
					if want := []ReapSurvivor{{Pid: 101, StartUnixNano: 11, Sid: 101}}; !slices.Equal(recs[0].Survivors, want) {
						t.Errorf("recorded survivors = %+v, want %+v", recs[0].Survivors, want)
					}
				}
				if got, ok := rt.podUnswept(podID); !ok || got != (tc.wantMsg != "") {
					t.Errorf("the pod is still to be swept = %v (readable %v), want %v", got, ok, tc.wantMsg != "")
				}
			})
		})
	}
}

// TestDeleteThatCouldNotLookKeepsTheDoubt: a delete of an unswept pod that gets
// no answer about the pod's processes says so, each time, and removes nothing a
// later sweep needs, whatever kept it from looking.
func TestDeleteThatCouldNotLookKeepsTheDoubt(t *testing.T) {
	const (
		podID  = "pod-unlooked"
		pgid   = 4242
		record = "4242.json"
		want   = "the pod was deleted, but its processes could not be looked for and may still be running"
	)
	marked := func(t *testing.T, rt *Runtime) {
		t.Helper()
		if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: 1, Unswept: true}); err != nil {
			t.Fatal(err)
		}
	}
	// damaged plants a record that does not parse.
	damaged := func(t *testing.T, reapDir string) {
		t.Helper()
		if err := os.Mkdir(reapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(reapDir, record), []byte("{not json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// noDirectory puts a file in the record directory's place.
	noDirectory := func(t *testing.T, reapDir string) {
		t.Helper()
		if err := os.WriteFile(reapDir, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		// setup runs after the startup reap, which found nothing.
		setup func(t *testing.T, rt *Runtime, id podIdentity, reapDir string)
		// dirGone: the setup removes the pod dir.
		dirGone bool
		// wantRecord is the path under the pod's reap dir that must stay, empty
		// for the reap dir itself.
		wantRecord string
		// wantAlive are the pod's processes left after the deletes.
		wantAlive []int
	}{
		{name: "every policy query fails", wantRecord: record, wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, _ podIdentity, _ string) {
				marked(t, rt)
				rt.policyProbe = func(int, sandbox.PolicyOp, string) (bool, bool, bool) { return false, false, false }
			}},
		{name: "the policy query fails for one running process", wantRecord: record,
			setup: func(t *testing.T, rt *Runtime, id podIdentity, _ string) {
				marked(t, rt)
				answers := podMix(id)
				delete(answers, 300)
				rt.policyProbe = fakeProbe(id, answers)
			}},
		{name: "no policy probe is wired", wantRecord: record, wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, _ podIdentity, _ string) {
				marked(t, rt)
				rt.policyProbe = nil
			}},
		{name: "the pod dir is gone", dirGone: true, wantRecord: record, wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, id podIdentity, _ string) {
				marked(t, rt)
				if err := os.RemoveAll(id.anchor); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "the pod dir goes away during the sweep", dirGone: true, wantRecord: record, wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, id podIdentity, _ string) {
				marked(t, rt)
				// As the real probe does, deny every path that is not there.
				probe, table := rt.policyProbe, rt.procTable
				rt.policyProbe = func(pid int, op sandbox.PolicyOp, path string) (bool, bool, bool) {
					sandboxed, allowed, ok := probe(pid, op, path)
					_, err := os.Lstat(path)
					return sandboxed, allowed && err == nil, ok
				}
				rt.procTable = func() ([]supervisor.ProcEntry, bool) {
					if err := os.RemoveAll(id.anchor); err != nil {
						t.Error(err)
					}
					return table()
				}
			}},
		{name: "a record cannot be read", wantRecord: record, wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, _ podIdentity, reapDir string) { damaged(t, reapDir) }},
		{name: "a record cannot be read and the pod is remembered", wantRecord: record, wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, _ podIdentity, reapDir string) {
				damaged(t, reapDir)
				rt.rememberUnswept(podID)
			}},
		{name: "the record directory cannot be listed", wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, _ podIdentity, reapDir string) { noDirectory(t, reapDir) }},
		{name: "the record directory cannot be listed and the pod is remembered", wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, _ podIdentity, reapDir string) {
				noDirectory(t, reapDir)
				rt.rememberUnswept(podID)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMixHost()
			rt, id, logs := sweepRigLogged(t, podID, h, podMix)
			rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			reapDir, err := rt.podReapDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			tc.setup(t, rt, id, reapDir)

			for range 2 {
				assertDeleteReply(t, rt, podID, want)
			}

			if got := alive(h, 100, 101); !slices.Equal(got, tc.wantAlive) {
				t.Errorf("the pod's processes alive after the deletes = %v, want %v", got, tc.wantAlive)
			}
			if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
				t.Errorf("other processes alive after the deletes = %v, want all of them", got)
			}
			if !tc.dirGone {
				if _, err := os.Lstat(id.anchor); err != nil {
					t.Errorf("the pod dir was not kept: %v", err)
				}
			}
			if _, err := os.Lstat(filepath.Join(reapDir, tc.wantRecord)); err != nil {
				t.Errorf("the reap record was not kept: %v", err)
			}
			if n := strings.Count(logs.String(), "not removing a deleted pod's dir"); n != 2 {
				t.Errorf("%d warnings about the kept dir, want one for each delete:\n%s", n, logs.String())
			}
		})
	}
}

// TestBlindProbeIsDoubtInEveryCaller: a sweep whose policy probe gave no usable
// answer for the whole table may have missed a process of the pod. A
// delete of a pod the daemon holds then says so and keeps a record, the startup
// reap keeps the pod marked or remembered, a create over a marked pod is refused
// with the mark kept, and a create that failed keeps the pod dir. A probe that
// fails for one process only is logged and changes nothing for them, as one that
// answers for every process (podSweepResult.inDoubt says why).
// TestDeleteThatCouldNotLookKeepsTheDoubt covers a delete of a pod that the
// daemon does not hold, which is stricter.
func TestBlindProbeIsDoubtInEveryCaller(t *testing.T) {
	const (
		podID   = "pod-blind"
		pgid    = 4242
		first   = 3001 // liveGroups' first spawn
		oneLeft = "the pod was deleted, but 1 of its processes may still be running"
		// A pod's owner reads it, so it names no cause, path or pid.
		refusal = "create pod pod-blind: runtime: the pod's earlier processes could not be looked for, so one may still be alive"
	)
	type rig struct {
		rt     *Runtime
		g      *liveGroups
		podDir string
		// setProbe installs the probe under test.
		setProbe func()
		doubt    bool
	}
	records := func(t *testing.T, rt *Runtime) []podProcRecord {
		t.Helper()
		recs, _, err := rt.listPodProcRecords()
		if err != nil {
			t.Fatal(err)
		}
		return recs
	}
	// wantRecord checks that the pod has the one record of group id, marked as
	// said, in doubt, and none otherwise.
	wantRecord := func(t *testing.T, r rig, id int, marked bool) {
		t.Helper()
		recs := records(t, r.rt)
		if !r.doubt {
			if len(recs) != 0 {
				t.Errorf("records = %+v, want none", recs)
			}
			return
		}
		if len(recs) != 1 || recs[0].Pgid != id || recs[0].Unswept != marked {
			t.Errorf("records = %+v, want group %d's with unswept %v", recs, id, marked)
		}
	}
	writeRecord := func(t *testing.T, rt *Runtime, unswept bool) {
		t.Helper()
		if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: pgid, StartUnixNano: 1, Unswept: unswept}); err != nil {
			t.Fatal(err)
		}
	}
	dirKept := func(t *testing.T, r rig) bool {
		t.Helper()
		_, err := os.Lstat(r.podDir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}
	callers := []struct {
		name string
		run  func(t *testing.T, r rig)
	}{
		{"delete of a pod the daemon holds", func(t *testing.T, r rig) {
			mustCreatePod(t, r.rt, hostBinBox(r.rt, podID))
			r.setProbe()
			want := ""
			if r.doubt {
				want = oneLeft
			}
			assertDeleteReply(t, r.rt, podID, want)
			// Not marked: the dir that a repeated sweep needs is gone.
			wantRecord(t, r, first, false)
		}},
		{"startup reap", func(t *testing.T, r rig) {
			writeRecord(t, r.rt, false)
			r.setProbe()
			if err := r.rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			wantRecord(t, r, pgid, true)
		}},
		{"startup reap of a pod with no usable record", func(t *testing.T, r rig) {
			// Debris of interrupted writes over the entry limit: the pod is
			// swept, and there is no record to mark.
			dir, err := r.rt.podReapDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			for i := range maxPodReapDirEntries + 1 {
				name := fmt.Sprintf("%d%s", 10000+i, podReapTmpSuffix)
				if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			r.setProbe()
			if err := r.rt.ReapOrphanedPods(); err != nil {
				t.Fatal(err)
			}
			if got := r.rt.unsweptRemembered(podID); got != r.doubt {
				t.Errorf("the pod is remembered as unswept = %v, want %v", got, r.doubt)
			}
		}},
		{"create over a marked pod", func(t *testing.T, r rig) {
			writeRecord(t, r.rt, true)
			r.setProbe()
			resp, err := r.rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(r.rt, podID)})
			if !r.doubt {
				assertCreated(t, resp, err)
				return
			}
			if !errors.Is(err, ErrPodNotSwept) {
				t.Fatalf("CreatePod = (%v, %v), want ErrPodNotSwept", resp, err)
			}
			if err.Error() != refusal {
				t.Errorf("refusal = %q, want exactly %q", err, refusal)
			}
			if got := r.g.spawned(); got != 0 {
				t.Errorf("%d groups spawned by a refused create, want none", got)
			}
			if !dirKept(t, r) {
				t.Error("the refused create removed the pod dir")
			}
			wantRecord(t, r, pgid, true)
		}},
		{"create that fails after a container started", func(t *testing.T, r rig) {
			r.setProbe()
			box := hostBinBox(r.rt, podID)
			box.Containers = []*runtimev1.Container{
				{Name: "c1", Image: "/bin/sleep"},
				{Name: "c2", Image: NativeImage, Command: []string{"/bin/sleep", markFailSpawn}},
			}
			resp, err := r.rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil || resp.GetFailureReason() != runtimev1.FailureReason_FAILURE_REASON_SPAWN {
				t.Fatalf("CreatePod = (%v, %v), want a SPAWN failure", resp, err)
			}
			if got := dirKept(t, r); got != r.doubt {
				t.Errorf("pod dir kept = %v, want %v", got, r.doubt)
			}
			if got := r.rt.unsweptRemembered(podID); got != r.doubt {
				t.Errorf("the pod is remembered as unswept = %v, want %v", got, r.doubt)
			}
			wantRecord(t, r, first, true)
		}},
	}
	for _, probe := range []struct {
		name string
		// fails are the processes whose policy queries fail.
		fails []int
		// same, when set, is the answer for every process of a host with more
		// than podProbeBlindFloor of them.
		same  *policyAnswer
		doubt bool
		// wantLogged is what the blind warning says, "" for no warning.
		wantLogged string
	}{
		{name: "every policy query fails", fails: []int{100, 101, 200, 300, 400, 500}, doubt: true, wantLogged: "every policy query failed"},
		{name: "no process answers as sandboxed", same: &unsandboxed, doubt: true, wantLogged: "no process on the host answers as sandboxed"},
		{name: "every process answers as sandboxed", same: &otherPodPolicy, doubt: true, wantLogged: "every process on the host answers as sandboxed"},
		{name: "the policy query fails for one running process", fails: []int{300}, wantLogged: "failed=1"},
		{name: "every process answers"},
	} {
		for _, caller := range callers {
			t.Run(caller.name+"/"+probe.name, func(t *testing.T) {
				g, h, logs := newLiveGroups(t), newMixHost(), &lockedBuffer{}
				if probe.same != nil {
					for i := range podProbeBlindFloor {
						h.procs[1000+i] = int64(1000 + i)
					}
				}
				rt := newTestRuntimeCfg(t, Config{Logger: slog.New(slog.NewTextHandler(logs, nil))}, Deps{
					Spawner:       g,
					Waiter:        g,
					SignalGroup:   g.signal,
					ProcGroup:     g.procGroup,
					ProcTable:     h.table,
					ProcStartTime: h.start,
					ProcSession:   h.session,
					KillProcess:   h.kill,
				})
				// Registered after the runtime, so it runs before rt.Close.
				t.Cleanup(g.exitAll)
				for _, dir := range []string{derivedRootfs(t, rt, podID), rt.podReapRoot()} {
					if err := os.MkdirAll(dir, 0o755); err != nil {
						t.Fatal(err)
					}
				}
				id, ok := rt.podIdentityFor(podID)
				if !ok {
					t.Fatal("no policy identity for a pod whose dir exists")
				}
				answers := podMix(id)
				for _, pid := range probe.fails {
					delete(answers, pid)
				}
				if probe.same != nil {
					for pid := range h.procs {
						answers[pid] = *probe.same
					}
				}
				caller.run(t, rig{
					rt: rt, g: g, podDir: id.anchor, doubt: probe.doubt,
					setProbe: func() { rt.policyProbe = fakeProbe(id, answers) },
				})
				if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
					t.Errorf("processes that are not the pod's left alive = %v, want all of them", got)
				}
				var warning string
				for line := range strings.Lines(logs.String()) {
					if strings.Contains(line, "pod descendant sweep is blind") {
						warning = line
						break
					}
				}
				if probe.wantLogged == "" && warning != "" || !strings.Contains(warning, probe.wantLogged) {
					t.Errorf("blind warning = %q, want one that says %q, or none for an empty one", warning, probe.wantLogged)
				}
			})
		}
	}
}

// TestHeldDeleteThatCannotIdentifySaysSo: the sweep of a delete tells the pod's
// processes by the pod dir and the reap store. When one is gone before the sweep or
// by its end, a process of the pod may have been missed, and the reply says so.
// It keeps no record for that: without the dir no later sweep can use one.
func TestHeldDeleteThatCannotIdentifySaysSo(t *testing.T) {
	const (
		podID   = "pod-unnamed"
		oneLeft = "the pod was deleted, but 1 of its processes may still be running"
	)
	remove := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	}
	for _, tc := range []struct {
		name string
		// setup runs between the create and the delete.
		setup      func(t *testing.T, rt *Runtime, id podIdentity)
		want       string
		wantLogged string
		// wantAlive are the pod's processes left after the delete.
		wantAlive []int
	}{
		{name: "the pod dir is gone", want: oneLeft, wantLogged: "pod descendant sweep skipped", wantAlive: []int{100, 101},
			setup: func(t *testing.T, _ *Runtime, id podIdentity) { remove(t, id.anchor) }},
		{name: "the reap store is gone", want: oneLeft, wantLogged: "pod descendant sweep skipped", wantAlive: []int{100, 101},
			setup: func(t *testing.T, _ *Runtime, id podIdentity) { remove(t, id.statCanary) }},
		{name: "the pod dir goes away during the sweep", want: oneLeft, wantLogged: "pod descendant sweep ended without the pod dir", wantAlive: []int{100, 101},
			setup: func(t *testing.T, rt *Runtime, id podIdentity) {
				rt.policyProbe = missingPathProbe(rt.policyProbe, nil)
				table := rt.procTable
				rt.procTable = func() ([]supervisor.ProcEntry, bool) {
					remove(t, id.anchor)
					return table()
				}
			}},
		{name: "every node is there", setup: func(*testing.T, *Runtime, podIdentity) {}},
		{name: "no policy probe is wired", wantAlive: []int{100, 101},
			setup: func(_ *testing.T, rt *Runtime, _ podIdentity) { rt.policyProbe = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, h, logs := newLiveGroups(t), newMixHost(), &lockedBuffer{}
			rt := newTestRuntimeCfg(t, Config{Logger: slog.New(slog.NewTextHandler(logs, nil))}, Deps{
				Spawner:       g,
				Waiter:        g,
				SignalGroup:   g.signal,
				ProcGroup:     g.procGroup,
				ProcTable:     h.table,
				ProcStartTime: h.start,
				ProcSession:   h.session,
				KillProcess:   h.kill,
			})
			// Registered after the runtime, so it runs before rt.Close.
			t.Cleanup(g.exitAll)
			mustCreatePod(t, rt, hostBinBox(rt, podID))
			id, ok := rt.podIdentityFor(podID)
			if !ok {
				t.Fatal("no policy identity for a created pod")
			}
			rt.policyProbe = fakeProbe(id, podMix(id))
			tc.setup(t, rt, id)

			assertDeleteReply(t, rt, podID, tc.want)

			if got := alive(h, 100, 101); !slices.Equal(got, tc.wantAlive) {
				t.Errorf("the pod's processes alive after the delete = %v, want %v", got, tc.wantAlive)
			}
			if got := alive(h, 200, 300, 400, 500); len(got) != 4 {
				t.Errorf("other processes alive after the delete = %v, want all of them", got)
			}
			if tc.wantLogged != "" && !strings.Contains(logs.String(), tc.wantLogged) {
				t.Errorf("the log does not say %q:\n%s", tc.wantLogged, logs.String())
			}
			recs, _, err := rt.listPodProcRecords()
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 0 {
				t.Errorf("records = %+v, want none", recs)
			}
		})
	}
}

// TestHeldDeleteOfAPodThatNeverRanIsClean: the first container of a node makes the
// reap store. A pod that never had a process and is deleted before that cannot be
// identified and has nothing to miss, so its delete is a plain success. The same
// missing store under a pod that had one, even one that no record and no
// container entry names, is no such proof.
func TestHeldDeleteOfAPodThatNeverRanIsClean(t *testing.T) {
	for _, tc := range []struct {
		name string
		// spawn starts the init, whose reap record cannot be written, and the
		// store is then lost.
		spawn bool
		want  string
	}{
		{name: "no container was ever spawned"},
		{name: "a container was spawned and the store is lost", spawn: true,
			want: "the pod was deleted, but 1 of its processes may still be running"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newInitStepFixture(t)
			if tc.spawn {
				var failWrites atomic.Bool
				failWrites.Store(true)
				failWritesOn(f.rt, &failWrites)
				resp, err := f.rt.StartContainer(context.Background(),
					&runtimev1.StartContainerRequest{PodId: initStepPodID, Container: "init"})
				if err != nil || resp.GetFailureReason() != runtimev1.FailureReason_FAILURE_REASON_SPAWN {
					t.Fatalf("StartContainer = (%v, %v), want a SPAWN failure", resp, err)
				}
				if got := f.g.spawned(); got != 1 || f.initTracked() {
					t.Fatalf("%d groups spawned, the init tracked = %v, want one that is not tracked", got, f.initTracked())
				}
				if err := os.RemoveAll(f.rt.podReapRoot()); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Lstat(f.rt.podReapRoot()); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("lstat of the reap store = %v, want none", err)
			}
			if _, ok := f.rt.podIdentityFor(initStepPodID); ok {
				t.Fatal("the pod has an identity although there is no reap store")
			}
			f.rt.policyProbe = fakeProbe(podIdentity{}, nil)

			assertDeleteReply(t, f.rt, initStepPodID, tc.want)
		})
	}
}

// TestDeleteAfterASkippedStartupReapSaysSo: when the reap store root could not be
// read at startup, nothing looked for what an earlier run left. For that whole
// run a delete of a pod the daemon does not hold says that the pod's processes
// could not be looked for, and keeps its dir, even once the root can be read
// again. Before the reap has run there is no such doubt.
func TestDeleteAfterASkippedStartupReapSaysSo(t *testing.T) {
	const (
		podID   = "pod-skipped-reap"
		unswept = "the pod was deleted, but its processes could not be looked for and may still be running"
	)
	for _, tc := range []struct {
		name string
		// reaped: the startup reap ran, over the unreadable root.
		reaped bool
		// readable: the root can be read again at the delete.
		readable bool
		want     string
	}{
		{name: "the root still cannot be read", reaped: true, want: unswept},
		{name: "the root can be read again", reaped: true, readable: true, want: unswept},
		{name: "the startup reap has not run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMixHost()
			rt, id, logs := sweepRigLogged(t, podID, h, podMix)
			// A file in the store root's place cannot be opened as a directory,
			// whoever runs the test.
			root := rt.podReapRoot()
			if err := os.Remove(root); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(root, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.reaped {
				if err := rt.ReapOrphanedPods(); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(logs.String(), "startup pod reap skipped") {
					t.Fatalf("the startup reap was not skipped:\n%s", logs.String())
				}
			}
			if tc.readable {
				if err := os.Remove(root); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(root, 0o700); err != nil {
					t.Fatal(err)
				}
			}

			for range 2 {
				assertDeleteReply(t, rt, podID, tc.want)
			}

			if _, err := os.Lstat(id.anchor); err != nil {
				t.Errorf("the pod dir was not kept: %v", err)
			}
			if s := h.signals(); len(s) != 0 {
				t.Errorf("signals %v sent by a delete that could not look", s)
			}
		})
	}
}

// TestCallsDuringTheSweepOfADeleteAreHeldOff: while the delete of an unswept pod
// sweeps, a second delete of the id waits for its answer, never taking a success
// it has not earned, and a create is refused, so the sweep cannot meet the
// processes of a new pod.
func TestCallsDuringTheSweepOfADeleteAreHeldOff(t *testing.T) {
	const podID = "pod-two-deletes"
	h := newMixHost()
	rt, _ := sweepRig(t, podID, h, podMix)
	if err := rt.ReapOrphanedPods(); err != nil {
		t.Fatal(err)
	}
	rt.rememberUnswept(podID)

	var reads atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	rt.procTable = func() ([]supervisor.ProcEntry, bool) {
		if reads.Add(1) == 1 {
			close(entered)
			<-release
		}
		return h.table()
	}
	letGo := sync.OnceFunc(func() { close(release) })
	t.Cleanup(letGo)
	type result struct {
		resp *runtimev1.DeletePodResponse
		err  error
	}
	first := make(chan result, 1)
	go func() {
		resp, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID})
		first <- result{resp, err}
	}()
	// The go test timeout is the guard against a delete that does neither.
	select {
	case <-entered:
	case r := <-first:
		t.Fatalf("first DeletePod = (%v, %v) before its sweep", r.resp, r.err)
	}

	// A wait under an ended context returns at once, and only a wait fails.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if resp, err := rt.DeletePod(ended, &runtimev1.DeletePodRequest{PodId: podID}); status.Code(err) != codes.Canceled {
		t.Errorf("second DeletePod during the sweep = (%v, %v), want it to wait and end with its context", resp, err)
	}
	resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(rt, podID)})
	if !errors.Is(err, errPodDirRemoving) {
		t.Errorf("CreatePod during the sweep = (%v, %v), want errPodDirRemoving", resp, err)
	}

	letGo()
	if r := <-first; r.err != nil || r.resp.GetError() != nil {
		t.Errorf("first DeletePod = (%v, %v), want success", r.resp, r.err)
	}
	if got := alive(h, 100, 101); len(got) != 0 {
		t.Errorf("the pod's processes %v outlived its delete", got)
	}
	assertNoMarks(t, rt)
}

// TestWaitingDeleteGetsTheDoubt: a second delete that waits for the sweep of the
// first gets the first one's reply, here that the pod's processes could not be
// looked for. It does not sweep for itself and is not told of a success.
func TestWaitingDeleteGetsTheDoubt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const podID = "pod-waited-doubt"
		rt, _ := sweepRig(t, podID, newMixHost(), podMix)
		if err := rt.ReapOrphanedPods(); err != nil {
			t.Fatal(err)
		}
		rt.rememberUnswept(podID)
		var reads atomic.Int32
		release := make(chan struct{})
		rt.procTable = func() ([]supervisor.ProcEntry, bool) {
			if reads.Add(1) == 1 {
				<-release
			}
			return nil, false
		}
		type result struct {
			resp *runtimev1.DeletePodResponse
			err  error
		}
		start := func() chan result {
			ch := make(chan result, 1)
			go func() {
				resp, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID})
				ch <- result{resp, err}
			}()
			synctest.Wait()
			return ch
		}
		first := start()
		if n := reads.Load(); n != 1 {
			t.Errorf("the first delete read the process table %d times, want it held in its first read", n)
		}
		second := start()
		select {
		case r := <-second:
			t.Errorf("second DeletePod = (%v, %v) during the first one's sweep, want it to wait", r.resp, r.err)
			second <- r
		default:
		}

		close(release)
		a, b := <-first, <-second
		if a.err != nil || a.resp.GetFailureReason() != runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS {
			t.Errorf("first DeletePod = (%v, %v), want the survivors reply", a.resp, a.err)
		}
		if b.err != nil || b.resp != a.resp {
			t.Errorf("second DeletePod = (%p, %v), want the first's own response %p", b.resp, b.err, a.resp)
		}
		if n := reads.Load(); n != podTableReads {
			t.Errorf("the process table was read %d times, want the %d tries of one sweep", n, podTableReads)
		}
		assertNoMarks(t, rt)
	})
}

// TestContainerStartKeepsAnUnsweptRecord: the prune before a container start
// takes the record of an empty group, but not one whose pod is still to be
// swept, so a later step of that start that fails has not lost it.
func TestContainerStartKeepsAnUnsweptRecord(t *testing.T) {
	const podID = "pod-prune"
	for _, tc := range []struct {
		name    string
		unswept bool
		want    []string
	}{
		{"swept", false, []string{}},
		{"unswept", true, []string{"4242.json"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, _ := sweepRig(t, podID, newMixHost(), podMix)
			rt.procGroup = func(int) ([]supervisor.ProcMember, bool) { return nil, true }
			if err := rt.writePodProcRecord(podProcRecord{PodID: podID, Container: "main", Pgid: 4242, StartUnixNano: 1, Unswept: tc.unswept}); err != nil {
				t.Fatal(err)
			}
			if err := rt.checkPodReapRoom(podID, "main"); err != nil {
				t.Fatal(err)
			}
			if got := reapEntryNames(t, rt, podID); !slices.Equal(got, tc.want) {
				t.Errorf("reap records after the prune = %v, want %v", got, tc.want)
			}
		})
	}
}

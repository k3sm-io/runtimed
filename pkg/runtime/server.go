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
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/runtimed/pkg/crilog"
	"k3sm.io/runtimed/pkg/files"
	"k3sm.io/runtimed/pkg/supervisor"

	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// CreatePod materializes and starts a PodBox. It is idempotent on pod id: a
// second call for a live pod returns the current status as a no-op. On failure it
// returns a structured google.rpc.Status plus a typed FailureReason; the RPC
// itself returns (response, nil) so the typed failure crosses the wire.
func (r *Runtime) CreatePod(ctx context.Context, req *runtimev1.CreatePodRequest) (*runtimev1.CreatePodResponse, error) {
	box := req.GetPod()
	if reason, err := r.validatePodBox(box); err != nil {
		return createFailure(reason, err), nil
	}

	r.mu.Lock()
	if existing, ok := r.pods[box.GetPodId()]; ok {
		r.mu.Unlock()
		return &runtimev1.CreatePodResponse{Status: r.podStatus(existing)}, nil
	}
	// A DeletePod is removing this pod's dir as untracked. It is an RPC error
	// rather than a create failure, so nothing about the pod is torn down; the
	// caller retries once the removal has ended.
	if r.removingDir[box.GetPodId()] {
		r.mu.Unlock()
		return nil, fmt.Errorf("create pod %s: %w", box.GetPodId(), errPodDirRemoving)
	}
	// One create per pod id at a time (see ErrPodCreateInFlight). It is an RPC
	// error rather than a create failure, so nothing the first create built is
	// torn down.
	if r.createClaims[box.GetPodId()] {
		r.mu.Unlock()
		r.log.Warn("not creating a pod while another create of it is in flight", "pod", box.GetPodId())
		return nil, &podCreateInFlightError{podID: box.GetPodId()}
	}
	r.createClaims[box.GetPodId()] = true
	// Deferred first so it runs last, after a failed create has removed its pod
	// dir: the next create of the id never starts while that removal runs.
	defer func() {
		r.mu.Lock()
		delete(r.createClaims, box.GetPodId())
		r.mu.Unlock()
	}()
	// Mark the create in flight until the pod is registered or has failed, so
	// the image GC never reads its half-built dir as an untracked one
	// (podUntracked).
	r.creating[box.GetPodId()]++
	r.mu.Unlock()
	registered := false
	defer func() {
		if !registered {
			r.mu.Lock()
			r.endCreatingLocked(box.GetPodId())
			r.mu.Unlock()
		}
	}()

	// A vm pod whose previous helper still runs, unowned, is not created
	// again: that would boot a second guest for one pod and remove the pod dir
	// the live guest shares. It is an RPC error rather than a create failure,
	// so nothing about the pod is torn down; the next daemon start decides the
	// helper (see ErrVMHelperUnadoptable).
	if err := r.refuseBesideUnadoptedHelper(box); err != nil {
		return nil, err
	}
	// A pod id whose startup sweep could not look is swept first, while its dir
	// still identifies its processes and before the guard below judges them.
	if err := r.sweepUnsweptPod(ctx, box.GetPodId()); err != nil {
		return nil, err
	}
	// The native counterpart: a recorded process group of this id that no
	// registered pod owns may still use the rootfs createPod writes into.
	// Refused here, as an RPC error, because a create failure below removes the
	// pod dir (see ErrPodGroupStillAlive).
	if err := r.refuseBesideLiveNativeGroup(box.GetPodId()); err != nil {
		return nil, err
	}

	// Also before createPod, and an RPC error for the same reason: a rootfs kept
	// from an earlier version may hold what the pod wrote at a claim's mount path.
	if err := r.clearOldClaimLayout(box); err != nil {
		return nil, err
	}

	existed := r.podDirExists(box.GetPodId())
	p, reason, err := r.createPod(ctx, box)
	if err != nil {
		r.log.Error("create pod failed", "pod", box.GetPodId(), "reason", reason.String(), "err", failureLogText(err))
		// This cleanup is also what clears an invalid reachability record the
		// create refused (image.ErrPodReferencesInvalid), so a retry starts
		// clean; a failure here leaves that record, so it is logged.
		//
		// A pod the unwind could not sweep keeps its dir too: the next create
		// sweeps first, and only the dir identifies the pod's processes. Any
		// earlier note on the pod id was cleared by sweepUnsweptPod above, so a
		// note here is this unwind's.
		if r.unsweptRemembered(box.GetPodId()) {
			r.log.Warn("keeping the directory of a pod that could not be created: its processes could not be looked for, so one may still run; the next create of the pod looks again first",
				"pod", box.GetPodId())
		} else if existed && refusedForVolumeShape(err) {
			r.log.Warn("keeping the directory an earlier run of the pod left; deleting the pod removes it", "pod", box.GetPodId())
		} else {
			r.removePodDirOrWarn(box.GetPodId())
		}
		r.releasePodArtifacts(ctx, box, 1)
		return createFailure(reason, err), nil
	}

	// Ephemeral containers the box already lists are recorded, not started:
	// this is a re-creation, and they are never restarted.
	p.mu.Lock()
	recordEphemeralNotStartedLocked(p)
	p.mu.Unlock()

	r.mu.Lock()
	r.pods[box.GetPodId()] = p
	r.endCreatingLocked(box.GetPodId())
	registered = true
	r.mu.Unlock()

	// Arm the memory sampler only NOW, after registration: armMemorySampler
	// refuses to arm a pod absent from r.pods (its anti-stranding guard), so
	// arming inside createPod would leave every limited pod unenforced.
	r.armMemorySampler(p)
	// Same ordering, same reason: the lease watcher refuses a pod absent
	// from r.pods, so arming it inside createVMPod would leave every vm pod
	// without a live transport address. It is a no-op for a host-process pod.
	r.armGuestLeaseWatcher(p)

	st := r.podStatus(p)
	r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_ADDED, st)
	return &runtimev1.CreatePodResponse{Status: st}, nil
}

// DeletePod gracefully stops the pod's containers and forgets it. Each container
// process group gets a SIGTERM → grace timer (raced against the kqueue
// reaper) → SIGKILL escalation; grace 0 is an immediate SIGKILL. The teardown is
// TWO-PHASE: the MAIN containers are stopped first (concurrently, as
// before), then any native sidecars in REVERSE start order with whatever REMAINS
// of the one pod-level grace budget (see resolveGrace / stopSidecars).
// Idempotent: deleting an unknown pod succeeds. One whose last sweep for its
// processes could not look (podUnswept) is swept again first, and answered as
// below when that does not settle it. A delete of a pod that another DeletePod is
// still tearing down or sweeping waits for it and returns its result, or the
// request's ctx error if ctx ends first: never a success the first has not earned
// yet. Its own grace period is not applied.
//
// A teardown that finished while something of the pod may still run answers
// with a nil gRPC error and a response whose Error is set
// (deletedWithSurvivors). It is the only structured error a DeletePodResponse
// carries. The pod is forgotten all the same, so a later delete of the id is
// usually the unknown-pod success and says nothing about those processes. A pod
// this daemon does not hold gets the same answer when its repeated sweep cannot
// look either or leaves something alive, and when its reap records cannot be read;
// the next delete tries again. When the startup reap was skipped because its store
// could not be read (podReapSkipped), every delete of a pod this daemon does not
// hold, a repeated one included, gets that answer until the daemon restarts.
func (r *Runtime) DeletePod(ctx context.Context, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	// Never let a reclaim request enter the normal live-pod teardown.
	if token, ok := strings.CutPrefix(req.GetPodId(), files.ReclaimPrefix); ok {
		uid, _, _ := strings.Cut(token, ":")
		removed := false
		if uid != "" && ctx.Err() == nil {
			removed, _ = r.tryRemoveUntrackedPodDir(ctx, uid, req.GetPodId())
		}
		if !removed {
			return nil, status.Error(codes.FailedPrecondition, "pod directory not reclaimed")
		}
		return &runtimev1.DeletePodResponse{}, nil
	}
	podID := req.GetPodId()
	r.mu.Lock()
	p, ok := r.pods[podID]
	td := r.deleting[podID]
	if ok {
		// Hold the UID until the last directory consumer has stopped.
		r.removingDir[podID] = true
		td = &podTeardown{started: time.Now(), done: make(chan struct{})}
		r.deleting[podID] = td
		delete(r.pods, podID)
	}
	var untracked *podTeardown
	if !ok && td == nil {
		// Recorded too, because it may sweep for the pod's processes: a repeated
		// delete waits for its answer.
		untracked = &podTeardown{started: time.Now(), done: make(chan struct{})}
		r.deleting[podID] = untracked
	}
	r.mu.Unlock()
	if !ok && td != nil {
		return td.wait(ctx, r.log, podID)
	}
	if !ok {
		var resp *runtimev1.DeletePodResponse
		err := errTeardownIncomplete(podID)
		defer func() { r.finishUntrackedDelete(podID, untracked, resp, err) }()
		// Idempotent. A pod this daemon does not hold (one not re-attached
		// after a restart) may still have an artifact hold; its delete ends it.
		r.releaseArtifactHolds(context.WithoutCancel(ctx), podID, 0)
		// It may still have its dir too, which nothing else would ever remove.
		// A pod whose last sweep could not look is swept again first. When that
		// does not settle it, the dir and the reap records stay for a later
		// sweep, and the caller is told, as it is after a teardown that left
		// something.
		_, doubt := r.tryRemoveUntrackedPodDir(context.WithoutCancel(ctx), podID, "")
		switch {
		case errors.Is(doubt, errPodUnswept), errors.Is(doubt, errPodReapStoreUnreadable):
			resp = deletedWithSurvivors("the pod was deleted, but its processes could not be looked for and may still be running")
		case errors.Is(doubt, errPodStillRunning):
			resp = deletedWithSurvivors("the pod was deleted, but some of its processes may still be running")
		default:
			resp = &runtimev1.DeletePodResponse{}
		}
		err = nil
		return resp, err
	}

	// Deferred with the incomplete result until the teardown returns, so a
	// panic in it (not recovered here) still retires the marks and never hands
	// a waiter a success.
	var resp *runtimev1.DeletePodResponse
	err := errTeardownIncomplete(podID)
	defer func() { r.finishTeardown(podID, td, resp, err) }()
	resp, err = r.teardownPod(ctx, p, req)
	return resp, err
}

// podTeardown is one DeletePod teardown in flight, or one delete of a pod this
// daemon does not hold, recorded in Runtime.deleting.
//
// A teardown step that never returns keeps the record: every later DeletePod of
// the id then ends with its own ctx error, never a false success, until the
// daemon restarts. A first caller whose ctx ends does not abandon the teardown:
// its graceful stops escalate to SIGKILL at once and every later step still
// runs.
//
// The map entry is read and written only under Runtime.mu. resp and err are
// written once, before done is closed, and read only after done is observed
// closed. A waiter holds no lock.
type podTeardown struct {
	started time.Time
	done    chan struct{}
	resp    *runtimev1.DeletePodResponse
	err     error
}

// wait returns the teardown's result once it has ended, or ctx's error as a
// gRPC status (DeadlineExceeded or Canceled) if ctx ends first.
func (td *podTeardown) wait(ctx context.Context, log *slog.Logger, podID string) (*runtimev1.DeletePodResponse, error) {
	select {
	case <-td.done:
		return td.resp, td.err
	case <-ctx.Done():
		log.Warn("a repeated delete ended before the pod's teardown in flight did",
			"pod", podID, "err", ctx.Err(),
			"inflight_for", time.Since(td.started).Round(time.Millisecond))
		return nil, status.FromContextError(ctx.Err()).Err()
	}
}

// errTeardownIncomplete is what the waiters of a teardown get when it did not
// return (it panicked).
func errTeardownIncomplete(podID string) error {
	return status.Errorf(codes.Internal, "teardown of pod %q did not complete", podID)
}

// finishTeardown retires td's marks and then releases its waiters with resp and
// err. The order matters: a waiter that returns can create the pod again at
// once, without being refused for a removal that has ended.
func (r *Runtime) finishTeardown(podID string, td *podTeardown, resp *runtimev1.DeletePodResponse, err error) {
	td.resp, td.err = resp, err
	r.mu.Lock()
	delete(r.removingDir, podID)
	delete(r.deleting, podID)
	r.mu.Unlock()
	close(td.done)
}

// finishUntrackedDelete is finishTeardown for the delete of a pod this daemon
// does not hold. It owns no removingDir mark, and a create in flight may have
// registered the pod meanwhile, so it retires nothing but its own entry.
func (r *Runtime) finishUntrackedDelete(podID string, td *podTeardown, resp *runtimev1.DeletePodResponse, err error) {
	td.resp, td.err = resp, err
	r.mu.Lock()
	if r.deleting[podID] == td {
		delete(r.deleting, podID)
	}
	r.mu.Unlock()
	close(td.done)
}

// teardownPod is DeletePod's teardown of p, which has already left r.pods.
func (r *Runtime) teardownPod(ctx context.Context, p *pod, req *runtimev1.DeletePodRequest) (*runtimev1.DeletePodResponse, error) {
	p.mu.Lock()
	// Close the pod to new process groups BEFORE anything is snapshotted. Every
	// spawn path re-checks this flag under p.mu immediately before it installs
	// its result (see pod.stopping / installSpawned), so from here on a start
	// that is already in flight kills its own process group instead of adding an
	// untracked one to a pod whose teardown has already decided what it will
	// signal.
	//
	// The memory sampler is NOT stopped here: the containers may run for the
	// whole grace, and the pod's limit holds for as long as they do.
	// stopHostPod cancels it once they have stopped. A vm pod has none.
	p.stopping = true
	p.mu.Unlock()

	grace := resolveGrace(req)

	// THE VM ROUTE. A vm pod has no containerProc to signal — its containers are
	// guest processes — so the two-phase mains/sidecars teardown below has
	// nothing to iterate and would silently do nothing, leaving the helper (and
	// its live machine) running for a pod the cluster has deleted. The whole
	// teardown for one is: stop the helper, which runs the graceful sequence
	// INSIDE the guest (agent Stop -> wait the budget -> halt the machine) and
	// then dies.
	//
	// ONE GRACE BUDGET. The helper was given this pod's grace at spawn
	// (-stop-grace) and the backend's escalation wait is never shorter than what
	// the helper will honour, so the daemon cannot SIGKILL a helper that is still
	// asking its guest to stop — the two-independently-clocked-timers power cut.
	if p.isVM() {
		// SUPERVISION IS CANCELLED FIRST, and the order is the opposite of the
		// host-process path's for a reason the live smoke found the hard way.
		//
		// The helper's exit is observed by TWO watchers: StopVM's own
		// GracefulStop, and watchVMHelperExit, which exists to fail a pod whose
		// machine died under it. They race, and cancelling afterwards lost that
		// race often enough to be the normal case — a plain `DeletePod` logged
		// "the vm host helper exited while its pod was running; the guest is
		// gone" and published a Failed status for a pod the operator had just
		// asked to delete. Contexts are monotonic, so cancelling BEFORE the stop
		// makes the watch's ctx check true by the time any exit can arrive: an
		// expected teardown can no longer be misread as a crash, deterministically
		// rather than by winning a race.
		//
		// Nothing is lost by stopping the event fold early: the pod is going
		// away, and its status is replaced with SUCCEEDED below.
		//
		// The log followers are the exception, held past the cancel. A container's
		// SIGTERM handler runs inside the stop, so its output has yet to cross,
		// and it belongs in the container's log as it does upstream. They end
		// after the stop, within what the grace leaves, and before the DELETED
		// publish and the close of their writers.
		stopBegan := time.Now()
		r.holdGuestLogFollowers(p)
		if p.cancel != nil {
			p.cancel()
		}
		// Read before the stop, which drops the backend's handle.
		helperDone, held := r.vmBackend.VMDone(req.GetPodId())
		stopErr := r.vmBackend.StopVM(ctx, req.GetPodId(), grace)
		if stopErr != nil {
			// Log and continue, exactly as the host path treats a failed stop: a
			// pod that will not die must never wedge its own deletion, and the
			// helper's record is kept for the next startup sweep.
			r.log.Warn("stop the vm host helper", "pod", req.GetPodId(), "err", stopErr)
		}
		// The helper's exit edge decides whether the guest is gone, not the
		// error: a stop whose SIGKILL was sent but whose exit was never seen
		// returns nil, and one that failed to signal a helper that exited anyway
		// returns an error.
		guestMayRun := stopErr != nil
		if held {
			select {
			case <-helperDone:
				guestMayRun = false
			default:
				guestMayRun = true
			}
		}
		r.finishGuestLogFollowers(p, r.guestStopLogDrainBound(grace-time.Since(stopBegan)))
		st := r.podStatus(p)
		st.Phase = runtimev1.PodPhase_POD_PHASE_SUCCEEDED
		r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_DELETED, st)
		// No network Teardown: podnet teardown is the provider's, because it owns
		// the guest's published lo0 alias and relay; runtimed never allocated
		// them, so calling it here would release something it never handed out.
		r.closeContainerLogs(p)
		r.removePodDirOrWarn(req.GetPodId())
		r.releasePodArtifacts(ctx, p.box, 0)
		if guestMayRun {
			r.log.Warn("a deleted vm pod's guest may still be running; reporting the delete as incomplete", "pod", req.GetPodId())
			return deletedWithSurvivors("the pod was deleted, but its virtual machine may still be running"), nil
		}
		return &runtimev1.DeletePodResponse{}, nil
	}

	// Read the phase BEFORE anything is stopped: SUCCEEDED here means every main
	// container exited 0 on its own, which is the one condition under which the
	// pod's Xcode build cache is published (stageXcodeCache). Once the stop below
	// signals a container, its exit no longer says whether the build succeeded.
	p.mu.Lock()
	succeeded := p.phase == runtimev1.PodPhase_POD_PHASE_SUCCEEDED
	p.mu.Unlock()
	var commitXcodeCache func()

	survivors := r.stopHostPod(ctx, p, hostStop{
		grace: grace,
		swept: func() {
			st := r.podStatus(p)
			st.Phase = runtimev1.PodPhase_POD_PHASE_SUCCEEDED
			r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_DELETED, st)
			// Release the pod's networking (with real IPAM behind the seam, its /32 lo0
			// alias — skipping this leaks one address of the 253/node pool per pod
			// churn). Best-effort log-and-continue: a teardown error never blocks the
			// delete (the startup reconcile sweeps any stragglers).
			if err := r.network.Teardown(req.GetPodId()); err != nil {
				r.log.Warn("network teardown", "pod", req.GetPodId(), "err", err)
			}
		},
		logsClosed: func() {
			// Stage the cache publish while the pod's home still exists: every
			// process of the pod is stopped and swept by now, so the tree is
			// quiescent.
			if dataVol, err := r.rootfsPath(p.box); err == nil {
				commitXcodeCache = r.stageXcodeCache(p.box, dataVol, succeeded)
			}
			// Limit: the dir goes even when the descendant sweep could not look.
			// Without it no later sweep can identify the pod's processes, so one
			// that was missed is then never found.
			r.removePodDirOrWarn(req.GetPodId())
			// Exposures are pod-lifetime but live outside the pod dir.
			r.removeExposures(p.box)
		},
	})
	r.releasePodArtifacts(ctx, p.box, 0)
	// The commit may wait (bounded, xcodecache.DefaultLockWait) on another
	// pod's checkout, so it never holds up the delete: the staged clone is
	// already independent of the pod directory removed above.
	if commitXcodeCache != nil {
		if run := r.xcodeCache.runCommit; run != nil {
			run(commitXcodeCache)
		} else {
			go commitXcodeCache()
		}
	}
	p.mu.Lock()
	shimDirs := p.shimDirs
	p.mu.Unlock()
	removeShimDirs(shimDirs)
	if survivors > 0 {
		r.log.Warn("processes of a deleted pod may still be running; reporting the delete as incomplete",
			"pod", req.GetPodId(), "processes", survivors)
		return deletedWithSurvivors("the pod was deleted, but %d of its processes may still be running", survivors), nil
	}
	return &runtimev1.DeletePodResponse{}, nil
}

// deletedWithSurvivors builds the DeletePodResponse of a teardown that ran to
// its end while a process or the guest of the pod may still be alive. It is a
// structured error in a successful RPC, not a gRPC error: the pod is gone from
// this runtime, so the delete must not be retried as one that did not happen.
// The reason, STOP_SURVIVORS, tells it from any other error; the code is Internal.
// The message can reach the pod's status, so it names no pid and no host path.
func deletedWithSurvivors(format string, args ...any) *runtimev1.DeletePodResponse {
	return &runtimev1.DeletePodResponse{
		Error:         rpcStatus(codes.Internal, format, args...),
		FailureReason: runtimev1.FailureReason_FAILURE_REASON_STOP_SURVIVORS,
	}
}

// hostStop configures stopHostPod for its caller.
type hostStop struct {
	// grace is the one pod-level budget: the mains are stopped within it and
	// the native sidecars get what remains. 0 is an immediate SIGKILL.
	grace time.Duration
	// swept, when set, runs after the tree sweep and before the log tails are
	// drained: DeletePod publishes DELETED and releases the network there.
	swept func()
	// logsClosed, when set, runs after the log writers close and before the
	// reap records are retired: DeletePod removes the pod dir there.
	logsClosed func()
	// ownCreate is set by a refused create's unwind: the one CreatePod in
	// flight for this pod id is the pod being stopped, not a new instance.
	ownCreate bool
}

// stopHostPod is the host-process pod stop, the one sequence DeletePod and a
// refused create (unwindRefusedCreate) both run, in this order: the mains, and
// a plain init container still running, are graceful-stopped concurrently
// with the pod's grace, then the native sidecars in reverse start
// order with the budget's remainder; the memory sampler and then supervision
// are cancelled; any process group that appeared since the snapshot is
// SIGKILLed; the exec sessions end;
// every container's process tree is swept; the log tails are drained and the
// writers closed; and the reap records are retired, keeping one for every
// process counted below (keepSurvivorRecords). The order is load-bearing, and
// each step says why.
//
// It sets p.stopping and p.sidecarTeardown under p.mu before the snapshot of
// what it will signal.
//
// It returns how many of the pod's processes may still be running: the
// survivors of the two sweeps, and a container's process whose exit was never
// observed and that the process table does not show gone. It is at least 1 when
// the descendant sweep could not look (podSweepResult.inDoubt), or when it could
// not identify the processes of a pod that may have had any
// (podSweepResult.unidentified).
func (r *Runtime) stopHostPod(ctx context.Context, p *pod, s hostStop) int {
	podID := p.box.GetPodId()

	// The ONE pod-level grace budget: anchor its deadline BEFORE the
	// mains are stopped so the sidecars that follow get only the REMAINDER.
	deadline := time.Now().Add(s.grace)

	p.mu.Lock()
	// Closed to new process groups before the snapshot. DeletePod has already
	// set it, at its top; a refused create sets it here.
	p.stopping = true
	signalled := make(map[*supervisor.Process]*containerProc, len(p.containers))
	mains := make([]*supervisor.Process, 0, len(p.containers))
	for _, cp := range p.containers {
		// Native sidecars are stopped in phase 2 below, in reverse start order
		// with the budget's remainder. A container with no process (a
		// never-spawned WAITING placeholder) has nothing to stop at all.
		if cp.sidecar() || cp.proc == nil {
			continue
		}
		// A plain init container's tracked entry with a process is the one
		// init step currently running, or one that already ended and is kept
		// for the tree sweep (finishInitStep). It is handled exactly as a main:
		// a running one is stopped with the pod's grace (SIGTERM, then SIGKILL
		// once the grace runs out), as the kubelet's pod kill stops every
		// running container, init containers included, and an ended one is
		// never signalled.
		signalled[cp.proc] = cp
		// A process that is already Done is never signalled, however it
		// ended: a StopContainer concluded it, it ran to completion on its own
		// (a finished Job container, a completed init), or it exited before a
		// refused create unwound. Its leader is reaped, so its pgid may already
		// name an unrelated process, and GracefulStop signals before it looks
		// at Done. It stays in `signalled` so the late sweep below skips it
		// too, whether or not its entry reads Terminated yet. What
		// its tree left behind (a daemonized child still in its group) is the
		// tree sweep's below, which signals only members proven ours by exact
		// instance and a group only while such a member is in it.
		if procDone(cp.proc) {
			continue
		}
		mains = append(mains, cp.proc)
	}
	sidecars := sidecarsLocked(p)
	for _, cp := range sidecars {
		if cp.proc != nil {
			signalled[cp.proc] = cp
		}
	}
	// Claim the sidecar teardown for THIS stop: the main exits phase 1 induces
	// would otherwise conclude the pod in watchContainerExit and trigger the
	// voluntary-completion teardown concurrently with phase 2 (a double stop).
	p.sidecarTeardown = true
	p.mu.Unlock()

	// Before the shims go: endExecSessions below needs what only they know.
	if noteShimSessions != nil {
		noteShimSessions(ctx, r, p)
	}

	// Phase 1: graceful-stop each MAIN container's process group, and a running
	// plain init's, concurrently: the per-PID grace timers start together, so a
	// multi-container pod shares one
	// effective grace window. GracefulStop only OBSERVES proc.Done (the kqueue
	// reaper stays the sole reaper) — an early voluntary exit skips the SIGKILL.
	var wg sync.WaitGroup
	// unobserved are the processes whose stop ended with no exit observed.
	// Phase 1's goroutines append under unobservedMu.
	var unobservedMu sync.Mutex
	var unobserved []*supervisor.Process
	for _, proc := range mains {
		pid := proc.PID()
		if pid <= 0 {
			continue
		}
		wg.Add(1)
		go func(proc *supervisor.Process, pid int) {
			defer wg.Done()
			escalated, observed, err := supervisor.GracefulStop(ctx, pid, s.grace, proc.Done(),
				termSignal, killSignal, proc.StopSignal(r.signalGroup), r.exitObservationGrace())
			if err != nil {
				r.log.Warn("graceful stop pod group", "pod", podID, "pid", pid, "err", err)
			}
			// Diagnostic: escalated=true means SIGKILL was sent, because the grace
			// timer fired (SIGTERM did NOT cause an exit) or SIGTERM could not be sent
			// (err above); escalated=false with no err means the process exited within
			// grace (SIGTERM honored). Localizes a slow delete to runtimed vs the caller.
			r.log.Info("pod container graceful-stop outcome",
				"pod", podID, "pid", pid, "grace", s.grace.String(), "escalated", escalated)
			// observed=false means the reaper did not report the exit within the
			// observation bound, so the p.cancel below CAN still preempt it and the
			// container's terminated status may read "context canceled" for a group
			// the daemon SIGKILLed. The cancel is never dropped for it (a pod whose
			// process refuses to die must not wedge teardown), so this line is the
			// only record that the status which follows is not trustworthy.
			if !observed {
				r.log.Warn("pod container exit not observed before teardown deadline",
					"pod", podID, "pid", pid, "bound", r.exitObservationGrace().String())
				unobservedMu.Lock()
				unobserved = append(unobserved, proc)
				unobservedMu.Unlock()
			}
		}(proc, pid)
	}
	wg.Wait()

	// Phase 2: stop the native sidecars in REVERSE start order with the
	// budget's remainder — mains first, then their support processes, mirroring
	// the kubelet's KEP-753 termination order. A remainder <= 0 (the mains ran
	// the budget out) is the immediate-SIGKILL path — which now includes the case
	// where a main's post-SIGKILL exit-observation wait ran past the budget: the
	// grace window is the workload's promise, and a main that had to be killed
	// and then waited for has already spent it.
	unobserved = append(unobserved, r.stopSidecars(ctx, podID, sidecars, deadline)...)

	// An exit that came after its own bound counts as observed. Read before the
	// cancel below, which closes Done for a process that still runs.
	unobserved = slices.DeleteFunc(unobserved, procDone)

	// Stop the memory sampler only now: until here a container could still be
	// running within its grace, and the pod's limit has to hold for it. The read
	// takes p.mu because armMemorySampler REPLACES memCancel at arbitrary runtime
	// (a RestartContainer re-exec re-arms it), so an unsynchronized read is a
	// data race that can cancel a stale sampler and strand the live one on a
	// deleted pod. armMemorySampler's own guard closes the other side: the pod
	// has left r.pods, so a concurrent arm is refused, and p.cancel below tears
	// down any sampler that slipped through (it is rooted at p.supCtx). It is nil
	// for a refused create, which never armed one.
	p.mu.Lock()
	memCancel := p.memCancel
	p.mu.Unlock()
	if memCancel != nil {
		memCancel()
	}

	// End the pod-lifetime supervision context AFTER the graceful stop: the reapers
	// have collected the real exits — GracefulStop now WAITS for each observation
	// (bounded by exitObservationGrace) rather than merely racing it, so canceling
	// here only unblocks any watchContainerExit drain-wait still in flight instead
	// of preempting a reaper mid-kill. It must NOT precede GracefulStop, or a
	// grace>0 container would be seen as exited and never SIGKILLed. Fired here it
	// mirrors p.memCancel: pod teardown, no leak. On the bound's expiry (logged
	// above) the cancel still fires: teardown must never hang on a process that
	// refuses to die.
	if p.cancel != nil {
		p.cancel()
	}

	// The snapshot above is a moment in time. Every install path now consults
	// p.stopping under p.mu — StartContainer, RestartContainer and the start
	// sequence all reach p.containers through installContainerLocked, which
	// refuses a stopping pod and leaves its caller to SIGKILL the group it was
	// holding — so no path in this daemon is expected to land a process here.
	//
	// The sweep stays anyway, as defense in depth: it is the backstop for a
	// FUTURE install path that writes p.containers without going through the
	// installer, and for a group that landed in the window between the snapshot
	// and p.stopping being observed. Re-read the list now that supervision is
	// cancelled and signal anything that appeared since — this is the last point
	// at which a process group belonging to this pod is still nameable, because
	// the durable reap records that would otherwise find it are removed at the
	// end of this call.
	p.mu.Lock()
	late := make([]*supervisor.Process, 0, len(p.containers))
	for _, cp := range liveContainersLocked(p) {
		if _, ok := signalled[cp.proc]; !ok {
			late = append(late, cp.proc)
			signalled[cp.proc] = cp
		}
	}
	p.mu.Unlock()
	for _, proc := range late {
		pid := proc.PID()
		if pid <= 0 {
			continue
		}
		r.log.Warn("SIGKILLing a container process that appeared during teardown",
			"pod", podID, "pid", pid)
		if _, _, err := supervisor.GracefulStop(context.WithoutCancel(ctx), pid, 0, proc.Done(),
			termSignal, killSignal, proc.StopSignal(r.signalGroup), r.exitObservationGrace()); err != nil {
			r.log.Warn("sigkill a late pod group", "pod", podID, "pid", pid, "err", err)
		}
		// Supervision is already cancelled, so an observed exit here proves
		// nothing: the process table decides below.
		unobserved = append(unobserved, proc)
	}

	// The pod's process trees must be empty when the pod is. macOS has no pid
	// namespace whose end kills everything a container started: a container's
	// SIGTERM goes to its init alone, and a child the init did not reap is
	// reparented to launchd and lives on. Each container's tree was swept when
	// its leader exited; sweep again unconditionally here (the exit sweep does
	// not run on a wait the cancel above cut short), after ending the exec
	// sessions, which lead their own groups. The memory sampler was cancelled
	// above, and a refused pod never had one armed, so no kill here can be read
	// as an OOM.
	r.endExecSessions(p)
	if endShimSessions != nil {
		endShimSessions(r, p)
	}
	survivors := r.sweepPodTrees(podID, p)
	// left is every process that may still run, by pid: a leader that ignores
	// SIGKILL is both unobserved and a survivor of its own tree's sweep.
	left := map[int]struct{}{}
	for _, k := range survivors {
		for _, m := range k.survivors {
			left[m.Pid] = struct{}{}
		}
	}
	// The group signals and the tree sweep above cannot reach a process that
	// called setsid and whose parent then exited: launchd is its parent and it
	// leads its own group. It still runs under this pod's Seatbelt policy, which
	// is how this sweep finds it (poddescendants.go). It gets whatever remains
	// of the pod's grace between SIGTERM and SIGKILL. It runs before the reap
	// records are retired and before DeletePod removes the pod dir, which the
	// identity probe names. What it leaves alive is recorded by exact instance
	// for the next startup reap, because nothing can identify it by policy
	// once the pod dir is gone.
	remaining := time.Until(deadline)
	if remaining < 0 {
		remaining = 0
	}
	swept := r.sweepPodDescendants(ctx, podID, podSweep{
		grace: remaining,
		mayProceed: func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			// A different instance under this id, registered or being
			// created, has the same policy: stop rather than touch it.
			own := 0
			if s.ownCreate {
				own = 1
			}
			q, live := r.pods[podID]
			return (!live || q == p) && r.creating[podID] <= own
		},
	})
	for _, m := range swept.survivors {
		left[m.pid] = struct{}{}
	}
	leaders := r.notShownGone(unobserved)
	for _, pid := range leaders {
		left[pid] = struct{}{}
	}
	r.keepSurvivorRecords(podID, survivors, signalled, leaders, swept)
	if s.ownCreate && swept.inDoubt() {
		// The pod id is likely to be created again, and a process that left its
		// group may still run: the next create must sweep first
		// (sweepUnsweptPod). CreatePod keeps the pod dir on this note, because
		// the sweep identifies the pod's processes by it. Noted before the
		// records are written, so that no exit watcher removes a marked one.
		// With no container process there is no record to mark, and the note,
		// which ends with this daemon run, is all there is.
		r.rememberUnswept(podID)
		for pgid, k := range survivors {
			k.unswept = true
			survivors[pgid] = k
		}
	}

	if s.swept != nil {
		s.swept()
	}
	// Release the container log files, AFTER the stop above: the pumps have had
	// the pod's whole grace budget to flush the dying children's final output,
	// and a Writer closed earlier would take that output with it. The FILES stay
	// — runtimed never deletes one that holds output — so the node can still read a deleted pod's
	// logs until its own GC removes the tree.
	//
	// The log pumps copy the containers' output into the CRI log files and
	// finish with a final drain after the reap, so wait for them (bounded)
	// before the writers close and the dir goes.
	r.awaitLogTails(p)
	r.closeContainerLogs(p)
	if s.logsClosed != nil {
		s.logsClosed()
	}
	// Drop the pod's reap records: its groups were just SIGKILL-escalated above,
	// so the durable records (stored outside the pod dir, so removePodDir does
	// not touch them) have served their purpose, except those that lead the
	// next startup reap to a process that may still run (keepSurvivorRecords).
	r.retirePodReapRecords(podID, survivors)
	// A pod that could not be identified may have left a process too. The one
	// exception is a pod that never had a process, on a node with no reap store:
	// it cannot be identified because no container has made the store yet. The
	// missing store alone does not say so, since one can be lost.
	p.mu.Lock()
	ran := p.spawned || p.adopted
	p.mu.Unlock()
	unnamed := swept.unidentified && !swept.unwired
	if unnamed && !ran {
		if _, err := os.Lstat(r.podReapRoot()); errors.Is(err, fs.ErrNotExist) {
			unnamed = false
		}
	}
	if (swept.inDoubt() || unnamed) && len(left) == 0 {
		// An empty result of such a sweep is no evidence that nothing is left:
		// report the one process that may be, as notShownGone does for a leader.
		return 1
	}
	return len(left)
}

// notShownGone returns the pids of procs that a fresh read of the process table
// does not show gone. A table that is not wired or cannot be read shows
// nothing, so every pid is returned. A zombie is gone.
func (r *Runtime) notShownGone(procs []*supervisor.Process) []int {
	if len(procs) == 0 {
		return nil
	}
	var entries []supervisor.ProcEntry
	readable := false
	if r.procTable != nil {
		entries, readable = r.procTable()
	}
	var out []int
	for _, proc := range procs {
		pid := proc.PID()
		if !readable || slices.ContainsFunc(entries, func(e supervisor.ProcEntry) bool {
			return e.Pid == pid && !e.Zombie
		}) {
			out = append(out, pid)
		}
	}
	return out
}

// sweepPodTrees sweeps the process tree of every container process p holds
// (supervisor.Process.KillTree), concurrently, and returns the survivors by the
// pgid their reap record is filed under.
func (r *Runtime) sweepPodTrees(podID string, p *pod) map[int]keptSurvivors {
	p.mu.Lock()
	cps := make([]*containerProc, 0, len(p.containers))
	for _, cp := range p.containers {
		if cp.proc != nil {
			cps = append(cps, cp)
		}
	}
	p.mu.Unlock()
	var mu sync.Mutex
	keep := map[int]keptSurvivors{}
	var wg sync.WaitGroup
	for _, cp := range cps {
		wg.Add(1)
		go func(cp *containerProc) {
			defer wg.Done()
			res := cp.proc.KillTree()
			if len(res.Survivors) == 0 {
				return
			}
			mu.Lock()
			keep[cp.proc.PID()] = keptSurvivors{container: cp.name, leaderStart: cp.leaderStart, survivors: reapSurvivors(res.Survivors)}
			mu.Unlock()
		}(cp)
	}
	wg.Wait()
	if len(keep) > 0 {
		r.log.Warn("a deleted pod's process tree has survivors; their reap records are kept for the next sweep", "pod", podID, "containers", len(keep))
	}
	return keep
}

// keepSurvivorRecords adds to keep, the tree sweep's survivors by the pgid of
// their record, what the pod stop's other two checks found, so the retirement
// keeps a record of each and the next startup reap finishes the job:
//
//   - leaders are the pids of container processes whose exit was not observed.
//     Each is its group's leader, so its own record, with the leader start
//     written at spawn, already names it. One whose group is seen empty is gone
//     after all, and gets no record: watchContainerExit drops it on the same
//     evidence.
//   - descendants run under the pod's policy in no group or tree of its
//     containers, so nothing says which container started them. They are named
//     as survivors in one record: the lowest-numbered one already kept, else
//     that of the container with the lowest pgid. They must be named, not left
//     to the startup reap's own policy sweep, which needs the pod dir this stop
//     is about to remove.
//
// A descendant whose session cannot be read is recorded with none. The reap
// signals no such process, but the create guard still refuses beside it.
//
// When the descendant sweep could not look (inDoubt), one record is kept even if
// it names no survivor: its absence would say that the pod left nothing.
//
// procs are the pod's container processes. It must run before the pod dir and
// the records are removed.
func (r *Runtime) keepSurvivorRecords(podID string, keep map[int]keptSurvivors, procs map[*supervisor.Process]*containerProc, leaders []int, swept podSweepResult) {
	byPgid := make(map[int]*containerProc, len(procs))
	for proc, cp := range procs {
		if pgid := proc.PID(); pgid > 1 {
			byPgid[pgid] = cp
		}
	}
	for _, pgid := range leaders {
		cp, known := byPgid[pgid]
		if _, kept := keep[pgid]; kept || !known {
			continue
		}
		if members, ok := r.procGroup(pgid); ok && len(members) == 0 {
			continue
		}
		keep[pgid] = keptSurvivors{container: cp.name, leaderStart: cp.leaderStart}
	}

	named := map[podMember]bool{}
	for _, k := range keep {
		for _, s := range k.survivors {
			named[podMember{pid: s.Pid, start: s.StartUnixNano}] = true
		}
	}
	var unnamed []podMember
	for _, m := range swept.survivors {
		if !named[m] {
			unnamed = append(unnamed, m)
		}
	}
	add := r.descendantSurvivors(unnamed)
	if len(add) == 0 && (!swept.inDoubt() || len(keep) > 0) {
		return
	}
	pgid := 0
	for id := range keep {
		if pgid == 0 || id < pgid {
			pgid = id
		}
	}
	if pgid == 0 {
		for id := range byPgid {
			if pgid == 0 || id < pgid {
				pgid = id
			}
		}
	}
	if pgid == 0 {
		if len(add) > 0 {
			r.log.Warn("no container process group to record a deleted pod's surviving processes under; the next daemon start will not find them",
				"pod", podID, "count", len(add))
		}
		return
	}
	k, kept := keep[pgid]
	if !kept {
		cp := byPgid[pgid]
		k = keptSurvivors{container: cp.name, leaderStart: cp.leaderStart}
	}
	k.survivors = append(k.survivors, add...)
	keep[pgid] = k
}

// closeContainerLogs closes every container's CRI log file handle. It is called
// once, at the end of a pod's teardown, and never at a container's exit: a
// forked grandchild can outlive its parent holding the pipe, and closing the
// file at the parent's exit would make that output fail its write — which, by
// the write-failure policy, would close the pipe on a process that is still
// legitimately writing.
//
// It closes the HANDLE, not the FILE: the log stays on disk for the node to read
// and to delete. runtimed deletes no log file that holds output.
func (r *Runtime) closeContainerLogs(p *pod) {
	p.mu.Lock()
	writers := make([]*crilog.Writer, 0, len(p.containers)+len(p.guestLogs))
	for _, cp := range p.containers {
		if cp.logw != nil {
			writers = append(writers, cp.logw)
		}
	}
	for _, w := range p.guestLogs {
		writers = append(writers, w)
	}
	p.mu.Unlock()
	for _, w := range writers {
		if err := w.Close(); err != nil {
			r.log.Warn("close container log", "pod", p.box.GetPodId(), "path", w.Path(), "err", err)
		}
	}
}

// resolveGrace computes the SIGTERM→SIGKILL window for a DeletePod. It takes the
// request's grace_period_seconds LITERALLY, as the apis contract defines it: a
// value of 0 (or less) is an IMMEDIATE kill (SIGKILL, no SIGTERM), and any
// positive value is the window. There is no fallback to the pod's
// PodBox.termination_grace_period_seconds: the caller resolves the pod's grace
// (the kubelet's own division of labour, where the CRI runtime takes the stop
// timeout literally), and proto3 cannot tell an unset field from an explicit 0,
// so a fallback here would make the contract's immediate kill unreachable. The
// pod-default meaning of 0 belongs only to RPCs whose own contract promises it
// (see podDefaultGrace).
//
// The resolved value is ONE pod-level budget shared by the whole teardown:
// the MAIN containers are stopped first, concurrently, against the full
// budget; then the native sidecars are stopped in REVERSE start order with
// whatever REMAINS of it (elapsed time subtracted; a remainder <= 0 is the
// immediate-SIGKILL path). Sidecars never extend the pod's grace. The same rule
// governs voluntary completion (watchContainerExit), where the mains exited on
// their own and the sidecars start with the pod's configured grace.
func resolveGrace(req *runtimev1.DeletePodRequest) time.Duration {
	secs := req.GetGracePeriodSeconds()
	if secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// podDefaultGrace resolves the SIGTERM→SIGKILL window for a stop whose contract
// defines 0 as "use the pod's grace": secs if non-zero, else the pod's
// PodBox.termination_grace_period_seconds; a resolved 0 means an IMMEDIATE kill
// (no SIGTERM). Used by RestartContainer and StopContainer, whose proto docs
// define that meaning, and by runtimed's internal teardowns that want the pod
// default. DeletePod does NOT use it: its 0 is literal (see resolveGrace).
func podDefaultGrace(secs int64, p *pod) time.Duration {
	if secs == 0 {
		secs = p.box.GetTerminationGracePeriodSeconds()
	}
	if secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// UpdatePod applies an in-place spec change: labels, annotations, and an
// append to ephemeral_containers. Any other field change is NOT_UPDATABLE
// (requires recreate), and so is removing or changing an ephemeral container.
//
// The contract for labels and annotations is unchanged: UpdatePod never
// materializes, so an update never re-resolves ConfigMap/Secret/
// ServiceAccount-token data for a running pod. RefreshProjectedVolumes does, on
// its own path (the updatable field set itself is updatableOnly's; the contract
// is pinned by TestUpdatePodNeverMaterializes and
// TestRefreshProjectedVolumesIsItsOwnPath).
//
// # The request box is never adopted
//
// Only labels, annotations and the appended ephemeral containers are copied
// into the stored box. Everything an ephemeral container runs under — the
// signature policy, the pod security context, the volumes, the compiled
// profile — is the pod's create-time value, whatever the request carries, so
// an append cannot weaken the pod it joins. See ephemeral.go.
//
// The compare, the refusals (vm, stopping, terminated, bad or taken names) and
// the reservation all happen under one hold of p.mu; the image work happens
// after it is released, and each new container is installed through the same
// stopping-checked installer every spawn uses.
func (r *Runtime) UpdatePod(_ context.Context, req *runtimev1.UpdatePodRequest) (*runtimev1.UpdatePodResponse, error) {
	box := req.GetPod()
	if box.GetPodId() == "" {
		return &runtimev1.UpdatePodResponse{
			Error:         rpcStatus(codes.InvalidArgument, "pod_id is required"),
			FailureReason: runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
		}, nil
	}
	r.warnRetiredRootfsField(box)
	r.mu.Lock()
	p, ok := r.pods[box.GetPodId()]
	r.mu.Unlock()
	if !ok {
		// A pod still being created is not registered yet, so it lands here
		// too: nothing can be appended to a pod that does not exist yet.
		return &runtimev1.UpdatePodResponse{
			Error:         rpcStatus(codes.NotFound, "pod %s not found", box.GetPodId()),
			FailureReason: runtimev1.FailureReason_FAILURE_REASON_NOT_FOUND,
		}, nil
	}

	p.mu.Lock()
	if reason, err := updatableOnly(p.box, box); err != nil {
		p.mu.Unlock()
		return &runtimev1.UpdatePodResponse{
			Error:         rpcStatus(codes.FailedPrecondition, "%s", err.Error()),
			FailureReason: reason,
		}, nil
	}
	appends, _ := ephemeralAppends(p.box, box)
	var starts []*containerProc
	if len(appends) > 0 {
		var refused *ephemeralRefusal
		if starts, refused = reserveEphemeralLocked(p, appends); refused != nil {
			p.mu.Unlock()
			return &runtimev1.UpdatePodResponse{
				Error:         rpcStatus(refused.code, "update %s: %v", box.GetPodId(), refused.err),
				FailureReason: refused.reason,
			}, nil
		}
	}
	p.box.Labels = box.GetLabels()
	p.box.Annotations = box.GetAnnotations()
	p.mu.Unlock()

	for _, cp := range starts {
		r.startEphemeral(p, cp)
	}

	st := r.podStatus(p)
	r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_MODIFIED, st)
	return &runtimev1.UpdatePodResponse{Status: st}, nil
}

// GetPodStatus returns a single point-in-time PodStatus.
func (r *Runtime) GetPodStatus(_ context.Context, req *runtimev1.GetPodStatusRequest) (*runtimev1.GetPodStatusResponse, error) {
	r.mu.Lock()
	p, ok := r.pods[req.GetPodId()]
	r.mu.Unlock()
	if !ok {
		return &runtimev1.GetPodStatusResponse{
			Error: rpcStatus(codes.NotFound, "pod %s not found", req.GetPodId()),
		}, nil
	}
	return &runtimev1.GetPodStatusResponse{Status: r.podStatus(p)}, nil
}

// WatchPodStatus streams PodStatus snapshots: the current state immediately, then
// every transition. pod_id empty watches all pods on the node.
func (r *Runtime) WatchPodStatus(req *runtimev1.WatchPodStatusRequest, stream grpc.ServerStreamingServer[runtimev1.PodStatusEvent]) error {
	ctx := stream.Context()
	ch, cancel := r.broker.subscribe(req.GetPodId())
	defer cancel()

	// Emit current snapshot(s) immediately on subscribe.
	for _, st := range r.snapshotStatuses(req.GetPodId()) {
		if err := stream.Send(&runtimev1.PodStatusEvent{
			Type:   runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_ADDED,
			Status: st,
		}); err != nil {
			return err
		}
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-ch:
			if !ok {
				return nil
			}
			if err := stream.Send(ev); err != nil {
				return err
			}
		}
	}
}

// GetLogs is UNIMPLEMENTED, on every route, by design.
//
// A container's output is on DISK, in the CRI log file named by
// ContainerStatus.log_path, and the node reads it from there — the same split
// the kubelet and containerd have upstream, where the kubelet opens the file
// containerd wrote and no log ever crosses the CRI socket. runtimed is the
// writer: it opens the file, appends to it, and reopens it when the node
// rotates it (ReopenContainerLog). It reads no log file and retains no copy of
// one, so it has nothing to stream.
//
// The RPC stays on the wire for contract stability, and answers with the one
// thing a caller can act on: where the bytes actually are. Returning an empty
// stream instead would look like a container that produced nothing, which is
// the one answer a log reader must never be given wrongly.
//
// The vm route is refused too, and for the same reason rather than a weaker
// one: a vm pod's containers write into the SAME file, appended by the
// per-container guest log follower this daemon runs against the guest agent's
// own Logs stream (guest.go). So the file is authoritative for a vm pod as
// well, and a second, divergent answer served live out of the guest would be a
// different story about the same container.
func (r *Runtime) GetLogs(req *runtimev1.GetLogsRequest, _ grpc.ServerStreamingServer[runtimev1.LogEntry]) error {
	return status.Errorf(codes.Unimplemented,
		"container logs are on disk at ContainerStatus.log_path; the node reads them (pod %s, container %s)",
		req.GetPodId(), req.GetContainer())
}

// ReopenContainerLog closes and reopens a container's CRI log file at the same
// path — the runtime half of log rotation.
//
// The node renames the live file aside and then calls this. Until it lands the
// open descriptor keeps appending into the RENAMED inode, so nothing is lost in
// the window; afterwards a fresh file exists at the original path. runtimed
// performs no rotation of its own and decides nothing about when one happens:
// the sizes, the file counts, the compression and the deletions are all the
// node's, and this verb is the only thing it needs from the writer.
//
// A container that is not running is refused with FailedPrecondition, matching
// containerd: its file is closed and complete, and reopening it would create an
// empty file at a path the node is about to prune.
func (r *Runtime) ReopenContainerLog(ctx context.Context, req *runtimev1.ReopenContainerLogRequest) (*runtimev1.ReopenContainerLogResponse, error) {
	// The vm fork FIRST, before any containerProc lookup — the same shape
	// StartContainer and RestartContainer take, and for the same reason: a vm
	// pod's containers are guest processes with no host containerProc, so the
	// lookup below cannot answer for one at all and would report NotFound for a
	// container that exists. Its log file is written on THIS host, by the
	// container's guest log follower, so the reopen is a host operation too
	// (reopenGuestLog).
	if p, ok := r.lookupPod(req.GetPodId()); ok && p.isVM() {
		if err := r.reopenGuestLog(p, req.GetContainer()); err != nil {
			return nil, err
		}
		return &runtimev1.ReopenContainerLogResponse{}, nil
	}
	p, cp, err := r.lookupContainer(req.GetPodId(), req.GetContainer())
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	running := cp.state.GetState().GetRunning() != nil
	w := cp.logw
	logPath := cp.state.GetLogPath()
	var conn *supervisor.ShimConn
	if cp.proc != nil {
		conn = cp.proc.Shim()
	}
	p.mu.Unlock()
	if conn != nil && running {
		if rerr := reopenViaShim(ctx, conn, logPath); rerr != nil {
			return nil, status.Errorf(codes.Internal, "reopen %s/%s: %v", req.GetPodId(), req.GetContainer(), rerr)
		}
		return &runtimev1.ReopenContainerLogResponse{}, nil
	}
	if w == nil || !running {
		return nil, status.Errorf(codes.FailedPrecondition,
			"reopen %s/%s: container is not running", req.GetPodId(), req.GetContainer())
	}
	if rerr := w.Reopen(); rerr != nil {
		return nil, status.Errorf(codes.Internal, "reopen %s/%s: %v", req.GetPodId(), req.GetContainer(), rerr)
	}
	return &runtimev1.ReopenContainerLogResponse{}, nil
}

// Exec, Attach, and PortForward (the bidi streaming RPCs) are implemented in
// exec.go: Exec re-enters the pod's confinement via the exec-shim; Attach
// follows a running container's output; PortForward proxies to the pod's lo0 IP.

// The RuntimeCondition Types GetRuntimeInfo advertises.
//
// These string VALUES are a CROSS-REPO WIRE CONTRACT carried as DATA. The proto's
// Conditions field is `repeated` and Type is a free string, so adding a capability
// needs NO proto change — but that also means nothing but these
// constants binds producer to consumer. k3sm's provider IMPORTS them, so a rename on
// either side becomes a COMPILE error instead of a node label that is silently,
// permanently absent. Never change a value; only ever add.
//
// The node labels k3sm derives from them (for orientation only — the mapping is
// k3sm's, not runtimed's): VMBackendAvailable drives k3sm.io/virtualization, and the
// two Rosetta conditions drive the k3sm.io/rosetta{,-linux} pair, the guest one
// composed as VMBackendAvailable AND RosettaGuestAvailable.
const (
	// ConditionSandboxBackend reports the health of the confinement backend that
	// runs host-process pods. It is the one condition mirrored into the response's
	// Healthy field: a false SandboxBackend means pods would run unconfined, which
	// runtimed refuses.
	ConditionSandboxBackend = "SandboxBackend"
	// ConditionVMBackendAvailable reports whether this host can run the vm
	// RuntimeClass (Virtualization.framework isSupported AND the
	// com.apple.security.virtualization entitlement — the SAFE probe that never
	// boots a VM).
	ConditionVMBackendAvailable = "VMBackendAvailable"
	// ConditionRosettaHostAvailable reports whether this host can translate
	// darwin/amd64 MACH-O payloads via Rosetta 2 (the NATIVE host-process spine's
	// capability).
	ConditionRosettaHostAvailable = "RosettaHostAvailable"
	// ConditionRosettaGuestAvailable reports whether a Linux GUEST on this host
	// could translate linux/amd64 ELF payloads via Rosetta for Linux (the vm
	// backend's capability).
	ConditionRosettaGuestAvailable = "RosettaGuestAvailable"
)

// GetRuntimeInfo reports the daemon version + health for the provider handshake.
func (r *Runtime) GetRuntimeInfo(ctx context.Context, _ *runtimev1.GetRuntimeInfoRequest) (*runtimev1.GetRuntimeInfoResponse, error) {
	healthy := r.backend.Available()
	cond := runtimev1.ConditionStatus_CONDITION_STATUS_TRUE
	reason := "Available"
	msg := fmt.Sprintf("sandbox backend %q available", r.backend.Name())
	if !healthy {
		cond = runtimev1.ConditionStatus_CONDITION_STATUS_FALSE
		reason = "Unavailable"
		msg = fmt.Sprintf("sandbox backend %q unavailable (pods would run unconfined; refusing)", r.backend.Name())
	}
	// VMBackendAvailable advertises whether this host can run the vm RuntimeClass
	// (Virtualization.framework isSupported + the com.apple.security.virtualization
	// entitlement — the SAFE probe on r.vmBackend, which never boots a VM). k3sm
	// reads it at node bring-up to label the node truthfully (k3sm.io/virtualization),
	// so a VZ-incapable node is not silently offered as vm-schedulable. Carried as
	// an additive RuntimeCondition Type — no proto change.
	vmCond := runtimev1.ConditionStatus_CONDITION_STATUS_FALSE
	vmReason := "Unavailable"
	vmMsg := "vm backend unavailable (Virtualization.framework unsupported or process unentitled); vm-RuntimeClass pods fail closed"
	if r.vmBackend != nil && r.vmBackend.Available() {
		vmCond = runtimev1.ConditionStatus_CONDITION_STATUS_TRUE
		vmReason = "Available"
		vmMsg = fmt.Sprintf("vm backend %q available", r.vmBackend.Name())
	}
	conditions := []*runtimev1.RuntimeCondition{
		{
			Type:    ConditionSandboxBackend,
			Status:  cond,
			Reason:  reason,
			Message: msg,
		},
		{
			Type:    ConditionVMBackendAvailable,
			Status:  vmCond,
			Reason:  vmReason,
			Message: vmMsg,
		},
		// The two Rosetta capability conditions are ADDITIVE — they are appended
		// to, never a replacement for, the two above. Their values were
		// computed once in New and are immutable, so this handler only stamps them
		// into fresh proto messages; a probe that reported UNAVAILABLE is a
		// capability absence, NOT a handshake failure, so err stays nil.
		r.rosettaHost.condition(ConditionRosettaHostAvailable),
		r.rosettaGuest.condition(ConditionRosettaGuestAvailable),
	}
	// The pressure-kill condition is appended only in its degraded state (New's
	// self-check failed). It does not touch Healthy: an unmarked pod is still a
	// confined pod; what is lost is the victim preference under memory exhaustion.
	if c := pressureKillCondition(r.pressureKill); c != nil {
		conditions = append(conditions, c)
	}
	// Likewise appended only while degraded, and not touching Healthy.
	if c := r.processInfo.condition(); c != nil {
		conditions = append(conditions, c)
	}
	// Likewise appended only while degraded, and not touching Healthy: pods
	// still run; what stops is the release of the artifacts they held.
	if c := r.artifactHoldsCondition(ctx); c != nil {
		conditions = append(conditions, c)
	}
	return &runtimev1.GetRuntimeInfoResponse{
		RuntimeName:    RuntimeName,
		RuntimeVersion: r.cfg.RuntimeVersion,
		ApiVersion:     apiVersion,
		Healthy:        healthy,
		Conditions:     conditions,
		// GPU facts, stamped fresh from the immutable observation New
		// made. ALWAYS present on a daemon that can probe: the apis contract reads
		// an absent gpu as "this daemon does not report GPU facts", which is a
		// different fact from a host with no usable GPU, and collapsing the two
		// would advertise a GPU resource on nodes that have none.
		Gpu: gpuFactsProto(r.gpuFacts),
	}, nil
}

// findContainer returns the named container's proc, or the sole container if name
// is empty, or nil.
func (r *Runtime) findContainer(p *pod, name string) *containerProc {
	p.mu.Lock()
	defer p.mu.Unlock()
	if name == "" && len(p.containers) == 1 {
		return p.containers[0]
	}
	for _, cp := range p.containers {
		if cp.name == name {
			return cp
		}
	}
	return nil
}

// createFailure builds a CreatePodResponse carrying a structured failure. A
// first start's failure that carries a fixed client sentence publishes it
// through startErrorReply, as StartContainer and RestartContainer do; CreatePod
// has already logged the full error once.
func createFailure(reason runtimev1.FailureReason, err error) *runtimev1.CreatePodResponse {
	return &runtimev1.CreatePodResponse{
		Error:         rpcStatus(failureCode(err), "%s", startErrorReply(stageCreate, err)),
		FailureReason: reason,
	}
}

// failureCode maps a pod/container start failure to its gRPC code: a PodBox the
// caller wrote wrongly is InvalidArgument, everything else is the daemon's
// problem. It is shared by CreatePod and StartContainer so one failure does not
// get two codes depending on which verb hit it.
func failureCode(err error) codes.Code {
	if errors.Is(err, errInvalidPodBox) {
		return codes.InvalidArgument
	}
	return codes.Internal
}

// rpcStatus builds a google.rpc.Status with a gRPC code and formatted message.
func rpcStatus(code codes.Code, format string, args ...any) *rpcstatus.Status {
	return &rpcstatus.Status{
		Code:    int32(code),
		Message: fmt.Sprintf(format, args...),
	}
}

// awaitLogTails waits, up to one shared drain-grace bound, for every container
// process's log tails to finish their final drain. Called with no lock held.
func (r *Runtime) awaitLogTails(p *pod) {
	p.mu.Lock()
	edges := make([]<-chan struct{}, 0, len(p.containers))
	for _, cp := range p.containers {
		if cp.proc != nil {
			edges = append(edges, cp.proc.LogsDrained())
		}
	}
	p.mu.Unlock()
	deadline := time.Now().Add(r.drainGraceDuration())
	for _, ch := range edges {
		if !waitClosed(ch, deadline) {
			r.log.Warn("container log tail still running at pod teardown; its last output may be lost", "pod", p.box.GetPodId())
			return
		}
	}
}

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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"

	guestv1 "k3sm.io/apis/guest/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// watchGuestContainerEvents subscribes to a vm pod's guest-agent ContainerEvents
// stream and folds every event into that pod's container statuses until the
// stream ends or ctx is cancelled.
//
// the KILL-reason FORK. This is the only source of OOMKilled for a vm
// pod. The kill happens in the guest kernel's cgroup, which the host cannot
// observe at all: the host's proc_pid_rusage sampler can see the vmhost helper's
// footprint and nothing inside the guest, so a host-derived OOMKilled for a vm
// pod would be a guess dressed as a kernel fact — and upstream treats OOMKilled
// as the pod's own fault (it restarts it and counts it against a Job's backoff).
// oomKill therefore refuses vm pods outright (see pod.go) and this stream is
// what fills the gap.
//
// It is the vm pod's own supervision goroutine, started by the vm-pod ASSEMBLY
// (createVMPod, via the live-boot path) and rooted at the
// pod-lifetime supCtx like every other per-pod goroutine. A stream error is
// returned, not retried here: the caller owns the pod's lifecycle and is the
// only thing that knows whether a dead agent means "restart the watch" or "the
// VM is gone".
func (r *Runtime) watchGuestContainerEvents(ctx context.Context, p *pod) error {
	podID := p.box.GetPodId()
	conn, err := r.dialGuest(podID)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	stream, err := guestv1.NewGuestAgentClient(conn).
		ContainerEvents(ctx, &guestv1.ContainerEventsRequest{PodId: podID})
	if err != nil {
		return guestStreamError("events", podID, err)
	}
	for {
		ev, rerr := stream.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil // the guest closed the stream
			}
			return guestStreamError("events", podID, rerr)
		}
		if ev.GetExited() != nil && !r.awaitGuestLogDrain(ctx, p, ev.GetContainer()) && ctx.Err() == nil {
			// The exit is folded anyway: holding a terminated container's
			// state on a guest that cannot serve its logs would hide the exit
			// itself. What was not drained may still arrive, late.
			r.log.Warn("folding a vm container's exit before its output reached the log file",
				"pod", podID, "container", boundGuestMessage(ev.GetContainer()), "waited", vmExitLogDrainWait)
		}
		r.applyGuestContainerEvent(p, ev)
	}
}

// applyGuestContainerEvent folds one guest-agent container event into p's
// guest-container statuses, re-derives the POD phase from them
// (recomputeVMPhaseLocked) and publishes the resulting status.
//
// untrusted DATA. The event names a container, and the name is resolved against
// what this POD declared — an undeclared name is dropped, not created — so the
// status map a guest can grow is bounded by the pod's own container count and a
// guest cannot invent a container the cluster never scheduled. The event's own
// timestamp is ignored in favour of a host stamp for the same reason vmPodStats
// host-stamps its sample: a guest-chosen time on a host status is a guest-chosen
// ordering. The exit code and signal are taken verbatim — the guest legitimately
// owns them (it ran the process), exactly as the exec route relays an exit code.
func (r *Runtime) applyGuestContainerEvent(p *pod, ev *guestv1.ContainerEvent) {
	name := ev.GetContainer()
	spec := declaredContainerSpec(p.box, name)
	if spec == nil {
		r.log.Warn("dropping a guest container event for an undeclared container",
			"pod", p.box.GetPodId(), "container", boundGuestMessage(name))
		return
	}
	started, exited := ev.GetStarted(), ev.GetExited()
	if (started == nil) == (exited == nil) {
		// The union requires exactly one arm; neither (or an unknown future arm)
		// is not an event this build can fold.
		return
	}
	at := nowProto()
	// persist is the start of a run this fold observed first, recorded beside
	// the helper once p.mu is released (vmContainerStartStore).
	var persist *sandbox.VMContainerStart

	p.mu.Lock()
	st := p.guestContainerLocked(name, spec.GetImage())
	if started != nil && guestReplacementStartLocked(p, name, st, started.GetPid()) {
		// The in-guest restart's replacement: the previous run becomes
		// last_termination_state and the count advances, in this one hold of
		// p.mu, so no observer sees one without the other.
		foldGuestRestartLocked(p, st, name, started.GetPid(), at)
		persist = &sandbox.VMContainerStart{Pid: started.GetPid(), StartUnixNano: at.AsTime().UnixNano()}
	} else if started != nil {
		// The container id is minted once, on the first start, and then only
		// carried: a container that never started has none (as upstream), and a
		// re-read of the status must never see it change.
		if st.GetContainerId() == "" {
			st.ContainerId = guestContainerID(p.box.GetPodId(), name, started.GetPid(), at.AsTime().UnixNano())
		}
		if w := p.guestLogs[name]; w != nil {
			st.LogPath = w.Path()
		}
		// A start of a run the host already knows is a replay, and keeps that
		// run's start, or the container would read as restarted at every
		// replay: a resubscribe repeating the running instance (same guest
		// pid), or the snapshot an adopting daemon's first subscription
		// receives for the run its predecessor folded and persisted (the
		// seed). Any other start is a new run, stamped now and persisted.
		prevPid, seen := p.guestPIDs[name]
		seed, seeded := p.guestSeededStarts[name]
		switch {
		case st.GetState().GetRunning().GetStartedAt() != nil && seen && prevPid == started.GetPid():
		case seeded && seed.Pid == started.GetPid():
			// The guest pid is a weak run identity: a restart that reused the
			// pid while no daemon watched keeps the old start (cosmetic only).
			if seed.StartUnixNano > at.AsTime().UnixNano() {
				// The host clock stepped back since the seed was recorded: a
				// future startedAt is never published. The clamp is persisted,
				// so the next restart keeps it.
				st.State = &runtimev1.ContainerState{Running: &runtimev1.ContainerStateRunning{StartedAt: at}}
				persist = &sandbox.VMContainerStart{Pid: started.GetPid(), StartUnixNano: at.AsTime().UnixNano()}
				break
			}
			st.State = &runtimev1.ContainerState{Running: &runtimev1.ContainerStateRunning{
				StartedAt: timestamppb.New(time.Unix(0, seed.StartUnixNano)),
			}}
		default:
			st.State = &runtimev1.ContainerState{Running: &runtimev1.ContainerStateRunning{StartedAt: at}}
			persist = &sandbox.VMContainerStart{Pid: started.GetPid(), StartUnixNano: at.AsTime().UnixNano()}
		}
		st.Ready = true
	} else {
		term := &runtimev1.ContainerStateTerminated{
			ExitCode:   exited.GetExitCode(),
			Signal:     exited.GetSignal(),
			FinishedAt: at,
			Reason:     guestTerminationReason(exited),
		}
		// An exit can be the first event the host ever folds for a container:
		// the host subscribes to the guest's event stream only after the guest
		// is ready, so a container that ran and exited inside that window
		// arrives as a bare Exited (the late-subscribe fold). It still RAN, and
		// upstream a container that ran always has an id — the logs handler
		// refuses a terminated container without one — so the id is minted here
		// when the start never minted it. ContainerExited carries no pid, so the
		// pid input is 0; the host-stamped exit time keeps the id unique per
		// incarnation. StartedAt stays nil: no start was observed, and an
		// invented start time would be a lie the status could not take back.
		if st.GetContainerId() == "" {
			st.ContainerId = guestContainerID(p.box.GetPodId(), name, 0, at.AsTime().UnixNano())
			if w := p.guestLogs[name]; w != nil {
				st.LogPath = w.Path()
			}
		}
		carryGuestIdentityLocked(st, term)
		st.State = &runtimev1.ContainerState{Terminated: term}
		st.Ready = false
		if exited.GetOomKilled() {
			// The pod-level latch, set from the one source that can observe a guest
			// cgroup OOM. It mirrors the host spine's p.oomKilled, which only the host
			// sampler sets — and which oomKill refuses to set for a vm pod.
			p.oomKilled = true
		}
	}
	delete(p.guestAwaitingReplay, name)
	delete(p.guestSeededStarts, name)
	if started != nil {
		if p.guestPIDs == nil {
			p.guestPIDs = map[string]int32{}
		}
		p.guestPIDs[name] = started.GetPid()
	}
	// The POD phase follows its containers, exactly as the host spine's
	// watchContainerExit calls recomputePhaseLocked after recording an exit.
	// Without this the fold updated container_statuses and nothing else, so a vm
	// pod whose only container had run to completion reported terminated
	// containers under a phase that was still whatever createVMPod stamped — and
	// the provider, which never overrides a non-terminal runtime verdict with a
	// terminal one, fell through to Pending. `kubectl` then showed STATUS
	// Completed against phase Pending forever: a Job never finished, a
	// restartPolicy:Never pod was never collected, and nothing anywhere said why.
	recomputeVMPhaseLocked(p)
	p.mu.Unlock()

	// Outside p.mu (the re-entrancy rule; podStatus takes it again). Every folded
	// event is a real status change — a container started, or terminated with a
	// code — so each one is published: WatchPodStatus is the provider's only
	// event-driven notice that a vm pod moved, and a terminal transition it never
	// hears is a pod that only a resync would ever correct.
	r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_MODIFIED, r.podStatus(p))

	if persist != nil {
		if store, ok := r.vmBackend.(vmContainerStartStore); ok {
			if err := store.RecordVMContainerStart(p.box.GetPodId(), name, *persist); err != nil {
				r.log.Warn("cannot persist a vm container's start; after a daemon restart it will report the restart's replay time",
					"pod", p.box.GetPodId(), "container", name, "err", err)
			}
		}
	}
}

// guestRestart is one in-guest RestartContainer in flight for a vm container:
// the claim restartGuest takes, and what the ContainerEvents fold needs to turn
// the replacement's start into a restart. Its fields are written under pod.mu
// before the guest is asked, and read under pod.mu by the fold.
type guestRestart struct {
	// instance is the restart count the replacement runs as, chosen by
	// containerLogInstance, so the count and the log file name agree.
	instance int32
	// wasRunning is whether the container was running when the restart was
	// asked for: its exit was then this restart's kill, which the previous run's
	// terminated state records as such, as the host spine does.
	wasRunning bool
	// reason is the request's restart reason, recorded on that state.
	reason string
	// done is closed when the fold consumes the restart.
	done chan struct{}
}

// guestReplacementStartLocked reports whether a started event for name is the
// replacement an in-guest restart is waiting for. It is when a restart is in
// flight and the event names a new instance: the container is not folded as
// running (its old instance's exit was folded first), or it is but under another
// pid (the old exit was lost to a stream gap). A started event repeating the
// running instance's pid is a resubscribe replaying what the fold already knows,
// and must not count as a restart. Caller holds p.mu.
func guestReplacementStartLocked(p *pod, name string, st *runtimev1.ContainerStatus, pid int32) bool {
	if p.guestRestarts[name] == nil {
		return false
	}
	if st.GetState().GetRunning() == nil {
		return true
	}
	prev, seen := p.guestPIDs[name]
	return !seen || prev != pid
}

// foldGuestRestartLocked records the replacement of a restarted vm container:
// the run being replaced becomes last_termination_state, the restart count
// becomes the instance the restart chose, and the replacement is running under
// a new container id and its own log file. It concludes the restart's claim.
// Caller holds p.mu.
//
// The previous run's terminated state is the one the guest's exit event already
// folded, with the identity carryGuestIdentityLocked put on it. When the restart
// killed a running instance, its reason is the host spine's "Killed" (or
// "Completed" for a clean exit) with the request's reason as the message, which
// is what lastTerminationState records for a native container; an OOMKilled the
// guest reported stands. An exit the fold never saw is recorded as unknown, never
// as a success nobody observed.
func foldGuestRestartLocked(p *pod, st *runtimev1.ContainerStatus, name string, pid int32, at *timestamppb.Timestamp) {
	rs := p.guestRestarts[name]
	prev := st.GetState().GetTerminated()
	if prev == nil {
		prev = &runtimev1.ContainerStateTerminated{
			ExitCode:   exitCodeUnknown,
			Reason:     ExitStatusUnknownReason,
			FinishedAt: at,
		}
		carryGuestIdentityLocked(st, prev)
	} else if rs.wasRunning && prev.GetReason() != "OOMKilled" {
		prev.Reason = "Completed"
		if prev.GetExitCode() != 0 || prev.GetSignal() != 0 {
			prev.Reason = "Killed"
		}
		prev.Message = rs.reason
	}
	st.LastTerminationState = &runtimev1.ContainerState{Terminated: prev}
	st.RestartCount = rs.instance
	st.ContainerId = guestContainerID(p.box.GetPodId(), name, pid, at.AsTime().UnixNano())
	if w := p.guestLogs[name]; w != nil {
		st.LogPath = w.Path()
	}
	st.State = &runtimev1.ContainerState{Running: &runtimev1.ContainerStateRunning{StartedAt: at}}
	st.Ready = true
	delete(p.guestRestarts, name)
	close(rs.done)
}

// recomputeVMPhaseLocked updates a vm pod's phase from its guest containers'
// states — the vm spine's counterpart to recomputePhaseLocked, which cannot
// serve here because it walks p.containers and a vm pod has none (its containers
// are guest processes, so their statuses arrive over ContainerEvents and live in
// p.guestContainers). Caller holds p.mu.
//
// MAINS ONLY, like the host spine. The accounting walks the pod's DECLARED main
// containers (box.containers) rather than the folded status map, which is what
// makes the two absent cases distinguishable: a main with no status yet has not
// started, while an init container's status must never conclude the pod. Init
// containers run to completion before any main starts, so counting them would
// report Succeeded for a pod whose real workload had not begun. A failed init
// is not lost by the exclusion: the guest tears the machine down when one exits
// non-zero, and watchVMHelperExit fails the pod. Native sidecars need no
// exclusion either: a sidecar is an init container with restartPolicy Always,
// declared in box.init_containers and never in box.containers, so walking the
// declared mains already leaves it out — and a sidecar that is still running
// (as it is meant to be) can never hold a finished pod at Running.
//
// RESTART POLICY IS NOT READ, deliberately. PodBox carries no pod-level
// restartPolicy at all (only the container-level KEP-753 field, which on the
// vm path marks an init container as a sidecar and nothing more), and runtimed
// performs no exit-driven restarts on either spine.
// The policy lives with the provider, whose derivePhase de-escalates a
// restartable termination back to Running before it ever consults this verdict.
// So this function states one fact — what the containers did — and reporting
// Failed for a crash-looping restartPolicy:Always pod is the provider's job to
// re-read, not this function's to pre-empt.
//
// It never lowers a pod to Pending. Pending is the pod's initial value and means
// "not started"; the provider treats it as authoritative and short-circuits on
// it, so synthesizing one for a pod whose containers are merely half-reported
// would make a running pod read as unstarted for the width of a stream fold.
// When nothing is decidable the phase is left exactly as it was.
func recomputeVMPhaseLocked(p *pod) {
	// A pod-level verdict outranks the container accounting. failVMPod is the
	// only writer of p.reason on this spine, and it records WHY the machine died
	// — a fact no container status carries. It also synthesizes a terminated
	// state for every container it found running, so a bare recompute would
	// agree with it; the guard exists for the event that arrives from the
	// dying guest AFTER it, which must not de-escalate a failed pod back to
	// Running. An in-guest restart cannot legitimately land after it either: the
	// pod-level verdict means the machine is gone, so there is no guest left to
	// start a replacement in.
	if p.reason != "" && (p.phase == runtimev1.PodPhase_POD_PHASE_FAILED ||
		p.phase == runtimev1.PodPhase_POD_PHASE_SUCCEEDED) {
		return
	}
	mains := p.box.GetContainers()
	if len(mains) == 0 {
		return
	}
	anyRunning, allTerminated, anyFailed := false, true, false
	for _, c := range mains {
		st := p.guestContainers[c.GetName()]
		if st.GetState().GetRunning() != nil {
			anyRunning = true
			allTerminated = false
			continue
		}
		term := st.GetState().GetTerminated()
		if term == nil {
			// Either no event for this container has been folded yet, or it is in
			// a waiting state: not running, and not something that can conclude
			// the pod.
			allTerminated = false
			continue
		}
		// A signal is a failure even when the code reads zero — a SIGKILLed
		// container did not succeed. This matches the provider's own
		// (ExitCode != 0 || Signal != 0) reading, so the two ends of the seam
		// cannot disagree about what "completed" means.
		if term.GetExitCode() != 0 || term.GetSignal() != 0 {
			anyFailed = true
		}
	}
	switch {
	case anyRunning:
		// Upstream never reports a terminal phase while a container runs,
		// whatever a sibling did.
		p.phase = runtimev1.PodPhase_POD_PHASE_RUNNING
	case allTerminated && anyFailed:
		p.phase = runtimev1.PodPhase_POD_PHASE_FAILED
	case allTerminated:
		p.phase = runtimev1.PodPhase_POD_PHASE_SUCCEEDED
	}
	// The remaining shape — no main running, some terminated, some not yet
	// reported — is deliberately no change. It is a fold in progress, not a
	// verdict, and the next event resolves it.
}

// guestContainerID derives a vm container's opaque container id, the vm
// spine's counterpart to podProcRecord.containerID and in the same shape (hex
// sha256 over NUL-separated fields), so a consumer reads one id format whichever
// kernel ran the container.
//
// The inputs are the pod id, the container name, the guest-reported pid and the
// HOST-stamped start time of the Started event (or, for a container whose exit
// is the first event the host folds, pid 0 and the host-stamped exit time). None
// of them is re-derived on a status read: the id is computed once when the start
// (or that first exit) is folded and then stored
// on the status, so every later read (and the terminated state that copies it)
// sees the same value. The pid and start time make it unique per incarnation;
// the guest pid is a guest-side number that means nothing on the host, and the
// hash keeps it opaque all the same — nothing may parse the id back.
//
// Why the id matters at all: the embedder's kubelet-faithful logs handler, like
// upstream, refuses logs for a terminated container that carries no id, so
// without one `kubectl logs` on a finished vm Pod fails.
func guestContainerID(podID, container string, pid int32, startUnixNano int64) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		podID,
		container,
		strconv.FormatInt(int64(pid), 10),
		strconv.FormatInt(startUnixNano, 10),
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// carryGuestIdentityLocked copies a vm container's identity onto the terminated
// state that is about to replace its current one: the container id, the start
// time of the run being concluded, and the log file — exactly what
// terminatedLocked carries for a native container, since the terminated state is
// read as the identity of the run it reports. The caller holds p.mu and calls it
// BEFORE overwriting st.State, because the start time lives in the Running state.
func carryGuestIdentityLocked(st *runtimev1.ContainerStatus, term *runtimev1.ContainerStateTerminated) {
	term.ContainerId = st.GetContainerId()
	term.LogPath = st.GetLogPath()
	term.StartedAt = st.GetState().GetRunning().GetStartedAt()
}

// guestTerminationReason maps a guest exit onto the same reason strings the
// host-process path emits (watchContainerExit), so a consumer reads one
// vocabulary regardless of which kernel ran the container.
func guestTerminationReason(exited *guestv1.ContainerExited) string {
	switch {
	case exited.GetOomKilled():
		return "OOMKilled"
	case exited.GetExitCode() == 0 && exited.GetSignal() == 0:
		return "Completed"
	default:
		return "Error"
	}
}

// guestContainerLocked returns name's guest container status on p, creating it
// on first sight and recording the declaration order so the status list is
// stable across reads. The caller holds p.mu.
//
// image_id and image_pull are both stamped here, at creation, from the plan's
// host-side record of the image step, under the rule imagePullOutcomeLocked
// documents: the answer that was true when the container came to exist. A
// container the plan never resolved gets an empty image_id, never a guess.
func (p *pod) guestContainerLocked(name, image string) *runtimev1.ContainerStatus {
	if p.guestContainers == nil {
		p.guestContainers = map[string]*runtimev1.ContainerStatus{}
	}
	if st, ok := p.guestContainers[name]; ok {
		return st
	}
	st := &runtimev1.ContainerStatus{
		Name:      name,
		Image:     image,
		ImageId:   p.guestImagePulls[name].imageID,
		ImagePull: p.imagePullOutcomeLocked(name),
	}
	p.guestContainers[name] = st
	p.guestContainerOrder = append(p.guestContainerOrder, name)
	return st
}

// imagePullOutcomeLocked renders what this pod's plan recorded about name's
// image step, or nil when it recorded nothing. The caller holds p.mu.
//
// It is stamped when the status entry is CREATED and never recomputed, which is
// what makes the field's meaning the same on both spines: on the host spine the
// outcome describes the resolution behind the process the entry names, and here
// it describes the resolution behind the guest process the entry names — in both
// cases the answer that was true when the container came to exist. A vm pod
// re-pulls nothing during its life, so there is no later answer to overwrite it
// with.
//
// nil is the honest value for an unrecorded container, and it is reachable in
// exactly one way today: a guest event for a container the pod declared but the
// plan never resolved. That cannot happen through createVMPod — a vm image that
// fails to resolve fails the WHOLE pod before the machine is built, so a pod
// that exists has an outcome for every container it declared — but the fold must
// not invent a pulled=false for a container nobody pulled, because that is the
// "already present on machine" claim and it would be a fabrication.
func (p *pod) imagePullOutcomeLocked(name string) *runtimev1.ImagePullOutcome {
	rec, ok := p.guestImagePulls[name]
	if !ok {
		return nil
	}
	// A fresh message per entry: the plan's record is plain data, so nothing
	// here hands two statuses a pointer to one mutable proto.
	return &runtimev1.ImagePullOutcome{
		Pulled:   rec.pulled,
		Duration: durationpb.New(rec.duration),
	}
}

// declaredContainerSpec returns the pod's declaration of name, or nil when the
// pod declares no such container. Unlike vmContainerName it does not treat an
// empty name as "the sole container": a verb's selector may be elided by an
// operator, but an EVENT that does not say which container it is about is
// malformed, and resolving it to a guess would attribute a guest's exit — an
// OOMKilled, at that — to a container that may not have exited at all.
func declaredContainerSpec(box *runtimev1.PodBox, name string) *runtimev1.Container {
	if name == "" {
		return nil
	}
	for _, c := range box.GetInitContainers() {
		if c.GetName() == name {
			return c
		}
	}
	for _, c := range box.GetContainers() {
		if c.GetName() == name {
			return c
		}
	}
	return nil
}

// watchVMPodEvents keeps a vm pod's guest-container statuses fed for the pod's
// whole life, restarting the subscription when the stream ends.
//
// the RETRY IS this FUNCTION'S JOB, not watchGuestContainerEvents'. That function
// deliberately returns a stream error rather than retrying, because only the
// caller knows whether a dead agent means "resubscribe" or "the VM is gone" — and
// here the answer is knowable: the helper's exit watch owns "the VM is gone", so
// anything this loop sees while the helper is alive is a stream that should be
// re-established. Without the retry, one transient agent hiccup would silence a
// pod's container statuses — including its only source of OOMKilled — for the
// rest of its life, with nothing to indicate it had stopped listening.
//
// The delay between attempts is what keeps a guest whose agent is permanently
// wedged from spinning the daemon at the speed of a failed dial.
func (r *Runtime) watchVMPodEvents(ctx context.Context, p *pod) {
	podID := p.box.GetPodId()
	for {
		if err := r.watchGuestContainerEvents(ctx, p); err != nil {
			if ctx.Err() != nil {
				return // the pod is being torn down; not a failure
			}
			r.log.Warn("the guest container-event stream ended; resubscribing",
				"pod", podID, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(guestEventResubscribeDelay):
		}
	}
}

// guestEventResubscribeDelay paces the container-event resubscription. It is
// short enough that a transient agent restart costs at most one interval of
// missed events, and long enough that a permanently wedged guest costs one dial
// per second rather than a busy loop.
const guestEventResubscribeDelay = time.Second

// watchVMHelperExit fails a vm pod when its host helper dies after readiness.
//
// without it a pod wedges at running. Everything that reports a vm pod's health
// flows through the guest agent, and the agent is reached through the helper — so
// when the hypervisor dies, the guest panics, or the helper is killed, the pod's
// containers simply stop being updated and the pod sits Running forever with no
// host-side event. The kubelet analog is a container runtime noticing its own
// child exited; here the child IS the machine.
//
// It reports the pod failed with a fixed sentence (vmHostExitedMessage). The
// helper's retained output, the same evidence a pre-ready failure would have
// carried, goes to the daemon log only: its lines name host paths. It is read
// while the handle is still registered, because StopVM drops it. A clean daemon
// shutdown does not come through here: Close cancels supCtx first, and the ctx
// arm wins.
func (r *Runtime) watchVMHelperExit(ctx context.Context, p *pod) {
	podID := p.box.GetPodId()
	done, ok := r.vmBackend.VMDone(podID)
	if !ok {
		// No live helper is registered for a pod that just booted one: the only
		// way here is a concurrent teardown, which owns the pod's fate.
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-done:
	}
	// Re-check the teardown edge: a DeletePod stops the helper and cancels
	// supCtx, and the two are observed in an arbitrary order, so an expected
	// stop can arrive here as an exit. Reporting that as a crash would make
	// every vm pod deletion look like a failure.
	if ctx.Err() != nil {
		return
	}
	// The capability gate stops the helper on purpose and has already failed
	// the pod with the reason that matters; this exit is the stop it asked for.
	p.mu.Lock()
	refused := p.guestCapRefused
	p.mu.Unlock()
	if refused {
		return
	}
	r.log.Error("the vm host helper exited while its pod was running; the guest is gone",
		"pod", podID, "helper_output", helperOutputLogText(r.vmBackend.VMHelperOutput(podID)))
	r.failVMPod(p, "VMHostExited", vmHostExitedMessage)
}

// vmHostExitedMessage is what a client reads, on the pod and on each container
// it ended, when a vm pod's host helper exits under it.
const vmHostExitedMessage = "the vm host helper exited unexpectedly, so the pod's guest is gone; the daemon log has the cause"

// helperOutputLogCap bounds the helper output one daemon log line carries.
const helperOutputLogCap = 8 << 10

// helperOutputLogText bounds and quotes a vm host helper's output for the daemon
// log, so it stays one line. An output over helperOutputLogCap keeps its end,
// marked "..." in front: the last lines say why the helper died.
func helperOutputLogText(output string) string {
	if len(output) <= helperOutputLogCap {
		return image.QuoteBounded(output, helperOutputLogCap)
	}
	return "..." + image.QuoteBounded(output[len(output)-helperOutputLogCap:], helperOutputLogCap)
}

// failVMPod transitions a running vm pod to Failed and publishes the change.
//
// Every guest container still believed to be Running is terminated with the same
// reason, because a pod whose machine is gone cannot have a running container in
// it — and a status that left them Running would be read by the provider as a
// healthy pod behind a failed one, which is exactly the wedge this path exists to
// prevent. The publish happens outside p.mu (the re-entrancy rule).
func (r *Runtime) failVMPod(p *pod, reason, message string) {
	at := nowProto()
	p.mu.Lock()
	if p.phase == runtimev1.PodPhase_POD_PHASE_FAILED || p.phase == runtimev1.PodPhase_POD_PHASE_SUCCEEDED {
		p.mu.Unlock()
		return // already terminal; do not overwrite the first, more specific reason
	}
	p.phase = runtimev1.PodPhase_POD_PHASE_FAILED
	p.reason = reason
	p.message = message
	for _, name := range p.guestContainerOrder {
		st := p.guestContainers[name]
		// Only a container folded as Running is terminated here, and its id was
		// minted by that Started fold, so no container reaches carry below
		// without one. A container never seen Running never ran as far as the
		// host knows, keeps no id (as upstream), and is left as it is.
		if st == nil || st.GetState().GetRunning() == nil {
			continue
		}
		term := &runtimev1.ContainerStateTerminated{
			// Exit code 255 is the "terminated for a reason the runtime could
			// not observe" convention the host-process path uses for a
			// container whose status was never collected: the guest is gone, so
			// no real code exists and inventing 0 would read as success.
			ExitCode:   255,
			FinishedAt: at,
			Reason:     reason,
			Message:    message,
		}
		carryGuestIdentityLocked(st, term)
		st.State = &runtimev1.ContainerState{Terminated: term}
		st.Ready = false
	}
	p.mu.Unlock()
	r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_MODIFIED, r.podStatus(p))
}

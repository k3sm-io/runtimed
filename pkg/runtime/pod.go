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
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"k3sm.io/runtimed/internal/shadowexec"
	"k3sm.io/runtimed/pkg/crilog"
	"k3sm.io/runtimed/pkg/hostshare"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
	"k3sm.io/runtimed/pkg/volume"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// dyldInsertEnv is the environment variable carrying the DYLD insert library
// (the darwin-net DNS shim). CreatePod copies it from the PodBox annotation into
// every container's env so it survives through the exec-shim into the pod.
const dyldInsertEnv = "DYLD_INSERT_LIBRARIES"

// dyldInsertAnnotation is the PodBox annotation key whose value is the path to
// the DYLD insert dylib for the pod (set by the provider/darwin-net).
const dyldInsertAnnotation = "k3sm.io/dyld-insert-libraries"

// pod is the runtime's per-pod state.
//
// Concurrency: the parent Runtime.mu guards membership in Runtime.pods; pod.mu
// guards this pod's own mutable fields (phase, container procs, logs).
type pod struct {
	box     *runtimev1.PodBox
	profile string

	// backend is the sandbox backend sandbox.SelectBackend resolved for this pod,
	// not the one the PodBox requested. Recorded once by createPod; read on every
	// (re-)spawn including RestartContainer, which re-enters startContainer long
	// after CreatePod returned — hence it lives on the pod, not as a parameter.
	// image.PlatformPolicy.Backend derives from it, so a pull always runs under
	// the rung the pod is actually confined by. Immutable after createPod; a
	// zero value fails closed at the next pull (UNSPECIFIED has no platform
	// candidates).
	backend runtimev1.SandboxBackend

	// claims are the pod's bound claims, with the grants its profile was compiled
	// from; startContainer checks a container's claim subPaths against them. Nil
	// for a pod without one and for a vm pod. Immutable once the pod is built.
	claims []volume.Binding

	// execGates shares one signature gate among overlapping exec sessions of this
	// pod. It has its own lock: a gate runs codesign, far too long to hold mu.
	execGates execGateFlights

	// rootfsDir is the rootfs directory the last image was materialized into, so
	// an exec session's signing can require it. It is nil until this daemon
	// materializes one: a re-attached pod has none.
	rootfsDir atomic.Pointer[os.FileInfo]

	mu         sync.Mutex
	phase      runtimev1.PodPhase
	reason     string
	message    string
	podIP      string
	containers []*containerProc

	// stopping marks the pod as being torn down: DeletePod sets it under mu
	// BEFORE it snapshots the containers to stop, and it is never cleared (a pod
	// is deleted once). Every spawn path checks it under mu twice — before it
	// spawns, and again before it installs the result — because a spawn that
	// lands after the teardown's snapshot is signalled by nobody and reaped by
	// nobody: DeletePod iterates the snapshot, and the durable reap records the
	// startup sweep would collect it from are removed at the end of the same
	// call. The second check is the load-bearing one: the first only narrows the
	// window, while the install-time check is what turns a lost race into a
	// SIGKILL of the daemon's own new process group.
	stopping bool

	// spawned is set once this daemon is about to spawn a container process of the
	// pod, and never cleared: a container can leave containers (a completed init)
	// or never enter it (a spawn whose reap record could not be written). It can
	// be set for a spawn that then failed. A re-attached pod (adopted) had
	// processes without it.
	spawned bool

	// Memory metering/OOM state. oomKilled is set by the sampler before it
	// SIGKILLs the pod, so watchContainerExit records the OOMKilled reason.
	// memSampler/memCancel are nil only if arming was refused (an unregistered
	// pod); every pod is metered, and the sampler enforces an OOM threshold only
	// when the pod carries a memory limit — see armMemorySampler.
	oomKilled  bool
	memSampler *supervisor.MemorySampler
	memCancel  context.CancelFunc

	// vm-pod metering state, guarded by mu. A vm pod is metered
	// from the guest — memSampler/memCancel above are always nil for one
	// (armMemorySampler refuses a vm pod).
	//
	// guestStats is the outcome of the last on-demand guest-agent Stats call,
	// rendered as the GuestStatsConditionType pod condition so an omitted sample
	// is a stated fact rather than silence.
	guestStats guestStatsRecord
	// guestContainers holds the per-container statuses folded from the agent's
	// ContainerEvents stream — the only source of a vm pod's OOMKilled — keyed by
	// container name, with guestContainerOrder preserving first-sight order so
	// the reported list is stable. A vm pod's containers are guest processes, so
	// they have no containerProc and cannot ride the p.containers list.
	guestContainers     map[string]*runtimev1.ContainerStatus
	guestContainerOrder []string
	// guestImagePulls is what each container's HOST-SIDE image step did, keyed
	// by container name — the plan createVMPod resolved before the machine
	// existed (resolveVMContainers), carried here because it is the only source
	// of ContainerStatus.image_pull and image_id for a vm pod. The guest reports that a
	// container started; it never saw a registry, so the fold cannot derive the
	// outcome from the event it is folding and reads it from here instead.
	//
	// Written once at assembly, before the pod is reachable or either
	// supervision goroutine starts, and never mutated afterwards — a vm pod has
	// no re-pull path (an in-guest restart reuses the booted root), so the plan's answer stays
	// true for the pod's whole life. Read under mu with the rest of the status
	// state.
	guestImagePulls map[string]vmImagePull
	// guestLogs holds one CRI log Writer per vm container, keyed by container
	// name — the same kind of file a native container's pumps write, filled
	// instead by the per-container guest log follower
	// (followGuestContainerLog). A vm pod's containers have no containerProc to
	// hang a writer off, so the pod holds them; they are closed with the rest
	// of the pod's log handles at teardown. Written at assembly, before the pod
	// is reachable, and replaced per container by an in-guest restart (each
	// instance writes its own file); read and written under mu.
	guestLogs map[string]*crilog.Writer
	// guestLogFollow holds the running follower for each vm container, keyed
	// by name: present while the follower goroutine runs, and carrying the
	// writer it is currently writing into. It is what lets a restart replace a
	// container's writer without closing one under a follower still draining
	// the previous instance's tail. Guarded by mu.
	guestLogFollow map[string]*guestLogFollower
	// guestLogsHeld means a delete keeps the followers running past the cancel of
	// supervision, because its stop of the guest is still to produce output.
	// guestLogsDone means the guest has gone: followers end, and none starts.
	// Both latch; guarded by mu.
	guestLogsHeld, guestLogsDone bool
	// guestRestarts holds the in-guest restart in flight for each vm container,
	// keyed by name. Its presence is the restart's claim, and the ContainerEvents
	// fold consumes it on the replacement's start. Guarded by mu.
	guestRestarts map[string]*guestRestart
	// guestPIDs is the guest pid of each vm container's last folded start: how
	// the fold tells a replacement's start from a replayed one. Guarded by mu.
	guestPIDs map[string]int32
	// guestLogResume is, per container of a vm pod AttachPod adopted, the stamp
	// of the last line the previous daemon wrote into the container's current
	// log file: where the container's follower resumes, so output the guest
	// still retains is not written twice. The follower takes it (and deletes
	// it) as it starts. Guarded by mu.
	guestLogResume map[string]time.Time
	// guestAwaitingReplay names the containers of a vm pod AttachPod adopted
	// whose status entry was pre-seeded (restart count and log path) and that
	// the guest has not yet reported. Such an entry carries no state, and it is
	// not published until the guest's replay folds one (the fold clears the
	// mark). Guarded by mu.
	guestAwaitingReplay map[string]bool
	// guestSeededStarts is, per container of a vm pod AttachPod adopted, the
	// start of the run the previous daemon folded, as the vm backend persisted
	// it. The container's first folded event after the attach consumes it, and
	// a replayed start of that same run (same guest pid) carries it as the
	// run's start. Guarded by mu.
	guestSeededStarts map[string]sandbox.VMContainerStart

	// cpuAcc carries each container's cumulative CPU across restarts so the value
	// ListPodStats reports is monotone for the pod's whole life: a restarted
	// container is a new pid whose raw counter starts over, and the metrics
	// consumer rejects a counter that goes backwards (cpuAccumulator). It has its
	// own lock, not p.mu — it is written from the stats read path, which must not
	// contend with the pod lifecycle.
	cpuAcc cpuAccumulator

	// supCtx / cancel are the pod-lifetime supervision context and its cancel —
	// the scope of the per-container reapers (supervisor.Process.reap), the
	// watchContainerExit drain-wait, and the memory sampler. Derived from
	// context.Background(), not the CreatePod request ctx (canceled when the
	// unary RPC returns under the daemon split); fired on pod teardown
	// (DeletePod).
	//
	// Storing this context is a deliberate, narrow exception to "never store a
	// Context in a struct" (docs/GO-STANDARDS.md §Context) — the same reason
	// net/http.Server keeps a BaseContext: the field is the object's own
	// lifetime, not a request scope, and goroutines started long after
	// CreatePod returns (RestartContainer re-arming the memory sampler) must be
	// rooted at it. Without that, a re-armed sampler rooted at
	// context.Background() could not be stopped by p.cancel, leaving a root
	// daemon goroutine able to SIGKILL a process group forever. Never pass
	// supCtx to a request-scoped call; it outlives every RPC.
	supCtx context.Context
	cancel context.CancelFunc

	// sidecarTeardown marks the terminal sidecar teardown as claimed (guarded by
	// mu): the first main-container exit that concludes the pod stops the native
	// sidecars exactly once, even when several mains terminate concurrently (see
	// claimTerminalTeardownLocked / stopSidecars). It is a one-shot latch, so it
	// cannot cover a sidecar spawned after the claim — RestartContainer re-claims
	// the live sidecars of a still-terminal pod for exactly that reason.
	sidecarTeardown bool

	// vm-pod live transport address state, guarded by mu. Both are zero for
	// every host-process pod: a Seatbelt-confined pod has no guest, so nothing
	// arms the watcher for one (armGuestLeaseWatcher, guestlease.go).
	//
	// guestLease is the address the guest agent last reported and this host
	// accepted, in canonical form — PodStatus.guest_transport_address. It is
	// non-empty IFF the most recent poll returned a valid lease; see
	// watchGuestLease for why a failed poll clears it rather than leaving a
	// stale address standing.
	guestLease string
	// guestLeaseStopped is closed when the pod's lease-watcher goroutine
	// returns. It doubles as the arm latch (non-nil ⇒ armed), so the pod can
	// never carry two watchers, and it is the observable edge that the watcher
	// really stopped when the pod-lifetime context was cancelled.
	guestLeaseStopped chan struct{}

	// The guest agent's advertised capability set, recorded by the same Health
	// poll that reads the lease (guestlease.go) and guarded by mu.
	//
	// TWO FIELDS, because there are THREE states and they are not
	// interchangeable. guestCapsObserved false means no Health response has
	// been read yet — the pod may have just been created, or the agent may be
	// unreachable — and a request is let through on that, because refusing a
	// verb on the strength of never having asked would break every exec issued
	// before the first poll landed. guestCapsObserved true with the token
	// ABSENT is a positive statement by a guest that answered: it named its
	// capabilities and this was not among them, so the request is refused with
	// a legible reason instead of a bare Unimplemented from the far end.
	//
	// guestCaps holds only tokens this daemon KNOWS (knownGuestCapability), so
	// nothing guest-chosen is ever retained here — the map is bounded by the
	// host's own vocabulary rather than by what the agent chose to send.
	guestCapsObserved bool
	guestCaps         map[string]struct{}
	// guestRequiredCaps is the set of capability tokens this vm pod's guest
	// spec relies on (vmRequiredGuestCapabilities): every new guest/v1 field the
	// spec sets maps to the token an initramfs advertises when it knows that
	// field. Written once at assembly, before the pod is reachable, and never
	// mutated, so it is read without mu. Nil for a spec that relies on none.
	guestRequiredCaps []string
	// guestCapRefused latches the capability gate (enforceGuestCapabilities,
	// guarded by mu): set the first time a Health answer lacked a required
	// token, so the pod is failed and its VM stopped exactly once however many
	// later polls repeat the same answer.
	guestCapRefused bool

	// Projected-volume refresh state (RefreshProjectedVolumes, refresh.go).
	// refreshMu serializes refreshes of this pod and guards projState, the
	// in-memory mount.RefreshState (immutable volumes, token issue times) each
	// refresh hands the next; it is seeded by createPod from the create-time
	// render and persisted nowhere. projRefresh is the per-volume outcome of the
	// last refresh, guarded by mu with the rest of the status state.
	refreshMu   sync.Mutex
	projState   mount.RefreshState
	projRefresh []mount.VolumeRefresh

	// adopted marks a pod AttachPod re-attached after a daemon restart rather
	// than one this daemon created (attach.go). Its profile is recompiled and
	// hash-verified at attach, so its containers restart and stop like any
	// other. Whether a running instance takes Exec is per container
	// (containerProc.execRefusal), keyed on its record: a shim-backed instance
	// is served by its shim. adopted and attachedAt are immutable after
	// AttachPod.
	adopted    bool
	attachedAt time.Time

	// logStreamLostReason and logStreamLostAt, guarded by mu, carry the pod's
	// LogStreamLostConditionType: the first reason a container's output stopped
	// being followed (residentshim.go), and when. Empty means never.
	logStreamLostReason string
	logStreamLostAt     time.Time

	// shimDirs maps each container name to its resident-shim dir, allocated at
	// create (or attach, from the records) and re-used for every instance of
	// the container; guarded by mu. Removed with the pod. Nil for a pod whose
	// backend hosts no shim.
	shimDirs map[string]string

	// execSessions are the live shim-hosted exec sessions of the pod's
	// containers, by exact instance (endSessionWithStream registers and
	// retires each); guarded by mu. DeletePod ends every one still listed.
	execSessions map[execSession]struct{}
}

// execSession names one live exec session by its exact instance.
type execSession struct {
	pid   int
	start int64
}

// containerPIDs returns the pod's currently-running CONTAINER pids (the memory
// sampler's PID set; re-evaluated each tick so an exited container drops out).
// A container beside a resident shim is metered as the container itself
// (ChildPID), never the shim: the shim's footprint is node overhead, not the
// pod's.
func (p *pod) containerPIDs() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	pids := make([]int, 0, len(p.containers))
	for _, cp := range liveContainersLocked(p) {
		if pid := cp.proc.ChildPID(); pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// containerPgids returns the process GROUPS of the pod's running containers —
// the key the reap's owned set and its records use (the group leader is the
// resident shim when there is one).
func (p *pod) containerPgids() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	pgids := make([]int, 0, len(p.containers))
	for _, cp := range liveContainersLocked(p) {
		if pgid := cp.proc.PID(); pgid > 0 {
			pgids = append(pgids, pgid)
		}
	}
	return pgids
}

// liveContainersLocked returns the pod's containers that have not terminated.
//
// The filter is load-bearing: supervisor.Process.PID() keeps returning the last
// pid after the reaper collects the process, so an unfiltered walk hands a dead
// pid to containerPIDs (the memory sampler's PID set) and, worse, to oomKill,
// which SIGKILLs the whole process group as root. Darwin recycles pids/pgids, so
// a stale entry aims an uncatchable root signal at whatever now owns that group.
// This is the defense-in-depth half of that; the other half is the
// truly-terminal teardown that stops the sampler at all (trulyTerminalLocked).
// Caller holds p.mu.
func liveContainersLocked(p *pod) []*containerProc {
	out := make([]*containerProc, 0, len(p.containers))
	for _, cp := range p.containers {
		if !containerLiveLocked(cp) {
			continue
		}
		out = append(out, cp)
	}
	return out
}

// containerLiveLocked reports whether cp holds a process that has not been
// observed terminated — the predicate liveContainersLocked filters on, and the
// one setContainerLocked refuses to overwrite.
//
// A container that could not be started is tracked (it must report a Waiting
// status) but has NO process: it was never spawned, so there is nothing to
// sample, signal, or stop, and every consumer of the live list dereferences
// cp.proc. Caller holds p.mu.
func containerLiveLocked(cp *containerProc) bool {
	if cp.proc == nil {
		return false
	}
	return cp.state.GetState().GetTerminated() == nil
}

// containerProc is one running container within a pod.
type containerProc struct {
	name string
	// spec is the container's PodBox definition, retained so Exec (and
	// RestartContainer) can re-resolve its securityContext/env/workingDir to
	// re-enter the same confinement domain and re-spawn from the same spec.
	spec *runtimev1.Container
	proc *supervisor.Process
	// leaderStart is the start time of proc's group leader exactly as its reap
	// record carries it (PodReapRecord.StartUnixNano), kept here because the
	// record may be gone by the time survivors have to be recorded under the
	// same group (retainPodProcRecord). 0 when there is no process, or when the
	// record has no leader start. Set before the entry is installed and never
	// changed after.
	leaderStart int64
	// logw is the container's CRI log file writer — the ONE place this
	// instance's output is retained, and on disk rather than in the daemon.
	// nil for a container that never started (waitingContainerProc): there is
	// no instance, so there is no file and log_path is empty.
	logw *crilog.Writer
	// fanout delivers the same chunks to live Attach subscribers. It retains
	// nothing; see logFanout.
	fanout *logFanout
	// tail holds the last few KiB of a plain init container's output for the
	// error that rejects its pod if it fails (outputTail). nil for every
	// other container, and for one whose output its resident shim pumps
	// (failedInitTail reads that one's log file instead).
	tail *outputTail
	// logIdent is the device and inode of the CRI log file runtimed created
	// for a resident-shim container (spawnBesideShim); zero otherwise. A
	// read-back of that file must find the same file (readCRILogTail).
	logIdent logFileIdent
	// state is updated as the container runs/terminates.
	state *runtimev1.ContainerStatus
	// restarting marks the container as mid-RestartContainer: its old process is
	// being terminated and replaced, so recomputePhaseLocked must not treat its
	// transient termination as a pod-terminal event (which would flip the pod to
	// Succeeded/Failed and cancel the memory sampler). Guarded by pod.mu.
	restarting bool
	// stopped marks the container as claimed by StopContainer (guarded by
	// pod.mu): the verb kills this instance and writes its terminated state
	// itself, so the kqueue reaper's watchContainerExit must neither write a
	// second state (a second FinishedAt) nor publish a second MODIFIED for the
	// same death. It is the `restarting` precedent for a kill with no re-spawn,
	// and it is per-instance: a later RestartContainer installs a fresh
	// containerProc, so the latch never outlives the process it describes.
	stopped bool
	// starting marks a start in flight for this never-started container (guarded
	// by pod.mu). It is the claim that makes STARTING single-flight: two
	// concurrent starts would each spawn a process and the second would REPLACE
	// the first's entry in p.containers, leaving a root-owned process group
	// nothing tracks, reaps, or stops.
	//
	// BOTH start paths take it, and they must: StartContainer holds it for the
	// whole call — including the init sequence it resumes, which runs inside it —
	// and startSequence claims each container in turn before it spawns
	// (claimContainerStartLocked). A claim taken by only one of the two would be
	// no claim at all, because the resumed sequence and an explicit
	// StartContainer on a not-yet-reached container are exactly the pair that
	// races.
	starting bool
	// initDeclared marks a container declared in the pod's INIT list. Combined
	// with the retained spec's restart_policy it derives sidecar(); deriving the
	// class from the spec (rather than copying a second flag) means a
	// RestartContainer re-spawn keeps the same lifecycle class as long as
	// initDeclared is threaded through (see RestartContainer). Immutable after
	// startContainer.
	initDeclared bool
	// env and workingDir are the RESOLVED launch environment and working
	// directory this container was spawned with (resolvedBinary, plus
	// startContainer's pod-data-volume default for an unset working directory).
	// They are retained rather than re-derived because an Exec session must
	// enter the same environment the container runs in — for a pulled image that
	// includes the image config's own $PATH, which the container spec alone does
	// not carry, and re-deriving it in Exec would mean a second pull.
	env        []string
	workingDir string
	// shim is this instance's restricted-main-process verdict (shiminactive.go),
	// written by the exec observer and read under pod.mu. The zero value means
	// "not observed restricted".
	shim shimInactive
	// childReport reads this instance's restricted-child report file
	// (childreport.go); nil when none is armed. Set before the entry is
	// installed and never changed after; Poll is safe for concurrent callers.
	childReport *supervisor.ChildReport
	// childShim is the platform binaries this instance reported running
	// without the pod shim, written and read under pod.mu.
	childShim shimChildLoss
	// execRefusal, when set, is why Exec cannot enter this instance: it was
	// re-attached without a shim (its launch environment belonged to the previous
	// daemon), or its shim died or does not answer (errShimLost). Nil means Exec
	// is served — through the shim for a shim-backed instance, by this daemon
	// otherwise. Set before the entry is installed and never changed after.
	execRefusal error
	// ephemeral marks an entry of the pod's ephemeral (debug) container list
	// (PodBox.ephemeral_containers). It reports under
	// ephemeral_container_statuses, is excluded from the pod's phase
	// accounting, is never restarted, and is torn down with the pod like a
	// main. Set before the entry is installed in p.containers and never
	// changed afterwards; read under pod.mu.
	ephemeral bool
}

// sidecar reports whether cp is a native sidecar (KEP-753): an init-declared
// container with restart_policy always. A sidecar is long-lived — spawned in its
// init-list position but not waited to completion — excluded from the mains-only
// terminal phase accounting (recomputePhaseLocked), reported under
// init_container_statuses, and stopped in reverse start order after the mains
// (stopSidecars). Per the apis restart_policy contract the field is meaningful
// only on an init container, so a main container carrying always is not a sidecar.
func (cp *containerProc) sidecar() bool {
	return cp.initDeclared &&
		cp.spec.GetRestartPolicy() == runtimev1.ContainerRestartPolicy_CONTAINER_RESTART_POLICY_ALWAYS
}

// createPod is the CreatePod spine (called with no lock held). It materializes
// each container rootfs, ad-hoc signs, gates the signature policy before exec,
// generates+validates the SBPL, and spawns each container through the exec-shim
// backend with DYLD_INSERT_LIBRARIES carried through. It returns the started pod
// or a typed failure.
//
// The pod's guest network config is not a parameter: it is derived on the vm
// route alone, from the optional GuestNetworker seam a Deps.Network may implement
// (see guestNetworkConfig). A caller-supplied value alongside that derivation
// would be a second authority for one field with no stated precedence, and the
// host-process spine has no use for it in any case — a host process binds a /32
// lo0 alias via r.network.Setup and never reads a guest config.
func (r *Runtime) createPod(ctx context.Context, box *runtimev1.PodBox) (_ *pod, _ runtimev1.FailureReason, retErr error) {
	r.warnRetiredRootfsField(box)
	sp := box.GetSandboxProfile()
	if sp == nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("pod %s: sandbox_profile is required", box.GetPodId())
	}

	// Fail-closed backend selection: honor the backend the provider
	// stamped on the SandboxProfile. UNSPECIFIED — the host-process default —
	// walks the host-OS-gated Seatbelt ladder (not-root drops the uidjail rung;
	// an unavailable Seatbelt degrades only to the stronger vm rung, else
	// refuses — never runs unconfined). A pod that requested the vm backend
	// (Linux image / untrusted tenancy) on a host without
	// Virtualization.framework + the entitlement is refused here, never silently
	// downgraded to the weaker Seatbelt rung.
	selected, err := sandbox.SelectBackend(sp.GetBackend(), os.Geteuid() == 0, r.backend.Available(), r.vmBackend.Available())
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
			fmt.Errorf("select sandbox backend for pod %s: %w", box.GetPodId(), err)
	}

	// Route the vm rung away from the host-process (Mach-O) spine: a Linux guest
	// has no host binary to resolve, ad-hoc codesign, signature-gate, SBPL-confine,
	// or attach to lo0. The guest network config is resolved only beyond this
	// branch, inside createVMPod; the host-process path below is reached only for
	// the Seatbelt rungs. Nothing checks signatures in a guest, so createVMPod
	// refuses a pod under the signed-only policy, whether the pod asked for the
	// vm backend or the ladder degraded to it (refuseSignedOnlyVM).
	if selected == runtimev1.SandboxBackend_SANDBOX_BACKEND_VM {
		return r.createVMPod(ctx, box, sp)
	}

	// An emptyDir with a non-empty medium (Memory, HugePages*) is a request the
	// native (host-process) materializer cannot honour: mount.render.volume treats
	// every emptyDir as "an empty writable dir is the whole job" and never reads
	// Medium, so the request would be silently disk-backed rather than refused.
	// The vm backend's own planner (classifyVMVolume) already refuses anything
	// outside the closed set {"", "Memory"}, so this is defence in depth for the
	// native route specifically — the k3sm provider already refuses such pods
	// before the RPC, and this is the runtime's own backstop for a caller that
	// skips that preflight.
	//
	// It is keyed on `selected` (the RESOLVED backend, reached above only once
	// the vm rung has already been routed away) rather than the box's requested
	// backend: an UNSPECIFIED request the ladder degraded to vm legitimately
	// honours Memory, and refusing it here would reject a pod that runs fine.
	// It must run before the rootfs MkdirAll below (and provisionPodTmpDir /
	// recordPodReferences), the same reasoning the pod_id check in
	// validatePodBox already uses for its own sinks — a refused pod must leave
	// no trace on disk.
	if vol, medium, ok := nonEmptyEmptyDirMedium(box); ok {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: volume %q: emptyDir medium %q is not served by the native backend (only the empty medium is; the vm backend honours Memory)",
				errInvalidPodBox, vol, medium)
	}

	// A pod's fsGroup must be a gid the allow-list admits
	// (supervisor.FSGroupGidAllowedWith, asking r.lookupGroup, the host's
	// groups when nil), decided before the pod has a network or a directory,
	// so a refused one leaves nothing to unwind.
	if fsGroup := box.GetPodSecurityContext().GetFsGroup(); fsGroup != 0 {
		if fsGroup < 0 || fsGroup > math.MaxInt32 {
			return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
				fsGroupRefusal(fmt.Errorf("%w: gid %d", supervisor.ErrFSGroupGidRefused, fsGroup))
		}
		if err := supervisor.FSGroupGidAllowedWith(int(fsGroup), r.cfg.FSGroupAdmitted, r.lookupGroup); err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
				fsGroupRefusal(err)
		}
	}

	// Exposure volumes are decided here, before the pod has a network or a
	// directory: a node with no ExposeACL, an exposure no grant admits or a
	// mount path that would nest refuses the pod with nothing to unwind. The
	// grants are re-read from the root-owned file, never taken from the
	// request (authorizeExposures).
	exposures, reason, err := r.prepareExposures(box)
	if err != nil {
		return nil, reason, err
	}

	// A mount below a volume that is linked into place is refused here for the
	// same reason: nothing exists yet to unwind. mount.Materialize refuses the
	// plainest form again; this one compares without regard to case, and also
	// refuses two different claim subPaths at one path (volume.CheckNesting).
	if err := volume.CheckNesting(box); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: pod %s: %w", errInvalidPodBox, box.GetPodId(), err)
	}

	ip, err := r.network.Setup(ctx, box.GetPodId())
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INTERNAL,
			fmt.Errorf("network setup pod %s: %w", box.GetPodId(), err)
	}
	// Unwind the successful Setup if a later create step fails: without this a
	// failed create leaks the pod's /32 (real IPAM allocates one per Setup and
	// DeletePod never runs for a pod that was never created). Best-effort
	// log-and-continue, mirroring the delete-path Teardown.
	defer func() {
		if retErr != nil {
			if terr := r.network.Teardown(box.GetPodId()); terr != nil {
				r.log.Warn("network teardown after failed create", "pod", box.GetPodId(), "err", terr)
			}
		}
	}()

	rootfs, err := r.rootfsPath(box)
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			fmt.Errorf("create rootfs %s: %w", rootfs, err)
	}
	// The fsGroup owners, and, when the daemon runs as root and the pod drops
	// to another uid, the rootfs's group now, before anything is put in it:
	// every entry the daemon makes below takes it, which is how the walk tells
	// them from a root-owned entry a pod renames in (fsGroupOwners).
	euid := os.Geteuid()
	owners := fsGroupOwners(box, euid)
	fsGroup := int(box.GetPodSecurityContext().GetFsGroup())
	if fsGroup > 0 && len(owners.InGroup) > 0 {
		podDir, err := r.podDir(box.GetPodId())
		if err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
				fmt.Errorf("%w: %w", errInvalidPodBox, err)
		}
		if err := supervisor.PrepareFSGroupRoot(podDir, rootfs, fsGroup, euid, r.cfg.FSGroupAdmitted); err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
				fmt.Errorf("fsGroup for pod %s: %w", box.GetPodId(), err)
		}
	}
	// The pod's temp directory, before anything can need it. See
	// provisionPodTmpDir for why a pod has none otherwise.
	if err := provisionPodTmpDir(rootfs); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP, err
	}
	// The per-pod Darwin user dirs: the targets now, while no container exists
	// to have planted anything in the data volume, then the links (userdirs.go).
	// A GPU pod gets neither: Metal's out-of-process compiler cannot follow
	// the pod's links, so it keeps the shared per-user trees.
	if r.userDirs.on() && podWantsUserDirs(box) {
		if err := provisionPodUserDirs(rootfs); err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP, err
		}
		r.ensurePodUserDirLinks(box)
	}
	// Give the pod dir its reachability record the moment the dir exists, even
	// for a pod that will never pull (a native host-binary pod). The image GC
	// reads an absent record as "this pod's references are unknown" and refuses
	// to reclaim anything at all (image.ErrRootsIncomplete) — an outage of the GC
	// rather than a risk to the pod, but still an outage, so creating the record
	// here keeps absence a genuine anomaly.
	if err := r.recordPodReferences(box.GetPodId()); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP, err
	}

	// Fetch every mounted image volume and build its read-only view, before
	// anything is rendered into the pod: a refused artifact fails the create
	// with a stable reason (ErrArtifactPullRefused, ErrArtifactMountRefused).
	imageViews, reason, err := r.imageVolumeViews(ctx, box)
	if err != nil {
		return nil, reason, err
	}

	// Materialize volume sources (configMap / secret / emptyDir / downwardAPI /
	// projected) into the pod data volume. API-data volumes and read_only
	// emptyDirs come back as the read-only paths that get the SBPL
	// read-only sub-scope below (mount.ScopeFor). PVC sources are skipped
	// here and bound by the volume.Binder below — they are durable,
	// lifecycle-decoupled, and live outside the pod data volume.
	var roScope mount.ReadOnlyScope
	var projState mount.RefreshState
	if len(box.GetVolumes()) > 0 {
		resolver, sources := recordSources(r.resolver)
		layout, merr := mount.Materialize(ctx, box, rootfs, ip, resolver)
		if merr != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
				fmt.Errorf("materialize volumes for pod %s: %w", box.GetPodId(), sources.mark(box, merr, false))
		}
		roScope = layout.Scope()
		projState = layout.State
		// The pod has one profile, so an emptyDir its containers mount both
		// read-only and read-write stays writable for all of them.
		if len(roScope.Mixed) > 0 {
			r.log.Warn("volume mounted read-only by one container and read-write by another stays writable for the whole pod",
				"pod", box.GetPodId(), "volumes", roScope.Mixed)
		}
	}
	// Link each image volume's view at its mount path; the views come back as
	// the profile's read-only, no-exec grants.
	viewPaths, err := mount.LinkImageVolumes(box, rootfs, imageViews)
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			artifactRefusal(ErrArtifactMountRefused, podSubject(box.GetPodId()),
				"its image volumes could not be linked into the container root",
				fmt.Errorf("link image volumes: %w", err))
	}

	// Bind APFS-backed persistent volumes (PVCs): ensure each claim's
	// stable dir on the storage root (empty-create / seed-once), symlink it into
	// the pod rootfs, and collect its dir as the SBPL read/write scope. The dir
	// lives outside the pod tree, so DeletePod's removePodDir never touches it
	// (ReclaimPolicy Retain).
	var bindings []volume.Binding
	if hasPersistentVolume(box) {
		var berr error
		if bindings, berr = r.binder.Bind(ctx, box, rootfs); berr != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
				fmt.Errorf("bind persistent volumes for pod %s: %w", box.GetPodId(), r.markClaimBind(box, rootfs, berr))
		}
	}

	// Bind the authorized exposures: each leaf is created empty under
	// <data root>/expose/<ns>/<pod>, granted to its account by ACL and linked at
	// its mount path, and joins the profile's read/write scope as a PV dir
	// does. The leaves are pod-lifetime, so a refused create removes them.
	defer func() {
		if retErr != nil {
			r.removeExposures(box)
		}
	}()
	exposeLeaves, err := r.bindExposures(ctx, box, rootfs, exposures)
	if err != nil {
		reason, err := exposureBindFailure(box, rootfs, exposures, err)
		return nil, reason, err
	}

	// Every container's resident-shim dir, before the profile is compiled: a
	// container keeps its dir for the pod's life (RestartContainer and
	// StartContainer re-use it). The pod profile does not name the dirs — it
	// denies the whole shim root (sandbox.ShimSubdir) — so its digest stays a
	// function of the spec and the posture; only each shim's own profile does.
	var shimDirs map[string]string
	if hostsResidentShim(r.backend) {
		if shimDirs, err = r.allocShimDirs(box); err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP, err
		}
		defer func() {
			if retErr != nil {
				removeShimDirs(shimDirs)
			}
		}()
	}

	// Generate the SBPL after materialization + PV binding so the credential mounts
	// get the read-only sub-scope and the PV mount roots get the read/write scope.
	profile, err := r.compileProfile(box, rootfs, ip, roScope, claimScope(bindings), viewPaths, exposeLeaves)
	if err != nil {
		var fault *hostFaultError
		switch {
		case errors.As(err, &fault):
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP, err
		case errors.Is(err, errInvalidPodBox):
			return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX, err
		}
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP, err
	}
	// The Xcode pod's home (xcodeenv.go), once Generate has validated the
	// grant: containerEnv names it, so the directory a pod is told about is
	// the directory that was made.
	if sp.GetXcodeToolchainDir() != "" {
		if err := provisionPodHome(rootfs); err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP, err
		}
	}

	// The Xcode build cache (k3sm.io/xcode-cache): a private copy-on-write clone
	// of the key's snapshot into the pod's home, inside the data volume the
	// profile just granted. After the profile, so the toolchain dir it keys on
	// has been validated; before the fsGroup walk, so the clone is owned like the
	// rest of the volume. It degrades to a cold build and never fails the create.
	r.checkoutXcodeCache(box, rootfs)

	// fsGroup: chown the writable pod data volume to the supplemental group
	// root-side, before any container's privilege drop (a uid-dropped, sandboxed
	// process can no longer chown). The supervisor runs this synchronously here,
	// strictly before posix_spawn → the exec-shim drop.
	//
	// The walk's bound is this pod's own dir, not the shared pods root: rootfs is
	// already the derivation (rootfsPath), so this is defence at the
	// sink — the recursive group-rwx + setgid grant refuses any root outside that
	// dir regardless of how the caller obtained it, the same shape
	// removePodDir puts on its removal. A pods-root bound would be one level too
	// wide to be a real second layer — <PodsRoot>/<victim-id>/rootfs is strictly
	// under it, so it would wave through the cross-pod case that is hazard #1 for
	// the primary guard, and the two layers would fail together.
	//
	// The pod dir is also where the walk pins itself: it opens the pod dir,
	// which a pod cannot replace, and reaches the rootfs and everything below
	// it without following a link, so a rootfs or a directory the pod swapped
	// for a link (a process of an earlier instance can still be running) is
	// not walked into another pod's tree.
	podDir, err := r.podDir(box.GetPodId())
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	if fsGroup > 0 {
		rep, err := supervisor.ChownForFSGroup(ctx, podDir, rootfs, fsGroup, owners, r.cfg.FSGroupAdmitted)
		if err != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
				fmt.Errorf("fsGroup chown for pod %s: %w", box.GetPodId(), err)
		}
		if rep.Skipped() > 0 || rep.SetID > 0 {
			// The examples are paths the pod chose: quoted, so a name with a
			// newline or a control character cannot forge a log line.
			examples := make([]string, len(rep.Examples))
			for i, ex := range rep.Examples {
				examples[i] = strconv.Quote(ex)
			}
			// Not a failure: the entries keep the group and mode they had, and
			// a process that relies on the fsGroup for one of them is refused
			// by the file's own mode. The examples are few and each is cut
			// short (supervisor.FSGroupReport), so a pod cannot grow this line.
			r.log.Warn("fsGroup: some entries of the pod's data volume were not given the group's access",
				"pod", box.GetPodId(), "fs_group", fsGroup, "changed", rep.Changed,
				"multi_link", rep.MultiLink, "special", rep.Special, "other_device", rep.OtherDevice,
				"unopenable", rep.Unopenable, "vanished", rep.Vanished, "foreign_owner", rep.ForeignOwner,
				"setid_cleared", rep.SetID, "examples", examples)
		}
	}

	// Pod-lifetime supervision context. The per-container reaper and the
	// watchContainerExit drain-wait must outlive the CreatePod RPC: under the
	// daemon split the request ctx is canceled when the unary handler returns,
	// which would otherwise make the kqueue reaper record a bogus
	// context-canceled exit and the drain-wait snapshot an empty tail the instant
	// CreatePod replies. Derive a fresh cancelable ctx from Background instead —
	// the same pattern the memory sampler uses — stored on the pod and
	// fired on teardown. On a failed create (a later container won't start),
	// unwind the supervision already launched instead of leaking it.
	podCtx, podCancel := context.WithCancel(context.Background())
	defer func() {
		if retErr != nil {
			podCancel()
		}
	}()

	p := &pod{
		box:     box,
		profile: profile,
		backend: selected,
		phase:   runtimev1.PodPhase_POD_PHASE_PENDING,
		podIP:   ip,
		supCtx:  podCtx,
		cancel:  podCancel,

		projState: projState,
		shimDirs:  shimDirs,
		claims:    bindings,
	}
	// A refused create stops what it already started. Registered after the
	// podCancel defer so it runs BEFORE it: the groups are signalled while their
	// supervision still watches them, as DeletePod orders it.
	defer func() {
		if retErr != nil {
			r.unwindRefusedCreate(ctx, p)
		}
	}()

	// init_containers run first, sequentially; then the main containers start.
	// The order, and what a failure of either class does to it, is startSequence
	// — one implementation, shared with StartContainer's resume, so the two
	// cannot drift. What follows is the sidecar half of that contract, which
	// belongs with the pod being assembled here.
	//
	// A plain init container (restart_policy UNSPECIFIED — the byte-legacy apis
	// contract) runs to completion before the next init step, as it always has.
	// An init container with restart_policy always is a native sidecar (KEP-753,
	// KEP-753): spawned in its init-list position through the same startContainer
	// machinery (same confinement class + rootfs resolution) but not waited — the
	// sequence proceeds once it is started (spawn-equals-started; startup-probe
	// gating of progression is out of scope per the apis restart_policy
	// contract). A sidecar joins p.containers so the status stream and
	// RestartContainer find it by name; it is excluded from the mains-only phase
	// accounting (recomputePhaseLocked) and torn down in reverse start order
	// after the mains (stopSidecars). runtimed performs no exit-driven sidecar
	// restarts — the provider is the single restart authority via
	// RestartContainer. The supervision runs under podCtx (detached from the
	// request ctx), so an init container's exit is reaped even after CreatePod
	// returns.
	if reason, err := r.startSequence(podCtx, p, rootfs, 0); err != nil {
		return nil, reason, err
	}

	p.mu.Lock()
	p.phase = runtimev1.PodPhase_POD_PHASE_RUNNING
	// A container that could not be started holds the pod at Pending, checked
	// before Running: upstream getPhase counts a Waiting container with no last
	// termination first, so a pod with one running and one unresolvable image is
	// Pending, not Running. CreatePod has just succeeded either way — the pod
	// exists and the containers that could start are running.
	if waitingContainersLocked(p) > 0 {
		p.phase = runtimev1.PodPhase_POD_PHASE_PENDING
	}
	p.mu.Unlock()

	// The memory sampler is armed by the caller (CreatePod), strictly after
	// the pod is registered in r.pods. armMemorySampler refuses to arm an
	// unregistered pod (its anti-stranding guard), so arming here — before
	// registration — would silently leave every limited pod unenforced.

	return p, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// unwindRefusedCreate stops every process group a refused createPod already
// spawned and releases what each one holds. A refused pod is never registered,
// so DeletePod no-ops on it and nothing else stops these groups before the next
// daemon start's reap: without this, each retry of the create would leave
// another running copy, with its reap record and an open log file.
//
// It is DeletePod's host-process stop (stopHostPod) for a pod that was never
// published, within the pod's own grace (podDefaultGrace). Nothing is
// published, because the pod was never ADDED, and the network, the shim dirs
// and the pod dir are createPod's and CreatePod's own unwinds, so it sets
// neither hook. When the stop's descendant sweep could not read the process
// table, the pod id is remembered and its record marked as unswept, and CreatePod
// keeps the pod dir, so that the next create of the id sweeps first.
//
// As in DeletePod, a main whose process has already exited (it ran to
// completion before the refusal) is never signalled, because its group is
// reaped and its pgid may already name another process. stopSidecars skips an
// exited sidecar the same way.
//
// The stop is bounded: the mains run concurrently and the sidecars in turn
// against one deadline, so the signalling waits at most
// grace + (1+len(sidecars)+late)*exitObservationGrace, where late counts the
// running groups that appeared after the stop's snapshot, each SIGKILLed in
// turn once supervision is cancelled. A plain init container still running is
// not one of them: the first phase stops it with the mains. The log-tail drain
// adds at most drainGrace after it.
func (r *Runtime) unwindRefusedCreate(ctx context.Context, p *pod) {
	r.stopHostPod(ctx, p, hostStop{grace: podDefaultGrace(0, p), ownCreate: true})
}

// claimGrants is what a pod's claims add to its profile: the directories and the
// single files (a subPath that names one) it may write, and those it may only
// read.
type claimGrants struct {
	writeDirs, readDirs   []string
	writeFiles, readFiles []string
}

// claimScope returns the grants of a pod's claims. createPod and boxProfile both
// use it, so a create and a re-attach grant the same.
//
// The scope is the pod's. A claim the pod mounts only through subPaths adds
// those subPaths, but every container may reach all of them: this does not
// confine one container to its own mounts.
func claimScope(bindings []volume.Binding) claimGrants {
	var g claimGrants
	for _, bd := range bindings {
		if bd.ReadOnly {
			g.readDirs = append(g.readDirs, bd.GrantDirs...)
			g.readFiles = append(g.readFiles, bd.GrantFiles...)
		} else {
			g.writeDirs = append(g.writeDirs, bd.GrantDirs...)
			g.writeFiles = append(g.writeFiles, bd.GrantFiles...)
		}
	}
	return g
}

// compileProfile compiles a host-process pod's SBPL profile from its spec and
// this daemon's node posture: the one derivation createPod and AttachPod share,
// so a pod re-attached after a daemon restart runs its restarted containers
// under the profile the create compiled (AttachPod verifies that by hash;
// profileDigest). rootfs is the pod's derived rootfs; ip is the pod IP; roScope
// is the materialized mounts' write scope (mount.ScopeFor): its read-only
// roots get the read-only sub-scope, and a writable root nested under one of
// them gets its write back;
// claims are the grants of the pod's claims (claimScope); views are the
// artifact view directories its image mounts link to (mount.LinkImageVolumes),
// each granted read-only and no-exec; exposes are the pod's exposure leaves
// (volume.PlanExposures), each granted read+write after the exposures-root
// deny.
//
// An underived data volume and a hostPath volume the node does not share are
// errInvalidPodBox (wrapped); host shares the node cannot load are a
// hostFaultError; any other failure is the generator's.
func (r *Runtime) compileProfile(box *runtimev1.PodBox, rootfs, ip string, roScope mount.ReadOnlyScope, claims claimGrants, views, exposes []string) (string, error) {
	// The data volume the profile is about to re-allow read+write must be one this
	// runtime derived for this pod. Checked here, immediately before the
	// only call that consumes it: sandbox.Generate emits it after the protected
	// denies, where last-match-wins makes an unchecked value beat every one of
	// them, and uses it as the carve-out base for every other caller-supplied
	// path. validatePodBox asks the same question earlier for the CreatePod
	// ingress; a caller that reached this spine another way is refused here.
	if _, err := r.dataVolumePath(box); err != nil {
		return "", dataVolumeRefusal(err)
	}
	// Having accepted either derived spelling, emit the narrower one: the accept
	// set is a compatibility surface (the producer sends the pod dir), but nothing
	// a Seatbelt pod needs lives above <podDir>/rootfs — materialization, PV
	// binds, the resolved binary and the fsGroup walk are all rootfs-scoped.
	// Narrowing here closes "a future artifact under <podDir> becomes
	// pod-writable silently" with no cross-repo change. sp is the caller's
	// message, so copy before mutating it.
	sp := proto.Clone(box.GetSandboxProfile()).(*runtimev1.SandboxProfile)
	sp.DataVolumePath = rootfs

	shares, err := r.hostShares(box)
	var fault *hostFaultError
	switch {
	case errors.As(err, &fault):
		// Never errInvalidPodBox, which would publish the file's name and text.
		return "", fmt.Errorf("pod %s: %w", box.GetPodId(), err)
	case err != nil:
		return "", fmt.Errorf("%w: pod %s: %w", errInvalidPodBox, box.GetPodId(), err)
	}

	// The generator validates every extra/PV path against the protected deny-set
	// and emits the protected denies last (last-match-wins).
	profile, err := sandbox.Generate(sp, sandbox.GenerateOptions{
		Posture: sandbox.Posture{
			// Pin the pods-root and protected denies under the runtime work-dir;
			// home (when set) bounds it so a misconfigured work-dir can't point a
			// pod's writable re-allow outside the daemon's data area.
			WorkDir: r.cfg.Root,
			Home:    r.home,
			// NOT plumbing: the volume's shared replacement directory is
			// denied (and rebased by the shim, shimRebasePrefixes).
			WorkVolume: r.workVolume,
			// The VIPs are plumbing-only (DNS env/status): they render
			// no SBPL rule — per-IP network filters do not compile on macOS 26
			// (sandbox.Generate's AllowNetwork stanza).
			ResolverVIP:  r.cfg.ResolverVIP,
			APIServerVIP: r.cfg.APIServerVIP,
			// NOT plumbing: this one renders a deny. Every pod's output on the
			// node lands under this tree, so a pod that could reach it could
			// read the whole node's logs and rewrite its neighbours'. New
			// refuses an empty value at construction, so it is always set here.
			PodLogsDir: r.cfg.PodLogsDir,
			// NOT plumbing either: the status records' real location, denied
			// beside <Root>/status. Empty adds nothing.
			StatusRecordDir: r.cfg.StatusRecordDir,
			// NOT plumbing either: where the control-plane secrets really live,
			// denied beside <Root>/server and <Root>/agent. Empty adds nothing.
			DataRoot: r.cfg.DataRoot,
			// NOT plumbing either: the role's own state dir, whatever its leaf,
			// denied beside the DataRoot children. Empty adds nothing.
			StateDir: r.cfg.StateDir,
			// The re-signed shell copies: an explicit read grant beside the
			// /Library baseline (Config.ShadowBinDir).
			ShadowBinDir: r.cfg.ShadowBinDir,
		},
		PodIP:         ip,
		ReadOnlyPaths: roScope.ReadOnly,
		// A writable mount nested under a read-only one keeps its write.
		WritableMountPaths: roScope.Writable,
		WritePaths:         claims.writeDirs,
		ReadPaths:          claims.readDirs,
		WriteFiles:         claims.writeFiles,
		ReadFiles:          claims.readFiles,
		// Each image volume's view: read, never write, exec or map executable.
		ArtifactViewPaths: views,
		// The pod's own exposure leaves, re-allowed after the exposures-root
		// deny every pod carries.
		ExposePaths: exposes,
		// The node-admitted hostPath shares (hostShares), at their host paths.
		HostShares: shares,
		// The pod's own POSIX semaphore prefix is derived from this and nothing
		// else; containerEnv publishes the same derivation to the shim.
		PodUID: box.GetPodId(),
		// The pod's two per-pod user dir links (userdirs.go), derived from the
		// same PodUID; zero when the feature is off.
		UserDirs: sandbox.UserDirs{Temp: r.userDirs.temp, Cache: r.userDirs.cache},
	})
	if err != nil {
		return "", fmt.Errorf("generate sbpl for pod %s: %w", box.GetPodId(), err)
	}
	return profile, nil
}

// containerProfile derives the profile container c of box runs under from the
// pod's compiled profile: the same text, plus a deny for each credential mount
// of the pod that c does not mount. Every spawn of c, its resident shim (whose
// exec sessions inherit it) and every direct exec into it use this one
// derivation, and AttachPod verifies an adopted container against it.
func (r *Runtime) containerProfile(box *runtimev1.PodBox, podProfile string, c *runtimev1.Container) (string, error) {
	if len(box.GetVolumes()) == 0 {
		return podProfile, nil
	}
	rootfs, err := r.rootfsPath(box)
	if err != nil {
		return "", fmt.Errorf("container %s profile: %w", c.GetName(), err)
	}
	unmounted, err := mount.UnmountedCredentials(box, rootfs, c)
	if err != nil {
		return "", fmt.Errorf("container %s profile: %w", c.GetName(), err)
	}
	profile, err := sandbox.ContainerProfile(podProfile, unmounted)
	if err != nil {
		return "", fmt.Errorf("container %s profile: %w", c.GetName(), err)
	}
	return profile, nil
}

// profileDigest is the hex sha256 of a compiled SBPL profile: the identity
// createPod records per container (PodReapRecord.ProfileSHA256) and AttachPod
// compares against its own recompilation before it lets a re-attached pod's
// containers be re-spawned under the profile it compiled.
func profileDigest(profile string) string {
	sum := sha256.Sum256([]byte(profile))
	return hex.EncodeToString(sum[:])
}

// armMemorySampler starts the pod's resource sampler: it samples
// ri_phys_footprint at ~1 Hz and, for a pod that carries a memory limit, SIGKILLs
// the pod and records OOMKilled on the first breach. The sampler's lifetime is
// the pod — cancelled on DeletePod and on any truly-terminal transition,
// Succeeded or Failed (trulyTerminalLocked) — so the goroutine never leaks.
//
// Every pod is sampled, limit or none: the limit selects OOM enforcement only
// (supervisor.NewMemorySampler with limitBytes == 0 is meter-only and never
// fires onBreach). An unlimited pod with no sampler would be silently absent
// from PodMetrics/ListPodStats/`kubectl top pod` — worse than reporting a pod
// with no limit, since a memory limit is optional and commonly unset. The cost
// is one goroutine and one proc_pid_rusage per container per second per pod,
// which is what a kubelet does.
//
// Called by CreatePod (after the pod is registered) and again by
// RestartContainer when a re-exec de-escalates a pod out of a terminal phase —
// that terminal transition already cancelled the sampler, and the replacement
// main must never run without the OOM enforcement its limit promises. Any
// predecessor sampler is cancelled here, so exactly one sampler ever enforces
// the limit. Call with p.mu not held — the cancel is issued outside the lock
// (the sampler's onBreach callback takes p.mu), per the callbacks-outside-locks
// discipline.
//
// Anti-stranding. A sampler is a root-daemon goroutine whose breach path
// SIGKILLs a process group, so it must never outlive its pod. Two independent
// stoppers close that, in the r.mu → p.mu lock order the whole package uses:
//
//  1. It refuses to arm a pod that is no longer registered in r.pods. DeletePod
//     removes the pod under r.mu before it cancels, so an arm that loses that
//     race is dropped rather than stranded on a deleted pod. (RestartContainer
//     resolves *pod up front and then blocks in GracefulStop for the whole grace
//     window before reaching here, so the losing interleaving is reachable.)
//  2. The sampler ctx is rooted at the pod-lifetime p.supCtx, not
//     context.Background(); if the delete instead lands just after the check
//     above, p.cancel (DeletePod) tears this sampler down too. The two stoppers
//     are order-independent: whichever side wins, the goroutine dies.
func (r *Runtime) armMemorySampler(p *pod) {
	// A vm pod is never host-sampled. Its working set lives in the
	// guest's cgroup2 hierarchy (pulled on demand by vmPodStats — a host sample
	// would meter the vmhost helper, not the workload), and its memory ceiling
	// is the VZ memorySize the hypervisor itself enforces; an OOM arrives as a
	// guest ContainerEvent, not as something the host could observe in time.
	// This refusal also makes the kill-reason fork total: no sampler means no
	// onBreach means no path by which a host figure could reach oomKill for a
	// vm pod (which refuses one anyway, defence in depth).
	if p.isVM() {
		r.log.Debug("vm pod: no host memory sampler (guest-agent metering; VZ memorySize is the ceiling)",
			"pod", p.box.GetPodId())
		return
	}
	// limit == 0 means unlimited: still metered, never OOM-enforced.
	limit := podMemoryLimitBytes(p.box)
	r.mu.Lock()
	registered := r.pods[p.box.GetPodId()] == p
	r.mu.Unlock()
	if !registered {
		// Deleted (or replaced) while we were getting here: arming now would
		// strand a root SIGKILL-capable goroutine on a pod nothing will cancel.
		r.log.Debug("skip memory sampler arm for an unregistered pod", "pod", p.box.GetPodId())
		return
	}
	sampCtx, cancel := context.WithCancel(p.supCtx)
	// The restricted-child poll rides the sampler's tick but never runs on
	// its goroutine: the tick only hands off, without blocking, to a poller
	// whose file IO and publish cannot delay a sample (the OOM path). Both
	// die with sampCtx.
	kick := make(chan struct{}, 1)
	go r.childReportPoller(sampCtx, p, kick)
	sampler := supervisor.NewMemorySampler(r.footprinter, p.containerPIDs, limit, func(b supervisor.MemoryBreach) {
		r.oomKill(p, b)
	}, supervisor.WithTick(func() {
		select {
		case kick <- struct{}{}:
		default: // a poll is already pending
		}
	}))
	p.mu.Lock()
	prev := p.memCancel
	p.memSampler = sampler
	p.memCancel = cancel
	p.mu.Unlock()
	if prev != nil {
		prev()
	}
	sampler.Start(sampCtx, r.sampleInterval())
}

// createVMPod is the vm-backend routing target. The vm path is deliberately
// separate from the host-process spine (createPod above): it does not
// resolveBinary, ad-hoc codesign / gateSignature, generate+apply an SBPL
// profile, or set up lo0 networking — a Linux guest runs none of those. It
// hands the pod's sizing (vm_vcpus / vm_memory_bytes) + rootfs + the virtiofs
// volume share plan (computed below) + its resolved containers to the vm
// backend's CreateVM.
//
// It DOES materialize, on both halves, and must — a guest reads its whole world
// out of host directories that have to be populated before it boots:
//
//   - the pooled proj/vols share roots and their per-volume content, by
//     mount.MaterializeShares (the share plan itself is pure data). Essentially
//     every pod binds an automounted ServiceAccount token out of the proj share,
//     and a bind of a host directory that does not exist is an ENOENT that kills
//     guest init;
//   - the pod's image layers into the rootfs share, by the unpacker seam inside
//     resolveVMContainers. An empty rootfs share boots a guest with no /bin/sh,
//     whose container exits instantly;
//   - each PVC's stable dir on the storage root, by volume.Binder.Provision. VZ
//     stats every share root when it builds the machine, so a planned PVC share
//     whose dir was never created refuses the whole VM.
//
// It does pull: the guest runs no merge and reads no image config, so the
// image's Entrypoint/Cmd/Env/WorkingDir/User have to be merged with the pod
// spec here, and holding a verified config means having pulled it. What the
// host-process spine does with a pulled image afterwards — resolve argv[0]
// against a host rootfs, sign it, gate it — none of that happens here. See resolveVMContainers.
//
// VMSpec.Network is resolved here, at the one boundary that consumes it,
// through the optional GuestNetworker seam (guestNetworkConfig): the guest's
// DNS configuration plus the NAT advisory fields the vm backend applies. This
// path runs no IPAM, no supervisor.PodNetwork.Setup, and binds no lo0 alias — a
// NAT-attached guest is reached over the VZNATNetworkDeviceAttachment. The
// config is plain data because runtimed cannot import darwin-net (see
// sandbox.GuestNetworkConfig); the k3sm provider is the producer/mapper. With
// no producer wired the value is the inert zero value and the miss is logged,
// never passed on silently.
//
// The VM is live by the time this returns: CreateVM writes the machine
// description, spawns the k3sm-vmhost helper and waits for the guest agent to
// answer a Health RPC, so a nil error means a booted guest. On a non-entitled
// host SelectBackend already failed the pod closed (vmBackend.Available() ==
// false) before this path was reached.
//
// The pod this assembles has no containerProc — its containers are guest
// processes, so their statuses arrive over the agent's ContainerEvents stream
// (watchGuestContainerEvents) and its metering is on-demand from the agent
// (vmPodStats). Two host-side supervision goroutines are rooted at the
// pod-lifetime supCtx: that event fold, and the helper exit watch, which keeps
// a post-boot hypervisor crash from leaving the pod at Running forever.
func (r *Runtime) createVMPod(ctx context.Context, box *runtimev1.PodBox, sp *runtimev1.SandboxProfile) (*pod, runtimev1.FailureReason, error) {
	// The pod's resolved sandbox backend, named once. createPod reaches this
	// function only when sandbox.SelectBackend returned the vm rung, so naming
	// it here keeps the image-platform policy of the pulls below and the
	// backend recorded on the assembled pod reading from one value.
	const vmPodBackend = runtimev1.SandboxBackend_SANDBOX_BACKEND_VM

	// Before anything is derived, pulled or created: no program in a guest
	// passes a signature check, so a pod that requires one cannot run here.
	if reason, err := refuseSignedOnlyVM(box, sp); err != nil {
		return nil, reason, err
	}

	// fsGroup is refused before anything is derived or created, because it is a
	// property of the box alone and the answer cannot change later. See
	// errVMFsGroupUnsupported for why refusing beats the two alternatives.
	//
	// ANY non-zero value, not just a positive one. fs_group is pod-scoped in the
	// proto (runtime.proto is explicit that there is no container-level field), so
	// "requests fsGroup" has exactly one reading and no ambiguity to resolve; the
	// != 0 test is nonetheless the conservative one, since the host-process spine
	// acts only on > 0 and a negative value is a malformed request this path
	// should not quietly pass over either.
	if fsGroup := box.GetPodSecurityContext().GetFsGroup(); fsGroup != 0 {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: pod %s: %w", errInvalidPodBox, box.GetPodId(), errVMFsGroupUnsupported)
	}
	// An exposure is a host directory a named account reaches by ACL beside a
	// pod running at a host path; a guest has neither, so it is refused, by
	// name, before anything is pulled or created.
	for _, v := range box.GetVolumes() {
		if v.GetExpose() != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
				fmt.Errorf("%w: pod %s: volume %q: %w: exposure volumes are served to native pods only, not to the vm backend",
					errInvalidPodBox, box.GetPodId(), v.GetName(), hostshare.ErrNotExposed)
		}
	}

	// The hostname is checked here too, before any pull, share materialization
	// or pod dir exists, so a malformed value costs nothing. The check itself is
	// sandbox.VMSpec.Validate, the same one the spec below passes before
	// CreateVM; this is only the fail-fast call.
	if err := (sandbox.VMSpec{PodID: box.GetPodId(), Hostname: box.GetHostname(), FQDN: box.GetPodFqdn()}).Validate(); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
			fmt.Errorf("create vm for pod %s: %w", box.GetPodId(), err)
	}

	// Compute the virtiofs share-device plan from the box's volumes —
	// pure data: no filesystem access and no chown (the planner plans; the VZ
	// device config enforces writability, guest-init composes the binds —
	// guest-init composes the binds). The pod dir is derived locally (r.podDir),
	// and rootfsPath below derives the host-side guest rootfs dir the same way;
	// no caller-supplied path feeds either.
	//
	// A planner reject maps to INVALID_POD_BOX via the errInvalidPodBox house
	// pattern (validate.go): the plan is computed before this path touches
	// disk, so a reject means the box itself is unplannable. Rendering that
	// plan onto disk comes later (mount.MaterializeShares below) and folds into
	// ROOTFS_SETUP, exactly as the native spine folds mount.Materialize.
	podDir, err := r.podDir(box.GetPodId())
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	vmRootfs, err := r.rootfsPath(box)
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	// Every mounted image volume is fetched and its view built before the plan,
	// which exports each view as one read-only share. A refusal fails the create
	// with a stable reason (ErrArtifactPullRefused, ErrArtifactMountRefused).
	imageViews, reason, err := r.imageVolumeViews(ctx, box)
	if err != nil {
		return nil, reason, err
	}
	plan, err := mount.ComputeSharePlanWithViews(box, podDir, r.cfg.Root, r.binder.Class(), imageViews)
	if err != nil {
		// The plan's errors name the pod dir, the pods, views and run roots
		// and the share roots, so the reply is a fixed sentence; the cause
		// stays in the chain for the daemon log. A refusal of the spec adds
		// its own text to the sentence (volumePlanRefusal).
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			vmPodStartError(box.GetPodId(), "its volume share plan could not be computed",
				fmt.Errorf("%w: vm volume share plan for pod %s: %w", errInvalidPodBox, box.GetPodId(),
					withRefusal(volumePlanRefusal(box, true), err)))
	}
	// The agent socket is derived here, by the same function the daemon's own
	// GuestDialer uses, and stamped onto the spec — so the socket the helper
	// binds and the socket Exec and the guest log follower dial are one string by construction. It
	// lives outside the pod dir; see guestAgentSocket for why that is a layout
	// property.
	agentSocket, err := guestAgentSocket(r.cfg.Root, box.GetPodId())
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	// The pod dir must exist before anything writes into it. The vm path creates
	// it here rather than sharing the host-process spine's MkdirAll (that spine
	// also provisions a tmp dir, an image reachability record and a rootfs the
	// guest composes for itself), and before the pulls below, whose reachability
	// record would otherwise create it first at its own, wider mode.
	if err := os.MkdirAll(podDir, 0o750); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			vmPodStartError(box.GetPodId(), "its directory could not be created", fmt.Errorf("create pod dir %s: %w", podDir, err))
	}
	// The pod dir's reachability record, at the same point in the sequence the
	// host-process spine writes it: the moment the dir exists, and BEFORE any
	// pull. The vm spine only ever called recordPodImage, which runs after a
	// successful pull, so a vm pod whose first pull failed left a pod dir with no
	// record at all — and the image GC reads an ABSENT record as "this pod's
	// references are unknown" and refuses to reclaim anything node-wide
	// (image.ErrRootsIncomplete). One failed pull was a node-wide GC outage.
	//
	// Writing it here makes absence a genuine anomaly rather than an ordinary
	// consequence of a bad image reference, which is the property the GC's
	// fail-closed reading depends on to be useful.
	if err := r.recordPodReferences(box.GetPodId()); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			vmPodStartError(box.GetPodId(), "its image references could not be recorded", err)
	}
	// Resolved once, and used three times: the guest's DNS/NAT configuration on
	// the spec below, the status.podIP a downward-API projection resolves to, and
	// the pod's PUBLISHED IDENTITY on the assembled pod.
	//
	// The two halves of this config have different failure policies, and the
	// split is the point. The DNS and NAT-advisory half DEGRADES: a producer that
	// is not wired, or that has no config for this pod, is logged and the guest
	// boots without a resolver (guestNetworkConfig documents that, and it is
	// survivable — a pod that cannot resolve names is still a pod). The IDENTITY
	// half does NOT. pod_ip is the podCIDR /32 that reaches EndpointSlice, DNS and
	// the downward API (runtime.proto), the vm spine runs no IPAM of its own, and
	// this seam is its ONLY source — so an absent PodIP is not a degraded pod, it
	// is an unroutable one: a Service selecting it gets an EndpointSlice with no
	// addresses and traffic blackholes with nothing anywhere saying why.
	//
	// So it fails closed here, before the machine is built, with INTERNAL — the
	// same reason the host-process spine reports when its own network setup
	// fails, because it is the same condition: no address for the pod.
	netCfg := r.guestNetworkConfig(box.GetPodId())
	if !netCfg.PodIP.IsValid() {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INTERNAL,
			fmt.Errorf("no pod IP for vm pod %s: the GuestNetworker producer supplied none, "+
				"and a vm pod has no other source of a published identity", box.GetPodId())
	}
	podIP := netCfg.PodIP.String()
	// Render the plan onto disk: the pod-dir share roots, the projected-class
	// volumes' content under the proj share, and the emptyDir directories under
	// the vols share. The guest binds these host directories, so they must exist
	// and be populated BEFORE CreateVM boots it. PVC shares are skipped (the
	// binder owns their dirs), and a bind's subPath is applied guest-side.
	resolver, sources := recordSources(r.resolver)
	if err := mount.MaterializeShares(ctx, box, podDir, plan, podIP, resolver); err != nil {
		what := "its volume shares could not be prepared"
		// A volume name that cannot be a share directory is the pod
		// author's to fix, so the sentence names it.
		var nameErr *mount.ShareVolumeNameError
		if errors.As(err, &nameErr) {
			what = fmt.Sprintf("container %s: volume %s is not a single path component, so it cannot name a share directory",
				image.QuoteBounded(nameErr.Container, maxReplyNameBytes), image.QuoteBounded(nameErr.Volume, maxReplyNameBytes))
		}
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			vmPodStartError(box.GetPodId(), what,
				fmt.Errorf("materialize vm volume shares for pod %s: %w", box.GetPodId(), sources.mark(box, err, true)))
	}
	// Provision each PVC's stable dir on the storage root. MaterializeShares
	// deliberately skips these — pkg/volume owns a claim's lifecycle — and until
	// this call nothing on the vm spine created them at all, so the share plan
	// rooted a k3sm.pvc<i> device at a path that did not exist and VZ refused the
	// share before the machine started ("stat …/storage/default/pgdata: no such
	// file or directory").
	//
	// Provision, not Bind: Bind additionally symlinks each claim into the pod
	// rootfs, which is how a Seatbelt-confined host process reaches it. A guest
	// reaches its claim through the share device instead, and that symlink would
	// land inside <podDir>/rootfs — the read-only image lower layer — pointing at
	// a host path with no meaning in the guest's namespace. See volume.Provision.
	//
	// Nothing here deletes or re-seeds: an existing claim dir is reused untouched
	// (ReclaimPolicy Retain), which is what makes a PVC durable across the pod
	// recreations a vm pod's failure path performs.
	if hasPersistentVolume(box) {
		if _, berr := r.binder.Provision(ctx, box); berr != nil {
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
				vmPodStartError(box.GetPodId(), "its persistent volumes could not be provisioned",
					fmt.Errorf("provision persistent volumes for pod %s: %w", box.GetPodId(), r.markClaimProvision(box, berr)))
		}
	}
	// Every container is resolved host-side: the four-quadrant merge of
	// each container's pod spec against its image config, its expanded
	// environment, its identity (numeric, or a named image USER handed to the
	// guest to resolve) and the share-plan tag its rootfs lower
	// layer arrives under. The guest performs no merge and reads no image
	// config, which is what lets it boot with no cluster access — see
	// resolveVMContainers for what this pulls, the fail-closed refusal of a
	// host-binary image, and the logged ceiling for a pod whose containers name
	// more than one image (only the first is materialized into the single
	// pod-wide rootfs share).
	//
	// vmRootfs is handed down because the same pass MATERIALIZES the pod's image
	// into it: the rootfs share the guest overlays is exported from that
	// directory, and until it holds the image's files the guest boots with an
	// empty root.
	cplan, reason, err := r.resolveVMContainers(ctx, box, plan, vmPodBackend, vmRootfs)
	if err != nil {
		return nil, reason, err
	}
	spec := sandbox.VMSpec{
		PodID:       box.GetPodId(),
		Vcpus:       sp.GetVmVcpus(),
		MemoryBytes: sp.GetVmMemoryBytes(),
		Network:     netCfg,
		Containers:  cplan.containers,
		Volumes:     vmVolumePlan(plan),
		Hostname:    box.GetHostname(),
		FQDN:        box.GetPodFqdn(),
		PodDir:      podDir,
		// one grace budget for both ends of the shutdown: the helper is given
		// the pod's own termination grace, and DeletePod's escalation never
		// waits less than what the helper will honour. Two independently-clocked
		// timers across the process boundary is the power-cut bug.
		AgentSocketPath: agentSocket,
		StopGrace:       time.Duration(box.GetTerminationGracePeriodSeconds()) * time.Second,
	}
	// The sandbox.VMSpec trust-boundary check runs here, before any backend
	// sees the spec, so every vm backend inherits it rather than re-implementing
	// it. A refusal is SANDBOX_SETUP, the reason CreateVM itself would report.
	if err := spec.Validate(); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
			fmt.Errorf("create vm for pod %s: %w", box.GetPodId(), err)
	}
	if err := r.vmBackend.CreateVM(ctx, spec); err != nil {
		// Every sub-cause is SANDBOX_SETUP at the enum level — the runtime/v1
		// taxonomy has no finer bucket for "the guest did not come up" — the
		// error's own message names which one and where the console log is,
		// so it goes to the daemon log and the client reads a fixed sentence.
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
			vmPodStartError(box.GetPodId(), "its vm could not be created", fmt.Errorf("create vm for pod %s: %w", box.GetPodId(), err))
	}

	// The guest is up. Assemble the pod and start its two supervision goroutines.
	//
	// supCtx is rooted at context.Background(), not the CreatePod request ctx,
	// for the reason the host-process spine gives: the RPC's ctx is cancelled
	// when the unary call returns, and these goroutines live for the pod.
	supCtx, cancel := context.WithCancel(context.Background())
	p := &pod{
		box:     box,
		backend: vmPodBackend,
		// RUNNING at assembly, not PENDING, and the guest's own ordering is why:
		// it starts every container BEFORE it serves the agent (the agent's
		// Health is CreateVM's boot probe, so it must not answer before there is
		// a pod to answer about). CreateVM having returned therefore means the
		// containers are already running, and PENDING here would be a claim the
		// guest has already disproved — one the provider reads as authoritative
		// ("the pod has not started") and short-circuits on. From here the phase
		// is state-derived: the ContainerEvents fold re-derives it on every
		// transition (recomputeVMPhaseLocked), which is what carries the pod to
		// Succeeded/Failed when its containers finish.
		phase: runtimev1.PodPhase_POD_PHASE_RUNNING,
		// The PUBLISHED IDENTITY, which this spine never set: PodStatus.pod_ips
		// was empty for every vm pod, so status.podIP was empty, a Service
		// selecting one got an EndpointSlice with no addresses, and the pod was
		// unroutable. The value was already in hand — it is the same one the
		// downward-API projection above resolves — and simply never reached here.
		//
		// It is NOT the guest's DHCP lease, and the two must not converge.
		// p.guestLease carries that separately (the lease watcher fills it) and
		// surfaces as PodStatus.guest_transport_address, which runtime.proto
		// forbids publishing into EndpointSlice, DNS or status.podIP. One address
		// is who the pod IS, the other is where the host dials it.
		podIP: podIP,
		// What the resolution above did, per container: the only source of
		// ContainerStatus.image_pull on this spine, since the guest events the
		// statuses are folded from carry no image facts at all.
		guestImagePulls: cplan.imagePulls,
		// The tokens the spec just handed to CreateVM relies on. The lease
		// watcher checks every Health answer against them.
		guestRequiredCaps: vmRequiredGuestCapabilities(spec),
		supCtx:            supCtx,
		cancel:            cancel,
	}
	// No memory sampler, and no armMemorySampler call anywhere on this path. A vm
	// pod's memory ceiling is the hypervisor's VZ memorySize, and its OOM truth
	// is the guest cgroup's, reported over ContainerEvents; a host rusage sample
	// would measure the vmhost helper.
	// One CRI log file per container, and one follower goroutine pulling that
	// container's output out of the guest into it. The guest has already
	// started every container by the time CreateVM returns (its agent does not
	// answer Health before there is a pod to answer about), so "on container
	// start" is here — and the follower's since_time resumption means anything
	// the guest buffered before this dial is collected on the first connect
	// rather than lost.
	//
	// A file that cannot be opened fails the CONTAINER's logging, not the pod:
	// the guest is already running and refusing the pod now would leave a live
	// machine to tear down over a log path. It is logged once, loudly.
	p.guestLogs = make(map[string]*crilog.Writer, len(cplan.containers))
	for _, gc := range cplan.containers {
		name := gc.Name
		logPath := filepath.Join(containerLogDir(box.GetLogDirectory(), name), containerLogFile(0))
		w, lerr := crilog.Open(logPath)
		if lerr != nil {
			r.log.Error("vm container output will not be recorded: its log file could not be opened",
				"pod", box.GetPodId(), "container", name, "path", logPath, "err", lerr)
			continue
		}
		p.guestLogs[name] = w
	}
	// The followers start only once the map is whole: each one reads it under
	// p.mu, and the fill above writes it unlocked while the pod is unreachable.
	for _, gc := range cplan.containers {
		if p.guestLogs[gc.Name] != nil {
			r.startGuestLogFollower(p, gc.Name)
		}
	}
	go r.watchVMPodEvents(supCtx, p)
	go r.watchVMHelperExit(supCtx, p)
	return p, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// vmVolumePlan maps the pkg/mount share plan onto the sandbox DTO, value for
// value. This is the named mapper on this seam: sandbox must not import
// pkg/mount (the GuestNetworkConfig decoupling precedent — sandbox.VMVolumePlan
// is plain data), and pkg/mount stays the single volume/path authority.
func vmVolumePlan(plan mount.SharePlan) sandbox.VMVolumePlan {
	out := sandbox.VMVolumePlan{}
	if len(plan.Shares) > 0 {
		out.Shares = make([]sandbox.VMShare, 0, len(plan.Shares))
		for _, s := range plan.Shares {
			out.Shares = append(out.Shares, sandbox.VMShare{Tag: s.Tag, Root: s.Root, Writable: s.Writable})
		}
	}
	if len(plan.Binds) > 0 {
		out.Binds = make(map[string][]sandbox.VMBind, len(plan.Binds))
		for name, bs := range plan.Binds {
			mapped := make([]sandbox.VMBind, 0, len(bs))
			for _, b := range bs {
				mapped = append(mapped, sandbox.VMBind{
					VolumeName: b.VolumeName,
					ShareTag:   b.ShareTag,
					SourceRel:  b.SourceRel,
					MountPath:  b.MountPath,
					SubPath:    b.SubPath,
					ReadOnly:   b.ReadOnly,
				})
			}
			out.Binds[name] = mapped
		}
	}
	if len(plan.Tmpfs) > 0 {
		out.Tmpfs = make(map[string][]sandbox.VMTmpfs, len(plan.Tmpfs))
		for name, ts := range plan.Tmpfs {
			mapped := make([]sandbox.VMTmpfs, 0, len(ts))
			for _, tm := range ts {
				mapped = append(mapped, sandbox.VMTmpfs{
					VolumeName: tm.VolumeName,
					MountPath:  tm.MountPath,
					SubPath:    tm.SubPath,
					SizeLimit:  tm.SizeLimit,
					ReadOnly:   tm.ReadOnly,
				})
			}
			out.Tmpfs[name] = mapped
		}
	}
	return out
}

// oomKill is the memory sampler's onBreach callback: it marks the pod
// OOMKilled and SIGKILLs every container's process group. The kqueue reaper then
// collects the exits and watchContainerExit records the OOMKilled termination
// reason. Called from the sampler goroutine; it takes p.mu only to snapshot state
// and signals outside the lock (the re-entrancy rule).
//
// It logs one line per container it kills, with the limit and that container's
// recent samples. Pids and samples go to this node log only, never into a pod's
// status or events.
func (r *Runtime) oomKill(p *pod, breach supervisor.MemoryBreach) {
	// The kill-reason fork: a vm pod's OOMKilled comes from the guest
	// agent's ContainerEvents stream and nowhere else — the kill happens in the
	// guest kernel's cgroup, so a host rusage figure is not evidence of it, it
	// measures the vmhost helper. armMemorySampler already refuses to arm a vm
	// pod, so nothing should reach here; this is the second, independent
	// stopper, because the failure it prevents is silent and expensive
	// (upstream reads OOMKilled as the pod's own fault and counts it against a
	// Job's backoff) and the alternative kill path would SIGKILL host process
	// groups a vm pod does not own.
	if p.isVM() {
		r.log.Error("refusing a host-sampler OOM kill for a vm pod: guest OOM is observable only via the agent's ContainerEvents",
			"pod", p.box.GetPodId(), "footprint_bytes", breach.FootprintBytes)
		return
	}
	p.mu.Lock()
	p.oomKilled = true
	// Only live containers are signalled: PID() still reports the last pid of a
	// reaped container, and darwin recycles pgids, so signalling a terminated
	// container's group is a root SIGKILL aimed at an unrelated process group
	// (see liveContainersLocked).
	live := liveContainersLocked(p)
	targets := make([]memoryKillTarget, 0, len(live))
	for _, cp := range live {
		// A reaped leader whose exit is not recorded yet (its log tail is still
		// draining) is skipped for the same reason. The sampler runs beside a pod
		// stop, where that is common.
		if procDone(cp.proc) {
			continue
		}
		targets = append(targets, memoryKillTarget{container: cp.name, proc: cp.proc, pid: cp.proc.ChildPID()})
	}
	p.mu.Unlock()

	for _, target := range targets {
		proc := target.proc
		if pid := proc.PID(); pid > 0 {
			proc.NoteKill(syscall.SIGKILL)
			if err := r.signalGroup(pid, killSignal); err != nil {
				r.log.Warn("oom sigkill pod group", "pod", p.box.GetPodId(), "pid", pid, "err", err)
			}
		}
	}
	// Written after the signals, so that log writes do not widen the gap between
	// the liveness check above and the kill.
	r.logMemoryKill(p.box, targets, breach)
}

// memoryKillTarget is one container oomKill signals, captured before it does.
type memoryKillTarget struct {
	container string
	proc      *supervisor.Process
	// pid is the container's main process, the metered one (ChildPID).
	pid int
}

// logMemoryKill writes the node log's account of a memory kill: one line per
// container signalled, naming its main process (the metered one) and that
// process's recent samples, oldest first. The samples are two
// parallel lists because the daemon's text handler prints a list of structs
// unreadably. footprint_bytes and limit_bytes are the pod's: the limit is
// compared against the sum over its containers. With no live container to
// signal the pod's own figures are still logged.
func (r *Runtime) logMemoryKill(box *runtimev1.PodBox, targets []memoryKillTarget, breach supervisor.MemoryBreach) {
	const msg = "pod exceeded memory limit; OOMKilling"
	log := r.log.With("pod", box.GetPodId(), "namespace", box.GetNamespace(), "name", box.GetName(),
		"footprint_bytes", breach.FootprintBytes, "limit_bytes", breach.LimitBytes)
	if len(targets) == 0 {
		log.Warn(msg)
		return
	}
	samples := make(map[int][]supervisor.FootprintSample, len(breach.Processes))
	for _, ps := range breach.Processes {
		samples[ps.PID] = ps.Samples
	}
	for _, target := range targets {
		pid := target.pid
		times := make([]string, 0, len(samples[pid]))
		sizes := make([]uint64, 0, len(samples[pid]))
		for _, s := range samples[pid] {
			times = append(times, s.At.UTC().Format(sampleTimeLayout))
			sizes = append(sizes, s.Bytes)
		}
		log.Warn(msg, "container", target.container, "pid", pid,
			"sample_times", times, "sample_bytes", sizes)
	}
}

// sampleTimeLayout is RFC 3339 with milliseconds, the precision the daemon's log
// handler gives its own timestamps.
const sampleTimeLayout = "2006-01-02T15:04:05.000Z07:00"

// startSequence runs a pod's container start sequence: the init list from
// initFrom onward, sequentially, and then every main container. It is the ONE
// implementation of that order — createPod runs it from 0, and StartContainer
// runs the remainder after healing a waiting init container — so the two can
// never drift on sequencing, on what a failure does, or on which declaration
// list a status lands in.
//
// # The two failure classes
//
// A CONTAINER-class failure (containerClassFailure: the image cannot be
// resolved, pulled, verified, or turned into a run spec) does NOT fail the pod.
// The container is recorded Waiting with its typed failure_reason and a bounded
// message, and:
//
//   - a MAIN container's failure is local — the loop continues, and the pod ends
//     up partly running, which is what the kubelet does when one container's
//     image pull fails and its siblings' succeed;
//   - an INIT container's failure stops the sequence — every later init
//     container and every main is recorded Waiting with reason PodInitializing
//     and no typed failure of its own, because they were never attempted.
//
// A POD-class failure (an unrunnable PodBox, the sandbox profile, the rootfs,
// the spawn itself) is returned and fails CreatePod exactly as it always has:
// nothing about the pod can run, so there is no partial state worth publishing.
//
// # Single-flight, and why the sequence needs its own claim
//
// Since StartContainer can RESUME a sequence, two goroutines can walk toward the
// same container: the resumed sequence, and an explicit StartContainer on a
// container it has not reached yet. Each container is therefore claimed
// (claimStart) before it is spawned and installed through installSpawned, so a
// container is spawned at most once and a spawn that cannot be tracked is killed
// rather than left running. A claimed or already-started container is SKIPPED
// here, never re-spawned.
//
// ctx is the pod-lifetime supervision context (p.supCtx), never a request ctx:
// the spawns, kqueue reapers and drain-waits it starts must outlive the RPC that
// triggered them.
func (r *Runtime) startSequence(ctx context.Context, p *pod, rootfs string, initFrom int) (runtimev1.FailureReason, error) {
	inits := p.box.GetInitContainers()
	for i := initFrom; i < len(inits); i++ {
		c := inits[i]
		claimed, ok := r.claimStart(p, c.GetName())
		if !ok {
			// Another start owns this init step, and whoever owns it resumes the
			// sequence from it when it lands (StartContainer -> resumeInitSequence).
			// Continuing here would either spawn the container twice or wait an init
			// step this goroutine does not own, so the sequence stops — which is the
			// same state a not-yet-reached step is already in.
			r.log.Info("another start owns this init container; leaving the rest of the sequence to it",
				"pod", p.box.GetPodId(), "container", c.GetName())
			return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
		}
		cp, reason, err := r.startContainer(ctx, p, rootfs, c, true, 0)
		if err != nil {
			if !containerClassFailure(reason) {
				r.releaseStart(p, claimed)
				return reason, err
			}
			r.log.Warn("init container could not be started; the rest of the pod waits",
				"pod", p.box.GetPodId(), "container", c.GetName(), "reason", reason.String(), "err", failureLogText(err))
			p.mu.Lock()
			r.setContainerOrLogLocked(p, r.waitingContainerProc(p.box.GetPodId(), c, true, reason, "", boundedFailureMessage(stageStart, err)))
			r.blockRemainingLocked(p, i+1)
			releaseStartClaimLocked(claimed)
			p.mu.Unlock()
			return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
		}
		if !r.installSpawned(ctx, p, cp, claimed) {
			// The spawn was torn down again (the pod is being deleted, or something
			// else installed a live process under this name). There is no init step
			// to wait and no sequence left to run.
			return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
		}
		if reason, err := r.finishInitStep(ctx, p, cp); err != nil {
			return reason, err
		}
	}

	for _, c := range p.box.GetContainers() {
		claimed, ok := r.claimStart(p, c.GetName())
		if !ok {
			// A main is independent of its siblings, so an owned one only means
			// skip it — the rest of the mains still start here.
			r.log.Info("another start owns this container; not spawning it a second time",
				"pod", p.box.GetPodId(), "container", c.GetName())
			continue
		}
		cp, reason, err := r.startContainer(ctx, p, rootfs, c, false, 0)
		if err != nil {
			if !containerClassFailure(reason) {
				r.releaseStart(p, claimed)
				return reason, err
			}
			r.log.Warn("container could not be started; it waits while the pod's other containers run",
				"pod", p.box.GetPodId(), "container", c.GetName(), "reason", reason.String(), "err", failureLogText(err))
			p.mu.Lock()
			r.setContainerOrLogLocked(p, r.waitingContainerProc(p.box.GetPodId(), c, false, reason, "", boundedFailureMessage(stageStart, err)))
			releaseStartClaimLocked(claimed)
			p.mu.Unlock()
			continue
		}
		r.installSpawned(ctx, p, cp, claimed)
	}
	return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// claimStart takes the single-flight start claim for one container of p and
// reports whether this goroutine may spawn it. The decision itself is
// claimContainerStartLocked's — the predicate StartContainer asks too; this
// wrapper only takes p.mu and reduces the typed verdict to the boolean the
// sequence needs, logging the pod-teardown refusal because it is the one a
// sequence in flight did not ask for.
func (r *Runtime) claimStart(p *pod, name string) (claimed *containerProc, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	claimed, verdict := claimContainerStartLocked(p, name)
	if verdict == startClaimPodStopping {
		r.log.Info("not starting a container of a pod that is being deleted",
			"pod", p.box.GetPodId(), "container", name)
	}
	return claimed, verdict == startClaimOK
}

// releaseStart drops a claim taken by claimStart, for the paths that abandon the
// start without installing anything.
func (r *Runtime) releaseStart(p *pod, claimed *containerProc) {
	if claimed == nil {
		return
	}
	p.mu.Lock()
	releaseStartClaimLocked(claimed)
	p.mu.Unlock()
}

// installSpawned installs a just-spawned container into p and releases its start
// claim, or — when it cannot — SIGKILLs the process group it was handed and
// reports false. It is the ONE place a spawn becomes tracked state, so the two
// ways a spawn can be unwelcome by the time it lands are decided together:
//
//   - the pod is being deleted (p.stopping): DeletePod has already snapshotted
//     what it will signal, so this group would be signalled by nobody;
//   - the name already holds a live process (errContainerLive): installing would
//     drop the other one out of p.containers, which is the same orphan by a
//     different route.
//
// Both are teardowns of the daemon's OWN just-created process group, so they are
// not failures of the pod — they are logged and the container simply does not
// become part of it.
func (r *Runtime) installSpawned(ctx context.Context, p *pod, cp *containerProc, claimed *containerProc) bool {
	p.mu.Lock()
	// Nothing to replace: this path only ever installs over a waiting
	// placeholder or appends, and a live entry of the same name is the
	// double-spawn the claim above exists to prevent.
	err := installContainerLocked(p, cp, nil)
	releaseStartClaimLocked(claimed)
	p.mu.Unlock()
	if err != nil {
		r.killUntrackedSpawn(ctx, p, cp, err.Error())
		return false
	}
	return true
}

// setContainerOrLogLocked installs a container entry that carries NO process (a
// waiting placeholder), logging the refusal rather than acting on it: there is
// nothing to tear down, and keeping the live entry that caused the refusal is
// exactly the right outcome — a running container must not be overwritten by a
// status saying it never started. Caller holds p.mu.
func (r *Runtime) setContainerOrLogLocked(p *pod, cp *containerProc) {
	if err := setContainerLocked(p, cp, nil); err != nil {
		r.log.Warn("not recording a waiting status over a running container",
			"pod", p.box.GetPodId(), "container", cp.name, "err", err)
	}
}

// killUntrackedSpawn SIGKILLs a process group this daemon just spawned but will
// not track, and drops its durable reap record.
//
// It is deliberately the immediate-kill path (grace 0): the process is a
// container of a pod that is going away, or a duplicate of one already running.
// It has no workload contract to honour, nobody is waiting on its output, and
// every extra millisecond it lives is a millisecond an unsupervised root-owned
// group holds the pod's rootfs and network. The kill is followed by the same
// bounded exit-observation wait the ordinary teardown uses, so the reaper has
// collected it before this returns, and the reap record is removed AFTER the
// kill — the record is what the next startup sweep would act on, so it is
// retired only once the group it names is gone.
func (r *Runtime) killUntrackedSpawn(ctx context.Context, p *pod, cp *containerProc, why string) {
	pid := cp.proc.PID()
	r.log.Warn("SIGKILLing a container spawn that cannot be tracked",
		"pod", p.box.GetPodId(), "container", cp.name, "pid", pid, "why", why)
	if pid <= 0 {
		return
	}
	// Detached from ctx: the pod-lifetime context is cancelled by the very
	// teardown that makes this spawn unwelcome, and a kill that skips itself
	// because its context is gone is the leak this function exists to close.
	if _, _, err := supervisor.GracefulStop(context.WithoutCancel(ctx), pid, 0, cp.proc.Done(),
		termSignal, killSignal, cp.proc.StopSignal(r.signalGroup), r.exitObservationGrace()); err != nil {
		r.log.Warn("sigkill an untracked container spawn",
			"pod", p.box.GetPodId(), "container", cp.name, "pid", pid, "err", err)
	}
	r.removePodProcRecord(p.box.GetPodId(), pid)
	// The spawn was never installed, so nothing will ever reach this entry to
	// close its log writer — not the pod teardown (it walks p.containers) and
	// not a restart. Release it here, on the same drained-or-bounded terms the
	// replaced-instance release uses, or a refused install leaks a descriptor.
	r.releaseReplacedContainerLog(cp)
}

// finishInitStep completes one init step for an already-spawned container: a
// native sidecar is not waited (KEP-753 spawn-equals-started, so the sequence
// proceeds while it runs), and a plain init container is waited to completion
// and then dropped from the tracked set, which is where a completed init
// container has always lived — nowhere.
//
// A non-zero exit or a failed wait is a POD-class SPAWN failure, unchanged: an
// init container that ran and failed is not an image problem and has no waiting
// reason in the kubelet vocabulary, so it stays the pod-level failure it was.
//
// A failed wait under an ended supervision context keeps the entry: Wait
// returned an error and ctx (the pod-lifetime supervision context the wait ran
// under) is done. The error then says nothing about whether the process lives,
// whatever its class: DeletePod cancels ctx while a long init still runs, Wait
// returns ctx.Err() on its own arm, the reaper finishes with the same error,
// and a shim-backed wait can surface a raw waiter error that raced the cancel.
// Such an entry stays in p.containers, with its log writer and its reap record.
// The stop's first phase gives a running plain init the pod's grace, but the
// wait it cut short says nothing of whether that ended the group, and once
// watchContainerExit has written the entry Terminated the late snapshot misses
// it, so what reliably reaches its tree is the pod-tree sweep (sweepPodTrees)
// over the kept entry; the record retirement keeps the record while the sweep
// reports survivors. Dropping the entry here instead races that sweep, and the
// retirement then drops the record of a group no sweep reached.
//
// Any wait outcome on a stopping pod keeps the entry the same way, checked
// under p.mu together with the removal. The stop cancels ctx only after its
// first phase, so an init that exits on that phase's SIGTERM returns here
// under a live ctx; dropped, its tree would escape sweepPodTrees and the
// retirement would remove the survivor record watchContainerExit wrote. The
// step then refuses the sequence with errPodStopping, so nothing further is
// spawned into a pod being deleted.
//
// Under a live ctx on a pod that is not stopping, an observed exit or any wait
// error (an exit status that cannot be read, a crashed shim, even one wrapping
// a context error of its own) drops the entry as before, so a later
// StartContainer of the init is not refused as already started for the life of
// the pod.
func (r *Runtime) finishInitStep(ctx context.Context, p *pod, cp *containerProc) (runtimev1.FailureReason, error) {
	if cp.sidecar() {
		return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
	}
	code, _, werr := cp.proc.Wait(ctx)
	if werr != nil && ctx.Err() != nil {
		return runtimev1.FailureReason_FAILURE_REASON_SPAWN,
			fmt.Errorf("init container %s wait: %w", cp.name, werr)
	}
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return installFailureReason(errPodStopping),
			fmt.Errorf("init container %s: %w", cp.name, errPodStopping)
	}
	removeContainerLocked(p, cp.name)
	p.mu.Unlock()
	var tail string
	if werr != nil || code != 0 {
		tail = r.failedInitTail(p, cp, code, werr)
		// The step refuses the sequence, and the entry just left p.containers,
		// so no teardown will ever reach its log writer: release it here, on
		// the drained-or-bounded terms a replaced instance's log gets.
		r.releaseReplacedContainerLog(cp)
	}
	if werr != nil || code != 0 {
		return runtimev1.FailureReason_FAILURE_REASON_SPAWN, initStepError(cp.name, code, werr, tail)
	}
	return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// failedInitTail renders a failed plain init container's output tail as one
// quoted line (strconv.Quote over outputTail.render) and logs that same value
// once at Warn. It returns "" when the container printed nothing printable or
// its output cannot be read.
//
// Locking: it holds no runtime-wide lock. Its callers, finishInitStep under
// startSequence (from createPod, which runs after CreatePod has released r.mu)
// and resumeInitSequence (StartContainer, likewise outside r.mu), hold neither
// r.mu nor p.mu here, and p.mu is taken below only to read the log path, never
// across the bounded drain wait or the file read, so a slow drain delays only
// this pod's create or start.
//
// On the in-daemon pump path (cp.tail set) it first waits, bounded by the
// drain grace, for the log pumps to reach EOF: the reaper unblocks Wait
// independently of the pumps, and the dying container's last line (the one
// that says why) is exactly what an early read would miss.
//
// On the resident-shim path (no daemon-held log writer, so no tail) the shim
// held the container's stdio and wrote its CRI log file, and its reported exit
// is also the edge after which it wrote nothing more, so the tail is read from
// the end of that file, at the log_path runtimed configured for the container.
// The caller runs this before anything releases, rotates or removes the file.
func (r *Runtime) failedInitTail(p *pod, cp *containerProc, code int, werr error) string {
	var tail string
	switch {
	case cp.tail != nil:
		if cp.proc != nil {
			timer := time.NewTimer(r.drainGraceDuration())
			select {
			case <-cp.proc.LogsDrained():
			case <-timer.C:
			}
			timer.Stop()
		}
		tail = cp.tail.render()
	case cp.logw == nil && cp.proc != nil:
		p.mu.Lock()
		logPath := cp.state.GetLogPath()
		p.mu.Unlock()
		if logPath == "" {
			return ""
		}
		t, err := readCRILogTail(logPath, cp.logIdent, os.Geteuid())
		if err != nil {
			r.log.Warn("could not read a failed init container's log tail",
				"pod", p.box.GetPodId(), "container", cp.name, "err", err)
			return ""
		}
		tail = t.render()
	default:
		return ""
	}
	if tail == "" {
		return ""
	}
	quoted := strconv.Quote(tail)
	r.log.Warn("init container failed; its last output follows",
		"pod", p.box.GetPodId(), "container", cp.name, "exit_code", code, "wait_err", werr, "output", quoted)
	return quoted
}

// blockRemainingLocked records every init container from index fromInit onward,
// and every main container, as Waiting with the kubelet's PodInitializing reason
// and no typed failure: they did not fail, they were never reached, and that
// distinction is the whole reason ContainerStateWaiting.failure_reason has an
// UNSPECIFIED value. Caller holds p.mu.
func (r *Runtime) blockRemainingLocked(p *pod, fromInit int) {
	podID := p.box.GetPodId()
	inits := p.box.GetInitContainers()
	for i := fromInit; i < len(inits); i++ {
		r.setContainerOrLogLocked(p, r.waitingContainerProc(podID, inits[i], true,
			runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, waitingPodInitializing, ""))
	}
	for _, c := range p.box.GetContainers() {
		r.setContainerOrLogLocked(p, r.waitingContainerProc(podID, c, false,
			runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, waitingPodInitializing, ""))
	}
}

// startContainer resolves the container's binary (image path convention),
// ad-hoc signs + gates it, and spawns it under the pod's Seatbelt profile via the
// exec-shim backend. It returns the running containerProc.
//
// isInit records that c was declared in the pod's init list (containerProc.
// initDeclared), from which sidecar() derives the lifecycle class. It does not
// alter confinement: the SBPL profile is the pod's, narrowed by the container's
// own volumeMounts (containerProfile), and the rootfs
// resolution is pod-scoped too (the caller passes r.rootfsPath), identical for
// init, sidecar, and main containers.
//
// wantRestart is the restart_count this instance is being started AS (0 for a
// first start, oldCount+1 for a RestartContainer re-spawn). It is a FLOOR on
// the log file's instance number, never the number itself: the number is
// max(wantRestart, one past the highest file already in the container's log
// dir), so a daemon restart cannot re-open the file a previous run already
// wrote — see restartCountFromLogDir.
//
// ctx is the pod-lifetime supervision context (createPod's podCtx; restart
// passes one that context's cancel reaches only once the spawn is installed),
// not the CreatePod request ctx. It scopes the
// spawn, the kqueue reaper, and the watchContainerExit drain-wait to the pod's
// lifetime so they survive the unary RPC's return under the daemon split.
func (r *Runtime) startContainer(ctx context.Context, p *pod, rootfs string, c *runtimev1.Container, isInit bool, wantRestart int32) (*containerProc, runtimev1.FailureReason, error) {
	// The image step is timed around resolveBinary as a whole — the pull (or the
	// local-index hit that stands in for it), the materialization of the layers
	// into the pod rootfs, and the image-config merge. That is the wall time
	// between "this container has a reference" and "this container has a
	// runnable program", which is what an operator reading the Pulled event's
	// duration is asking about; timing the registry transfer alone would report
	// a fraction of the wait and would be zero on the host-binary routes.
	imageStart := time.Now()
	rb, err := r.resolveBinary(ctx, p, rootfs, c)
	imageStep := time.Since(imageStart)
	if err != nil {
		// No outcome is reported for a failed resolution, and none can be: the
		// container gets no entry from this call at all (the partial-start
		// contract leaves a Waiting placeholder that carries no image_pull), so
		// image_pull is absent exactly while the image question is unanswered.
		return nil, resolveFailureReason(err), err
	}

	// What actually runs, and what the signature gate answers for. Pulled
	// images are untouched: their argv[0] is a file in the image. On a
	// host-binary route (hostExecPlan) a host shell runs as the node's
	// re-signed copy (Config.ShadowBinDir) so dyld keeps the shims loaded, but
	// the gate answers for the host shell the pod named (the copy is node
	// infrastructure, never pod code), and a SCRIPT is gated on the
	// interpreter its shebang names: a script cannot carry a signature, and on
	// Linux the kernel gates the interpreter, not the script.
	execArgv, argv0, gatePath := rb.argv, "", rb.path
	if rb.hostBinary {
		execArgv, argv0, gatePath = r.hostExecPlan(p.box, c, rootfs, rb)
	}

	// Enforce the signature policy in the correct order relative to ad-hoc
	// signing, before exec. A host binary is never ad-hoc re-signed
	// (hostBinary).
	if err := r.gateSignature(ctx, p.box.GetSignaturePolicy(), rootfs, rb.rootfsDir, gatePath, rb.hostBinary); err != nil {
		return nil, signatureFailureReason(err), withClientMessage(
			signatureGateMessage(ctx, err, rb.program, p.box.GetSignaturePolicy()), err)
	}

	// Resolve the container's securityContext identity plus the pod's rlimit plan
	// and qos decision (one supervisor.LaunchSpec), then wrap the command so
	// the spawned exec-shim applies the limits, drops to the identity, backgrounds
	// itself if BestEffort, confines itself to the profile, and then execs the pod
	// binary — in that irreversible order. The shim starts with an empty
	// environment; env reaches the pod binary as the launch payload.
	cred := resolveCredential(p.box, c)
	if err := r.checkPodUID(cred); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			podIdentityStartError(c.GetName(), err)
	}
	profile, err := r.containerProfile(p.box, p.profile, c)
	if err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP, err
	}
	// Before anything is staged or spawned: a pod with no room for one more reap
	// record would have the new process killed again (recordPodProc, below).
	if err := r.checkPodReapRoom(p.box.GetPodId(), c.GetName()); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_SPAWN,
			procRecordStartError(c.GetName(), err)
	}
	// The container's claim subPaths, as late as the start allows: the image step
	// above can take minutes, and another pod on the claim may have changed them
	// since the create, or since this container last ran.
	if err := volume.CheckMounts(p.claims, c); err != nil {
		return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			withClientMessage(fmt.Sprintf("container %q could not be started: a claim subPath it mounts is not usable; the daemon log has the cause", c.GetName()),
				fmt.Errorf("container %s: check claim subPaths: %w", c.GetName(), err))
	}
	shimPath, shimArgv, cleanup, err := r.backend.WrapCommand(ctx, profile, execArgv, resolveLaunchSpec(p.box, cred))
	if err != nil {
		// The backend's error names the profile staging dir and path.
		return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
			wrapStartError(c.GetName(), err)
	}

	// The environment reads the box's annotations, which UpdatePod replaces
	// under p.mu while a spawn (an ephemeral append, a restart) can be in
	// flight, so it is built from a snapshot taken under the same lock.
	p.mu.Lock()
	envBox, _ := proto.Clone(p.box).(*runtimev1.PodBox)
	p.spawned = true
	p.mu.Unlock()
	// The links before the env that names them: the OS empties T at boot, and
	// containerEnv injects the suffix only when both links are in place.
	r.ensurePodUserDirLinks(envBox)
	env, err := r.containerEnv(envBox, c, rb.env)
	if err != nil {
		_ = cleanup()
		return nil, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX, err
	}
	// The pod cwd: the merged working directory — the pod's working_dir,
	// else the image config's (image.MergeRunSpec) — is what the child chdirs
	// into. When neither is set the default is the pod data volume, never the
	// inherited cwd: this daemon's cwd is its own working directory, denied by
	// the pod's SBPL profile (and the user homes above it), so a pod that
	// inherited it started in a directory it may not even stat (a real
	// failure mode). The supervisor now refuses an unusable Dir (supervisor.ErrWorkingDir)
	// rather than falling back to it.
	//
	// It is the same default and precedence an exec session already resolves
	// (exec.go), so `kubectl exec` and the container it enters agree on where
	// they are. Applies uniformly to the host-binary routes (the native
	// sentinel and the absolute-path convention).
	workingDir := rb.workingDir
	if workingDir == "" {
		workingDir = rootfs
	}
	// This instance's CRI log file, opened before the spawn so a container is
	// never running with nowhere to write. The instance number is chosen
	// against what is on disk as well as against the requested restart count
	// (see wantRestart), and it becomes BOTH the file name and the status's
	// restart_count, so the two can never disagree.
	instance, logPath := r.containerLogInstance(p.box.GetPodId(), p.box.GetLogDirectory(), c.GetName(), wantRestart)
	// A container's output goes either to its resident shim, which writes the
	// CRI log itself and outlives this daemon, or — for a backend whose helper
	// cannot stay resident — through pipes into a log writer held here.
	var (
		logw     *crilog.Writer
		fanout   *logFanout
		tail     *outputTail
		logIdent logFileIdent
		proc     *supervisor.Process
		shimDir  string
	)
	if hostsResidentShim(r.backend) {
		if shimDir, err = r.containerShimDir(p, c.GetName()); err != nil {
			_ = cleanup()
			// The error names the host shim directory.
			return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP, shimDirStartError(c.GetName(), err)
		}
		proc, cleanup, logIdent, err = r.spawnBesideShim(shimLaunchPlan{
			podID: p.box.GetPodId(), container: c.GetName(), profile: profile,
			shimPath: shimPath, shimArgv: shimArgv,
			env: env, argv0: argv0, workingDir: workingDir, logPath: logPath,
		}, shimDir, cleanup)
		if err != nil {
			_ = cleanup()
			// The error names the container log path, the shim argv and staging paths.
			return nil, runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
				shimStartError(c.GetName(), err)
		}
		// A shim that drops to the container's credential chowns the log to
		// it (execshim dropShim), so that uid, the one this daemon resolved
		// and handed the shim in the launch spec above, may own the file too.
		if cred.Drop {
			logIdent.runAsUID, logIdent.dropped = cred.UID, true
		}
	} else {
		if logw, err = crilog.Open(logPath); err != nil {
			_ = cleanup()
			// The error names the host log path.
			return nil, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
				logOpenStartError(c.GetName(), err)
		}
		fanout = &logFanout{}
		if isInit && !isSidecarSpec(c) {
			tail = &outputTail{}
		}
		// An EMPTY environment: env and the argv[0] override reach the
		// exec-shim as its launch payload, never through its own environ.
		proc = supervisor.NewProcess(r.spawner, r.waiter, supervisor.SpawnSpec{
			Path:   shimPath,
			Argv:   shimArgv,
			Env:    []string{},
			Launch: &supervisor.LaunchPayload{Env: env, Argv0: argv0},
			Dir:    workingDir,
		}, containerLogSink(logw, fanout, tail))
	}
	closeLog := func() {
		if logw != nil {
			_ = logw.Close()
		}
	}
	cp := &containerProc{
		name:         c.GetName(),
		spec:         c,
		initDeclared: isInit,
		logw:         logw,
		fanout:       fanout,
		tail:         tail,
		logIdent:     logIdent,
		env:          env,
		workingDir:   workingDir,
		proc:         proc,
		state: &runtimev1.ContainerStatus{
			Name:  c.GetName(),
			Image: c.GetImage(),
			// Where this instance's output is. The node reads `kubectl logs`
			// from exactly this path and rotates exactly this file.
			LogPath: logPath,
			// The instance number and the restart count are ONE number: the
			// file is named for the count, and a cold start recovers the count
			// from the files (upstream's calcRestartCountByLogDir). RestartContainer
			// passes the count it wants as the floor and asserts the stamped
			// value agrees; it never overwrites it.
			RestartCount: instance,
			// The image's digested reference (<repository>@<digest>), empty on
			// the two host-binary routes — see resolvedBinary.imageID.
			ImageId: rb.imageID,
			State: &runtimev1.ContainerState{
				Running: &runtimev1.ContainerStateRunning{StartedAt: nowProto()},
			},
			// Lossless status mirrors of the container's spec fields (volume_mounts,
			// user) so kubectl Pod state does not degrade across the boundary.
			VolumeMounts: volumeMountStatuses(c),
			User:         containerUser(cred),
			// How this attempt obtained the image. It is stamped on the NEW
			// entry, which is what makes "cleared on a new attempt until it
			// resolves" structural rather than a rule somebody has to remember:
			// a start that has not resolved its image has produced no entry to
			// read, and the entry an observer can see always describes the
			// resolution behind the process it names.
			ImagePull: &runtimev1.ImagePullOutcome{
				Pulled:   rb.pulled,
				Duration: durationpb.New(imageStep),
			},
		},
	}
	// A fresh instance: drop any report its predecessor left, then read its own.
	r.armChildReport(p.box.GetPodId(), rootfs, cp, true)
	// The observer runs on the reaper goroutine and locks pod.mu itself.
	if obs := r.observeShim(p, cp, execArgv[0], env); obs != nil {
		proc.ObserveExec(obs, execObserveTimeout)
	}

	if err := proc.Start(ctx); err != nil {
		_ = cleanup()
		closeLog()
		// The spawn's error names the exec-shim's host path and the cache root.
		return nil, runtimev1.FailureReason_FAILURE_REASON_SPAWN,
			spawnStartError(c.GetName(), err)
	}
	// Track the container's whole process tree from now on: on macOS there is
	// no pid namespace whose end kills everything the container started, so
	// the tree is swept when its leader exits and at DeletePod.
	r.trackTree(treeCtx(p, ctx), p.box.GetPodId(), c.GetName(), proc)

	// Durably record the spawned process group before the spawn is acknowledged
	// (the startup pod reap's input, podreap.go). Failure fails the container:
	// an unrecorded pod process would be invisible to the reap and could orphan
	// across a daemon death. The just-spawned group is torn down through the
	// injected seam (not a direct supervisor call) so the failure path is
	// unit-observable.
	rec, err := r.recordPodProc(p.box.GetPodId(), c.GetName(), proc.PID(), profileDigest(profile), shimDir)
	if err != nil {
		proc.NoteKill(syscall.SIGKILL)
		if kerr := r.signalGroup(proc.PID(), killSignal); kerr != nil {
			r.log.Warn("kill a container whose process group could not be recorded: it may still run, and no record names it",
				"pod", p.box.GetPodId(), "container", c.GetName(), "pid", proc.PID(), "err", kerr)
		}
		_ = cleanup()
		closeLog()
		return nil, runtimev1.FailureReason_FAILURE_REASON_SPAWN,
			procRecordStartError(c.GetName(), err)
	}
	if shimDir != "" {
		// Best-effort: the container's own identity, the one a group whose shim
		// later dies can still be proven ours by. A daemon that dies before this
		// write leaves a group a later daemon kills rather than adopts.
		if _, err := r.recordChild(rec, proc.ChildPID(), proc.ChildStartUnixNano()); err != nil {
			r.log.Warn("record the container's identity beside its shim", "pod", p.box.GetPodId(), "container", c.GetName(), "err", err)
		}
	}

	// Publish this incarnation's identity, derived from the reap record just
	// written (podProcRecord.containerID) — the same (pgid, leader start) pair
	// the reap matches on, never a second scheme. Written here, before the
	// reaper goroutine below exists, so cp is still owned solely by this
	// goroutine and no lock is needed; every later reader takes pod.mu.
	cp.state.ContainerId = rec.containerID()
	cp.leaderStart = rec.StartUnixNano

	// Reap-completion goroutine: when the container exits, record terminated
	// state, clean up the staged profile, and publish a status update. Runs
	// under the pod-lifetime supervision ctx (above), so it outlives the
	// CreatePod RPC and is canceled on pod teardown.
	go r.watchContainerExit(ctx, p, cp, cleanup)
	return cp, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// watchContainerExit blocks on the container process exit, records the terminated
// state, runs cleanup, and publishes a pod-status MODIFIED event.
func (r *Runtime) watchContainerExit(ctx context.Context, p *pod, cp *containerProc, cleanup func() error) {
	code, sig, err := cp.proc.Wait(ctx)
	if cleanup != nil {
		_ = cleanup()
	}
	// The container's shim died without its exit record while this daemon
	// watched: the container may live on. Taken over, it is watched again by
	// its own identity and nothing below runs for this exit.
	if errors.Is(err, supervisor.ErrShimCrashed) && r.shimCrashed(ctx, p, cp) {
		return
	}

	// Drop the durable reap record only once the process group is empty. The
	// leader exit that unblocked Wait does not imply forked grandchildren are
	// gone (the drain-wait below exists precisely because they commonly are
	// not), and on the ctx-cancel arm the leader itself may still be alive — so
	// removing the record here unconditionally would erase a live process's
	// record. A record left behind is harmless (identity-guarded) and is
	// retired by DeletePod's teardown or the next startup reap's group probe.
	//
	// A record whose container left survivors of the tree sweep at its exit
	// (supervisor.TreeSweep) is kept with them instead, however empty its
	// group: an escapee is in no group of the pod's, and the record is the
	// only thing left that names it for the next sweep.
	if survivors := cp.proc.TreeSurvivors(); len(survivors) > 0 {
		if err := r.retainPodProcRecord(p.box.GetPodId(), cp.name, cp.proc.PID(), cp.leaderStart, reapSurvivors(survivors)); err != nil {
			r.log.Warn("record the survivors of a container's process tree", "pod", p.box.GetPodId(), "container", cp.name, "err", err)
		}
	} else if members, ok := r.procGroup(cp.proc.PID()); ok && len(members) == 0 {
		r.removePodProcRecord(p.box.GetPodId(), cp.proc.PID())
	}

	// Wait for the container's log pump to copy the dying child's combined output
	// to EOF before the terminated status is published, so the CRI log file the node
	// reads for the termination message holds the final lines. The supervisor's pump drains the final bytes — the
	// panic / stack trace that is the most diagnostic part of a failure —
	// independently of the kqueue reaper that just unblocked Wait; publishing
	// straight away races the pump and intermittently loses those last lines.
	// This drain-wait sits outside pod.mu so the lock order stays leaf-ward
	// (pod.mu → the log writer's mu, never inverted).
	//
	// The wait is bounded by drainGrace, independent of ctx: a pod process
	// commonly forks a grandchild (shell → daemon) that inherits and holds the
	// stdout/stderr pipe write-end open after the direct child exits, so the
	// pump never reaches EOF and LogsDrained never closes. Without the timeout
	// this select would block forever — and for a restarted container ctx is a
	// context.WithoutCancel whose Done() never fires, so LogsDrained would be
	// the only reachable arm. The terminated-status path must finalize
	// regardless (else the pod shows Running while dead and restartPolicy never
	// fires), so on the deadline we publish with whatever the pump has written so
	// far — a partial tail is still diagnostic.
	drainTimer := time.NewTimer(r.drainGraceDuration())
	defer drainTimer.Stop()
	select {
	case <-cp.proc.LogsDrained():
	case <-drainTimer.C:
	case <-ctx.Done():
	}

	// One last read of the restricted-child report, so a container that lived
	// for less than a sampler tick still has its report in the terminated
	// status published below.
	r.readChildReport(p, cp)

	p.mu.Lock()
	// A container StopContainer claimed is concluded by that verb: it waited
	// for this same exit and writes the terminated state and the one publish
	// itself. Writing here too would stamp a second FinishedAt over the one the
	// verb returned, and publishing would report the same death twice.
	if cp.stopped {
		p.mu.Unlock()
		return
	}
	terminatedStateLocked(p, cp, code, sig, err)
	// Snapshot the restart flag under the same lock that guards the state write,
	// so the publish decision at the bottom cannot straddle a concurrent
	// RestartContainer claiming this container.
	restarting := cp.restarting
	r.recomputePhaseLocked(p)

	// The mains just concluded the pod (mains-only accounting above). If that
	// conclusion is truly terminal, claim the irreversible teardown — stop the
	// memory sampler and stop the native sidecars in reverse start order — before
	// the terminal publish below. See trulyTerminalLocked for the predicate and
	// claimTerminalTeardownLocked for the exactly-once claim.
	td := claimTerminalTeardownLocked(p)
	p.mu.Unlock()

	// One pod-level grace budget, anchored NOW: the mains exited on their own
	// (voluntary completion) and consumed none of it, so the sidecars share the
	// whole configured budget in reverse start order (see stopSidecars).
	r.runTerminalTeardown(ctx, p, td)

	// Suppress the transient terminated publish of a container the provider is
	// already restarting. The state write above stands — RestartContainer
	// reads it back for last_termination_state — but publishing it would show
	// the provider a "new" exit for a restart it issued, and its terminationKey
	// idempotency would schedule a second restart for the same death. The
	// authoritative event for this exit is the one RestartContainer publishes
	// after the swap, carrying the bumped restart_count. On a failed restart
	// clearRestarting drops the flag, so the exit is published by the next
	// status transition and normal accounting resumes.
	if restarting {
		return
	}
	r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_MODIFIED, r.podStatus(p))
}

// terminatedStateLocked records a reaped container's terminated state from its
// (code, sig, wait error): the ONE place a container's exit becomes a
// ContainerStateTerminated, shared by the kqueue reaper's watchContainerExit and
// by StopContainer, so both derive the same reason taxonomy and each exit gets
// exactly one FinishedAt. Caller holds p.mu (p.oomKilled is read under it).
func terminatedStateLocked(p *pod, cp *containerProc, code, sig int, err error) {
	cp.state.State = &runtimev1.ContainerState{Terminated: terminatedLocked(p, cp, code, sig, err)}
}

// terminatedLocked derives the ContainerStateTerminated for a reaped exit
// without recording it: terminatedStateLocked's derivation, also used by a
// StopContainer that concludes during its pod's delete and so reports the exit
// it observed but must not write it. Caller holds p.mu.
func terminatedLocked(p *pod, cp *containerProc, code, sig int, err error) *runtimev1.ContainerStateTerminated {
	term := &runtimev1.ContainerStateTerminated{
		ExitCode: int32(code),
		Signal:   int32(sig),
		// When the instance that exited started. Read before the caller
		// overwrites the Running state, so the start travels with the exit
		// into last_termination_state on the next restart; upstream's
		// ContainerStateTerminated carries both ends of the run.
		StartedAt:  lastStartedAt(cp.state),
		FinishedAt: nowProto(),
		// This container's own id — the incarnation that just died. The
		// terminated mirror is read as the identity of the run being reported,
		// so it must never be filled from a live containerProc that replaced
		// it: a successor's id published as the predecessor's is exactly the
		// confusion CRI container ids exist to prevent.
		ContainerId: cp.state.GetContainerId(),
		// This instance's log file. It travels with the terminated state into
		// last_termination_state on a restart, which is how `kubectl logs
		// --previous` finds the crashed run's output.
		LogPath: cp.state.GetLogPath(),
	}
	exitUnknown := errors.Is(err, supervisor.ErrExitUnknown) || errors.Is(err, supervisor.ErrShimCrashed)
	switch {
	case exitUnknown:
		// A re-attached container (AttachPod) is not this daemon's child: its
		// exit was observed but the status belongs to launchd. Report exactly
		// that, with an exit code that cannot read as success. An OOM kill the
		// sampler issued keeps its reason, which is known.
		term.ExitCode = exitCodeUnknown
		term.Reason = ExitStatusUnknownReason
		term.Message = "the container was re-attached after a runtime daemon restart and is not a child of this daemon; its exit status cannot be read"
		if errors.Is(err, supervisor.ErrShimCrashed) {
			term.Message = "the container's resident shim exited without recording the container's exit status"
		}
		if p.oomKilled {
			term.Reason = "OOMKilled"
		}
	case p.oomKilled && (sig != 0 || code != 0):
		// The memory sampler SIGKILLed this pod for a limit breach: a
		// container that exited by signal / non-zero is reported OOMKilled.
		term.Reason = "OOMKilled"
	case cp.proc != nil && cp.proc.ExternalKill():
		term.Reason = KilledExternallyReason
		term.Message = "the container was killed by a SIGKILL this daemon did not send " +
			"(code-signing check, memory pressure); see " + supervisor.DiagnosticReportsDir
	case err != nil:
		term.Reason = "Error"
		term.Message = err.Error()
	case code == 0:
		term.Reason = "Completed"
	default:
		term.Reason = "Error"
	}

	// terminationMessagePolicy=FallbackToLogsOnError is NOT applied here, and
	// that is the split this daemon keeps: the message is the tail of the
	// container's LOG FILE, and runtimed does not read log files — it writes
	// them. The node computes it from ContainerStatus.log_path, exactly as the
	// kubelet computes it from the file containerd wrote. term.Message stays
	// empty unless a source above set one (the wait error), which is also what
	// upstream [NodeConformance] asserts for a successful container.
	//
	// Both callers' drain-wait (before this runs) is what makes that
	// computable at all: it holds the terminated publish until both pumps have
	// flushed the dying child's final output into the file, so the node
	// reading the tail sees the panic, not the line before it.

	return term
}

// trulyTerminalLocked reports whether the pod has reached a state it can never
// leave on its own — the only transition allowed to fire the two irreversible
// pod-teardown side effects (cancelling the memory sampler that enforces the
// pod's limit, and stopping the native sidecars, which cannot be resurrected).
// Caller holds p.mu, and must have recomputed the phase first.
//
// The predicate is: a terminal phase (Succeeded or Failed) with no container
// mid-restart.
//
// Both halves are load-bearing:
//
//   - Failed must be included. A restartPolicy Never/OnFailure pod whose main
//     fails is genuinely finished — nothing will ever restart it — yet Kubernetes
//     retains it: the Job controller keeps the failed pod under
//     backoffLimit/podFailurePolicy (ttlSecondsAfterFinished is commonly unset)
//     and podgc only collects at --terminated-pod-gc-threshold (default 12500).
//     "DeletePod is the backstop" is therefore false for exactly the workload
//     native sidecars exist to serve. On k3sm a pod is native Darwin processes
//     with no cgroup/namespace parent to collect them, so a teardown that never
//     fires is permanent: N such pods leave N ~1 Hz sampler goroutines (each able
//     to root-SIGKILL a process group) and N live sidecar process trees, unbounded
//     and with no operator-visible signal.
//
//   - The mid-restart guard is what makes including Failed safe, and it is sound
//     precisely because recomputePhaseLocked de-escalates: a main mid-restart
//     holds the phase at Running (allTerminated is false), so a Failed phase
//     already implies no main is restarting — the scan below is a defensive
//     restatement for the mains and the real work for sidecars, which
//     recomputePhaseLocked skips entirely. Tearing down a sidecar that
//     RestartContainer is mid-swap on would stop the old process and then let the
//     replacement spawn into a pod nothing will ever tear down again. RestartContainer
//     re-evaluates this predicate after the swap (and clearRestarting after a
//     failed one), so the deferred teardown is never merely skipped.
//
// The CrashLoopBackOff surface is preserved by RestartContainer, not by
// withholding the teardown: a re-exec de-escalates the pod back to Running and
// re-arms the memory sampler, so a resurrected main never runs unenforced.
//
// Residual, documented: sidecars stopped by a terminal transition are not
// resurrected by a later re-exec. This applies to a restartPolicy:Always pod
// whose main exits 0 or crashes — runtimed cannot tell it apart from Never/
// OnFailure, because PodBox carries no pod-level restartPolicy (only the
// container-level KEP-753 field, meaningful on init containers). Closing it
// needs an apis field, out of scope here; the leak above is the strictly worse
// failure, and this is the delivered native-sidecar teardown behaviour, unchanged.
func trulyTerminalLocked(p *pod) bool {
	switch p.phase {
	case runtimev1.PodPhase_POD_PHASE_SUCCEEDED, runtimev1.PodPhase_POD_PHASE_FAILED:
	default:
		return false
	}
	for _, cp := range p.containers {
		if cp.restarting {
			return false
		}
	}
	return true
}

// terminalTeardown is the irreversible teardown work claimed by a truly-terminal
// transition. It is assembled under p.mu (claimTerminalTeardownLocked) and run
// outside it (runTerminalTeardown), because both halves block: the sampler cancel
// races the sampler's own onBreach callback, which takes p.mu, and the sidecar
// stop spans a whole grace window.
type terminalTeardown struct {
	cancel   context.CancelFunc
	sidecars []*containerProc
}

// claimTerminalTeardownLocked evaluates trulyTerminalLocked and, when it holds,
// claims the teardown: it hands back the memory-sampler cancel and — at most once
// per pod — the sidecars to stop. The once-only claim (p.sidecarTeardown, guarded
// by p.mu) means concurrent main exits initiate the sidecar stop exactly once, and
// DeletePod claims it up front so a delete-driven main exit defers to the delete's
// own two-phase stop. A non-terminal pod yields the zero value (a no-op), and so
// does one being stopped (p.stopping): its last main's exit comes while its
// sidecars may still run, and stopHostPod stops both them and the sampler.
// Caller holds p.mu.
func claimTerminalTeardownLocked(p *pod) terminalTeardown {
	if p.stopping || !trulyTerminalLocked(p) {
		return terminalTeardown{}
	}
	td := terminalTeardown{cancel: p.memCancel}
	if !p.sidecarTeardown {
		p.sidecarTeardown = true
		td.sidecars = sidecarsLocked(p)
	}
	return td
}

// runTerminalTeardown executes a claimed teardown with p.mu not held: it cancels
// the memory sampler (no root-SIGKILL-capable goroutine outlives the pod) and
// stops the claimed sidecars in reverse start order against one whole pod grace
// budget anchored now — the mains exited on their own, so they consumed none of it.
func (r *Runtime) runTerminalTeardown(ctx context.Context, p *pod, td terminalTeardown) {
	if td.cancel != nil {
		td.cancel()
	}
	if len(td.sidecars) > 0 {
		r.stopSidecars(ctx, p.box.GetPodId(), td.sidecars, time.Now().Add(podDefaultGrace(0, p)))
	}
}

// recomputePhaseLocked updates the pod phase from its main containers' states.
// Native sidecars are excluded from the terminal accounting (the mains-only rule
// of the apis restart_policy contract): when every main has terminated the pod
// goes Succeeded/Failed on the mains alone, even with sidecars still running (the
// Job-with-sidecar case), and a crashed/exited sidecar never concludes the pod by
// itself. Caller holds p.mu.
//
// The phase is a pure function of the current main-container states, never a
// latch: it de-escalates back to Running as soon as a main is running again (see
// the default arm). Every consumer of p.phase may therefore read it as
// state-derived — trulyTerminalLocked depends on it, and specifically on the fact
// that a main mid-restart holds the phase at Running.
func (r *Runtime) recomputePhaseLocked(p *pod) {
	waiting := waitingContainersLocked(p)
	mains := 0
	allTerminated := true
	anyFailed := false
	for _, cp := range p.containers {
		// Init-declared containers are excluded from the mains-only accounting:
		// native sidecars by the apis restart_policy contract, and the WAITING
		// entries the partial-start contract records for init containers that
		// were never reached (a plain init container that ran is untracked the
		// moment it completes, so it never reaches this loop).
		if cp.initDeclared || cp.ephemeral {
			// Ephemeral containers never decide the pod's phase either,
			// exactly as upstream's getPhase reads only spec.containers.
			continue
		}
		mains++
		// A container mid-restart is being re-spawned: do not let its transient
		// termination conclude the pod (the new process is about to replace it).
		if cp.restarting {
			allTerminated = false
			continue
		}
		term := cp.state.GetState().GetTerminated()
		if term == nil {
			allTerminated = false
			continue
		}
		if term.GetExitCode() != 0 {
			anyFailed = true
		}
	}
	if mains == 0 {
		return
	}
	switch {
	case waiting > 0:
		// kubelet getPhase order: a container that has not started yet holds the
		// pod at Pending, ahead of both the running and the all-terminated arms.
		// It cannot collide with the terminal arms — a Waiting container has no
		// terminated state, so allTerminated is false whenever this fires — but
		// the order is written out because it is the upstream one and a later
		// reader must not "simplify" it into the default arm.
		p.phase = runtimev1.PodPhase_POD_PHASE_PENDING
	case allTerminated && anyFailed:
		p.phase = runtimev1.PodPhase_POD_PHASE_FAILED
	case allTerminated:
		p.phase = runtimev1.PodPhase_POD_PHASE_SUCCEEDED
	default:
		// De-escalation: at least one main is live again — it never
		// terminated, or RestartContainer swapped in a running replacement, or a
		// main is mid-restart (skipped above). Falling back to Running is
		// required, not cosmetic: without this arm the terminal phase is a
		// one-way latch, so a restartPolicy:Always pod that crashes once and
		// then successfully re-execs reports phase:Failed forever. Upstream
		// reads that as a dead pod — the ReplicaSet deletes and replaces it,
		// podgc reaps it, and a Job counts it against backoffLimit — exactly
		// the CrashLoopBackOff surface this restart accounting exists to make honest.
		p.phase = runtimev1.PodPhase_POD_PHASE_RUNNING
	}
}

// gateSignature enforces the SignaturePolicy in the correct order relative to the
// ad-hoc-sign step, fail-closed, before exec:
//
//   - hostBinary (native pod / host-path convention): never ad-hoc sign. A host
//     binary is an already-signed system or operator binary at a read-only host
//     path — `codesign -s - -f /bin/sh` fails ("internal error in Code Signing
//     subsystem": a SIP-protected Apple platform binary cannot be re-signed) and
//     would strip a real authority on any notarized one. Only check the existing
//     signature (ADHOC_OK accepts an Apple-signed /bin/sh and an ad-hoc-signed
//     host helper alike), so the binary execs unmodified.
//   - ADHOC_OK (pulled image): ad-hoc signing is the point (an unsigned arm64
//     Mach-O in the writable pod rootfs is signed so it execs under AMFI with a
//     later DYLD insert) — but check first and sign only if the check fails. An
//     ad-hoc signature is content-addressed and survives clonefile verbatim, so a
//     pod rootfs cloned from an already-signed tree needs no signing at all; an
//     unconditional `codesign -s - -f` would rewrite argv[0] on every start and
//     de-CoW it, turning a free clone into a full copy each time the pod restarts.
//     When the first check fails the binary is signed and re-checked, so the
//     signature is still confirmed before exec. The signing never rewrites the
//     binary's inode: the signer resolves path inside rootfs (argv[0] is often
//     an image symlink), signs a copy in a daemon-private staging dir, and
//     renames it over the resolved file (image.AdHocSignByReplace), because
//     re-signing a Mach-O in place while a still-running instance has it mapped
//     gets every later exec killed with Code Signature Invalid.
//   - REQUIRE_SIGNED / REQUIRE_NOTARIZED: enforce the policy on the as-pulled
//     binary and never ad-hoc sign it — `codesign -s - -f` would strip an existing
//     notarization / replace a real authority with an ad-hoc signature, silently
//     downgrading the binary past the policy. A failing image is rejected here.
//   - UNSPECIFIED / unknown: Check fails closed (ErrPolicyUnspecified); no signing.
//
// Both Sign and Check errors are returned wrapped (ErrSignatureRejected /
// ErrPolicyUnspecified), which the caller maps to SIGNATURE_REJECTED. A Sign
// error also carries errAdHocSign, so the start's message can name the step.
//
// DEADLINES. ctx is the pod-lifetime context, which no request can cancel, and
// the signature tools block for minutes when the system policy daemon is down.
// So every Check runs under signatureCheckTimeout and the Sign under
// signatureSignTimeout (image.WithSignatureDeadline). A timeout is not a
// verdict: the gate returns image.ErrSignatureCheckTimeout at once — no Sign, no
// re-check, under every policy — and the caller reports it as retryable
// (signatureFailureReason). A cancelled ctx likewise stops the gate before any
// Sign.
//
// The Sign is refused when rootfs no longer names rootfsDir, the directory the
// image was materialized into: a sibling container can replace the name in
// between. A nil rootfsDir (not known) still refuses a link there.
func (r *Runtime) gateSignature(ctx context.Context, policy runtimev1.SignaturePolicy, rootfs string, rootfsDir os.FileInfo, path string, hostBinary bool) error {
	if hostBinary {
		// Already signed + read-only: verify the existing signature, never re-sign.
		return r.checkSignature(ctx, policy, path)
	}
	if policy == runtimev1.SignaturePolicy_SIGNATURE_POLICY_ADHOC_OK {
		// Already valid: return without signing — this is the clone-preserving path
		// (see the ADHOC_OK bullet above). A check that fails for a reason other than
		// an absent signature (a codesign tool failure) also falls through to sign +
		// re-check, which surfaces the underlying error rather than hiding it. A
		// check that timed out or was cancelled did not answer, so it is returned
		// as is and never answered with a Sign.
		err := r.checkSignature(ctx, policy, path)
		if err == nil {
			return nil
		}
		if errors.Is(err, image.ErrSignatureCheckTimeout) || ctx.Err() != nil {
			return err
		}
		err = image.WithSignatureDeadline(ctx, signatureSignTimeout, func(ctx context.Context) error {
			if s, ok := r.signer.(rootSigner); ok {
				return s.SignInRoot(ctx, rootfs, rootfsDir, path)
			}
			return r.signer.Sign(ctx, rootfs, path)
		})
		if err != nil {
			return fmt.Errorf("%w %s: %w", errAdHocSign, path, err)
		}
		return r.checkSignature(ctx, policy, path)
	}
	// require-signed / require-notarized / unspecified: check the as-pulled binary;
	// do not ad-hoc sign (no silent downgrade).
	return r.checkSignature(ctx, policy, path)
}

// signatureCheckTimeout and signatureSignTimeout bound one Signer.Check and one
// Signer.Sign in gateSignature. The image package's exported values are the
// single source; these are variables only so tests can shorten them. The default
// signer's codesign tool already runs under the same deadlines inside pkg/image,
// so for it the inner bound fires first or at the same time; this outer layer
// exists because it bounds any Signer, including one that is not that tool.
var (
	signatureCheckTimeout = image.SignatureCheckTimeout
	signatureSignTimeout  = image.SignatureSignTimeout
)

// checkSignature runs one Signer.Check under signatureCheckTimeout.
func (r *Runtime) checkSignature(ctx context.Context, policy runtimev1.SignaturePolicy, path string) error {
	return image.WithSignatureDeadline(ctx, signatureCheckTimeout, func(ctx context.Context) error {
		return r.signer.Check(ctx, policy, path)
	})
}

// errAdHocSign marks a gateSignature error that came from the ad-hoc Sign step,
// so a start can say the sign failed rather than that the policy refused the
// file. Its text keeps the gate's "ad-hoc sign <path>: <cause>" wording.
var errAdHocSign = errors.New("ad-hoc sign")

// clientMessageError is a start failure whose error names daemon detail a
// client must not read: the host rootfs, the cache root, a sign staging copy,
// a tool's output. Error is the full error, for the daemon's one log line,
// which every caller of startContainer writes; message is the fixed sentence a
// client sees (boundedFailureMessage, startErrorReply), naming only what the
// pod wrote — its program, its image reference. Unwrap keeps the sentinels and
// the resolveError reason visible to errors.Is / errors.As.
type clientMessageError struct {
	message string
	err     error
	// unquoted publishes message as it is in an RPC reply (startErrorReply).
	// Only a message its constructor bounded and kept to one line may set it:
	// artifactRefusal, whose leading sentinel text the provider matches, and
	// initStepError, whose output tail is quoted already.
	unquoted bool
}

func (e *clientMessageError) Error() string { return e.err.Error() }
func (e *clientMessageError) Unwrap() error { return e.err }

// withClientMessage pairs err with the fixed sentence a client sees in its place.
func withClientMessage(message string, err error) error {
	return &clientMessageError{message: message, err: err}
}

// tenantTextError marks an error whose own text is written for the pod's
// owner: a refusal of what the PodBox asked for, worded about the PodBox. An
// error whose chain holds one is published as its full text, wrappers
// included, by boundedFailureMessage and startErrorReply; every other error
// without a clientMessageError is published as its stage's fixed sentence
// (failureStage), plus the text of a listed cause (clientSafeCauses), so a new
// unwrapped error fails closed. Mark a sentinel
// (errInvalidPodBox, ErrArtifactMountRefused), or, where the producer's
// sentinel lives outside this package, the one site that raises a sentence
// worded for the tenant (image.MergeRunSpec's refusals, pullCredential's). A
// wrapper around a marked error must word only what the pod wrote. Unwrap
// keeps errors.Is / errors.As on the marked error working.
type tenantTextError struct {
	err error
}

func (e *tenantTextError) Error() string { return e.err.Error() }
func (e *tenantTextError) Unwrap() error { return e.err }

// tenantText marks err's text as written for the pod's owner (tenantTextError).
func tenantText(err error) error {
	return &tenantTextError{err: err}
}

// mergeRunSpecError marks an image.MergeRunSpec error as tenant text only when
// it is one of the merge's refusals, which are worded for the pod's owner from
// bounded pod and image values: no command anywhere (image.ErrRunSpecInvalid)
// and the kubelet's runAsNonRoot text (image.ErrRunAsNonRoot, which also
// matches ErrRunSpecInvalid). Any other merge error is returned unmarked, so a
// client reads the stage's fixed sentence and the daemon log has the text.
func mergeRunSpecError(err error) error {
	if errors.Is(err, image.ErrRunSpecInvalid) || errors.Is(err, image.ErrRunAsNonRoot) {
		return tenantText(err)
	}
	return err
}

// dataVolumeRefusalDetail is the published detail of a data_volume_path
// refusal. dataVolumePath's error names the pod dir and the pod rootfs, which
// are daemon host paths, so that text is never published.
const dataVolumeRefusalDetail = "the data volume path is not one of the pod's directories"

// dataVolumeRefusal is errInvalidPodBox for a data_volume_path dataVolumePath
// refused with err. errInvalidPodBox is tenantText, which publishes the whole
// chain's text; err names host paths, so the refusal carries a fixed client
// sentence (clientMessageError) instead, and Error keeps err for the log.
// errors.Is still matches errInvalidPodBox and err's sentinel.
func dataVolumeRefusal(err error) error {
	return withClientMessage(errInvalidPodBox.Error()+": "+dataVolumeRefusalDetail,
		fmt.Errorf("%w: %w", errInvalidPodBox, err))
}

// failureStage names the verb a failure stopped, for the fixed sentence a
// client reads when the error carries neither a clientMessageError nor a
// tenantTextError.
type failureStage int

const (
	// stageCreate is CreatePod: the pod was not created.
	stageCreate failureStage = iota + 1
	// stageStart is a container start: the first start, StartContainer,
	// RestartContainer, an ephemeral container's start.
	stageStart
)

// sentence is the fixed client sentence for an unwrapped failure at s.
func (s failureStage) sentence() string {
	if s == stageCreate {
		return "the pod could not be created; the daemon log has the cause"
	}
	return "the container could not be started; the daemon log has the cause"
}

// clientSafeCauses is the closed list of sentinels whose own text a client
// reads after the fixed sentence of a failure they caused. Each is a refusal
// the pod's owner acts on and the sentence alone would misplace: a link in the
// pod's rootfs reads as a registry or a signature failure without it, and a
// missing key or an undefined volume reads as a fault of the node. Only the
// sentinel's Error() is published, never the chain's, which names host paths.
// So an entry's text must be a constant naming no host path, id or file error.
// The first match in list order is the one published, so a sentinel that is
// always joined to a broader one stands before it (volume.ErrInvalid).
var clientSafeCauses = []error{
	image.ErrDestinationLink,
	image.ErrSignTarget,
	image.ErrPodReferencesInvalid,
	image.ErrPodReferencesTooLarge,
	image.ErrTooManyLayers,
	image.ErrManifestTooLarge,
	image.ErrConfigSizeRejected,
	sandbox.ErrBackendUnavailable,
	sandbox.ErrProtectedPath,
	sandbox.ErrInvalidDeniedPort,
	sandbox.ErrXcodeToolchainDir,
	errConfigMapNotFound,
	errSecretNotFound,
	errSourceKeyNotFound,
	errVolumeUndefined,
	errMountPathConflict,
	errSubPathInvalid,
	errSubPathNotFound,
	volume.ErrMountPathNotPlain,
	volume.ErrClaimDirNotPlain,
	volume.ErrSubPathNotPlain,
	volume.ErrSubPathMissing,
	volume.ErrSubPathSpelling,
	volume.ErrSubPathChanged,
	volume.ErrSubPathDirTooLarge,
	volume.ErrInvalid,
}

// listedCause returns the entry of clientSafeCauses err is, or nil. An error
// marked as a host fault (hostFaultError) has none, whatever its chain holds.
func listedCause(err error) error {
	var fault *hostFaultError
	if errors.As(err, &fault) {
		return nil
	}
	for _, cause := range clientSafeCauses {
		if errors.Is(err, cause) {
			return cause
		}
	}
	return nil
}

// quoteSentence renders the fixed client sentence for err, quoted and bounded
// to limit bytes by image.QuoteBounded. When err is one of clientSafeCauses,
// the sentinel's text follows the sentence after a colon. The sentence can hold
// an image reference of any length, so it is the part cut, marked "...", when
// the two outgrow limit: the cause always survives whole.
func quoteSentence(sentence string, err error, limit int) string {
	const cut = "..."
	cause := listedCause(err)
	if cause == nil {
		return image.QuoteBounded(sentence, limit)
	}
	suffix := ": " + cause.Error()
	if len(sentence)+len(suffix) > limit {
		sentence = sentence[:max(0, limit-len(suffix)-len(cut))] + cut
	}
	return image.QuoteBounded(sentence+suffix, limit)
}

// failureLogCap bounds the error text failureLogText keeps. It is a few KB, not
// the reply's cap: the log line is the operator's only copy of the host paths,
// so it keeps room for the rootfs and the resolved path of a sane argv[0].
const failureLogCap = 4096

// failureLogText bounds and quotes err's text for the one daemon log line that
// carries the cause of a start, create or exec failure. A text over
// failureLogCap keeps its first and last halves of the cap, with "..." between
// them: the start says which step failed and the end is the root cause, which a
// Go error chain puts last.
func failureLogText(err error) string {
	const half = failureLogCap / 2
	s := err.Error()
	if len(s) <= failureLogCap {
		return image.QuoteBounded(s, failureLogCap)
	}
	return image.QuoteBounded(s[:half], half) + "..." + image.QuoteBounded(s[len(s)-half:], half)
}

// initStepError is the failure of init container name, which exited with code,
// or whose wait failed with werr. tail is its last output as failedInitTail
// renders it, "" for none: bounded, one line, quoted. The exit code and the
// output are the pod's own and the only account its owner gets of a rejected
// pod, so the client reads both, unquoted as a whole because the tail is quoted
// already; werr is the daemon's, so the client reads only that the wait failed.
func initStepError(name string, code int, werr error, tail string) error {
	subject := name
	if validContainerLabel(name) != nil {
		subject = image.QuoteBounded(name, maxReplyNameBytes)
	}
	message := fmt.Sprintf("init container %s exited %d", subject, code)
	err := fmt.Errorf("init container %s exited %d", name, code)
	if werr != nil {
		message = fmt.Sprintf("init container %s could not be waited for; the daemon log has the cause", subject)
		err = fmt.Errorf("init container %s wait: %w", name, werr)
	}
	if tail != "" {
		message += ": output: " + tail
		err = fmt.Errorf("%w: output: %s", err, tail)
	}
	return &clientMessageError{message: message, err: err, unquoted: true}
}

// podIdentityStartError is the start failure for container name whose drop
// target checkPodUID refused with err. err can name the daemon's installed
// directories, so the client reads which rule refused the pod and the field
// that sets it, and the daemon log has the detail.
func podIdentityStartError(name string, err error) error {
	return withClientMessage(fmt.Sprintf("container %q: %s; the daemon log has the cause", name, podIdentityRule(err)),
		fmt.Errorf("container %s: %w", name, err))
}

// podIdentityRule names the rule checkPodUID refused a drop target by, as a
// client reads it on a start and on an exec. The refusal err can name the
// daemon's installed directories and the host's groups.
func podIdentityRule(err error) string {
	if errors.Is(err, supervisor.ErrPodGroupRefused) {
		return "pod group refused: a pod may not hold a group its securityContext gives it"
	}
	return "pod uid refused: a pod may not run as the uid its runAsUser gives it"
}

// fsGroupRefusal is the create failure for a pod whose fsGroup the allow-list
// refused with err. err names the host group that holds the gid, so a tenant
// who read it could walk fsGroup values and list the node's groups. Every
// refusal therefore reads the same, whichever part of the rule decided it, and
// the daemon log has the detail.
func fsGroupRefusal(err error) error {
	return withClientMessage(
		fmt.Sprintf("%v: fsGroup refused: a pod may not be given the group its fsGroup names; the daemon log has the cause", errInvalidPodBox),
		fmt.Errorf("%w: fsGroup: %w", errInvalidPodBox, err))
}

// spawnStartError is the start failure for container name whose spawn failed
// with err. The client sentence keeps the errno class when it is one a tenant
// fixes in its image (spawnErrnoClass), never the error's free text.
func spawnStartError(name string, err error) error {
	full := fmt.Errorf("spawn container %s: %w", name, err)
	if class := spawnErrnoClass(err); class != "" {
		return withClientMessage(fmt.Sprintf("container %q could not be started (%s); the daemon log has the cause", name, class), full)
	}
	return withClientMessage(fmt.Sprintf("container %q could not be started; the daemon log has the cause", name), full)
}

// spawnErrnoClass names the closed set of spawn failure classes a client may
// read, as the errno's own neutral words: the missing or denied file may be
// the host exec-shim or the working directory rather than the tenant's
// program, so no class claims which file. Any other cause is "", and the
// client reads only that the start failed.
func spawnErrnoClass(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "no such file or directory"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, syscall.ENOEXEC):
		return "exec format error"
	default:
		return ""
	}
}

// wrapStartError is the start failure for container name whose sandbox wrap
// failed with err, which names the profile staging dir and path.
func wrapStartError(name string, err error) error {
	return withClientMessage(fmt.Sprintf("container %q could not be sandboxed; the daemon log has the cause", name),
		fmt.Errorf("wrap command for %s: %w", name, err))
}

// shimStartError is the start failure for container name whose resident shim
// could not be prepared; err names the log path, the shim argv and staging paths.
func shimStartError(name string, err error) error {
	return withClientMessage(fmt.Sprintf("container %q could not be started: its shim could not be prepared; the daemon log has the cause", name),
		fmt.Errorf("prepare the resident shim for %s: %w", name, err))
}

// shimDirStartError is the start failure for container name whose shim
// directory could not be allocated; err, kept as is, names the host shim dir.
func shimDirStartError(name string, err error) error {
	return withClientMessage(fmt.Sprintf("container %q could not be started: its shim could not be prepared; the daemon log has the cause", name), err)
}

// procRecordStartError is the start failure for container name whose process
// group could not be recorded; err names the reap-record path.
func procRecordStartError(name string, err error) error {
	why := "its process record could not be written"
	if errors.Is(err, errPodReapRecordLimit) {
		why = "too many earlier processes of the pod may still be running"
	}
	return withClientMessage(fmt.Sprintf("container %q could not be started: %s; the daemon log has the cause", name, why),
		fmt.Errorf("record container %s process group: %w", name, err))
}

// imageRecordError is the start failure for a pod whose reference to image ref
// could not be recorded; err, kept as is, names the image root's paths.
func imageRecordError(ref string, err error) error {
	return withClientMessage(fmt.Sprintf("image %q could not be recorded for the pod; the daemon log has the cause", ref), err)
}

// vmPodStartError is the pod-level failure of vm pod podID whose host-side step
// failed with err, which names host paths (the pod dir, a share root, a claim
// dir, the console log). what says which step, in the pod's own terms.
func vmPodStartError(podID, what string, err error) error {
	return withClientMessage(fmt.Sprintf("pod %s: %s; the daemon log has the cause", podID, what), err)
}

// logOpenStartError is the start failure for container name whose CRI log
// file could not be opened; err names the host log path.
func logOpenStartError(name string, err error) error {
	return withClientMessage(fmt.Sprintf("container %q could not be started: its log could not be opened; the daemon log has the cause", name),
		fmt.Errorf("open container log for %s: %w", name, err))
}

// signatureGateMessage is the client-visible sentence for a start whose gate
// failed with err under ctx. It reuses the exec gate's classification, so the
// two gates cannot disagree on what a timeout or a cancellation is, and splits
// the exec gate's refusal into a program the image does not carry, a failed
// ad-hoc sign and a policy rejection.
// program is the container's program as the pod wrote it, never a host path.
func signatureGateMessage(ctx context.Context, err error, program string, policy runtimev1.SignaturePolicy) string {
	switch classifyExecGate(ctx, err) {
	case execGateCancelled:
		return fmt.Sprintf("signature check of %q was cancelled before it gave a verdict", program)
	case execGateTimedOut:
		return fmt.Sprintf("signature check of %q timed out under %s; it gave no verdict and may be retried", program, policy)
	}
	if errors.Is(err, image.ErrEntrypointNotInImage) {
		// The one sign failure the pod's owner fixes: the full error names the
		// host path, this names the program.
		return fmt.Sprintf("%q is not in the image", program)
	}
	if errors.Is(err, errAdHocSign) {
		return fmt.Sprintf("ad-hoc sign of %q failed under %s; the daemon log has the cause", program, policy)
	}
	return fmt.Sprintf("%q was rejected by the signature gate under %s; the daemon log has the cause", program, policy)
}

// signatureFailureReason classifies a gateSignature failure. A signature tool
// that timed out gave no verdict, so it is IMAGE_PULL — the container-class,
// RETRYABLE bucket (see resolveFailureReason) — and never the terminal
// SIGNATURE_REJECTED; every other gate failure is a rejection.
func signatureFailureReason(err error) runtimev1.FailureReason {
	if errors.Is(err, image.ErrSignatureCheckTimeout) {
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL
	}
	return runtimev1.FailureReason_FAILURE_REASON_SIGNATURE_REJECTED
}

// NativeImage is the k3sm HostProcess sentinel image reference
// (examples/hello-native.yaml). A container whose image is "native" runs its
// command[0] as an absolute HOST binary in place — no registry pull, no rootfs
// materialization — which is how every host-process conformance pod (and
// hello-native.yaml) executes. It is the with-command analog of the empty-command host-binary
// convention below (there the image itself is the path; here command[0] is).
const NativeImage = "native"

// resolveError is a resolveBinary failure carrying the FailureReason the
// container's Waiting state must publish. Every failure on that path is
// classified at the point it is produced, because that is the only place the
// cause is still known precisely: one bucket further out, "the reference does
// not parse" and "the registry is down" are the same error value with different
// text, and a consumer that had to tell them apart would be matching on strings
// (GO-STANDARDS §Errors).
//
// It never REPLACES the cause. Unwrap keeps the chain intact, so every existing
// caller that tests errors.Is(err, image.ErrRunSpecInvalid) — or any other
// sentinel this path can produce — keeps working, and the classification is
// additive information rather than a lossy re-wrap.
type resolveError struct {
	reason runtimev1.FailureReason
	err    error
}

// Error renders the wrapped cause verbatim: the classification is for machines
// (the typed reason), the message is for the operator.
func (e *resolveError) Error() string { return e.err.Error() }

// Unwrap keeps the original cause visible to errors.Is / errors.As.
func (e *resolveError) Unwrap() error { return e.err }

// resolveFailed classifies err with reason. It is the ONLY constructor of a
// resolveError, so every classification site is greppable from here.
func resolveFailed(reason runtimev1.FailureReason, err error) error {
	return &resolveError{reason: reason, err: err}
}

// resolveFailureReason reports the typed reason err carries, defaulting to
// IMAGE_PULL for an unclassified failure.
//
// The default is deliberate and matches the apis forward-compat rule stated on
// ContainerStateWaiting.failure_reason: an unrecognized cause is treated as an
// ordinary pull failure, which is the RETRYABLE bucket. Failing toward "retry"
// rather than toward a terminal reason means an unclassified transient error
// costs a retry, where the reverse would strand a pod that a retry would have
// healed.
func resolveFailureReason(err error) runtimev1.FailureReason {
	var re *resolveError
	if errors.As(err, &re) {
		return re.reason
	}
	return runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL
}

// pullFailureReason classifies a Puller.Pull failure by sentinel, never by
// message text.
//
// The pull policy is part of the classification and not an afterthought:
// image.ErrImageNotPresent is returned both for a Never-policy container whose
// image is absent (a terminal, operator-facing condition — the kubelet's
// ErrImageNeverPull, which no retry can fix because no fetch will ever be
// attempted) and, in principle, for any other path that decided presence. Only
// the Never case is terminal, so only the Never case is typed as such.
func pullFailureReason(c *runtimev1.Container, err error) runtimev1.FailureReason {
	switch {
	case errors.Is(err, image.ErrInvalidReference):
		return runtimev1.FailureReason_FAILURE_REASON_INVALID_IMAGE_NAME
	case errors.Is(err, image.ErrTooManyLayers), errors.Is(err, image.ErrManifestTooLarge),
		errors.Is(err, image.ErrConfigSizeRejected):
		// Terminal like a platform mismatch; the label is imperfect, and a purpose-built reason needs an apis change.
		// Before Never-pull: a stored entry over the limit wraps both, and the limit is the actionable fact.
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_NO_PLATFORM_MATCH
	case errors.Is(err, image.ErrImageNotPresent) &&
		c.GetImagePullPolicy() == runtimev1.ImagePullPolicy_IMAGE_PULL_POLICY_NEVER:
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_NEVER_PULL
	case errors.Is(err, image.ErrNoPlatformMatch):
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_NO_PLATFORM_MATCH
	default:
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL
	}
}

// containerClassFailure reports whether reason describes a failure of ONE
// CONTAINER rather than of the pod.
//
// The split is the whole of the partial-start contract: a container-class
// failure leaves the pod created with that container Waiting and the others
// running (the kubelet pulls each container's image independently), while a
// pod-class failure — the sandbox profile, the rootfs, the spawn itself, an
// unrunnable PodBox — means nothing about this pod can run and CreatePod fails
// as it always has.
//
// SIGNATURE_REJECTED is container-class (containerd's image
// verifier makes a rejected image an ordinary PullImage failure at the kubelet,
// so the faithful surface is a Waiting container, not a dead pod.
func containerClassFailure(reason runtimev1.FailureReason) bool {
	switch reason {
	case runtimev1.FailureReason_FAILURE_REASON_INVALID_IMAGE_NAME,
		runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
		runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL_CREDENTIAL,
		runtimev1.FailureReason_FAILURE_REASON_IMAGE_NO_PLATFORM_MATCH,
		runtimev1.FailureReason_FAILURE_REASON_IMAGE_NEVER_PULL,
		runtimev1.FailureReason_FAILURE_REASON_CONTAINER_CONFIG,
		runtimev1.FailureReason_FAILURE_REASON_SIGNATURE_REJECTED:
		return true
	default:
		return false
	}
}

// waitingPodInitializing is the kubelet-verbatim reason for a container that has
// not been reached yet because an earlier init container has not completed. It
// is the ONE waiting reason string runtimed writes: it is not a failure (its
// failure_reason is UNSPECIFIED) and so has no typed cause the provider could
// translate from. Every FAILURE's reason string is left empty here and chosen by
// the provider, which owns the kubelet vocabulary (ErrImagePull,
// ImagePullBackOff, InvalidImageName, ErrImageNeverPull,
// CreateContainerConfigError) because only it knows whether a retry is pending.
const waitingPodInitializing = "PodInitializing"

// maxWaitingMessageBytes bounds the error text published on a container's
// Waiting state. The message reaches kubectl and the datastore through the
// provider, and a pull error can carry registry-supplied bytes (see
// image.boundErr), so it is capped and escaped here rather than adopted whole.
const maxWaitingMessageBytes = 256

// boundedFailureMessage renders err for ContainerStateWaiting.message: truncated
// to maxWaitingMessageBytes and quoted to pure ASCII by image.QuoteBounded, the
// same treatment pkg/image gives third-party error text. It is the runtime's
// single formatter for that job — do not add a second, and do not re-implement
// the truncate-and-quote rule here: this function was a byte-for-byte copy of
// image.QuoteBounded until the copy was collapsed, and a safety rule with two
// implementations only has to be fixed in one of them to be wrong.
//
// A start failure carrying a fixed client sentence (clientMessageError: the
// signature gate, an escaping image program, a failed materialization, a
// failed wrap, shim preparation, log open or spawn)
// publishes that sentence instead of its error, which names daemon paths. An
// error marked tenantText publishes its own text; any other error publishes
// stage's fixed sentence, and its cause is in the caller's log line. Either
// sentence is followed by the text of a listed cause (clientSafeCauses), except
// a message its constructor finished (clientMessageError.unquoted).
func boundedFailureMessage(stage failureStage, err error) string {
	var ge *clientMessageError
	if errors.As(err, &ge) {
		if ge.unquoted {
			return image.QuoteBounded(ge.message, maxWaitingMessageBytes)
		}
		return quoteSentence(ge.message, err, maxWaitingMessageBytes)
	}
	var tt *tenantTextError
	if errors.As(err, &tt) {
		return image.QuoteBounded(err.Error(), maxWaitingMessageBytes)
	}
	return quoteSentence(stage.sentence(), err, maxWaitingMessageBytes)
}

// waitingContainerProc builds the tracked entry for a container that could not
// be started: no process, no reap record, no supervision — only the status a
// consumer must see. reason is the kubelet-verbatim reason string (empty for a
// failure, which the provider names) and failure is the typed cause.
//
// It carries NO log writer and NO log_path: the container was never spawned, so
// no instance of it exists and no file was opened for one. An empty log_path is
// the node's signal that there is nothing on disk to read — distinct from a path
// that exists and holds nothing.
func (r *Runtime) waitingContainerProc(_ string, c *runtimev1.Container, isInit bool,
	failure runtimev1.FailureReason, reason, message string) *containerProc {
	return &containerProc{
		name:         c.GetName(),
		spec:         c,
		initDeclared: isInit,
		state: &runtimev1.ContainerStatus{
			Name:  c.GetName(),
			Image: c.GetImage(),
			State: &runtimev1.ContainerState{
				Waiting: &runtimev1.ContainerStateWaiting{
					Reason:        reason,
					Message:       message,
					FailureReason: failure,
				},
			},
			VolumeMounts: volumeMountStatuses(c),
		},
	}
}

// errContainerLive is the sentinel setContainerLocked returns when the entry it
// was asked to replace already holds a LIVE process.
var errContainerLive = errors.New("container already has a live process")

// errPodStopping is the sentinel installContainerLocked returns when the pod is
// being deleted. It is a distinct sentinel from errContainerLive because the two
// refusals mean different things to a caller and map to different failure
// reasons: a stopping pod is NOT_FOUND (it is not going to exist, so no retry
// helps), a live entry is NOT_UPDATABLE (the pod is fine, this container is not
// the caller's to replace).
var errPodStopping = errors.New("the pod is being deleted")

// setContainerLocked installs cp as the pod's entry for its name, REPLACING an
// existing entry of that name (a waiting placeholder being started) or appending
// a new one. Replacing in place preserves p.containers' start order, which
// sidecarsLocked depends on for the reverse-order teardown. Caller holds p.mu.
//
// It REFUSES — errContainerLive, install nothing — when the existing entry holds
// a live process (containerLiveLocked). p.containers is the ONLY record of a
// pod's process groups: DeletePod signals what it finds there, the memory
// sampler samples it, the OOM path kills it. Overwriting a live entry therefore
// does not lose a status, it loses a root-owned process group — it keeps running,
// unsupervised, and outlives the pod. Every caller that reaches this after
// spawning must tear its own new process group down on the refusal
// (killUntrackedSpawn); a caller installing a placeholder simply keeps the live
// entry.
//
// replacing is the ONE exemption from that refusal, and it is narrow on purpose:
// it names the entry the caller has ITSELF already terminated and waited to
// exit — RestartContainer's predecessor, and nothing else. That entry can still
// read LIVE to containerLiveLocked, because the terminated state is recorded by
// the reaper goroutine (watchContainerExit) which runs concurrently with the
// caller's own wait on the process; without the exemption a perfectly ordinary
// restart would be refused whenever it won that race. The exemption is by
// POINTER IDENTITY, never by name: it licenses a re-spawn over the corpse this
// caller made and over no other entry, so a stale or unrelated live process is
// still protected. Callers with nothing to replace pass nil.
//
// The single-flight claim above (containerProc.starting) is what makes the
// refusal rare rather than routine — this is the backstop that holds when a
// claim is missed, not the primary mechanism.
func setContainerLocked(p *pod, cp *containerProc, replacing *containerProc) error {
	for i, existing := range p.containers {
		if existing.name != cp.name {
			continue
		}
		if existing != cp && existing != replacing && containerLiveLocked(existing) {
			return fmt.Errorf("install container %s: %w", cp.name, errContainerLive)
		}
		p.containers[i] = cp
		return nil
	}
	p.containers = append(p.containers, cp)
	return nil
}

// installContainerLocked is the ONE installer every SPAWNING path uses: the
// pod-deletion precondition plus setContainerLocked's live-entry refusal, in one
// decision under one hold of p.mu. createPod's start sequence (installSpawned),
// StartContainer and RestartContainer all route through it, so the three cannot
// drift — RestartContainer used to open-code the swap and therefore honoured
// NEITHER check, which is how a restart racing DeletePod installed a process
// group into a pod whose teardown had already decided what it would signal.
//
// The p.stopping check belongs HERE, immediately before the install, and not at
// the top of an RPC: DeletePod snapshots the containers it will stop and then
// removes the pod's durable reap records, and every spawning path sits behind an
// image resolution that can take seconds. Only a check with no pull between it
// and the install can see the flag in time.
//
// A refusal means this daemon is holding a just-spawned, root-owned process
// group that nothing will track — so every caller MUST tear it down
// (killUntrackedSpawn) rather than merely reporting the error. Caller holds p.mu.
func installContainerLocked(p *pod, cp *containerProc, replacing *containerProc) error {
	if p.stopping {
		return errPodStopping
	}
	return setContainerLocked(p, cp, replacing)
}

// installFailureReason maps an installContainerLocked refusal to the typed
// FailureReason the RPCs report, so StartContainer and RestartContainer answer a
// caller with one taxonomy across both verbs.
func installFailureReason(err error) runtimev1.FailureReason {
	if errors.Is(err, errPodStopping) {
		return runtimev1.FailureReason_FAILURE_REASON_NOT_FOUND
	}
	return runtimev1.FailureReason_FAILURE_REASON_NOT_UPDATABLE
}

// startClaim is the verdict of the single-flight start predicate
// (claimContainerStartLocked): may this caller spawn the named container, and if
// not, why not. The refusals are typed rather than folded into one ok=false
// because the two start paths answer them differently — startSequence skips the
// container and moves on, while StartContainer owes its caller a gRPC code and a
// FailureReason that distinguish "this pod is going away" from "this container is
// not yours to start".
type startClaim int

const (
	// startClaimOK: the caller owns the start and must release the claim it was
	// handed (releaseStartClaimLocked).
	startClaimOK startClaim = iota
	// startClaimPodStopping: the pod is being torn down, so it must acquire no
	// new process groups at all — DeletePod has already snapshotted what it will
	// signal, and a group spawned after that snapshot is signalled by nobody.
	startClaimPodStopping
	// startClaimStarted: the container already has a process (running or
	// terminated). Replacing one is RestartContainer's verb, not a start's.
	startClaimStarted
	// startClaimInFlight: another caller holds the claim and is mid-spawn.
	startClaimInFlight
)

// claimContainerStartLocked claims the single-flight start of the named
// container for the caller, reporting whether the caller may spawn it.
//
// It is the ONE predicate both start paths ask — startSequence through
// claimStart, StartContainer directly — and that is the point of it: a second
// copy of these three conditions is one edit away from a double spawn (two
// processes for one container, the second entry replacing the first, the first's
// root-owned group tracked, reaped and stopped by nothing) or a spawn into a pod
// mid-teardown.
//
// Any verdict but startClaimOK means the caller must NOT spawn. startClaimOK
// with a nil entry means the container has no tracked entry at all —
// createPod's first pass, where no other path can address the container
// (StartContainer answers NotFound for a name findContainer misses), so there is
// nothing to claim and nothing to race.
//
// The returned entry is released with releaseStartClaimLocked. Caller holds p.mu.
func claimContainerStartLocked(p *pod, name string) (claimed *containerProc, verdict startClaim) {
	// The pod-level refusal is part of the same decision, taken under the same
	// hold of p.mu: a pod being deleted must not acquire a process group even for
	// a container nobody else has claimed.
	if p.stopping {
		return nil, startClaimPodStopping
	}
	for _, cp := range p.containers {
		if cp.name != name {
			continue
		}
		switch {
		case cp.proc != nil:
			return nil, startClaimStarted
		case cp.starting:
			return nil, startClaimInFlight
		}
		cp.starting = true
		return cp, startClaimOK
	}
	return nil, startClaimOK
}

// releaseStartClaimLocked drops a claim taken by claimContainerStartLocked. A nil
// claim is a no-op (the unclaimed case above), and releasing an entry a
// successful install has already replaced is harmless — the detached entry is
// unreachable. Caller holds p.mu.
func releaseStartClaimLocked(claimed *containerProc) {
	if claimed != nil {
		claimed.starting = false
	}
}

// waitingContainersLocked counts the pod's containers that are Waiting with no
// last termination — upstream getPhase's "waiting" plus "pendingInitialization"
// buckets, which both force Pending. Init-declared containers count too: a pod
// whose init sequence is blocked is Pending exactly as one whose main is.
// Ephemeral containers do not.
//
// The last-termination filter is what keeps CrashLoopBackOff out of it: a
// container waiting between restarts carries the previous run's termination and
// must not drag a Running pod back to Pending. Caller holds p.mu.
func waitingContainersLocked(p *pod) int {
	n := 0
	for _, cp := range p.containers {
		if cp.ephemeral {
			// A debug container that could not start does not hold the pod at
			// Pending: upstream's getPhase never reads the ephemeral list.
			continue
		}
		if cp.state.GetState().GetWaiting() != nil && cp.state.GetLastTerminationState() == nil {
			n++
		}
	}
	return n
}

// removeContainerLocked drops the pod's entry for name, if any. It is how a
// plain init container leaves the tracked set the moment it completes: the
// long-lived container list holds running/waiting containers, and a completed
// init container is neither (the model predates this change — an init container
// that ran was never tracked at all; the WAITING placeholder a blocked sequence
// leaves for one is what has to be cleared when it finally runs). Caller holds
// p.mu.
func removeContainerLocked(p *pod, name string) {
	for i, cp := range p.containers {
		if cp.name == name {
			p.containers = append(p.containers[:i], p.containers[i+1:]...)
			return
		}
	}
}

// resolvedBinary is what resolveBinary determined for one container: the on-disk
// executable to confine, its argv, whether it is a host binary, and the image
// identity to publish for it.
type resolvedBinary struct {
	// path is the on-disk executable to confine and spawn.
	path string
	// argv is the child's argument vector (argv[0] is path).
	argv []string
	// program is argv[0] as the pod wrote it (the native command[0], the
	// host-path image, or the merged image program before it is joined to the
	// rootfs). It is what a client-visible failure may name; path is not.
	program string
	// hostBinary reports whether path is a HOST binary (the native sentinel or
	// the empty-command host-path convention) rather than a pulled-image payload.
	// A host binary is already validly signed and lives at a read-only host path,
	// so it must never be ad-hoc re-signed (see gateSignature).
	hostBinary bool
	// rootfsDir is the rootfs directory the image was materialized into, nil on
	// the host-binary routes.
	rootfsDir os.FileInfo
	// imageID is the pulled image's digested reference,
	// "<repository>@<algo>:<hex>" — what ContainerStatus.image_id publishes, and
	// the same shape containerd's CRI reports as image_ref: the pod's reference
	// without its tag and normalized as containerd and the pull read it (a name
	// with no registry is a docker.io name), at the top-level digest that
	// reference resolved to at pull, the index digest for a multi-platform tag
	// (see repoDigestImageID). It comes from the pull result itself, so it is
	// never re-derived from registry bytes at status time.
	//
	// It is not the config digest. The config digest names a blob no registry
	// serves as a manifest, so a consumer that pulls or audits "<repo>@<id>"
	// would resolve nothing; the config digest stays where something needs it,
	// as this pod's reachability root (recordPodImage, image.ImageRoot.Config).
	//
	// It is empty, correctly, for both host-binary routes: the native sentinel
	// and the absolute-host-path convention run an already-present host
	// executable with no registry round trip and no manifest at all, so there is
	// no content digest to report. An empty image_id degrades visibly (kubectl
	// shows a blank IMAGE ID); a substitute — the mutable image reference, a
	// synthesized value — would be a lie in a content-addressable field: a
	// scanner or admission-audit tool would resolve the wrong artifact silently.
	imageID string
	// env is the container's merged environment in "K=V" form — the image
	// config's Env with the pod's env overriding by name (image.MergeRunSpec).
	// It is nil on both host-binary routes, where there is no image config to
	// merge and containerEnv keeps its behaviour of building the
	// environment from the container spec alone.
	env []string
	// workingDir is the container's effective working directory: the pod's
	// working_dir when set, else the image config's, else empty. On a
	// host-binary route it is the pod's value verbatim.
	workingDir string
	// pulled reports that this container's image was obtained by a REGISTRY
	// ROUND TRIP for this start attempt (image.PullResult.Fetched), as opposed
	// to being served from the node's local index. It is what
	// ContainerStatus.image_pull publishes, so a consumer can emit the kubelet's
	// Pulled event in the right one of its two shapes ("Successfully pulled
	// image %q in %v" vs "Container image %q already present on machine")
	// instead of guessing.
	//
	// It is false on BOTH host-binary routes, correctly and not by omission: the
	// native sentinel and the absolute-host-path convention run an executable
	// that is already on this machine, which is precisely the claim the
	// already-present shape makes. It is never inferred from elapsed time or
	// from a log message — the puller reports it.
	pulled bool
}

// volumeMountPaths lists where the pod's containers mount volumes, inside the
// one rootfs they share. Persistent volumes, image volumes and the aliases of a
// volume mounted twice are links there, placed before any image is materialized,
// so the materialize skips a link at any of these paths instead of writing
// through it. That is any link, one the pod put there included. A subPath
// selects what is mounted, never where, so only mount paths are listed.
func volumeMountPaths(box *runtimev1.PodBox) []string {
	var out []string
	for _, cs := range [][]*runtimev1.Container{box.GetInitContainers(), box.GetContainers()} {
		for _, c := range cs {
			for _, vm := range c.GetVolumeMounts() {
				out = append(out, vm.GetMountPath())
			}
		}
	}
	return out
}

var _ mountAwareUnpacker = (*image.Unpacker)(nil)

// materializeImage lands mfst's tree in the pod's rootfs, telling the unpacker
// where the pod's volumes are mounted when it can take that.
func (r *Runtime) materializeImage(ctx context.Context, box *runtimev1.PodBox, mfst *runtimev1.ImageManifest, policy image.UnpackPolicy, rootfs string) (*image.MaterializeResult, error) {
	if u, ok := r.unpacker.(mountAwareUnpacker); ok {
		return u.MaterializeTreeUnderMounts(ctx, mfst, policy, rootfs, volumeMountPaths(box))
	}
	return r.unpacker.MaterializeTree(ctx, mfst, policy, rootfs)
}

// resolveBinary determines the pod binary path + argv for a container.
//
// # The discriminator
//
// What happens is decided by the shape of the image reference, not by the
// emptiness of command (apis runtime/v1 Container.command):
//
//   - the "native" sentinel — command[0] is an absolute host binary, run in
//     place, no pull;
//   - an absolute path with no command/args — the host-binary convention:
//     the reference is the binary, unchanged. It stays the native path's way
//     to run a host binary with no image at all;
//   - an OCI reference — pull, materialize, and merge the image config with the
//     container spec (image.MergeRunSpec). This replaced an earlier placeholder
//     that made argv literally command+args and therefore panicked on a
//     container with args and no command, and refused a container with
//     neither even though its image declared an Entrypoint.
//
// The discriminator decides argv[0] too, and only the discriminator does: on
// the OCI arm argv[0] names a file in the image, so it is resolved inside the
// pod's materialized rootfs whether or not it leads with a slash
// (resolveImageArgv0); on the two host-binary arms it names a host path and is
// taken verbatim. argv's own shape is never consulted — see resolveImageArgv0
// for the failure that rule produced.
//
// p supplies both the PodBox (for the imagePullSecret lookup) and the resolved
// sandbox backend the pull's image-platform policy and the unpack dialect are
// derived from — see pullPolicy, unpackPolicy and the pod.backend field.
func (r *Runtime) resolveBinary(ctx context.Context, p *pod, rootfs string, c *runtimev1.Container) (resolvedBinary, error) {
	cmd := c.GetCommand()

	// Native HostProcess sentinel: run command[0] as an absolute host binary with
	// no pull. Checked before the pull path — a "native" pod carries a command, so
	// it would otherwise fall through and fail trying to fetch docker.io/library/native.
	if c.GetImage() == NativeImage {
		if len(cmd) == 0 {
			return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
				fmt.Errorf("%w: container %s: image %q requires a command (the host binary to run)",
					errInvalidPodBox, c.GetName(), NativeImage))
		}
		bin := cmd[0]
		if !filepath.IsAbs(bin) {
			return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
				fmt.Errorf("%w: container %s: native command %q must be an absolute host path",
					errInvalidPodBox, c.GetName(), bin))
		}
		// No manifest exists on this route, so imageID stays empty (see the field).
		return resolvedBinary{
			path:       bin,
			argv:       append(append([]string{}, cmd...), c.GetArgs()...),
			program:    bin,
			hostBinary: true,
			workingDir: c.GetWorkingDir(),
		}, nil
	}

	if c.GetImage() == "" {
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: container %s: image is required", errInvalidPodBox, c.GetName()))
	}

	// The discriminator, on the no-command route: the shape of the reference
	// decides, not the emptiness (apis runtime/v1 Container.command).
	//
	// An absolute path is the host-binary convention and is unchanged — the
	// reference is the binary, run in place with no pull. An OCI reference falls
	// through to the pull path below, where the image config's Entrypoint/Cmd
	// supply the argv. Previously this branch refused an OCI-referenced
	// container with no command, so a perfectly ordinary `image: nginx` pod
	// could not run.
	if hostBinaryRoute(c) {
		bin := c.GetImage()
		// No manifest exists on this route either — imageID stays empty.
		return resolvedBinary{path: bin, argv: []string{bin}, program: bin, hostBinary: true, workingDir: c.GetWorkingDir()}, nil
	}

	// Resolve the imagePullSecret credential via the consumer-side seam. It
	// is passed only to the pull client below and never written to the pod dir.
	cred, err := r.pullCredential(ctx, p.box, c.GetImage())
	if err != nil {
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL_CREDENTIAL, err)
	}

	// Pull + materialize the image into the pod rootfs, then run command/args.
	// The container's imagePullPolicy is forwarded exactly as the provider
	// stamped it: the puller decides Always/IfNotPresent/Never against
	// the node's local image store, and an unset value is the legacy
	// pull-through. Nothing here re-derives a policy from the image tag.
	res, err := r.puller.Pull(ctx, c.GetImage(), cred, pullPolicy(p.backend), c.GetImagePullPolicy())
	if err != nil {
		return resolvedBinary{}, resolveFailed(pullFailureReason(c, err),
			withClientMessage(fmt.Sprintf("image %q could not be pulled; the daemon log has the cause", c.GetImage()), fmt.Errorf("pull image %q: %w", c.GetImage(), err)))
	}
	// Record the root, then release the lease — in that order, never reversed.
	// Pull returns with its blobs pinned by a lease precisely because they are
	// on disk and named by nothing yet; recording the reference is what makes
	// them reachable, so releasing first would reopen the window a concurrent
	// reclaim deletes into. The record is what a later prune consults, the
	// lease is what covers the instant before it exists.
	if err := r.recordPodImage(p.box.GetPodId(), res.Manifest); err != nil {
		res.Lease.Release()
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			imageRecordError(c.GetImage(), err))
	}
	res.Lease.Release()

	// Materialize. This was once a placeholder: the blobs were in
	// the cache, the pod rootfs was empty, and argv[0] was resolved against a
	// directory that held nothing, so a container whose command lived in its
	// image could never start. The unpacker applies the image's layers in order
	// into a content-addressed tree and CoW-clones that tree into this pod's
	// rootfs, so a relative command[0] now names a real file.
	//
	// It runs after the lease release deliberately: the reachability root
	// recorded just above is what protects these blobs from a concurrent
	// reclaim for the whole of the unpack, and it is a durable record rather
	// than an expiring pin.
	//
	// A failure here fails the container. There is no "materialize what we can"
	// degradation: a partial rootfs is a pod that starts and then behaves in a
	// way no manifest describes, and the tree is committed atomically precisely
	// so the only two outcomes are the whole image or an error.
	policy, err := unpackPolicy(p.backend)
	if err != nil {
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			fmt.Errorf("container %s: %w", c.GetName(), err))
	}
	mat, err := r.materializeImage(ctx, p.box, res.Manifest, policy, rootfs)
	if err != nil {
		// The unpacker's error names the pod rootfs and the tree cache; the
		// client reads the fixed sentence, the daemon log the whole error.
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			withClientMessage(fmt.Sprintf("image %q could not be prepared; the daemon log has the cause", c.GetImage()),
				fmt.Errorf("materialize image %q: %w", c.GetImage(), err)))
	}
	r.log.Debug("materialized image tree",
		"pod", p.box.GetPodId(), "container", c.GetName(), "image", c.GetImage(),
		"tree", mat.Tree.Key, "tree_cache_hit", mat.Tree.CacheHit, "cloned", mat.Cloned)
	if mat.Root != nil {
		p.rootfsDir.Store(&mat.Root)
	}

	// Merge the image config with the container spec: the k8s four-quadrant
	// command/args table, $(VAR) expansion, the image's Env under the pod's, the
	// image's WorkingDir under the pod's, and upstream's runAsNonRoot rule. This
	// is the one producer of argv on this route.
	//
	// The uid handed to the merge is the same one the spawn will drop to
	// (resolveCredential, from the container > pod > box precedence chain), so
	// the runAsNonRoot verdict is made about the identity that actually runs and
	// not about a second reading of the security context.
	runCfg, err := r.unpacker.ImageRunConfig(res.Manifest)
	if err != nil {
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			withClientMessage(fmt.Sprintf("image %q could not be read; the daemon log has the cause", c.GetImage()), fmt.Errorf("read image config for %q: %w", c.GetImage(), err)))
	}
	run, err := image.MergeRunSpec(runCfg, runSpecRequest(p.box, c, int64(resolveCredential(p.box, c).UID)))
	if err != nil {
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_CONTAINER_CONFIG, mergeRunSpecError(err))
	}

	// argv[0] is the merged program resolved inside this pod's materialized
	// rootfs — whether or not it carries a leading slash. See resolveImageArgv0
	// for why the leading slash carries no meaning on this route.
	bin, err := resolveImageArgv0(rootfs, run.Argv[0])
	if err != nil {
		err = fmt.Errorf("container %s: %w", c.GetName(), err)
		if errors.Is(err, ErrImageArgvEscapes) {
			// The escape's error prints the resolved host path and the rootfs;
			// the client reads the program as the pod's image or command wrote it.
			err = withClientMessage(fmt.Sprintf("%q resolves outside the image's root filesystem", run.Argv[0]), err)
		}
		return resolvedBinary{}, resolveFailed(runtimev1.FailureReason_FAILURE_REASON_CONTAINER_CONFIG, err)
	}
	argv := append([]string{}, run.Argv...)
	argv[0] = bin
	// The digested reference, not the config digest: image_id is read as a
	// pullable "<repository>@<digest>" (containerd's image_ref), and the config
	// digest names no manifest. The GC root recorded above keeps the config
	// digest; status and GC are two different questions.
	return resolvedBinary{
		path:       bin,
		argv:       argv,
		program:    run.Argv[0],
		rootfsDir:  mat.Root,
		imageID:    repoDigestImageID(c.GetImage(), res),
		env:        run.Env,
		workingDir: run.WorkingDir,
		// Reported by the puller, never re-derived here: only it knows whether a
		// registry was contacted, and CacheHit is a different question (see
		// image.PullResult.Fetched).
		pulled: res.Fetched,
	}, nil
}

// hostBinaryRoute reports whether c takes one of resolveBinary's host-binary arms,
// where argv[0] names a host path, rather than its pull arm, where it names a file
// in the image. An empty image takes neither at start and has no image to read, so
// it counts here: this is also the answer for a container whose spec is unknown.
func hostBinaryRoute(c *runtimev1.Container) bool {
	ref := c.GetImage()
	return ref == "" || ref == NativeImage ||
		(len(c.GetCommand()) == 0 && len(c.GetArgs()) == 0 && image.IsHostPathReference(ref))
}

// ErrImageArgvEscapes reports that a pulled image's argv[0] resolves outside the
// pod rootfs it must run from. It is a sentinel so a caller (and a test) can
// name the refusal without matching on the message.
var ErrImageArgvEscapes = errors.New("image program escapes the pod rootfs")

// resolveImageArgv0 resolves a pulled image's argv[0] against the pod's
// materialized rootfs and refuses anything that lands outside it.
//
// # Why a leading slash means nothing here
//
// The absolute-path-is-a-host-binary rule belongs to the image-reference
// discriminator, not to argv: resolveBinary decides between "run a host binary
// in place" and "pull, materialize, merge" by the shape of the image reference
// (image.IsHostPathReference — an OCI reference can never begin with '/'), and
// this function is only ever reached on the second arm, after MaterializeTree
// has populated rootfs. On that arm argv[0] came out of image.MergeRunSpec —
// the image's own Entrypoint/Cmd or the pod's command — all naming paths in
// the image's filesystem, where a leading slash means the image root and
// nothing else.
//
// Keying on argv's own shape instead resolved a pulled image's absolute
// argv[0] as a HOST path: mlx-serve's
// Entrypoint is /bin/python3.12, so the previous "absolute means the host
// supplies it" rule sent the signature gate at the host's /bin/python3.12,
// which on a stock macOS does not exist — the pod failed
// FAILURE_REASON_SIGNATURE_REJECTED with "no such file or directory" while the
// byte-identical image with a relative argv[0] ran to completion. A path that
// resolved to a host binary would be worse than a failure: it would run host
// code with the pod's identity under the pod's profile.
//
// # Containment
//
// filepath.Join cleans, so "../.." and "/../../usr/bin/env" are resolved before
// the check rather than pattern-matched, and the result must be a proper
// descendant of rootfs. The refusal is fail-closed: the merged argv is partly
// image-supplied, and an image that could name a path above its own root would
// choose which host binary the daemon signs and spawns.
//
// It is a containment check, not a sandbox: rootfs is not a chroot (DESIGN §5a
// — confinement is Seatbelt at host paths), so a symlink inside the tree that
// points out of it still resolves out of it at exec time. Resolving symlinks
// here would not close that (the tree is writable by the pod, so any answer is
// stale the moment it is given); the profile is what bounds what the process
// may then touch, and this check is what keeps the daemon from being the one
// that walks out. An exec session adds that walk before it runs a name someone
// other than the image chose (resolveImageExecPath).
func resolveImageArgv0(rootfs, argv0 string) (string, error) {
	if argv0 == "" {
		return "", errors.New("image program is empty")
	}
	bin := filepath.Join(rootfs, argv0)
	if !mount.IsStrictlyUnder(bin, rootfs) {
		return "", fmt.Errorf("%w: %q resolves to %q, outside %q", ErrImageArgvEscapes, argv0, bin, rootfs)
	}
	return bin, nil
}

// effectiveRunAsNonRoot resolves runAsNonRoot for a container of the pod box:
// the container's own value OR the pod's (PodSecurityContext.run_as_non_root).
//
// OR, not "container overrides pod": a proto3 bool has no presence, so a
// container-level false is indistinguishable from unset and must never weaken a
// pod-level assertion. The apis contract closes the opt-out case on the
// producer's side (it stamps each container's effective value and sends the pod
// field false when any container opts out), so OR here reproduces the kubelet's
// per-container verdict exactly.
//
// box is always the pod's STORED create-time box, never an UpdatePod request:
// an update cannot disarm a requirement the pod was created under.
func effectiveRunAsNonRoot(box *runtimev1.PodBox, c *runtimev1.Container) bool {
	return c.GetSecurityContext().GetRunAsNonRoot() || box.GetPodSecurityContext().GetRunAsNonRoot()
}

// runSpecRequest builds the pod-side half of the image merge for container c of
// box: the uid the spawn will drop to, the effective runAsNonRoot, and the pod
// identity the kubelet-worded refusal names. One builder for both spines, so
// the native and vm merges cannot come to disagree on any of them.
func runSpecRequest(box *runtimev1.PodBox, c *runtimev1.Container, runAsUID int64) image.RunSpecRequest {
	return image.RunSpecRequest{
		Container:    c,
		RunAsUID:     runAsUID,
		RunAsNonRoot: effectiveRunAsNonRoot(box, c),
		PodName:      box.GetName(),
		PodNamespace: box.GetNamespace(),
		PodUID:       box.GetPodId(),
	}
}

// pullPolicy is the image-platform policy for a pull, built from the pod's
// resolved sandbox backend (pod.backend, recorded by createPod) — exactly what
// image.PlatformPolicy.Backend is documented to carry. The resolved value is
// threaded rather than restated as a constant so the contract and the call
// site cannot drift: a future native rung whose image-platform class differed
// would be refused by image.Candidates instead of silently mis-selected
// through a valid enum value.
//
// Both spines pull through this seam, each passing the backend its own pod
// resolved: the host-process spine from pod.backend (resolveBinary), and the vm
// spine from the rung SelectBackend routed it on (resolveVMContainers, which
// pulls for the image config the guest-side merge needs). So the platform a pull
// selects always follows the rung the pod is actually confined by, and neither
// spine can pull a Mach-O image for a Linux guest or the reverse.
//
// HostRosetta is false deliberately, not for want of a probe: the probe exists
// (sandbox.ProbeHostRosetta, advertised on GetRuntimeInfo as the
// RosettaHostAvailable condition). The pull path does not consume it until the
// Seatbelt x Rosetta spawn is proven, for two reasons:
//
//   - a darwin/amd64 payload's behaviour inside a Seatbelt profile is unverified, so
//     selecting one would trade a legible pull-time refusal for an unexplained
//     runtime failure;
//   - AMFI does not kill an unsigned x86_64 Mach-O the way it kills an unsigned
//     arm64 one (measured), so selecting amd64 payloads would silently drop the
//     kernel backstop that stands behind the signature policy.
//
// So a darwin/amd64-only image stays refused at pull with a legible
// image.ErrNoPlatformMatch. Do not flip this to r.rosettaHost without that proof.
func pullPolicy(backend runtimev1.SandboxBackend) image.PlatformPolicy {
	return image.PlatformPolicy{Backend: backend}
}

// unpackPolicy is the layer-application dialect a materialization uses, derived
// from the pod's resolved sandbox backend (pod.backend, recorded by createPod) —
// the same value pullPolicy threads into the image-platform policy, so the
// platform a pull selects and the dialect its layers are applied in can never
// disagree about which spine the pod is on.
//
// It fails closed on an unset or unknown backend (image.UnpackPolicyFor): a
// missing dialect is an error at create time rather than a silent fall-through
// to the native rules, which would apply Mach-O semantics to a Linux image and
// commit the result under a key claiming otherwise.
//
// Both spines call it: the host-process spine from resolveBinary, and the vm
// spine from resolveVMContainers, which materializes the pod's image into the
// guest rootfs share under the Linux dialect (image.UnpackPolicyFor with the vm
// backend).
func unpackPolicy(backend runtimev1.SandboxBackend) (image.UnpackPolicy, error) {
	return image.UnpackPolicyFor(backend)
}

// pullCredential resolves the registry pull credential for ref from the pod's
// imagePullSecrets via the consumer-side CredentialResolver seam. It
// returns nil (anonymous pull) when there is no resolver, no imagePullSecrets, or
// no matching credential. The credential never touches disk — it flows straight
// into the pull client.
func (r *Runtime) pullCredential(ctx context.Context, box *runtimev1.PodBox, ref string) (*image.RegistryCredential, error) {
	if r.credentials == nil || len(box.GetImagePullSecrets()) == 0 {
		return nil, nil
	}
	cred, ok, err := r.credentials.PullCredential(ctx, box.GetNamespace(), box.GetImagePullSecrets(), ref)
	if err != nil {
		// The resolver READ A SECRET to produce this error. Its contract
		// (CredentialResolver) is that the error it returns never quotes Secret
		// content — but this is the boundary where that contract is trusted, so
		// nothing crosses it unbounded, and BOTH sinks are treated as published.
		//
		// The node log is not the private sink it was once assumed to be:
		// /var/log/k3sm/server.log is written by the unprivileged _k3sm job into a
		// world-readable directory, so every local account can read it. It gets a
		// bounded, ASCII-quoted copy of whatever the resolver said — bounded, not
		// redacted, because an operator debugging a broken pull secret still needs
		// the cause, and narrowing what the resolver reports is the resolver's own
		// job.
		//
		// What the CALLER gets is narrower still: a fixed sentence naming only the
		// secret reference and the failure class, because
		// ContainerStateWaiting.message travels to the provider, into the
		// datastore, and out through `kubectl describe pod` to every reader of the
		// namespace. The typed IMAGE_PULL_CREDENTIAL reason already carries
		// everything a retry loop needs.
		r.log.Warn("resolve imagePullSecret", "pod", box.GetPodId(), "namespace", box.GetNamespace(),
			"secrets", image.QuoteBounded(imagePullSecretRefs(box), maxSecretRefBytes),
			"image", ref, "err", image.QuoteBounded(err.Error(), maxResolverErrBytes))
		return nil, tenantText(fmt.Errorf("imagePullSecret %s could not be resolved",
			image.QuoteBounded(imagePullSecretRefs(box), maxSecretRefBytes)))
	}
	if !ok {
		return nil, nil
	}
	return cred, nil
}

// maxResolverErrBytes bounds the CredentialResolver's error text rendered into
// the node log. The resolver's contract (CredentialResolver) is that its errors
// never quote Secret content, so this is the belt to that contract's braces: the
// log is written by the unprivileged _k3sm job into a world-readable directory,
// which makes it a published sink like the waiting message, not a private one.
const maxResolverErrBytes = 128

// maxSecretRefBytes bounds the imagePullSecret reference list rendered into the
// waiting message and into the node log. The names come from the PodBox, so they
// are caller-supplied text on paths that reach kubectl and a world-readable log
// file, and they are bounded and ASCII-quoted for the same reason
// registry-supplied text is.
const maxSecretRefBytes = 128

// imagePullSecretRefs renders the pod's imagePullSecret names as a
// comma-separated list, for the one message and the one log line that name them.
// It is the only thing about a pull-secret failure that is published to the
// CALLER: the names are the operator's own, while everything the resolver read
// out of the Secret is not. The log line names them too, bounded identically.
func imagePullSecretRefs(box *runtimev1.PodBox) string {
	names := make([]string, 0, len(box.GetImagePullSecrets()))
	for _, s := range box.GetImagePullSecrets() {
		names = append(names, s.GetName())
	}
	return strings.Join(names, ",")
}

// pathShimRootfsEnv / pathShimMountsEnv are the env the path-rebase shim reads
// (shim/pathrebase_shim.c): the pod data volume the mounts are rebased under, and
// the ':'-joined absolute mount prefixes to rebase.
const (
	pathShimRootfsEnv = "K3SM_ROOTFS"
	pathShimMountsEnv = "K3SM_MOUNT_PATHS"
)

// imageRootEnv names, for a pulled-image container, the host directory its
// image tree is materialized in (the pod data volume, rootfsPath). It is the
// documented way for a workload to build an absolute path into its own image:
// a native pod has no chroot, so "/app" is the HOST's /app, and only the
// container's volume-mount prefixes are rebased (the path-rebase shim). It is
// a public contract kept apart from pathShimRootfsEnv on purpose: that one is
// the shim's activation knob, set only with mounts, and may change with the
// shim. Runtime-owned, like K3SM_SHADOW_DIR: a spec value is dropped.
const imageRootEnv = "K3SM_IMAGE_ROOT"

// semPrefixEnv names the pod's POSIX semaphore prefix (sandbox.PosixSemPrefix)
// for the path-rebase shim, which moves a workload's sem_open/sem_unlink names
// under it. It is runtime-owned like K3SM_SHADOW_DIR: a spec value is dropped.
// It is a compatibility aid only; the profile's prefix filter is the
// enforcement, so a wrong or missing value means EPERM, never another pod's
// semaphore.
const semPrefixEnv = "K3SM_SEM_PREFIX"

// tmpDirEnv is the environment variable every POSIX temp-file API consults, and
// podTmpDirName is the directory inside the pod data volume runtimed provisions
// for it.
const (
	tmpDirEnv     = "TMPDIR"
	podTmpDirName = "tmp"
)

// clangModuleCacheEnv is the environment variable Apple's clang and swift
// front ends consult for their module cache, and podModuleCacheName is the
// directory inside the pod temp dir runtimed provisions for it.
//
// This is TMPDIR's problem a second time, in a place TMPDIR cannot reach.
// The toolchain does NOT derive its module cache from $TMPDIR: it calls
// confstr(_CS_DARWIN_USER_CACHE_DIR), which ignores the environment entirely
// and returns the invoking uid's shared /var/folders cache tree. The pod
// profile does not write-allow that path and should not — it is shared by
// every pod on the node under the single-uid host-process model, and a module
// cache holds compiled .pcm files that the next compile LOADS, so a writable
// shared cache is a build-poisoning channel between pods, not merely a
// disclosure one.
//
// So the fix is a per-pod cache, named through the one variable the toolchain
// does honour. Measured on macOS 26.6: plain C and plain Objective-C compile
// and run in a pod today, because they touch no module cache; anything using
// clang modules (`-fmodules`, and Swift ALWAYS) fails with "unable to open
// output file … /clang/ModuleCache/…: Operation not permitted". Setting this
// one variable fixes every one of those cases with no SBPL change at all, for
// the Command Line Tools and the Xcode toolchain alike.
//
// It is deliberately NOT part of the xcode_toolchain_dir grant: the failure
// reproduces with no toolchain grant at all, on the Command Line Tools, so it
// is a property of confining a pod rather than of reaching Xcode.
const (
	clangModuleCacheEnv = "CLANG_MODULE_CACHE_PATH"
	podModuleCacheName  = "clang-modules"
)

// xcrunDBEnv is the variable libxcrun reads for the absolute path of its
// lookup cache file. Without it xcrun puts the cache under
// confstr(_CS_DARWIN_USER_TEMP_DIR), the daemon uid's shared /var/folders
// tree, which the profile denies, and warns "couldn't create cache file" on
// every run. xcrun is a platform binary, so it ignores
// DIRHELPER_USER_DIR_SUFFIX and never loads the path-rebase shim; its plain
// environment is the one input it keeps (dyld scrubs only DYLD_*). The value
// is a file in the pod temp dir, which provisionPodTmpDir makes 0700 at create
// whatever else is on, so no SBPL change is needed. (Not the per-pod user temp
// target: that dir exists only while the user dir links are on.) libxcrun
// ignores a relative value.
const xcrunDBEnv = "xcrun_db"

// podXcrunDB is the pod's xcrun cache file, inside its data volume.
func podXcrunDB(dataVol string) string { return filepath.Join(podTmpDir(dataVol), "xcrun_db") }

// developerDirEnv is the environment variable Apple's toolchain shims consult
// to locate the active developer directory, and the one containerEnv publishes
// from a pod's validated SandboxProfile.xcode_toolchain_dir.
//
// Without it the grant is inert. `man xcrun` and `man xcode-select` both
// document DEVELOPER_DIR as overriding the active selection, and the shims read
// it BEFORE they fall back to /var/db/xcode_select_link — a path the pod profile
// denies (/private/var/db is a protected tree). So an annotated pod on a node
// with Xcode installed silently resolved to the Command Line Tools instead: the
// profile carried the toolchain grant, and nothing in the pod ever named the
// directory it granted.
//
// Setting this variable is also why the fix needs no SBPL change: it
// short-circuits the resolution before the denied link read, rather than
// opening that read.
const developerDirEnv = "DEVELOPER_DIR"

// defaultPathEnvValue is the PATH (pathEnv) containerEnv gives a container
// whose environment carries none: containerd's default for a Unix container
// whose image sets no PATH (its oci DefaultPathEnv), so a pod spec behaves as
// it does on any other node. The value is kept for parity with containerd,
// not chosen for this host: on a native pod /usr/local/sbin and /usr/local/bin
// are the real host directories, so they take precedence over /usr/bin.
//
// Why it matters on this node class: an `image: native` container, and an
// image whose config names no PATH, used to start with no PATH at all. A
// shell papers over that for its own lookups (bash falls back to a built-in
// search path but does not export it), so the gap shows up one process down:
// SwiftPM runs `codesign` by name as the last step of `swift build` and failed
// with "unable to spawn process 'codesign' (No such file or directory)" after
// every compile and link had succeeded.
//
// Spec beats injection, as for every variable here: a container or image that
// sets PATH keeps it. A pod with the Xcode toolchain grant gets xcodeEnv's
// developer-dir-first PATH (xcodePodPath) instead of this one.
const defaultPathEnvValue = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// podModuleCacheDir is the pod's own clang module cache, one subdirectory of
// the pod temp dir. It is derived from the data volume rather than from the
// container's $TMPDIR, so a container that names its own temp directory still
// gets a module cache that exists and is writable.
func podModuleCacheDir(dataVol string) string {
	return filepath.Join(podTmpDir(dataVol), podModuleCacheName)
}

// podTmpDir is the pod's own temp directory: one subdirectory of the pod data
// volume, and the single derivation of that path — provisionPodTmpDir creates it
// and containerEnv publishes it, so the directory a pod is told about is the
// directory that was made.
func podTmpDir(dataVol string) string { return filepath.Join(dataVol, podTmpDirName) }

// provisionPodTmpDir creates the pod's temp directory inside its data volume.
//
// Why this exists: a confined pod has no usable temp directory at all. The SBPL
// profile does not write-allow /tmp or /var/tmp, and nothing sets TMPDIR, so a
// workload that asks the platform for one exhausts its whole candidate list and
// fails — Python's tempfile.gettempdir() raising after /tmp, /var/tmp and
// $TMPDIR all fail is a real failure mode under Seatbelt confinement, and it takes the whole process down
// before any of its own code runs. The data volume is already the pod's
// read/write scope in the generated profile, so a directory inside it needs no
// SBPL change; this is the one place the writable tree a pod already has is
// given the name the platform looks for.
//
// Created at create time, before any container is spawned and before the
// fsGroup walk, so the directory a container's TMPDIR names always exists by
// the time that container runs and inherits the fsGroup grant when one is set.
//
// 0700 is deliberate: a pod temp directory holds whatever the workload puts
// there and no other pod's process has a reason to read it. Residual, recorded
// rather than hidden: same-node pods share this daemon's uid (the documented
// host-process ceiling — untrusted tenancy routes to the vm RuntimeClass), so
// 0700 is defence against an unrelated local uid, not against another pod. A
// container that drops to a different uid reaches this directory only through
// fsGroup, exactly as it reaches the rest of the data volume.
func provisionPodTmpDir(dataVol string) error {
	dir := podTmpDir(dataVol)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create pod tmp dir %s: %w", dir, err)
	}
	// The module cache is provisioned here too, for the same reason and at the
	// same moment: containerEnv publishes its path, so the directory a pod is
	// told about is the directory that was made. MkdirAll covers both levels.
	if err := os.MkdirAll(podModuleCacheDir(dataVol), 0o700); err != nil {
		return fmt.Errorf("create pod module cache dir %s: %w", podModuleCacheDir(dataVol), err)
	}
	return nil
}

// containerEnv builds the child environment: a base set, plus TMPDIR and
// CLANG_MODULE_CACHE_PATH pointing into the pod data volume, plus the DYLD inserts that make cluster features work
// in-pod — the path-rebase shim (so an absolute volume mount resolves to its
// materialized copy under the pod data volume, no chroot) and the DNS shim (box
// annotation). DYLD_INSERT_LIBRARIES is appended last so an explicit container
// env can override it (rare). A container that sets DYLD_INSERT_LIBRARIES itself
// opts out of both shims.
//
// PATH is given containerd's default (defaultPathEnvValue) when the base names
// none, on the same spec-beats-injection terms; a pod with the Xcode toolchain
// grant gets xcodeEnv's PATH instead.
//
// TMPDIR and CLANG_MODULE_CACHE_PATH are each injected only when the base does
// not already carry that name, so a container that names its own temp directory
// or module cache keeps it — the same spec-beats-injection rule
// DYLD_INSERT_LIBRARIES follows. They are injected here, at the one seam both
// the container spawn and an Exec session pass through, so a `kubectl exec`
// shell compiles the same way the container does.
//
// DEVELOPER_DIR joins them on the same terms, from the box's validated
// xcode_toolchain_dir (empty — the default — injects nothing). It is what makes
// the toolchain grant reachable: the profile grants a developer dir, and this
// is the only place the pod is told which one, since the shims' own fallback
// reads a path the profile denies (see developerDirEnv).
//
// Precedence is spec-beats-injection here too, and deliberately so even though
// the injected value is the server-validated one: an image that bakes its own
// DEVELOPER_DIR is naming a toolchain it ships or expects, and a house rule
// that holds for TMPDIR and the module cache but is reversed for one variable
// is a rule nobody can predict. The cost is recorded rather than hidden — such
// an image keeps whatever it baked, so the grant stays inert for it, and the
// remedy is to unset the variable in the pod spec.
//
// The two are independent: the module cache is NOT derived from $TMPDIR, because
// the toolchain does not derive it from $TMPDIR either (see clangModuleCacheEnv).
// A container that sets only TMPDIR still gets the injected module cache.
//
// base is the merged environment resolveBinary produced for a pulled image (the
// image config's Env under the container's, image.MergeRunSpec) — the source of
// $PATH, $HOME and everything else an image ships. It is nil on the two
// host-binary routes, and then the base is the container's own EnvVars, the
// behaviour unchanged from before image-config env merging existed. Both are injected on every one of those routes: a
// host-process pod is confined by the same profile and has the same
// no-usable-tmp and no-usable-module-cache problem.
func (r *Runtime) containerEnv(box *runtimev1.PodBox, c *runtimev1.Container, base []string) ([]string, error) {
	if base == nil {
		base = make([]string, 0, len(c.GetEnv()))
		for _, e := range c.GetEnv() {
			base = append(base, e.GetName()+"="+e.GetValue())
		}
	}
	env := make([]string, 0, len(base)+5)
	if !envHasName(base, tmpDirEnv) || !envHasName(base, clangModuleCacheEnv) || !envHasName(base, xcrunDBEnv) || !hostBinaryRoute(c) {
		dataVol, err := r.rootfsPath(box)
		if err != nil {
			return nil, err
		}
		// The image root, for a pulled image only: a host-binary container
		// has no image tree to name.
		if !hostBinaryRoute(c) {
			env = append(env, imageRootEnv+"="+dataVol)
		}
		if !envHasName(base, tmpDirEnv) {
			env = append(env, tmpDirEnv+"="+podTmpDir(dataVol))
		}
		// Same spec-beats-injection rule: a container that names its own module
		// cache keeps it.
		if !envHasName(base, clangModuleCacheEnv) {
			env = append(env, clangModuleCacheEnv+"="+podModuleCacheDir(dataVol))
		}
		// And for xcrun's cache file: a spec value wins.
		if !envHasName(base, xcrunDBEnv) {
			env = append(env, xcrunDBEnv+"="+podXcrunDB(dataVol))
		}
	}
	// The per-pod Darwin user dir suffix (userdirs.go): only while both links
	// are in place, and only for a container that runs as the uid the links
	// were made for. Runtime-owned: a spec value is dropped below. Never for
	// a GPU pod (podUserDirLinksReady says so): on macOS 27.2 Metal compiles
	// in MTLCompilerService, which cannot write through the pod's cache link,
	// so a GPU pod keeps the shared per-user cache. With no suffix at the
	// container root the shim's stickiness has nothing to re-add on exec.
	if sfx, ok := r.podUserDirLinksReady(box); ok && r.containerRunsAsUserDirsUID(box, c) {
		env = append(env, userDirSuffixEnv+"="+sfx)
	}
	// containerd's default search path, for a container that names none. An
	// Xcode pod's PATH comes from xcodeEnv below.
	if !envHasName(base, pathEnv) && box.GetSandboxProfile().GetXcodeToolchainDir() == "" {
		env = append(env, pathEnv+"="+defaultPathEnvValue)
	}
	// The developer dir the profile granted. The field was validated by
	// sandbox.Generate earlier in this same createPod (a value that would not
	// validate failed the pod there, with no profile emitted), so what is
	// published here is exactly what the SBPL stanza is rooted at.
	if dir := box.GetSandboxProfile().GetXcodeToolchainDir(); dir != "" && !envHasName(base, developerDirEnv) {
		env = append(env, developerDirEnv+"="+dir)
	}
	// The rest of the Xcode pod defaults (xcodeenv.go): HOME,
	// CFFIXED_USER_HOME, USER, LOGNAME and a PATH, each only when unset.
	xenv, err := r.xcodeEnv(box, c, base)
	if err != nil {
		return nil, err
	}
	env = append(env, xenv...)
	explicitDyld := false
	for _, e := range base {
		// K3SM_SHADOW_DIR is runtime-owned: only Config.ShadowBinDir may set
		// it (appended below), so a spec cannot aim the interposer anywhere.
		// K3SM_SHIM_REPORT likewise: only the runtime names the report file.
		// K3SM_SEM_PREFIX likewise: only the pod UID derives it.
		// DIRHELPER_USER_DIR_SUFFIX likewise: only the links runtimed made
		// may be named (a missing one would have dirhelper make an
		// undeletable directory in the shared tree).
		// K3SM_IMAGE_ROOT likewise: only rootfsPath derives it, so the
		// documented image root is always the real one.
		if runtimeOwnedEnv(e) {
			continue
		}
		env = append(env, e)
		if name, _, _ := strings.Cut(e, "="); name == dyldInsertEnv {
			explicitDyld = true
		}
	}
	if explicitDyld {
		// Explicit container DYLD wins; do not inject shims. The full base is
		// already appended above: an explicit DYLD entry mid-slice must
		// not truncate whatever base env follows it.
		return env, nil
	}

	var inserts []string
	// Path-rebase shim: only when the shim is configured and there is something
	// to rebase: this container's volume mounts, and the data volume's shared
	// replacement directory, which every container gets on a node whose work-dir
	// is its own volume (shimRebasePrefixes). K3SM_ROOTFS/K3SM_MOUNT_PATHS
	// configure it; a workload not loading the shim (a SIP platform binary) just
	// ignores them.
	if r.cfg.PathShimPath != "" {
		rootfs, err := r.rootfsPath(box)
		if err != nil {
			return nil, err
		}
		mounts := containerMountPaths(box, c)
		if prefixes := r.shimRebasePrefixes(mounts); len(prefixes) > 0 {
			inserts = append(inserts, r.cfg.PathShimPath)
			env = append(env,
				pathShimRootfsEnv+"="+rootfs,
				pathShimMountsEnv+"="+strings.Join(prefixes, ":"))
		}
		// The restricted-child report: only with a volume mount, where a
		// platform-binary child that loses the shim reads host paths. The
		// reader derives the same file from the container name itself.
		if len(mounts) > 0 {
			if name, err := supervisor.ChildReportName(c.GetName()); err == nil {
				env = append(env, supervisor.ChildReportEnv+"="+filepath.Join(rootfs, name))
			}
		}
	}
	// Shadow-shell exec rewrite: the same shim carries it, so it is inserted
	// for every container once the node has a shadow set, mounts or not
	// (without mounts its rebase stays off: K3SM_MOUNT_PATHS is unset).
	if r.cfg.PathShimPath != "" && r.cfg.ShadowBinDir != "" {
		if len(inserts) == 0 {
			inserts = append(inserts, r.cfg.PathShimPath)
		}
		env = append(env, shadowexec.DirEnv+"="+r.cfg.ShadowBinDir)
	}
	// The semaphore-name rewrite rides whichever of the two above loaded the
	// shim: the pod's prefix, derived from the pod UID exactly as the profile's
	// grant is (compileProfile), so the names the shim writes are the names the
	// kernel allows.
	if len(inserts) > 0 {
		prefix, err := sandbox.PosixSemPrefix(box.GetPodId())
		if err != nil {
			return nil, fmt.Errorf("semaphore prefix for pod %s: %w", box.GetPodId(), err)
		}
		env = append(env, semPrefixEnv+"="+prefix)
	}
	if ins := box.GetAnnotations()[dyldInsertAnnotation]; ins != "" {
		inserts = append(inserts, ins)
	}
	if len(inserts) > 0 {
		env = append(env, dyldInsertEnv+"="+strings.Join(inserts, ":"))
	}
	return env, nil
}

// runtimeOwnedEnv reports whether a "K=V" entry names a variable only the
// runtime may set, so containerEnv drops a spec value for it.
func runtimeOwnedEnv(e string) bool {
	switch name, _, _ := strings.Cut(e, "="); name {
	case shadowexec.DirEnv, supervisor.ChildReportEnv, semPrefixEnv, userDirSuffixEnv,
		imageRootEnv:
		return true
	}
	return false
}

// envHasName reports whether env (in "K=V" form) already sets name. It is how
// an injected entry stays out of the way of one the spec supplied.
func envHasName(env []string, name string) bool {
	for _, e := range env {
		if k, _, _ := strings.Cut(e, "="); k == name {
			return true
		}
	}
	return false
}

// containerMountPaths returns c's absolute volume-mount container paths (the
// prefixes the path-rebase shim rewrites under the pod data volume).
func containerMountPaths(box *runtimev1.PodBox, c *runtimev1.Container) []string {
	hostPathVols := map[string]bool{}
	for _, v := range box.GetVolumes() {
		if v.GetHostPath() != nil {
			hostPathVols[v.GetName()] = true
		}
	}
	var paths []string
	for _, vm := range c.GetVolumeMounts() {
		// A host share is mounted at its own host path and never rebased: the
		// pod reaches the real path, which its profile grants (hostShares).
		if hostPathVols[vm.GetName()] {
			continue
		}
		if p := vm.GetMountPath(); p != "" {
			paths = append(paths, p)
		}
	}
	return paths
}

// rootfsPath returns the on-disk pod data volume for box: always the
// cache-derived <Root>/pods/<pod_id>/rootfs, and never anything the caller sent.
// Its only error is an invalid pod id. createPod, createVMPod, containerEnv, Exec
// and RestartContainer share it, so the pod cwd / SBPL scope / vm rootfs share
// is resolved one way.
//
// Why the path is derived and never accepted: PodBox once carried a
// caller-supplied rootfs path (field 4, now retired), and the daemon no longer
// reads it. That input was a root-daemon hole: it arrived over the runtimed gRPC
// seam, whose socket the default pod sandbox profile does not deny (only the
// netd helper socket is) while pods run at the daemon's own uid, so a confined
// pod could issue CreatePod itself. The value flowed into os.MkdirAll,
// mount.Materialize, volume.Binder.Bind, supervisor.ChownForFSGroup (a
// recursive Lchown + Chmod that grants the group the owner's rwx and sets setgid
// on every directory), the resolved binary path, the K3SM_ROOTFS shim env, the
// Exec cwd and the vm guest's rootfs share. Validating a caller's spelling had
// to reason about cross-pod ids, symlinks under the pod's own writable volume,
// case aliasing on case-insensitive APFS and firmlink spellings; deriving the
// path leaves nothing to compare. A box that still carries the retired field is
// logged by createPod and UpdatePod (see retiredRootfsField) and is otherwise
// ignored.
//
// Scope, honestly: this closes the caller-supplied-rootfs daemon-input hole
// only. It does not make same-node pods mutually isolated — pods still share the
// daemon's uid, so untrusted multi-tenancy still routes to the vm RuntimeClass.
// The sibling wire path SandboxProfile.data_volume_path is validated
// separately, by dataVolumePath below (which accepts only this pod's own two
// derived spellings); do not read either as "wire paths are validated" in
// general.
func (r *Runtime) rootfsPath(box *runtimev1.PodBox) (string, error) {
	id, err := image.ParsePodID(box.GetPodId())
	if err != nil {
		return "", err
	}
	return r.cache.PodRootfs(id), nil
}

// retiredFieldLogCap bounds the retired field's value in the Warn line, so a
// crafted multi-megabyte value cannot flood the daemon log.
const retiredFieldLogCap = 256

// retiredRootfsField reports the value of PodBox field 4 — rootfs_path in older
// apis releases, retired because the daemon derives the pod rootfs itself — and
// ok=false when the box does not carry it. It never names the generated Go
// accessor, so it compiles unchanged once the field is removed from the
// schema: it reads field number 4 through the message descriptor while the
// descriptor still declares it, and otherwise scans the unknown-field bytes for
// tag 4 with the length-delimited wire type (any other wire type under tag 4 is
// not this field and is skipped). The last occurrence wins, matching proto
// merge semantics; a malformed tail stops the scan and keeps what was found
// before it.
//
// The value is the attack signal only: no current producer sets the field, so
// a box carrying it is an old producer or a confined pod probing the daemon
// socket. It is logged (see warnRetiredRootfsField) and reaches no other sink.
func retiredRootfsField(box *runtimev1.PodBox) (string, bool) {
	if box == nil {
		return "", false
	}
	m := box.ProtoReflect()
	if fd := m.Descriptor().Fields().ByNumber(4); fd != nil && fd.Kind() == protoreflect.StringKind && m.Has(fd) {
		return m.Get(fd).String(), true
	}
	var (
		val   string
		found bool
	)
	b := m.GetUnknown()
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			break
		}
		b = b[n:]
		if num == 4 && typ == protowire.BytesType {
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				break
			}
			val, found = string(v), true
			b = b[n:]
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			break
		}
		b = b[n:]
	}
	return val, found
}

// warnRetiredRootfsField logs, once per call and at Warn, that box carries the
// retired field 4, with the pod id and the value each truncated to
// retiredFieldLogCap bytes: UpdatePod reaches here before the pod id is
// validated, so both are caller-controlled. The value is ignored otherwise.
func (r *Runtime) warnRetiredRootfsField(box *runtimev1.PodBox) {
	v, ok := retiredRootfsField(box)
	if !ok {
		return
	}
	r.log.Warn("PodBox carries retired field 4; ignored",
		"pod_id", capLogValue(box.GetPodId()), "value", capLogValue(v))
}

// capLogValue truncates s to retiredFieldLogCap bytes on a rune boundary.
func capLogValue(s string) string {
	if len(s) <= retiredFieldLogCap {
		return s
	}
	cut := retiredFieldLogCap
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…(truncated)"
}

// errUnderivedDataVolume is the sentinel for a box whose
// sandbox_profile.data_volume_path is not one of this pod's own derived data
// volumes. It surfaces as FAILURE_REASON_INVALID_POD_BOX
// and is never retried: the value cannot become acceptable without the caller
// changing it.
var errUnderivedDataVolume = errors.New("data_volume_path is not the pod's derived data volume")

// dataVolumePath returns the SandboxProfile.data_volume_path box is entitled to.
// It accepts exactly the two runtime-derived spellings for the box's own pod id —
// <Root>/pods/<pod_id> (the pod dir) and <Root>/pods/<pod_id>/rootfs (the rootfs
// under it) — and refuses everything else with errUnderivedDataVolume and no
// path, so no caller can act on a value that was never checked.
//
// What the value reaches: data_volume_path is a producer-set field on the
// cross-repo SandboxProfile that flows into sandbox.Generate, which emits it as
// (allow file-read* file-write* (subpath dataVol)) in the narrow re-allow tier —
// after the protected denies. SBPL is last-match-wins, so a hostile value
// overrides the whole deny-set (user homes, the pods root, the podreap store,
// and the control-plane/daemon trees added to close a storage-path escape) in
// a single emitted line. It is
// also the carve-out base in validateExtraPaths (`if isUnder(p, cleanData) {
// continue }`), so one hostile value additionally disarms the protected-prefix
// validator for every other path in the same box.
//
// Why an equality check here and containment at the sink: sandbox.Generate
// receives no pod id, so it cannot ask this question at all — the strongest
// thing it can do is bound the value to the pods root
// (sandbox.ErrDataVolumeUnbounded), which by construction accepts
// <PodsRoot>/<victim-id>/rootfs. pkg/runtime is where the authoritative value is
// derived, so this is where cross-pod is refused. The two layers fail on
// different input classes — the property a second layer must have to be a
// layer: this one catches cross-pod and every absolute path
// off the pods tree, the sink catches the ancestor/whole-tree class ("/",
// "/var/lib", the work-dir itself) for any future caller of the exported
// Generate.
//
// Why both spellings are accepted — not laziness:
//
//   - PodDir is what the only producer sends. The k3sm provider stamps
//     data_volume_path from its podRoot(id) == <root>/pods/<id> (pkg/provider,
//     translate.go), and k3sm's go.mod carries `replace k3sm.io/runtimed =>
//     ../runtimed`, so there is no version-skew window: accepting only the rootfs
//     spelling would refuse every pod on every node on the next build, reported
//     per-pod as an invalid box — a node-wide outage wearing a per-pod costume.
//   - PodRootfs is one level deeper, i.e. strictly less privilege, and is what
//     the tests and in-repo prototypes pass. Accepting a strictly narrower value
//     is safe by construction.
//
// Residual, recorded rather than hidden: PodDir grants one directory level more
// than any Seatbelt pod needs. Everything a pod runs against is materialized
// under <podDir>/rootfs; the k3sm.proj / k3sm.vols siblings are vm-only and the
// vm path never calls sandbox.Generate, and the staged .sb profile lives under
// <Root>, not the pod dir. So a future artifact placed under <podDir> outside
// rootfs/ becomes pod-writable silently. Narrowing to PodRootfs alone is a
// producer-side change in k3sm (send the deeper spelling), not a change here.
func (r *Runtime) dataVolumePath(box *runtimev1.PodBox) (string, error) {
	id, err := image.ParsePodID(box.GetPodId())
	if err != nil {
		return "", err
	}
	podDir, rootfs := r.cache.PodDir(id), r.cache.PodRootfs(id)
	dataVol := box.GetSandboxProfile().GetDataVolumePath()
	if dataVol != podDir && dataVol != rootfs {
		return "", fmt.Errorf("%w: %q is neither %q nor %q", errUnderivedDataVolume, dataVol, podDir, rootfs)
	}
	return dataVol, nil
}

// recordPodReferences creates the pod's empty image-reachability record. It is
// called as the pod dir is created; see image.Cache.EnsurePodReferences for why
// a pod that pulls nothing still gets one.
func (r *Runtime) recordPodReferences(podID string) error {
	id, err := image.ParsePodID(podID)
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	if err := r.cache.EnsurePodReferences(id); err != nil {
		return fmt.Errorf("record image references for pod %s: %w", podID, err)
	}
	return nil
}

// recordPodImage records that podID references mfst's blobs, making them
// reachable to the image GC.
//
// This is the daemon authoring a reachability root from what it itself resolved
// for a pod it itself created — the only provenance a root may have. The
// manifest's registry-supplied bytes contribute the digests; they do not
// contribute the decision that this pod references them.
func (r *Runtime) recordPodImage(podID string, mfst *runtimev1.ImageManifest) error {
	id, err := image.ParsePodID(podID)
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	root := image.ImageRoot{Reference: mfst.GetReference(), Config: mfst.GetConfig().GetDigest()}
	for _, l := range mfst.GetLayers() {
		root.Layers = append(root.Layers, l.GetDigest())
	}
	if err := r.cache.RecordPodImage(id, root); err != nil {
		return fmt.Errorf("record image references for pod %s: %w", podID, err)
	}
	return nil
}

// podDir returns the per-pod directory under the cache root. It returns an error
// rather than a path for an invalid id, so a caller cannot act on a directory
// derived from an identifier that was never checked.
func (r *Runtime) podDir(podID string) (string, error) {
	id, err := image.ParsePodID(podID)
	if err != nil {
		return "", err
	}
	return r.cache.PodDir(id), nil
}

// removePodDir deletes a pod's on-disk dir (best-effort, on delete).
//
// It removes only <Root>/pods/<podID>. Persistent-volume dirs live under
// <Root>/storage (a sibling of the pods root), so a PVC's data is intentionally
// not removed here — lifecycle decoupling (ReclaimPolicy Retain): the
// PV survives pod stop/restart/delete and the next pod that mounts the same
// claim reuses it. A PVC's pod-side symlink lives inside the pod dir and is
// removed, but the removal unlinks a symlink without following it, so the
// target dir under <Root>/storage is untouched.
//
// The tree is removed even where the pod made it read-only (removePodTree): a
// read-only directory anywhere in it used to stop a plain os.RemoveAll, run as
// the unprivileged service user, and leave the whole dir behind.
func (r *Runtime) removePodDir(podID string) error {
	dir, err := r.podDir(podID)
	if err != nil {
		// An id that is not a legal path component never produced a directory,
		// so there is nothing to remove and nothing to report.
		return nil
	}
	// Defence in depth behind the validated id. The previous guard was a bare
	// strings.HasPrefix on the root, which is not containment: with root
	// /var/lib/k3sm it admits /var/lib/k3sm-evil (a sibling whose name merely
	// starts the same), and it admits any path that stays inside the root but
	// outside the pods tree — including the control-plane state dir. The
	// separator-aware check bounds the target strictly under <root>/pods, which
	// is the only tree this function is ever entitled to delete.
	if !mount.IsStrictlyUnder(dir, r.cache.PodsRoot()) {
		return nil
	}
	// The per-pod user dir links live outside the pod dir, in the shared T and
	// C trees, so RemoveAll would leave them dangling.
	r.removePodUserDirLinks(podID)
	return removePodTree(r.cache.PodsRoot(), dir)
}

// hasPersistentVolume reports whether box carries any PVC-backed volume source
// (the trigger to run the persistent-volume binder). Ephemeral sources
// (configMap/secret/emptyDir/downwardAPI/projected) do not.
func hasPersistentVolume(box *runtimev1.PodBox) bool {
	for _, v := range box.GetVolumes() {
		if v.GetPersistentVolumeClaim() != nil {
			return true
		}
	}
	return false
}

// treeCtx is the context a container's tree tracking runs under: the
// pod-lifetime supervision context when the pod has one, else ctx.
func treeCtx(p *pod, ctx context.Context) context.Context {
	if p.supCtx != nil {
		return p.supCtx
	}
	return ctx
}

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
	"os"
	"slices"
	"syscall"
	"time"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
)

// A native pod's processes are reaped by process group (DeletePod, the startup
// reap) and by process tree (supervisor.TrackTree, which follows parent links).
// Neither reaches a process that called setsid (POSIX_SPAWN_SETSID) and whose
// parent then exited: it has its own session and group, and launchd is its
// parent. A supervising agent's leader process spawns its worker exactly that
// way, and such workers outlived every pod recreate.
//
// What such a process cannot leave is its Seatbelt policy. Every process a pod
// starts inherits the pod's policy, and neither setsid nor reparenting changes
// it. libsandbox answers, for a pid, whether its policy allows an operation on
// a path (sandbox.ProbePolicy), so the pod's profile itself names its
// processes. The profile (sandbox.Generate) denies the whole pods root and the
// reap stores to every pod, and allows each pod a stat of its OWN pod dir, the
// literal <pods>/<id> (the ancestor grant that lets a tool walk down to its
// rootfs). A process is pod <id>'s when its policy says all of:
//
//   - it is sandboxed (an unsandboxed process answers "allowed" to everything);
//   - a stat of <pods>/<id> is ALLOWED: no other pod's profile names that
//     literal;
//   - a stat of the reap store root is DENIED: every pod profile denies it,
//     and a profile that lets its process stat the whole filesystem (an App
//     Sandbox app, a permissive profile) does not;
//   - a write to the pods root is DENIED, likewise.
//
// The probe RESOLVES its path (measured: a symlink answers for its target), so
// every node named here is one a pod process cannot replace: all three sit
// under the profile's pods-root and reap-store denies. The pod's rootfs, which
// the pod can remove and replace with a link to another pod's, is deliberately
// not part of the identity. A path that does not exist answers "denied", so
// each node must exist; when one does not, the identity is unavailable and
// nothing is signalled.
//
// The uid is never part of the identity: every pod runs as the same account.
//
// What the identity rests on, and what pins each part:
//
//   - No profile grants a stat of ANOTHER pod's dir. If one did, that other
//     pod's delete would kill this pod's processes. pkg/sandbox's
//     TestNoProfileNamesAnotherPodsDir evaluates the rendered profile for
//     every mount kind aimed at another pod's tree, and
//     TestCrossPodKindsCoverEveryInput fails when a new kind is not added to it.
//   - A pod process cannot narrow its own policy. macOS refuses a second
//     sandbox on a process that already has one (measured on macOS 27.2.1
//     inside a native pod: sandbox-exec exits with "sandbox_apply: Operation
//     not permitted" whatever profile it is given), so no pod process can
//     stack a profile that denies the pod dir and so hide from the probe. A
//     command-line agent that wraps its commands in sandbox-exec does not run
//     them inside a pod at all. Because no stack can be built, how
//     sandbox_check would evaluate one cannot be measured;
//     pkg/sandbox's TestSandboxedProcessCannotStackASandbox goes red the day
//     macOS accepts one, and the question must be measured then.
//   - sandbox_check keeps answering as measured. Nothing at run time can tell
//     a plausible wrong answer from a right one, so each sweep counts what the
//     probe said and warns when it said nothing usable (podProbeStats.blind),
//     and pkg/sandbox's TestProbePolicyAgreesWithEnforcement compares the
//     probe with what the kernel really enforces on every gate run.

// podPolicyProbe asks a process's Seatbelt policy whether it allows op on path
// (sandbox.ProbePolicy).
type podPolicyProbe func(pid int, op sandbox.PolicyOp, path string) (sandboxed, allowed, ok bool)

// podIdentity is what a process's policy must say to be one of a pod's
// processes: allow a stat of anchor (the pod's own dir), deny a stat of
// statCanary (the reap store root) and deny a write to writeCanary (the pods
// root).
type podIdentity struct {
	anchor, statCanary, writeCanary string
}

// valid reports whether the three nodes are set and distinct.
func (id podIdentity) valid() bool {
	return id.anchor != "" && id.statCanary != "" && id.writeCanary != "" &&
		id.anchor != id.statCanary && id.anchor != id.writeCanary && id.statCanary != id.writeCanary
}

// present reports whether every node the identity names is a real directory
// right now. The probe answers "denied" for a path that does not exist, so a
// canary that went missing would read as denied for every process, and a
// process whose policy stats the whole filesystem would then pass for the pod's.
func (id podIdentity) present() bool {
	for _, dir := range []string{id.anchor, id.statCanary, id.writeCanary} {
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}

// podProbeVerdict is what the policy probe said about one process.
type podProbeVerdict int

const (
	// probeFailed: a query failed (the process exited, or libsandbox refused).
	probeFailed podProbeVerdict = iota
	// probeNotSandboxed: the process runs under no Seatbelt policy.
	probeNotSandboxed
	// probeOtherPolicy: sandboxed, under a policy that is not the pod's.
	probeOtherPolicy
	// probeMember: the policy is the pod's.
	probeMember
	// probeNodesGone: the policy read as the pod's, but a node the identity
	// names was no longer a real directory when the answers were read, so
	// they prove nothing.
	probeNodesGone
)

// classify reads pid's policy against the identity. Every doubt (a failed
// query, an unsandboxed process, a policy that allows a canary) is something
// other than probeMember.
func (id podIdentity) classify(probe podPolicyProbe, pid int) podProbeVerdict {
	if probe == nil || !id.valid() || pid <= 1 {
		return probeFailed
	}
	sb, own, ok := probe(pid, sandbox.PolicyReadMetadata, id.anchor)
	switch {
	case !ok:
		return probeFailed
	case !sb:
		return probeNotSandboxed
	case !own:
		return probeOtherPolicy
	}
	sb, any, ok := probe(pid, sandbox.PolicyReadMetadata, id.statCanary)
	switch {
	case !ok:
		return probeFailed
	case !sb || any:
		return probeOtherPolicy
	}
	sb, write, ok := probe(pid, sandbox.PolicyWriteData, id.writeCanary)
	switch {
	case !ok:
		return probeFailed
	case !sb || write:
		return probeOtherPolicy
	}
	return probeMember
}

// holds reports whether pid's policy is this pod's.
func (id podIdentity) holds(probe podPolicyProbe, pid int) bool {
	return id.classify(probe, pid) == probeMember
}

// podIdentityFor derives podID's identity, or ok=false when it cannot be probed:
// an id that is not a legal pod id, or a node that is not a real directory.
func (r *Runtime) podIdentityFor(podID string) (podIdentity, bool) {
	pid, err := image.ParsePodID(podID)
	if err != nil {
		return podIdentity{}, false
	}
	id := podIdentity{anchor: r.cache.PodDir(pid), statCanary: r.podReapRoot(), writeCanary: r.cache.PodsRoot()}
	return id, id.valid() && id.present()
}

// memberVerdict is classify plus the node re-check: a process is taken for the
// pod's only when the three nodes are still real directories AFTER its policy
// was asked about them, so no "denied" it gave can be a missing path's.
func (r *Runtime) memberVerdict(id podIdentity, pid int) podProbeVerdict {
	v := id.classify(r.policyProbe, pid)
	if v == probeMember && !id.present() {
		return probeNodesGone
	}
	return v
}

// podMember is one live process whose policy is the pod's, named by its exact
// instance (pid plus kernel start time) so a reused pid is never a target.
type podMember struct {
	pid   int
	start int64
}

// podProbeStats counts what the policy probe said over one read of the process
// table. A sweep that finds nothing is only reassuring when the probe could
// have found something.
type podProbeStats struct {
	// examined is how many processes were asked about.
	examined int
	// sandboxed is how many answered as running under any Seatbelt policy.
	sandboxed int
	// failed is how many had a query fail.
	failed int
	// members is how many hold the pod's policy and predate the cutoff.
	members int
	// nodesGone is set when a node the identity names stopped being a real
	// directory during the read; the read was abandoned.
	nodesGone bool
}

// podProbeBlindFloor is how many processes a table read must cover before
// "none of them is sandboxed" or "all of them are" is taken as the probe's
// failure and not the host's state. macOS itself runs dozens of sandboxed
// daemons beside dozens of unsandboxed ones, the node's own among them.
const podProbeBlindFloor = 16

// blind says why the probe cannot have seen a pod process in this read, or ""
// when nothing suggests that. It catches a probe that fails, or that gives
// every process the same answer (a libsandbox change after a macOS update). It
// cannot catch one that answers plausibly and wrongly; the header says what
// covers that.
func (s podProbeStats) blind() string {
	switch {
	case s.examined == 0:
		return ""
	case s.failed == s.examined:
		return "every policy query failed"
	case s.examined >= podProbeBlindFloor && s.sandboxed == 0:
		return "no process on the host answers as sandboxed"
	case s.examined >= podProbeBlindFloor && s.sandboxed == s.examined:
		return "every process on the host answers as sandboxed"
	}
	return ""
}

// predates reports whether e started before the sweep's cutoff. With no cutoff
// every process does. The monotonic start decides whenever it can be read: it
// cannot be moved by a wall-clock step, where the kernel's wall-clock start
// time, compared with a wall-clock reading taken in this process, can.
func (r *Runtime) predates(s podSweep, e supervisor.ProcEntry) bool {
	if s.bornBefore == 0 && s.bornBeforeMono == 0 {
		return true
	}
	if s.bornBeforeMono != 0 && r.procStartMono != nil {
		if st, ok := r.procStartMono(e.Pid); ok {
			return st < s.bornBeforeMono
		}
	}
	return s.bornBefore != 0 && e.StartUnixNano < s.bornBefore
}

// podMembers lists the live processes whose policy is id's and that predate
// the sweep's cutoff, with what the probe said over the whole table. ok is
// false when the table could not be read or the identity's nodes went away.
func (r *Runtime) podMembers(id podIdentity, s podSweep) ([]podMember, podProbeStats, bool) {
	var st podProbeStats
	entries, ok := r.procTable()
	if !ok {
		return nil, st, false
	}
	self := os.Getpid()
	var out []podMember
	for _, e := range entries {
		if e.Pid <= 1 || e.Pid == self || e.Zombie {
			continue
		}
		st.examined++
		switch r.memberVerdict(id, e.Pid) {
		case probeNodesGone:
			st.nodesGone = true
			return nil, st, false
		case probeFailed:
			st.failed++
		case probeOtherPolicy:
			st.sandboxed++
		case probeMember:
			st.sandboxed++
			if r.predates(s, e) {
				st.members++
				out = append(out, podMember{pid: e.Pid, start: e.StartUnixNano})
			}
		}
	}
	return out, st, true
}

// signalMember signals m only if it is still the same instance and its policy
// is still the pod's, both re-read immediately before the signal.
func (r *Runtime) signalMember(id podIdentity, m podMember, sig syscall.Signal) bool {
	if st, ok := r.procStart(m.pid); !ok || st != m.start {
		return false
	}
	if r.memberVerdict(id, m.pid) != probeMember {
		return false
	}
	// Once more after the policy queries, so the instance the policy vouched
	// for is the one signalled.
	if st, ok := r.procStart(m.pid); !ok || st != m.start {
		return false
	}
	return r.killProcess(m.pid, sig) == nil
}

// podSweep configures one descendant sweep.
type podSweep struct {
	// grace is the SIGTERM-to-SIGKILL window; zero sends SIGKILL at once.
	grace time.Duration
	// bornBefore, when non-zero, spares every process that started at or after
	// it (the startup sweep's daemon start, so a same-id pod this run created
	// is never touched). Unix nanoseconds, compared with the kernel's
	// wall-clock start time.
	bornBefore int64
	// bornBeforeMono is the same cutoff on the kernel's monotonic clock
	// (supervisor.AbstimeNow). When it is set and a process's monotonic start
	// can be read, it decides instead of bornBefore (predates).
	bornBeforeMono uint64
	// mayProceed is re-checked before every signal round; false aborts the
	// sweep (a new instance of the same pod id was registered meanwhile).
	mayProceed func() bool
}

// podSweepResult is what one descendant sweep did.
type podSweepResult struct {
	// signalled is how many distinct processes were signalled.
	signalled int
	// survivors are the processes that still held the pod's policy when the
	// sweep ended. Empty when the sweep was aborted or could not look.
	survivors []podMember
}

// podSweepRounds bounds the SIGKILL passes: a member forked between one table
// read and the next signal is caught by the next pass.
const podSweepRounds = 8

// sweepPodDescendants terminates every live process whose Seatbelt policy is
// podID's: SIGTERM, up to s.grace for them to exit, then SIGKILL, re-reading the
// table each pass. It reports how many distinct processes it signalled and
// which were still alive at the end. It is a no-op when the process table or
// the policy probe is not wired (tests with an injected spawner) or the pod's
// identity cannot be derived.
func (r *Runtime) sweepPodDescendants(ctx context.Context, podID string, s podSweep) podSweepResult {
	var res podSweepResult
	if r.procTable == nil || r.policyProbe == nil {
		return res
	}
	id, ok := r.podIdentityFor(podID)
	if !ok {
		r.log.Warn("pod descendant sweep skipped: the pod dir or a reap store is gone, so its processes cannot be identified",
			"pod", podID)
		return res
	}
	reported, stopped := false, false
	// list reads the table, and reports once per sweep what the probe said.
	list := func() ([]podMember, bool) {
		if stopped {
			return nil, false
		}
		members, st, ok := r.podMembers(id, s)
		if st.nodesGone {
			stopped = true
			r.log.Warn("pod descendant sweep stopped: the pod dir or a reap store went away while its processes were being identified",
				"pod", podID)
			return nil, false
		}
		if ok && !reported {
			reported = true
			r.reportPodProbe(podID, st)
		}
		return members, ok
	}
	proceed := func() bool {
		if s.mayProceed == nil || s.mayProceed() {
			return true
		}
		r.log.Warn("pod descendant sweep aborted: the pod id was registered again", "pod", podID)
		return false
	}
	signalled := make(map[podMember]struct{})
	finish := func() podSweepResult {
		res.signalled = len(signalled)
		return res
	}

	if s.grace > 0 {
		members, ok := list()
		if !ok || len(members) == 0 || !proceed() {
			return finish()
		}
		for _, m := range members {
			if r.signalMember(id, m, syscall.SIGTERM) {
				signalled[m] = struct{}{}
			}
		}
		r.awaitMembersGone(ctx, members, s.grace)
	}
	for range podSweepRounds {
		members, ok := list()
		if !ok || len(members) == 0 {
			break
		}
		if !proceed() {
			return finish()
		}
		for _, m := range members {
			if r.signalMember(id, m, syscall.SIGKILL) {
				signalled[m] = struct{}{}
				r.log.Info("killed a pod process outside its process group (setsid descendant)",
					"pod", podID, "pid", m.pid)
			}
		}
		r.awaitMembersGone(ctx, members, survivorPoll)
	}
	// proceed is asked after the read: a new instance of the pod id holds the
	// same policy, and naming its processes in a reap record would have the
	// next startup reap kill them.
	if left, ok := list(); ok && len(left) > 0 && proceed() {
		r.log.Warn("pod processes outside its process group survived the sweep", "pod", podID, "count", len(left))
		res.survivors = left
	}
	return finish()
}

// reportPodProbe logs what the policy probe said over one table read: a
// warning when it cannot have seen a pod process, so a sweep that kills nothing
// because the probe went dark is not silent.
func (r *Runtime) reportPodProbe(podID string, st podProbeStats) {
	if why := st.blind(); why != "" {
		r.log.Warn("pod descendant sweep is blind: the Seatbelt policy probe gave no usable answer, so a pod process that left its process group would be missed",
			"pod", podID, "why", why, "examined", st.examined, "sandboxed", st.sandboxed, "failed", st.failed)
		return
	}
	r.log.Debug("pod descendant sweep probed the process table",
		"pod", podID, "examined", st.examined, "sandboxed", st.sandboxed, "failed", st.failed, "members", st.members)
}

// descendantSurvivors converts the processes a sweep left alive to their
// reap-record form. A survivor whose session cannot be read is left out: the
// startup reap signals a recorded survivor only in its recorded session.
func (r *Runtime) descendantSurvivors(podID string, left []podMember) []ReapSurvivor {
	var out []ReapSurvivor
	for _, m := range left {
		sid, ok := r.procSession(m.pid)
		if !ok || sid <= 0 {
			r.log.Warn("a pod process that survived the sweep cannot be recorded: its session is unreadable", "pod", podID, "pid", m.pid)
			continue
		}
		out = append(out, ReapSurvivor{Pid: m.pid, StartUnixNano: m.start, Sid: sid})
	}
	return out
}

// mergeSurvivors appends to have the survivors of add it does not name yet,
// by exact instance.
func mergeSurvivors(have, add []ReapSurvivor) []ReapSurvivor {
	for _, s := range add {
		if !slices.ContainsFunc(have, func(h ReapSurvivor) bool {
			return h.Pid == s.Pid && h.StartUnixNano == s.StartUnixNano
		}) {
			have = append(have, s)
		}
	}
	return have
}

// keepDescendantSurvivors adds the processes a DeletePod sweep left alive to
// the survivors DeletePod keeps reap records for (retirePodReapRecords). Once
// DeletePod removes the pod dir nothing can identify them by policy again, so
// their exact instances are recorded now and the next startup reap kills them
// by pid, start time and session (reapRecordedSurvivors). They are filed under
// a record the pod already has: one that is kept anyway, else the pod's first
// container's, else the first survivor's own pid. A process such a survivor
// forks later is in no record: the next start's sweep still finds it by policy
// while the pod dir exists, and nothing does after that.
func (r *Runtime) keepDescendantSurvivors(podID string, p *pod, keep map[int]keptSurvivors, left []podMember) map[int]keptSurvivors {
	add := r.descendantSurvivors(podID, left)
	if len(add) == 0 {
		return keep
	}
	if keep == nil {
		keep = map[int]keptSurvivors{}
	}
	pgid, container := 0, ""
	for k := range keep {
		if pgid == 0 || k < pgid {
			pgid = k
		}
	}
	if pgid == 0 {
		p.mu.Lock()
		for _, cp := range p.containers {
			if cp.proc == nil {
				continue
			}
			if pid := cp.proc.PID(); pid > 1 && (pgid == 0 || pid < pgid) {
				pgid, container = pid, cp.name
			}
		}
		p.mu.Unlock()
	}
	if pgid == 0 {
		pgid = add[0].Pid
	}
	k, kept := keep[pgid]
	if !kept {
		k = keptSurvivors{container: container}
	}
	k.survivors = mergeSurvivors(k.survivors, add)
	keep[pgid] = k
	r.log.Warn("processes that still hold a deleted pod's Seatbelt policy are recorded for the next startup reap",
		"pod", podID, "count", len(add))
	return keep
}

// recordStartupSurvivors keeps a reap record for the processes the startup
// sweep left alive, so the next start retries them by exact instance even if
// the pod dir is gone by then. rec is any record of the pod from this start.
func (r *Runtime) recordStartupSurvivors(rec podProcRecord, left []podMember) {
	add := r.descendantSurvivors(rec.PodID, left)
	if len(add) == 0 {
		return
	}
	if err := r.retainPodProcRecord(rec.PodID, rec.Container, rec.Pgid, mergeSurvivors(slices.Clone(rec.Survivors), add)); err != nil {
		r.log.Warn("record the survivors of the startup descendant sweep", "pod", rec.PodID, "err", err)
	}
}

// awaitMembersGone waits until every member has exited (its pid is gone or
// names another instance), the wait elapses, or ctx ends.
func (r *Runtime) awaitMembersGone(ctx context.Context, members []podMember, wait time.Duration) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(survivorPoll)
	defer tick.Stop()
	for {
		alive := false
		for _, m := range members {
			if st, ok := r.procStart(m.pid); ok && st == m.start {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		select {
		case <-deadline.C:
			return
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// startupSweepPodIDs is the set of pod ids the startup reap sweeps for
// descendants: every pod a reap record names that this run did not re-attach.
func startupSweepPodIDs(records []podProcRecord, adopted map[string]bool) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rec := range records {
		if rec.PodID == "" || adopted[rec.PodID] || seen[rec.PodID] {
			continue
		}
		seen[rec.PodID] = true
		out = append(out, rec.PodID)
	}
	return out
}

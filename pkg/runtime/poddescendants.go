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
	"fmt"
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
	// probeFailed: the first query failed (the process exited, or libsandbox
	// refused), so nothing is known about the process.
	probeFailed podProbeVerdict = iota
	// probeFailedLate: a later query failed, after the policy had allowed a stat
	// of the pod's dir. The process may be the pod's and could not be confirmed.
	// It need not be: many of macOS's own sandbox profiles allow
	// file-read-metadata with no path filter, and a process under one passes the
	// first query too. The error is in the safe direction: such a process can put
	// a sweep in doubt and never makes one look clean. How often a later query
	// fails on a healthy node (podProbeStats.failedLate) is not measured yet.
	probeFailedLate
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
		return probeFailedLate
	case !sb || any:
		return probeOtherPolicy
	}
	sb, write, ok := probe(pid, sandbox.PolicyWriteData, id.writeCanary)
	switch {
	case !ok:
		return probeFailedLate
	case !sb || write:
		return probeOtherPolicy
	}
	return probeMember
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
//
// A process whose later query failed may be the pod's, so it is asked again, as
// the process table is read again: up to podTableReads times in all, one right
// after the other. One failure that passes then neither spares a process of the
// pod nor puts the sweep in doubt.
func (r *Runtime) memberVerdict(id podIdentity, pid int) podProbeVerdict {
	v := id.classify(r.policyProbe, pid)
	for n := 1; v == probeFailedLate && n < podTableReads; n++ {
		v = id.classify(r.policyProbe, pid)
	}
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
	// examined is how many processes were asked about and still ran afterwards.
	// One that exited meanwhile is in no count: libsandbox may answer for it
	// all the same ("sandboxed, denied", see sandbox.ProbePolicy), and that
	// answer would hide a probe that is broken for every live process.
	examined int
	// sandboxed is how many answered as running under any Seatbelt policy.
	sandboxed int
	// failed is how many had a query fail, at any step, although they still ran.
	failed int
	// failedLate is how many of failed had already passed the first query
	// (probeFailedLate).
	failedLate int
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

// blind says why the probe may have missed a pod process in this read, or ""
// when nothing suggests that. It catches a probe that fails for even one live
// process, since that one may be the pod's, and one that gives every process
// the same answer (a libsandbox change after a macOS update). It cannot catch
// one that answers plausibly and wrongly; the header says what covers that.
func (s podProbeStats) blind() string {
	if why := s.broken(); why != "" {
		return why
	}
	if s.failed > 0 {
		return "the policy query failed for some running processes"
	}
	return ""
}

// broken is the part of blind that leaves the whole read unusable: no query of it
// was answered, a later query kept failing for a process that may be the pod's
// (probeFailedLate), or the answers were the same for every process of a host that must have
// both kinds. It returns "" otherwise.
//
// "All sandboxed" is judged over the processes that answered (examined minus
// failed): over all of them, one failed query would hide it. The floor is still
// the size of the host, however few of its processes answered.
func (s podProbeStats) broken() string {
	switch {
	case s.examined == 0:
		return ""
	case s.failed == s.examined:
		return "every policy query failed"
	case s.failedLate > 0:
		return "a policy query failed for a process that may be the pod's"
	case s.examined >= podProbeBlindFloor && s.sandboxed == 0:
		return "no process on the host answers as sandboxed"
	case s.examined >= podProbeBlindFloor && s.sandboxed == s.examined-s.failed:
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

// podTableReads is how many times in a row one look at the process table, or at
// the policy of one process that may be the pod's (memberVerdict), is tried before
// the sweep gives up. The tries follow each other at once: the
// package has no clock seam to wait on.
const podTableReads = 3

// podMembers lists the live processes whose policy is id's and that predate
// the sweep's cutoff, with what the probe said over the whole table. ok is
// false when the table could not be read in podTableReads tries or the
// identity's nodes went away (podProbeStats.nodesGone tells the two apart).
func (r *Runtime) podMembers(id podIdentity, s podSweep) ([]podMember, podProbeStats, bool) {
	var st podProbeStats
	entries, ok := r.procTable()
	for n := 1; !ok && n < podTableReads; n++ {
		entries, ok = r.procTable()
	}
	if !ok {
		return nil, st, false
	}
	self := os.Getpid()
	var out []podMember
	failed := map[podMember]podProbeVerdict{}
	for _, e := range entries {
		if e.Pid <= 1 || e.Pid == self || e.Zombie {
			continue
		}
		v := r.memberVerdict(id, e.Pid)
		if v == probeNodesGone {
			st.nodesGone = true
			return nil, st, false
		}
		// Only an allowed answer proves that the process existed when it was
		// asked about, and only a member gave one that counts.
		//
		// Limit: a listed process that exited before its probe is skipped and
		// puts the sweep in no doubt. If it was the pod's and forked just before
		// it exited, its child is not in this table either, so a pod process that
		// keeps forking and exiting can be missed.
		if v != probeMember && !r.sameInstance(podMember{pid: e.Pid, start: e.StartUnixNano}) {
			continue
		}
		st.examined++
		switch v {
		case probeFailed:
			st.failed++
			failed[podMember{pid: e.Pid, start: e.StartUnixNano}] = v
		case probeFailedLate:
			st.failed++
			st.failedLate++
			failed[podMember{pid: e.Pid, start: e.StartUnixNano}] = v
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
	r.dropZombies(failed, &st)
	return out, st, true
}

// dropZombies takes out of st every process of failed, the ones with a failed
// query, that is a zombie by now. It has exited, so its failed query says nothing
// about the probe, but its start time can still be read until it is reaped
// (sameInstance), and only the process table tells. The table is read again only
// when a query failed. When it cannot be read, the failures stand.
func (r *Runtime) dropZombies(failed map[podMember]podProbeVerdict, st *podProbeStats) {
	if len(failed) == 0 {
		return
	}
	entries, ok := r.procTable()
	if !ok {
		return
	}
	for _, e := range entries {
		v, asked := failed[podMember{pid: e.Pid, start: e.StartUnixNano}]
		if !asked || !e.Zombie {
			continue
		}
		st.examined--
		st.failed--
		if v == probeFailedLate {
			st.failedLate--
		}
	}
}

// sameInstance reports whether m's pid still names the instance that was listed.
func (r *Runtime) sameInstance(m podMember) bool {
	st, ok := r.procStart(m.pid)
	return ok && st == m.start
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
	// mayProceed is re-checked before every signal round, and once more after
	// the final read; false aborts the sweep (a new instance of the same pod id
	// was registered, or is being created, meanwhile).
	mayProceed func() bool
}

// podSweepResult is what one descendant sweep did.
type podSweepResult struct {
	// signalled is how many distinct processes were signalled.
	signalled int
	// survivors are the processes that still held the pod's policy when the
	// sweep ended. Empty when the sweep was aborted. When unread is set they are
	// only the ones an earlier read listed that still run.
	survivors []podMember
	// unread is set when the process table could not be read, in podTableReads
	// tries, which ends the sweep: it could not look, so an empty survivors does
	// not mean that none is left.
	unread bool
	// unlooked is set when the policy probe was blind in the last read of the
	// table (podProbeStats.blind), if only for one process: a process of the pod
	// may have been missed. Only settleUnswept acts on it (see inDoubt).
	unlooked bool
	// probeBroken is set when what the policy probe said left the last read
	// unusable (podProbeStats.broken), so an empty survivors does not mean
	// that none is left. unlooked is then set too.
	probeBroken bool
	// unidentified is set when the sweep had nothing to tell the pod's processes
	// by: no process table or policy probe is wired, or the pod dir or a reap
	// store was gone before it or by its end. It is not part of inDoubt, because
	// repeating the sweep does not help while the dir is gone: a create refused
	// for it, or a record kept for it at startup, would be so for good. Two
	// callers act on it: settleUnswept, which would otherwise remove the pod's
	// records, and the delete of a pod the daemon holds, which reports it
	// (stopHostPod) and keeps nothing for it.
	unidentified bool
	// unwired is set, with unidentified, when that is only because no process
	// table or policy probe is wired. The daemon always wires both.
	unwired bool
}

// inDoubt reports whether the sweep could not look for the pod's processes
// although the pod could be identified: the process table could not be read, or
// what the policy probe said was unusable. Every caller of
// sweepPodDescendants must treat such a result as "a process may still run",
// never as "nothing is left".
//
// A first query that failed for only some processes (unlooked without probeBroken)
// is logged and is not doubt here. The query is private to macOS, and whether it
// always fails for some process of a healthy Mac is not measured. If it does,
// doubt would make every pod delete on the node report a survivor and refuse every
// create over a marked pod. The "sweep is blind" warning carries the count
// (failed=N), which is what a measurement would read. settleUnswept alone is
// stricter and acts on unlooked: it is about to remove the pod's records and dir.
func (s podSweepResult) inDoubt() bool { return s.unread || s.probeBroken }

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
		res.unidentified, res.unwired = true, true
		return res
	}
	id, ok := r.podIdentityFor(podID)
	if !ok {
		res.unidentified = true
		r.log.Warn("pod descendant sweep skipped: the pod dir or a reap store is gone, so its processes cannot be identified",
			"pod", podID)
		return res
	}
	reported, warned, stopped := false, false, false
	var last []podMember // what the last read that succeeded listed
	// list reads the table. It reports once per sweep what the probe said, and
	// once more if a later read is the first to find the probe blind. Once the
	// table could not be read it is not read again.
	list := func() ([]podMember, bool) {
		if stopped || res.unread {
			return nil, false
		}
		members, st, ok := r.podMembers(id, s)
		if st.nodesGone {
			stopped = true
			r.log.Warn("pod descendant sweep stopped: the pod dir or a reap store went away while its processes were being identified",
				"pod", podID)
			return nil, false
		}
		if !ok {
			res.unread = true
			r.log.Warn("pod descendant sweep could not read the process table, so a pod process that left its process group may still run",
				"pod", podID)
			return nil, false
		}
		last = members
		blind := st.blind() != ""
		// The last read decides.
		res.unlooked, res.probeBroken = blind, st.broken() != ""
		if !reported || blind && !warned {
			reported, warned = true, blind
			r.reportPodProbe(podID, st)
		}
		return members, true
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
		// A probe asked about a path that is gone answers "denied", so every
		// process then reads as another pod's.
		res.unidentified = stopped || !id.present()
		if res.unidentified && !stopped {
			r.log.Warn("pod descendant sweep ended without the pod dir or a reap store, so a pod process that left its process group may have been missed",
				"pod", podID)
		}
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
	left, ok := list()
	if !ok && res.unread {
		// Nothing can be found now, but what an earlier read found is known by
		// exact instance.
		for _, m := range last {
			if r.sameInstance(m) {
				left = append(left, m)
			}
		}
	}
	// proceed is asked after the read: a new instance of the pod id holds the
	// same policy, and naming its processes in a reap record would have the
	// next startup reap kill them.
	if len(left) > 0 && proceed() {
		r.log.Warn("pod processes outside its process group survived the sweep", "pod", podID, "count", len(left))
		res.survivors = left
	}
	return finish()
}

// reportPodProbe logs what the policy probe said over one table read: a
// warning when it may have missed a pod process, so a sweep that kills nothing
// because the probe went dark is not silent.
func (r *Runtime) reportPodProbe(podID string, st podProbeStats) {
	if why := st.blind(); why != "" {
		r.log.Warn("pod descendant sweep is blind: the Seatbelt policy probe gave no usable answer for some or all processes, so a pod process that left its process group may be missed",
			"pod", podID, "why", why, "examined", st.examined, "sandboxed", st.sandboxed, "failed", st.failed, "failedLate", st.failedLate)
		return
	}
	r.log.Debug("pod descendant sweep probed the process table",
		"pod", podID, "examined", st.examined, "sandboxed", st.sandboxed, "failed", st.failed, "members", st.members)
}

// descendantSurvivors converts the processes a sweep left alive to their
// reap-record form. One whose session cannot be read is recorded with none: the
// startup reap signals no such process, but the create guard still refuses the
// pod id beside it. The reap re-checks the start and the session before it
// signals, so a pid reused since the sweep is never a target.
func (r *Runtime) descendantSurvivors(left []podMember) []ReapSurvivor {
	out := make([]ReapSurvivor, 0, len(left))
	for _, m := range left {
		sid, ok := r.procSession(m.pid)
		if !ok {
			sid = 0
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

// recordSweep writes what a sweep of rec's pod found into rec's file: the
// processes it left alive, beside the ones rec names already, and whether it
// could not look (PodReapRecord.Unswept).
func (r *Runtime) recordSweep(rec podProcRecord, swept podSweepResult) error {
	survivors := mergeSurvivors(slices.Clone(rec.Survivors), r.descendantSurvivors(swept.survivors))
	return r.updatePodProcRecord(rec.PodID, rec.Container, rec.Pgid, rec.StartUnixNano, func(rec *podProcRecord) {
		rec.Survivors, rec.Unswept = survivors, swept.inDoubt()
	})
}

// recordStartupSurvivors keeps a reap record for the processes the startup
// sweep left alive, so the next start retries them by exact instance even if
// the pod dir is gone by then. Until they exit, the create guard refuses the
// pod id beside them, as it does after a delete. rec is any record of the pod
// from this start, whose file is still there: the reap removes none before the
// sweeps have ended, and a write that fails leaves it as it was. When the sweep
// could not look, the record keeps the pod id to be swept again, by a create of
// it (sweepUnsweptPod) or by the next start. When that mark could not be written,
// the pod id is remembered instead, for the creates of this run.
func (r *Runtime) recordStartupSurvivors(rec podProcRecord, swept podSweepResult) {
	if err := r.recordSweep(rec, swept); err != nil {
		r.log.Warn("record the survivors of the startup descendant sweep", "pod", rec.PodID, "err", err)
		if swept.inDoubt() {
			r.rememberUnswept(rec.PodID)
		}
	}
}

// sweepUnsweptPod is CreatePod's second look at a pod id whose startup sweep,
// or whose sweep at the end of an earlier refused create, could not look
// (podSweepResult.inDoubt): one whose record is marked
// (PodReapRecord.Unswept), or that is remembered because the mark could not be
// written (Runtime.unsweptPods). It does nothing for any other pod id. It returns
// ErrPodNotSwept (wrapped) when this sweep cannot look either, and
// ErrPodGroupStillAlive (wrapped) when it could but the result cannot be
// recorded; the pod id then stays marked or remembered and the next create tries
// again. Otherwise the mark and the note are cleared,
// what the sweep left alive is recorded, and refuseBesideLiveNativeGroup
// decides on it, so it must run before that, and both before createPod, whose
// failure removes the pod dir that identifies the pod's processes.
//
// The caller holds the create claim of podID and no pod is registered under it,
// so no process with the pod's policy is the new pod's: the sweep needs no
// cutoff, and reaches a process that a survivor started after the daemon did.
//
// A pod whose dir is gone cannot be swept, now or at a later start. That does
// not refuse the create, as it does not keep a record at startup.
func (r *Runtime) sweepUnsweptPod(ctx context.Context, podID string) error {
	records, dir, err := r.podReapRecordsForCreate(podID)
	if err != nil {
		return err
	}
	marked := slices.DeleteFunc(slices.Clone(records), func(rec podProcRecord) bool { return !rec.Unswept })
	if len(marked) == 0 {
		if !r.unsweptRemembered(podID) {
			return nil
		}
		// The mark was never written. Any record of the pod will do to name what
		// the sweep finds; there may be none.
		marked = records[:min(1, len(records))]
	}
	swept := r.sweepPodDescendants(ctx, podID, podSweep{})
	refusal := ErrPodGroupStillAlive
	if swept.inDoubt() {
		refusal = ErrPodNotSwept
	}
	for i, rec := range marked {
		rec.PodID = podID // a record that names no pod is its directory's
		res := swept
		if i > 0 {
			res.survivors = nil // one record names them
		}
		if err := r.recordSweep(rec, res); err != nil {
			r.log.Warn("not creating a pod: the result of its repeated descendant sweep could not be recorded",
				"pod", podID, "recordDir", dir, "err", err)
			return fmt.Errorf("create pod %s: %w", podID, refusal)
		}
	}
	if swept.unread {
		r.log.Warn("not creating a pod: the process table could not be read when its processes were last looked for and still cannot, so an old process of it may be alive",
			"pod", podID, "recordDir", dir)
		return fmt.Errorf("create pod %s: %w", podID, refusal)
	}
	if swept.probeBroken {
		r.log.Warn("not creating a pod: the policy probe gave no usable answer when its processes were looked for again, so an old process of it may be alive",
			"pod", podID, "recordDir", dir)
		return fmt.Errorf("create pod %s: %w", podID, refusal)
	}
	if len(marked) == 0 && len(swept.survivors) > 0 {
		// No record names them, so the create guard cannot see them. The pod id
		// stays remembered and the next create sweeps again.
		r.log.Warn("not creating a pod: processes of it survived its repeated descendant sweep and it has no reap record to name them",
			"pod", podID, "count", len(swept.survivors))
		return fmt.Errorf("create pod %s: %w", podID, ErrPodGroupStillAlive)
	}
	r.forgetUnswept(podID)
	return nil
}

// settleUnswept is sweepUnsweptPod for a DeletePod of a pod id this daemon does
// not hold. It sweeps again, and when nothing of the pod is left it retires the
// pod's reap records and ends the mark and the note, so the pod dir can go. It
// returns errPodUnswept when the process table still cannot be read, the probe was
// blind for even one process (podSweepResult.unlooked) or the pod's processes could
// not be identified (unidentified), errPodReapStoreUnreadable,
// without a sweep, when the pod's records cannot be read, and errPodStillRunning
// when a process outlived the sweep or a recorded group is still alive, which is
// not signalled, as at startup. The mark or the note then stands, so a later
// delete or create sweeps again, and the records name what is known to live.
//
// The caller holds the removingDir mark of podID, which keeps every create of it
// out, no pod is registered under it, and the startup reap has begun, so as in
// sweepUnsweptPod no process with the pod's policy is a new pod's.
func (r *Runtime) settleUnswept(ctx context.Context, podID string) error {
	dir, err := r.podReapDir(podID)
	if err != nil {
		return err
	}
	records, err := r.readPodReapRecordsIn(podID, dir)
	if err != nil {
		r.log.Warn("a deleted pod's process-group records cannot be read: a recorded group may still be alive",
			"pod", podID, "recordDir", dir, "err", err)
		return errPodReapStoreUnreadable
	}
	swept := r.sweepPodDescendants(ctx, podID, podSweep{})
	if len(swept.survivors) > 0 && len(records) > 0 {
		rec := records[0]
		left := r.descendantSurvivors(swept.survivors)
		if err := r.updatePodProcRecord(podID, rec.Container, rec.Pgid, rec.StartUnixNano, func(rec *podProcRecord) {
			rec.Survivors = mergeSurvivors(rec.Survivors, left)
		}); err != nil {
			r.log.Warn("record the survivors of a deleted pod's repeated descendant sweep", "pod", podID, "err", err)
		}
	}
	switch {
	case swept.unread:
		return errPodUnswept
	case len(swept.survivors) > 0:
		return errPodStillRunning
	case swept.unlooked, swept.unidentified:
		return errPodUnswept
	}
	owned := r.ownedPgids()
	for _, rec := range records {
		if g, alive := r.recordedGroupAlive(rec, owned[rec.Pgid]); alive {
			r.log.Warn("a recorded process group of a deleted pod is still alive (not signalled)",
				"pod", podID, "container", g.container, "pgid", g.pgid, "survivors", g.survivors, "why", g.why, "recordDir", dir)
			return errPodStillRunning
		}
	}
	r.removePodReapRecords(podID)
	r.forgetUnswept(podID)
	return nil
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
// descendants: every pod a reap record names, and every pod whose record
// directory was not read whole (overLimit), that this run did not re-attach. The
// sweep is what reaches the processes behind a record that was not read.
func startupSweepPodIDs(records []podProcRecord, overLimit []string, adopted map[string]bool) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(podID string) {
		if podID == "" || adopted[podID] || seen[podID] {
			return
		}
		seen[podID] = true
		out = append(out, podID)
	}
	for _, rec := range records {
		add(rec.PodID)
	}
	for _, podID := range overLimit {
		add(podID)
	}
	return out
}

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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
)

// Pod processes are POSIX_SPAWN_SETSID session leaders: when the daemon dies
// without teardown (`launchctl kickstart -k`, a crash) they reparent to launchd
// and keep running — holding ports and surviving uninstall. The startup pod
// reap (a sibling of the network startup reconcile) closes that hole: every
// spawned container's process group is recorded durably, and before the daemon
// serves CreatePod it reaps recorded-but-unowned groups. Kills are SIGKILL to
// the whole group with NO graceful-stop grace period — the orphans' supervising
// reapers died with the previous daemon, so there is no in-daemon stop path left
// to run (this is the same hard-kill semantics `launchctl kickstart -k` gives a
// running daemon's own pods).
//
// TRUST BOUNDARY: the records drive a root-privileged kill, so they must live
// where a confined pod cannot write them. They are stored under
// <root>/podreap/ (sandbox.PodReapSubdir), a daemon-private sibling of
// <root>/pods/ — not under a pod's own dir, which the pod's Seatbelt profile
// re-allows file-write* on. A store inside the pod tree would let a pod forge a
// record and drive the reap's kill(-pgid) at a process group of its choosing
// (DESIGN §8 default-deny). The SBPL generator emits a matching (deny ...) for
// the podreap root (sandbox.Generate) so an ancestor extra_write_path cannot
// re-open write access to it.
//
// The reap never identifies pods by name or path heuristics — only recorded
// pgids are considered, each guarded by an exact-INSTANCE identity check before
// any signal:
//   - pgid must be > 1 (a record can never authorize kill(-1), the POSIX
//     broadcast, nor kill(-0), the caller's own group);
//   - the live process GROUP is probed (kern.proc.pgrp) for its members; the
//     kill decision matches the LEADER member (Pid == pgid, which holds only
//     while the original SETSID leader lives) and kills iff that leader's start
//     time exactly equals the recorded leader start;
//   - a pgid the kernel recycled to a new leader (Pid == pgid but a different
//     immutable start) is dropped unsignaled.
//
// ceiling — keep-and-warn (leader dead, group alive via a grandchild): when the
// leader (Pid == pgid) is gone but a grandchild keeps the group alive, the reap
// can no longer PROVE the group is still ours (there is no leader start to match
// against the record), so it neither kills (a recycled pgid could host an
// unrelated leader's children — killing would be a wrong-target root SIGKILL)
// nor drops the record. It KEEPS the record and emits an alerting Warn every
// Serve. This is a deliberate, observable, bounded-safety trade: a permanent
// runbooked leak beats an unbounded wrong-kill. A future maintainer must not
// "recover" this into a heuristic kill.
//
// The one bound on that record: it ends, still without a signal, once every
// member of the group is proven not to be the pod's (leaderlessGroupNotPods).
// Otherwise a stranger's leaderless group under a recycled pgid would keep the
// warning, and the create guard's refusal of the pod id, for as long as it
// lives. There is no age limit, because a pod's own descendant may live for any
// length of time.
//
// ceiling — setsid escape: a pod that double-fork+setsid's a child leaves the
// recorded process group entirely; kern.proc.pgrp and kill(-pgid) never see it,
// so this group-based reap cannot catch it. While the daemon runs, the
// container's process-tree tracking (supervisor.TrackTree) does: it kills such
// a child when the container's leader exits and at DeletePod, and names any it
// could not kill in the record's Survivors, which this reap then finishes
// (reapRecordedSurvivors). An escape this daemon never saw (spawned and
// detached while no daemon ran) remains out of reach; the vm RuntimeClass is the
// isolation answer for untrusted tenancy.

// PodReapRecord is the durable record of one spawned container process group,
// written at spawn under <root>/podreap/<podID>/<pgid>.json and removed when
// the group is observed empty. Records that survive a daemon death are the
// startup reap's input, AttachPod's, and — through ReadPodReapRecords — an
// uninstaller's, which must tear down every recorded group. It is exported so
// that last consumer reads this shape instead of copying its JSON.
type PodReapRecord struct {
	PodID     string `json:"podId"`
	Container string `json:"container"`
	// Pgid is the container's process-group id (== the session-leading child's
	// pid under POSIX_SPAWN_SETSID).
	Pgid int `json:"pgid"`
	// StartUnixNano is the leader's kernel-reported start time. It is the
	// record's exact-INSTANCE identity guard: the reap kills only when the live
	// group's leader member (Pid == Pgid) reports a start time equal to this. A
	// pgid recycled to a new leader has a strictly different immutable start, so
	// it never matches and is dropped unsignaled.
	StartUnixNano int64 `json:"startUnixNano"`
	// RuntimeVersion is the build fingerprint of the daemon that spawned the
	// group (runtimeFingerprint: the spawning binary's code-directory hash).
	// AttachPod adopts a record only when it equals the running daemon's own:
	// a pod spawned by another binary runs under that binary's sandbox profile,
	// limits and launch sequence, and must not be supervised by a model that may
	// differ. A record without it (written before the field existed) is a
	// mismatch. It plays no part in the reap's kill decision.
	RuntimeVersion string `json:"runtimeVersion,omitempty"`
	// ProfileSHA256 is the hex sha256 of the SBPL profile the container was
	// spawned under (profileDigest). AttachPod recompiles the pod's profile from
	// its spec and this daemon's posture, narrows it to each container's own
	// mounts (containerProfile), and adopts the pod only when every adopted
	// record carries exactly its container's digest, so a re-attached pod's
	// containers are re-spawned under the profile their siblings still run
	// under, never a drifted one. A record without it (written before the field
	// existed) never attaches. It plays no part in the reap's kill decision.
	ProfileSHA256 string `json:"profileSha256,omitempty"`
	// ShimDir is the container's resident-shim dir (<Root>/run/shim/<id>): its
	// socket and exit record. Empty for a container spawned without a shim. When
	// set, Pgid and StartUnixNano name the SHIM, the pod group's leader, and the
	// two fields below name the container it hosts.
	ShimDir string `json:"shimDir,omitempty"`
	// ChildPid and ChildStartUnixNano are the container's own identity under a
	// resident shim, recorded best-effort once the shim's Status has answered
	// (recordChild) — after the leader's record, which stays the synchronous,
	// pre-acknowledgement one. They are what a group whose shim died can still be
	// proven ours by (the leader is gone, the container is not). A daemon that
	// dies between the two writes leaves them empty, and such a group falls back
	// to the leader-only rules: a group kill rather than a graceful adopt.
	ChildPid           int   `json:"childPid,omitempty"`
	ChildStartUnixNano int64 `json:"childStartUnixNano,omitempty"`
	// Survivors are processes of the container's tree that were still alive
	// after the sweep at its exit or at DeletePod SIGKILLed them and waited
	// (supervisor.TreeSweep). A record that names any is kept, however empty
	// its group, so a later sweep can finish the job: the next startup reap
	// kills each one still alive under exactly its recorded start, and drops
	// the record only once none is. Absent from every record written before the
	// field existed, which decodes as none.
	Survivors []ReapSurvivor `json:"survivors,omitempty"`
	// Unswept is set when a sweep for the pod's descendants, the startup reap's
	// or a refused create's, could not look (the process table could not be read
	// or the policy probe gave no usable answer), so a process of the pod may run that no
	// record names. A create of the pod id sweeps again
	// before anything else (sweepUnsweptPod), which clears it. So does a delete
	// of a pod the daemon does not hold (settleUnswept), which removes the record
	// once nothing is left. No container start prunes the record while the mark
	// is set (podReapEntryDone). Absent from every record
	// written before the field existed, which decodes as not set.
	Unswept bool `json:"unswept,omitempty"`
}

// rememberUnswept notes, for the rest of this daemon run, that podID is still
// to be swept (Runtime.unsweptPods).
func (r *Runtime) rememberUnswept(podID string) {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	r.unsweptPods[podID] = true
}

// forgetUnswept ends rememberUnswept's note, once a sweep has had its answer.
func (r *Runtime) forgetUnswept(podID string) {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	delete(r.unsweptPods, podID)
}

// unsweptRemembered reports whether rememberUnswept's note stands for podID.
func (r *Runtime) unsweptRemembered(podID string) bool {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	return r.unsweptPods[podID]
}

// podUnswept reports whether podID is still to be swept for its descendants: it
// is remembered so, or a reap record of it is marked (PodReapRecord.Unswept). ok
// is false when it is not remembered and its records cannot all be read, so that
// one of them may be marked.
func (r *Runtime) podUnswept(podID string) (unswept, ok bool) {
	if r.unsweptRemembered(podID) {
		return true, true
	}
	dir, err := r.podReapDir(podID)
	if err != nil {
		return false, false
	}
	records, err := r.readPodReapRecordsIn(podID, dir)
	if err != nil {
		return false, false
	}
	return slices.ContainsFunc(records, func(rec podProcRecord) bool { return rec.Unswept }), true
}

// ReapSurvivor is one process of a container's tree that outlived the sweep at
// the container's exit, named by its exact instance: a reader signals it only
// while its pid reports exactly StartUnixNano. Sid is the session it was in,
// which tells a setsid escapee (its own session) from the pod's own.
type ReapSurvivor struct {
	Pid           int   `json:"pid"`
	StartUnixNano int64 `json:"startUnixNano"`
	Sid           int   `json:"sid,omitempty"`
}

// reapSurvivors converts a sweep's survivors to their record form.
func reapSurvivors(ms []supervisor.TreeMember) []ReapSurvivor {
	if len(ms) == 0 {
		return nil
	}
	out := make([]ReapSurvivor, 0, len(ms))
	for _, m := range ms {
		out = append(out, ReapSurvivor{Pid: m.Pid, StartUnixNano: m.StartUnixNano, Sid: m.Sid})
	}
	return out
}

// podProcRecord is the package's historical name for PodReapRecord.
type podProcRecord = PodReapRecord

// containerID derives the container's published identity — ContainerStatus.
// container_id — from this record.
//
// It is a DERIVATION of the reap record's exact-instance identity, never a
// second identity scheme. (Pgid, StartUnixNano) is already the pair this daemon
// trusts to authorize a root SIGKILL of a process group, so an id computed from
// anything else could disagree with it, and a disagreement between "the id I
// published" and "the group I am willing to signal" is invisible until it aims a
// signal at a recycled pgid. Deriving both from one record makes that
// disagreement unreachable: a pgid the kernel recycled has a strictly different
// leader start, so it yields a different id.
//
// The derivation is one-way (sha256, hex) on purpose. A pod's status is readable
// by anyone holding pods/get, so publishing the host pgid verbatim would be host
// process-table disclosure from a root daemon. The hash is stable for the life of
// the incarnation, unique per (pod, container, incarnation), and reveals nothing
// about the host. It is an OPAQUE identifier — nothing may parse it back.
//
// The fields are NUL-separated so no pair of distinct inputs can concatenate to
// the same string (a container legitimately named "a\x00b" is impossible: names
// are validated k8s identifiers).
//
// A record whose StartUnixNano is 0 (the child died between spawn and record)
// still yields an id: the value is a display identity, and a container that never
// reached a stable incarnation is about to report terminated anyway.
func (rec podProcRecord) containerID() string {
	sum := sha256.Sum256([]byte(strings.Join([]string{
		rec.PodID,
		rec.Container,
		strconv.Itoa(rec.Pgid),
		strconv.FormatInt(rec.StartUnixNano, 10),
	}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// procStartTime reports a live process's kernel start time in unix nanoseconds
// (the leader identity recorded at spawn). ok is false when the process does
// not exist or its start time cannot be read.
type procStartTime func(pid int) (startUnixNano int64, ok bool)

// procGroupInspector reports the live members (pid + start time) of process
// group pgid. ok is false only when the group cannot be inspected (a real
// syscall failure — the reap keeps the record and retries next start); an
// existing but empty group returns an empty slice with ok true (the group is
// dead — the reap drops the record).
type procGroupInspector func(pgid int) (members []supervisor.ProcMember, ok bool)

func (r *Runtime) podReapRoot() string {
	// The store-dir name is single-sourced from sandbox.PodReapSubdir so the
	// SBPL deny that protects the store (sandbox.Generate) can never drift away
	// from the actual on-disk store — a drift would deny a non-existent sibling
	// while the real store stayed writable (a forged-record → root-kill hole).
	return filepath.Join(r.cache.Root(), sandbox.PodReapSubdir)
}

// podReapDir returns a pod's reap-record dir. It returns an error for an id that
// is not a legal path component: this is the second derivation of pod_id into a
// path in the daemon, and its RemoveAll had no containment guard at all, so an
// unvalidated id here was the shortest route from a hostile CreatePod to an
// arbitrary recursive delete running as root.
func (r *Runtime) podReapDir(podID string) (string, error) {
	id, err := image.ParsePodID(podID)
	if err != nil {
		return "", err
	}
	return filepath.Join(r.podReapRoot(), id.String()), nil
}

// recordPodProc durably records a just-spawned container's process group before
// the spawn is acknowledged to the caller (CreatePod's return). Write failure
// fails the container start: an unrecorded pod process would be invisible to
// the startup reap, which is exactly the orphan class this file closes. A pod at
// the limit on its records is such a failure too (addPodProcRecord).
//
// profileSHA is the digest of the profile the group was spawned under
// (profileDigest), recorded for AttachPod's identity check.
//
// It returns the record it wrote so the caller can derive the container's
// published identity (podProcRecord.containerID) from the very same
// (pgid, leader start) pair the reap will later match on. Returning it — rather
// than letting the caller re-probe the process table — is what makes a
// disagreement between the two structurally impossible.
func (r *Runtime) recordPodProc(podID, container string, pgid int, profileSHA, shimDir string) (podProcRecord, error) {
	if pgid <= 1 {
		return podProcRecord{}, fmt.Errorf("refusing to record pod %s process group with pgid %d (must be > 1)", podID, pgid)
	}
	start, ok := r.procStart(pgid)
	if !ok {
		// The child died between spawn and record; the exit path will surface
		// it. Record with zero identity so the reap drops the file unsignaled.
		start = 0
	}
	rec := podProcRecord{PodID: podID, Container: container, Pgid: pgid, StartUnixNano: start, RuntimeVersion: r.fingerprint, ProfileSHA256: profileSHA, ShimDir: shimDir}
	return rec, r.addPodProcRecord(rec)
}

// recordChild adds a resident shim's container identity to rec's file (the
// best-effort second write; see PodReapRecord.ChildPid) and returns the record.
// It goes through the same write as recordPodProc, so the file has one writer.
func (r *Runtime) recordChild(rec podProcRecord, child int, childStart int64) (podProcRecord, error) {
	rec.ChildPid, rec.ChildStartUnixNano = child, childStart
	return rec, r.writePodProcRecord(rec)
}

// errPodReapRecordLimit is why addPodProcRecord records no new process group for
// a pod. Its text names no path, uid or process group.
var errPodReapRecordLimit = errors.New("runtime: the pod is at the limit of process records, and none of their process groups is seen empty")

// addPodProcRecord writes the record of a process group that was just spawned.
// First it removes the pod's records that name nothing alive
// (prunePodReapRecordsLocked): a container whose group was not seen empty at
// its exit leaves its record behind, so a pod that keeps restarting would
// otherwise fill its directory with the daemon's own records.
//
// When the directory would still hold more than maxPodReapDirEntries, nothing is
// written and the error is errPodReapRecordLimit. Both other answers are worse:
//   - a record over the limit makes the next daemon start reap the whole pod
//     instead of attaching it, its healthy containers included;
//   - a process that runs with no record is one that start does not know of.
//
// The caller kills the group it could not record and fails that container's
// start, so neither happens. A later start of the container prunes again, and
// succeeds once one of the recorded groups is gone. The refusal is logged once
// for each pod (reapLimitReached). checkPodReapRoom makes this refusal rare: it
// is left for a directory that filled up during the spawn.
func (r *Runtime) addPodProcRecord(rec podProcRecord) error {
	r.reapStoreMu.Lock()
	err := r.addPodProcRecordLocked(rec)
	r.reapStoreMu.Unlock()
	if errors.Is(err, errPodReapRecordLimit) {
		r.reapLimitReached(rec.PodID, rec.Container)
	}
	return err
}

// checkPodReapRoom returns errPodReapRecordLimit when podID's reap record
// directory has no room for one more record after a prune. It runs before
// container is spawned, so that a full directory starts no process. Only the
// write itself decides (addPodProcRecord): another container of the pod may take
// the room meanwhile, and a directory that cannot be read is left for the write
// to report.
func (r *Runtime) checkPodReapRoom(podID, container string) error {
	full := false
	r.reapStoreMu.Lock()
	r.withPodReapDirLocked(podID, func(_, d *os.File) {
		room, err := r.prunePodReapRecordsLocked(d, podID, "")
		full = err == nil && !room
	})
	r.reapStoreMu.Unlock()
	if !full {
		return nil
	}
	r.reapLimitReached(podID, container)
	return errPodReapRecordLimit
}

// reapLimitReached logs that container was refused because podID is at the
// limit on its reap records, once for each pod until its records are removed.
func (r *Runtime) reapLimitReached(podID, container string) {
	r.reapStoreMu.Lock()
	warned := r.reapLimitWarned[podID]
	if r.reapLimitWarned == nil {
		r.reapLimitWarned = make(map[string]bool)
	}
	r.reapLimitWarned[podID] = true
	r.reapStoreMu.Unlock()
	if !warned {
		r.log.Warn("not starting a container: its pod has as many process records as the limit allows, and none of their process groups is seen empty (logged once for this pod)",
			"pod", podID, "container", container, "recordDir", filepath.Join(r.podReapRoot(), podID), "limit", maxPodReapDirEntries)
	}
}

// addPodProcRecordLocked is addPodProcRecord without its log line. reapStoreMu
// must be held.
func (r *Runtime) addPodProcRecordLocked(rec podProcRecord) error {
	d, err := r.makePodReapDir(rec.PodID)
	if err != nil {
		return fmt.Errorf("create reap record dir for pod %s: %w", rec.PodID, err)
	}
	defer func() { _ = d.Close() }() // a directory: nothing to lose on close
	room, err := r.prunePodReapRecordsLocked(d, rec.PodID, podReapRecordName(rec.Pgid))
	if err != nil {
		return fmt.Errorf("read reap record dir for pod %s: %w", rec.PodID, err)
	}
	if !room {
		return fmt.Errorf("write reap record for pod %s: %w", rec.PodID, errPodReapRecordLimit)
	}
	return r.writeReapRecord(d, rec)
}

// prunePodReapRecordsLocked removes from d, podID's opened reap record
// directory, every entry that is of no more use (podReapEntryDone), and reports
// whether the record file name fits in it under maxPodReapDirEntries. An entry
// called name is about to be replaced: it is neither judged nor counted. An
// entry that cannot be removed counts as kept.
//
// A directory over the limit is read again for as long as a pass removes
// something, so each pass is bounded and the entries behind the first ones are
// reached. reapStoreMu must be held: it is what keeps a record from gaining
// survivors between the look at it and its removal.
func (r *Runtime) prunePodReapRecordsLocked(d *os.File, podID, name string) (room bool, err error) {
	// Read at most once. A survivor was alive before its record named it, so one
	// that a complete table does not list has exited, however old the table is.
	table := sync.OnceValues(func() ([]supervisor.ProcEntry, bool) {
		if r.procTable == nil {
			return nil, false
		}
		return r.procTable()
	})
	for {
		if _, err := d.Seek(0, io.SeekStart); err != nil {
			return false, err
		}
		entries, over, err := readPodReapDirEntries(d)
		if err != nil {
			return false, err
		}
		kept, pruned := 0, 0
		for _, e := range entries {
			switch {
			case e.Name() == name:
			case r.podReapEntryDone(d, e, podID, table) && removePodReapEntry(d, e.Name(), 0) == nil:
				pruned++
			default:
				kept++
			}
		}
		if !over || pruned == 0 {
			return !over && kept < maxPodReapDirEntries, nil
		}
	}
}

// podReapEntryDone reports whether the entry e of d, podID's opened reap record
// directory, is of no more use. That is the tmp file of an interrupted write
// (the caller holds reapStoreMu, so none is in flight), or a record whose
// process group is seen empty, the test the startup reap drops a record on
// (startupPodReapDecision), and whose survivors are all shown gone. Every doubt
// answers false: a group that cannot be inspected, a record that cannot be read
// or disagrees with its place, one whose pod is still to be swept
// (PodReapRecord.Unswept), an unknown entry.
//
// A survivor is shown gone when its pid now reports another start. A probe that
// fails does not show it: it fails for a process that is gone and for one that
// could not be read. Then table must have been read and not list the pid.
func (r *Runtime) podReapEntryDone(d *os.File, e fs.DirEntry, podID string, table supervisor.ProcTable) bool {
	name := e.Name()
	if !isPodReapRecordName(name) {
		return e.Type().IsRegular() && strings.HasSuffix(name, podReapTmpSuffix)
	}
	data, err := readPodReapRecordFile(d, name)
	if err != nil {
		return false
	}
	var rec podProcRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return false
	}
	if err := checkPodReapRecordIdentity(rec, podID, name); err != nil || rec.Unswept {
		return false
	}
	if members, ok := r.procGroup(rec.Pgid); !ok || len(members) > 0 {
		return false
	}
	for _, s := range rec.Survivors {
		if start, ok := r.procStart(s.Pid); ok {
			if start == s.StartUnixNano {
				return false
			}
			continue
		}
		entries, ok := table()
		if !ok || slices.ContainsFunc(entries, func(e supervisor.ProcEntry) bool { return e.Pid == s.Pid }) {
			return false
		}
	}
	return true
}

// writePodProcRecord writes rec to <podreap>/<podID>/<pgid>.json through a tmp
// file and a rename, so a reader sees the old record or the new one. It applies
// no limit: it is for a record that is already there, and for survivors
// (retainPodProcRecord). A new group's record goes through addPodProcRecord.
func (r *Runtime) writePodProcRecord(rec podProcRecord) error {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	d, err := r.makePodReapDir(rec.PodID)
	if err != nil {
		return fmt.Errorf("create reap record dir for pod %s: %w", rec.PodID, err)
	}
	defer func() { _ = d.Close() }() // a directory: nothing to lose on close
	return r.writeReapRecord(d, rec)
}

// podReapRecordName is the file name of process group pgid's record.
func podReapRecordName(pgid int) string { return strconv.Itoa(pgid) + ".json" }

// podReapEntryCall runs call, a system call on the entry name of the opened
// directory d, again for as long as a signal interrupts it. Its error names op
// and the entry's path.
func podReapEntryCall(op string, d *os.File, name string, call func(dirfd int) error) error {
	for {
		err := call(int(d.Fd()))
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EINTR) {
			return &fs.PathError{Op: op, Path: filepath.Join(d.Name(), name), Err: err}
		}
	}
}

// removePodReapEntry removes the entry name of the opened directory d. A symlink
// is removed itself, never its target. flags is 0 for a file, or
// unix.AT_REMOVEDIR for a directory, which must be empty. name must be a single
// path component.
func removePodReapEntry(d *os.File, name string, flags int) error {
	return podReapEntryCall("unlinkat", d, name, func(dirfd int) error {
		return unix.Unlinkat(dirfd, name, flags)
	})
}

// makePodReapDir opens podID's reap record directory, creating it and the store
// root when they are missing. Neither may be a symlink: the readers refuse one,
// so a record written through it would never be read back.
func (r *Runtime) makePodReapDir(podID string) (*os.File, error) {
	if _, err := image.ParsePodID(podID); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(r.podReapRoot(), 0o700); err != nil {
		return nil, err
	}
	root, err := openPodReapDir(r.podReapRoot())
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }() // a directory: nothing to lose on close
	err = podReapEntryCall("mkdirat", root, podID, func(dirfd int) error {
		return unix.Mkdirat(dirfd, podID, 0o700)
	})
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	return openPodReapEntry(root, podID, unix.O_DIRECTORY)
}

// writePodReapRecordFile writes rec's file in d, its pod's opened reap record
// directory, through a tmp file and a rename. The tmp file is always a new one:
// what an interrupted write left under that name is removed first, so nothing
// that already exists is written through.
func writePodReapRecordFile(d *os.File, rec podProcRecord) error {
	data, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal reap record for pod %s: %w", rec.PodID, err)
	}
	final := podReapRecordName(rec.Pgid)
	tmp := final + ".tmp"
	_ = removePodReapEntry(d, tmp, 0) // one that is still there fails the create below
	var fd int
	err = podReapEntryCall("openat", d, tmp, func(dirfd int) error {
		var err error
		fd, err = unix.Openat(dirfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		return err
	})
	if err != nil {
		return fmt.Errorf("write reap record for pod %s: %w", rec.PodID, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(d.Name(), tmp))
	_, err = f.Write(data)
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write reap record for pod %s: %w", rec.PodID, err)
	}
	err = podReapEntryCall("renameat", d, final, func(dirfd int) error {
		return unix.Renameat(dirfd, tmp, dirfd, final)
	})
	if err != nil {
		return fmt.Errorf("commit reap record for pod %s: %w", rec.PodID, err)
	}
	return nil
}

// withPodReapDirLocked calls fn with the opened store root and podID's opened
// reap record directory in it, and closes both. fn does not run when either is
// missing or is not a real directory. reapStoreMu must be held.
func (r *Runtime) withPodReapDirLocked(podID string, fn func(root, d *os.File)) {
	if _, err := image.ParsePodID(podID); err != nil {
		return // an unvalidated id never produced a record
	}
	root, err := openPodReapDir(r.podReapRoot())
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }() // a directory: nothing to lose on close
	d, err := openPodReapEntry(root, podID, unix.O_DIRECTORY)
	if err != nil {
		return
	}
	defer func() { _ = d.Close() }() // a directory: nothing to lose on close
	fn(root, d)
}

// removePodProcRecord drops a container's process-group record once its group
// is observed empty (best-effort: a leftover record is harmless — the reap's
// identity check drops it unsignaled). The pod's directory goes with its last
// record. A pod remembered as unswept keeps its records: the exit watcher of a
// refused create's container may get here after the unwind has marked one.
func (r *Runtime) removePodProcRecord(podID string, pgid int) {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	if r.unsweptPods[podID] {
		return
	}
	r.withPodReapDirLocked(podID, func(root, d *os.File) {
		_ = removePodReapEntry(d, podReapRecordName(pgid), 0)
		r.dropEmptyPodReapDirLocked(root, d, podID)
	})
}

// podReapTmpSuffix is the suffix of a record write that has not been renamed
// into place yet (writePodProcRecord).
const podReapTmpSuffix = ".json.tmp"

// isPodReapRecordName reports whether a reap-dir entry name is a committed
// record (<pgid>.json), the only name readPodReapStore reads.
func isPodReapRecordName(name string) bool {
	return filepath.Ext(name) == ".json"
}

// dropEmptyPodReapDirLocked removes d, podID's reap directory in the opened store
// root, when no committed record is left in it. d must be freshly opened. Every
// write holds reapStoreMu, which the caller holds too, so a tmp file found here
// is the debris of an interrupted write, not one in flight, and goes with the
// directory. Any other entry (a record, a subdirectory, an unknown name) keeps
// the directory: this never removes anything it cannot name. A directory over
// maxPodReapDirEntries is left as it is. Best-effort. reapStoreMu must be held.
func (r *Runtime) dropEmptyPodReapDirLocked(root, d *os.File, podID string) {
	entries, over, err := readPodReapDirEntries(d)
	if err != nil || over {
		return
	}
	var debris []string
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), podReapTmpSuffix) {
			debris = append(debris, e.Name())
			continue
		}
		return
	}
	for _, name := range debris {
		_ = removePodReapEntry(d, name, 0)
	}
	// This is rmdir: it refuses a non-empty directory, so a file that appeared
	// despite the lock is never deleted with it.
	if removePodReapEntry(root, podID, unix.AT_REMOVEDIR) == nil {
		delete(r.reapLimitWarned, podID)
	}
}

// podHasReapRecord reports whether the pod-reap store holds a committed record
// for podID. A directory with no record in it (left by a build that removed
// records but never their directory) is not a record. ok is false when the
// store cannot be read, which the caller treats as a doubt.
func (r *Runtime) podHasReapRecord(podID string) (has, ok bool) {
	dir, err := r.podReapDir(podID)
	if err != nil {
		return false, false
	}
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, true
	}
	if err != nil {
		return false, false
	}
	for _, e := range entries {
		if !e.IsDir() && isPodReapRecordName(e.Name()) {
			return true, true
		}
	}
	return false, true
}

// sweepEmptyPodReapDirs removes every pod directory under the reap store that
// holds no committed record. It runs in the startup reap, after the records
// the reap dropped are gone, and also clears the empty directories earlier
// builds left behind. Best-effort.
func (r *Runtime) sweepEmptyPodReapDirs() {
	root, err := openPodReapDir(r.podReapRoot())
	if err != nil {
		return
	}
	entries, err := root.ReadDir(-1)
	_ = root.Close() // a directory: nothing to lose on close
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// A name that is not a pod id is never ours to remove, and is skipped.
		podID := e.Name()
		r.reapStoreMu.Lock()
		r.withPodReapDirLocked(podID, func(root, d *os.File) {
			r.dropEmptyPodReapDirLocked(root, d, podID)
		})
		r.reapStoreMu.Unlock()
	}
}

// keptSurvivors is one container's survivors of a tree sweep, by the pgid its
// record is filed under.
type keptSurvivors struct {
	container string
	// leaderStart is the start time of the group's leader as recorded at spawn
	// (containerProc.leaderStart).
	leaderStart int64
	survivors   []ReapSurvivor
	// unswept marks the kept record (PodReapRecord.Unswept). Only a refused
	// create's unwind sets it: a delete removes the pod dir, without which a
	// later sweep cannot identify the pod's processes.
	unswept bool
}

// retainPodProcRecord keeps a container's record (<podreap>/<podID>/<pgid>.json)
// with survivors in it, writing a minimal record when there is none, so the
// next sweep has their exact instances.
//
// The record on disk is read under the create guard's limits
// (readPodReapRecordFile). One that breaks them, or that parses but names
// another pod or group than podID and pgid (checkPodReapRecordIdentity), is an
// error and is left as it is, so the guard refuses the pod id over it. The
// record written always carries the caller's podID, container and pgid, never
// the file's.
//
// leaderStart is the group leader's start time as the caller holds it from the
// record written at spawn (0 when that record had none). It fills a record that
// has no leader start: a new one, because the file was already removed when the
// group emptied, or one that did not parse. Without it a process that later
// leads a group under the recycled pgid could not be told from the pod's own
// leader, and the create guard (recordedGroupAlive) would refuse the pod id for
// as long as that process lives. It is never read from the process table here:
// by now the pid may name another process. A start already in the file wins.
//
// The entry limit is not applied. The survivors already run, so refusing the
// record would only lose their names, while a directory over the limit still has
// the pod reaped at the next start. The record is normally there already, so
// this seldom adds an entry.
func (r *Runtime) retainPodProcRecord(podID, container string, pgid int, leaderStart int64, survivors []ReapSurvivor) error {
	return r.updatePodProcRecord(podID, container, pgid, leaderStart, func(rec *podProcRecord) { rec.Survivors = survivors })
}

// updatePodProcRecord is retainPodProcRecord for any change: edit is applied to
// the record on disk, or to a minimal one when there is none, and the result is
// written in its place. A write that fails leaves the file as it was.
func (r *Runtime) updatePodProcRecord(podID, container string, pgid int, leaderStart int64, edit func(*podProcRecord)) error {
	dir, err := r.podReapDir(podID)
	if err != nil {
		return err
	}
	var rec podProcRecord
	name := podReapRecordName(pgid)
	data, err := readPodReapRecord(dir, name)
	switch {
	case err == nil:
		if jerr := json.Unmarshal(data, &rec); jerr != nil {
			rec = podProcRecord{} // drop what was decoded before the error
		} else if ierr := checkPodReapRecordIdentity(rec, podID, name); ierr != nil {
			return fmt.Errorf("keep reap record for pod %s: %w", podID, ierr)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("read reap record for pod %s: %w", podID, err)
	}
	rec.PodID, rec.Container, rec.Pgid = podID, container, pgid
	if rec.StartUnixNano == 0 {
		rec.StartUnixNano = leaderStart
	}
	edit(&rec)
	return r.writePodProcRecord(rec)
}

// readPodReapRecord reads the reap record file name in dir, one pod's reap
// record directory, under the limits of openPodReapDir and
// readPodReapRecordFile. The error is fs.ErrNotExist when either is missing.
func readPodReapRecord(dir, name string) ([]byte, error) {
	d, err := openPodReapDir(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }() // read only: nothing to lose on close
	return readPodReapRecordFile(d, name)
}

// retirePodReapRecords is DeletePod's record teardown: every record of the pod
// goes, except one whose container's tree left survivors, which is kept naming
// them, as retainPodProcRecord does. Best-effort.
func (r *Runtime) retirePodReapRecords(podID string, keep map[int]keptSurvivors) {
	if len(keep) == 0 {
		r.removePodReapRecords(podID)
		return
	}
	r.reapStoreMu.Lock()
	delete(r.reapLimitWarned, podID)
	r.withPodReapDirLocked(podID, func(_, d *os.File) {
		entries, _ := d.ReadDir(-1)
		for _, e := range entries {
			pgid, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".json"))
			if err == nil && filepath.Ext(e.Name()) == ".json" {
				if _, kept := keep[pgid]; kept {
					continue
				}
			}
			flags := 0
			if e.IsDir() {
				flags = unix.AT_REMOVEDIR
			}
			_ = removePodReapEntry(d, e.Name(), flags)
		}
	})
	// Released before the retains below: writePodProcRecord takes the lock
	// itself, and recreates the directory if it has to.
	r.reapStoreMu.Unlock()
	for pgid, k := range keep {
		err := r.updatePodProcRecord(podID, k.container, pgid, k.leaderStart, func(rec *podProcRecord) {
			rec.Survivors = k.survivors
			rec.Unswept = rec.Unswept || k.unswept
		})
		if err != nil {
			r.log.Warn("record the survivors of a deleted pod's process tree", "pod", podID, "container", k.container, "err", err)
		}
	}
}

// removePodReapRecords drops every process-group record for a pod, on teardown
// (DeletePod) after its groups have been signalled. Best-effort.
func (r *Runtime) removePodReapRecords(podID string) {
	dir, err := r.podReapDir(podID)
	if err != nil {
		return // an unvalidated id never produced records
	}
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	delete(r.reapLimitWarned, podID)
	// RemoveAll removes a symlink in the pod directory's place itself, but would
	// follow one in the store root's.
	root, err := openPodReapDir(r.podReapRoot())
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }() // a directory: nothing to lose on close
	_ = os.RemoveAll(dir)
}

// listPodProcRecords loads every durable process-group record under
// <root>/podreap/ (see readPodReapStore for the degradation rules). It does not
// log what it leaves out: its callers run once per pod or per stats request, and
// the startup reap, which reads the store itself, logs each entry once.
func (r *Runtime) listPodProcRecords() (records []podProcRecord, quarantine []string, err error) {
	store, err := readPodReapStore(r.podReapRoot(), slog.New(slog.DiscardHandler))
	return store.records, store.quarantine, err
}

// PodProcessCounts reports, per pod, how many live processes are members of the
// process groups the pod-reap ledger records for it: pod id -> count. It is the
// source of PodStats.process (ListPodStats), and the only one: the count is read
// from the ledger this daemon writes at spawn and probed through the same
// procGroup seam the reap uses (supervisor.ProcGroupMembers in production), never
// by enumerating the process table for something that looks like a pod's.
//
// The count is a LOWER BOUND on the pod's processes. A process that left its
// group (setsid) is in no recorded group, so it is not counted; that is the
// setsid-escape ceiling in this file's header, seen from the counting side.
//
// A group is counted only when the record still proves it is the pod's, by the
// same exact-instance identity the reap and AttachPod match on:
//   - the leader member (Pid == Pgid) reports exactly the recorded start: every
//     member counts;
//   - the leader is gone but the recorded container (ChildPid at exactly
//     ChildStartUnixNano, a resident shim's child) is still a member: every
//     member counts;
//   - otherwise (a recycled pgid, a zero-identity record, a leaderless group
//     nothing proves) the group contributes 0 rather than a stranger's processes.
//
// Absence and zero are distinct answers:
//   - a pod with at least one record whose groups were all inspected is present,
//     with 0 when no group has a live member;
//   - a pod with no record is absent (the daemon does not report it);
//   - a pod any of whose groups cannot be inspected is absent too: a partial sum
//     is not the pod's count, and reporting one would understate it.
//
// A vm pod is counted the same way over its k3sm-vmhost helper's group, which
// the vm orphan store records instead of this ledger (countVMHelperGroups).
//
// Quarantined (structurally invalid) records are skipped and left for the reap
// to remove; this reader never mutates the ledger. It takes no runtime lock: the
// ledger's writers commit each record with a rename (writePodProcRecord), so a
// reader sees a whole record or none, and a record removed mid-read is a group
// that just emptied. The error is the ledger root being unreadable.
func (r *Runtime) PodProcessCounts() (map[string]uint64, error) {
	records, _, err := r.listPodProcRecords()
	if err != nil {
		return nil, fmt.Errorf("read the pod process ledger: %w", err)
	}
	counts := make(map[string]uint64)
	unknown := make(map[string]bool)
	for _, rec := range records {
		if unknown[rec.PodID] {
			continue
		}
		members, ok := r.procGroup(rec.Pgid)
		if !ok {
			unknown[rec.PodID] = true
			delete(counts, rec.PodID)
			continue
		}
		counts[rec.PodID] += provenGroupMembers(rec, members)
	}
	r.countVMHelperGroups(counts, unknown)
	return counts, nil
}

// vmHelperGroupLister is the optional vm backend capability that lists the
// helper groups the vm orphan store records (sandbox.VMBackend.VMHelperGroups),
// read-only. It is optional, not part of VMBackend, so consumers' own VMBackend
// fakes keep compiling; a backend without it leaves every vm pod's count absent,
// the encoding of an unknown count.
type vmHelperGroupLister interface {
	VMHelperGroups() ([]sandbox.VMHelperGroup, error)
}

// The shipped backend must list its helpers, or every vm pod's count is absent.
var _ vmHelperGroupLister = (*sandbox.VMBackend)(nil)

// countVMHelperGroups adds, into counts, the live members of every vm pod's
// recorded k3sm-vmhost helper group. A vm pod's host processes are its helper's
// process group (the helper is spawned SETSID, so the group is the helper and
// whatever it forks), and that group is recorded in the vm orphan store rather
// than this ledger; it is read through the vm backend (vmHelperGroupLister) and
// probed through the same procGroup seam as a native pod's groups.
//
// The answers mirror PodProcessCounts: a group counts all its members only
// when the helper leader reports exactly the recorded start
// (sandbox.VMHelperGroupMembers, the predicate the orphan sweep kills on), so a
// dead helper and a recycled pgid are a present 0; a group that cannot be
// inspected leaves the pod absent. An unreadable vm store leaves every vm pod
// absent and the native counts untouched: the two stores are independent, and
// an unknown count is encoded as an absent one.
func (r *Runtime) countVMHelperGroups(counts map[string]uint64, unknown map[string]bool) {
	lister, ok := r.vmBackend.(vmHelperGroupLister)
	if !ok {
		return
	}
	groups, err := lister.VMHelperGroups()
	if err != nil {
		r.log.Debug("vm pod process counts unavailable", "err", err)
		return
	}
	for _, g := range groups {
		if unknown[g.PodID] {
			continue
		}
		members, ok := r.procGroup(g.Pgid)
		if !ok {
			unknown[g.PodID] = true
			delete(counts, g.PodID)
			continue
		}
		counts[g.PodID] += sandbox.VMHelperGroupMembers(g, members)
	}
}

// provenGroupMembers returns how many of members (the live members of
// rec.Pgid) count toward rec's pod: all of them when the record proves the
// group is still the one it recorded, else 0 (see PodProcessCounts).
func provenGroupMembers(rec podProcRecord, members []supervisor.ProcMember) uint64 {
	if rec.Pgid <= 1 || rec.StartUnixNano == 0 {
		return 0
	}
	proven := false
	for _, m := range members {
		if m.Pid == rec.Pgid {
			// The leader decides alone: a leader with a different start is a
			// recycled pgid, whatever else is in the group.
			proven = m.StartUnixNano == rec.StartUnixNano
			break
		}
		if rec.ChildPid > 0 && m.Pid == rec.ChildPid && m.StartUnixNano == rec.ChildStartUnixNano {
			proven = true
		}
	}
	if !proven {
		return 0
	}
	return uint64(len(members))
}

// ReadPodReapRecords returns every well-formed pod process-group record under
// the runtime data root dataRoot (Config.Root; "" means image.DefaultRoot, as it
// does for the daemon) — the same files the startup reap reads. A missing store
// is an empty result with a nil error (no pod was ever spawned there). An entry
// the startup reap would not act on (readPodReapStore: one that cannot be read,
// does not parse, breaks a limit or disagrees with its own name) is skipped,
// never deleted, so its group is not in the result. When anything was left out,
// one Warn on the default logger counts it. This reader is for a caller that tears groups down (an uninstaller), and it must not mutate the store the
// daemon owns. Each record's (Pgid, StartUnixNano) is the exact-instance pair the
// reap matches before signalling; a caller that signals a group must re-check it
// against the live process table first.
func ReadPodReapRecords(dataRoot string) ([]PodReapRecord, error) {
	if dataRoot == "" {
		dataRoot = image.DefaultRoot
	}
	root := filepath.Join(dataRoot, sandbox.PodReapSubdir)
	store, err := readPodReapStore(root, slog.New(slog.DiscardHandler))
	if skipped := store.refused + len(store.quarantine); skipped > 0 || len(store.overLimit) > 0 {
		slog.Warn("some pod process records were left out: the processes they name are not in the result and may still run",
			"root", root, "skipped", skipped, "directoriesNotReadWhole", len(store.overLimit))
	}
	return store.records, err
}

// podReapStore is what one read of the podreap store found.
type podReapStore struct {
	// records are the records to act on, ordered by pod id, then by file name.
	records []podProcRecord
	// quarantine are the paths of the damaged records, for the reap to remove.
	quarantine []string
	// overLimit are the pod ids whose directory holds more than
	// maxPodReapDirEntries entries, so some of them were not read.
	overLimit []string
	// refused counts the directories and entries that were refused.
	refused int
}

// readPodReapStore is the one reader of the whole podreap store, shared by the
// reap and ReadPodReapRecords. It reads the store as untrusted input, under the
// create guard's limits (createguard.go), and it degrades rather than fails on
// faults below the root (reaping is not a scheduling precondition):
//   - the store ROOT missing is normal (no prior run) → returns empty, nil error;
//   - the store ROOT present but unreadable, or not a real directory, returns an
//     error, which the reap (reapOrphanedPodsOnce) turns into an ALERT + skipped
//     reap, not a Serve failure, so it never crash-loops the node;
//   - an entry below the root that cannot be read, or that the daemon does not
//     write, is refused (readDir): logged, counted in refused and left on disk,
//     never a whole-enumeration failure;
//   - a pod directory over the entry limit is read up to it, and its pod id is in
//     overLimit;
//   - only a structurally INVALID record (bad JSON / pgid <= 1) is returned in
//     quarantine, for the reap to remove.
//
// The number of pod directories has no limit, because the number of pods has
// none here. They are read in batches, and each one is bounded by itself.
func readPodReapStore(root string, log *slog.Logger) (podReapStore, error) {
	var store podReapStore
	d, err := openPodReapDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return store, nil
	}
	if err != nil {
		return store, fmt.Errorf("open reap root %s: %w", root, err)
	}
	defer func() { _ = d.Close() }() // read only: nothing to lose on close
	for {
		batch, err := d.ReadDir(maxPodReapDirEntries)
		for _, e := range batch {
			store.readDir(d, e.Name(), log)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return podReapStore{}, fmt.Errorf("read reap root %s: %w", root, err)
		}
	}
	slices.SortStableFunc(store.records, func(a, b podProcRecord) int { return strings.Compare(a.PodID, b.PodID) })
	return store, nil
}

// readDir adds the records of the pod directory podID in the opened store root.
// A record's identity is its place in the store: the directory name is the pod
// id and the file name is the pgid. The content must agree
// (checkPodReapRecordIdentity), so it never chooses which pod or group the reap
// acts on.
//
// A directory over maxPodReapDirEntries is read up to that many entries, with one
// Warn, and each of those is judged as in any other directory. The rest is left
// for a later start: a limit on reading must not end the cleanup of processes the
// daemon recorded itself.
//
// Each of these is refused, which means one Warn that names it, no record added,
// and nothing removed:
//   - a directory whose name is not a pod id, that is not a real directory, or
//     that cannot be read;
//   - an entry that is not a record. The regular tmp file of an interrupted
//     write is the exception: it is skipped without a Warn;
//   - a record that cannot be read (readPodReapRecordFile), which may be a
//     passing fault over a live pod's record, or that disagrees with its place.
//
// An entry that is gone by the time it is opened was removed by its writer, and
// is no record.
func (s *podReapStore) readDir(root *os.File, podID string, log *slog.Logger) {
	dir := filepath.Join(root.Name(), podID)
	refuseDir := func(err error) {
		s.refused++
		log.Warn("startup pod reap: refusing a reap record directory (kept, no record in it is acted on)", "dir", dir, "err", err)
	}
	if _, err := image.ParsePodID(podID); err != nil {
		refuseDir(err)
		return
	}
	// O_DIRECTORY fails on anything else before it is opened, so a FIFO here
	// cannot block.
	d, err := openPodReapEntry(root, podID, unix.O_DIRECTORY)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		refuseDir(err)
		return
	}
	defer func() { _ = d.Close() }() // read only: nothing to lose on close
	entries, over, err := readPodReapDirEntries(d)
	if err != nil {
		refuseDir(err)
		return
	}
	if over {
		s.overLimit = append(s.overLimit, podID)
		log.Warn("startup pod reap: a reap record directory holds more entries than the limit (the rest was not read, and is kept)",
			"pod", podID, "dir", dir, "limit", maxPodReapDirEntries)
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	for _, e := range entries {
		name := e.Name()
		path := filepath.Join(dir, name)
		refuse := func(err error) {
			s.refused++
			log.Warn("startup pod reap: refusing a reap record entry (kept, not acted on)", "pod", podID, "path", path, "err", err)
		}
		if !isPodReapRecordName(name) {
			if !e.Type().IsRegular() || !strings.HasSuffix(name, podReapTmpSuffix) {
				refuse(errors.New("unrecognised entry"))
			}
			continue
		}
		data, err := readPodReapRecordFile(d, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			refuse(err)
			continue
		}
		var rec podProcRecord
		if err := json.Unmarshal(data, &rec); err != nil || rec.Pgid <= 1 {
			s.quarantine = append(s.quarantine, path)
			continue
		}
		if err := checkPodReapRecordIdentity(rec, podID, name); err != nil {
			refuse(err)
			continue
		}
		rec.PodID = podID // a record that names no pod is its directory's
		s.records = append(s.records, rec)
	}
}

// mayReapGroup reports whether the startup reap may signal, or AttachPod adopt,
// the process group a record names: from 2 to maxReapPid, and not the daemon's
// own. It is asked in addition to the exact-instance check, never instead of it.
func (r *Runtime) mayReapGroup(pgid int) bool {
	return pgid > 1 && pgid <= maxReapPid && pgid != r.selfPgid
}

// startupPodReapDecision computes, from the durable records and a live process
// GROUP inspector, which recorded groups to kill, which records to drop without
// a signal, and which to keep-and-warn. It is a pure decision function (the unit
// gate, TestStartupPodReapDecision, drives it over a fake process table):
//
//   - a record whose pgid the runtime currently OWNS is kept (untouched) — on
//     the startup path owned is empty, but the guard keeps the decision correct
//     if pods exist before the first Serve (in-process library use);
//   - a zero-identity record (StartUnixNano == 0: the child died between spawn
//     and record) can never be matched to a live leader, so it can never
//     authorize a kill — it is dropped;
//   - a record whose group cannot be inspected (ok=false) is kept for the next
//     start to retry — never dropped, never blindly signalled;
//   - a record whose group is empty is dropped (nothing to signal);
//   - a record whose group's LEADER member (Pid == pgid) reports a start time
//     exactly equal to the recorded leader start is our orphaned pod group:
//     selected for kill (its record is removed only after the signal succeeds,
//     so a failed kill is retried by the next daemon start);
//   - a record whose group's leader member exists (Pid == pgid) but reports a
//     different start is a recycled pgid (a new leader took the number): dropped,
//     never signalled;
//   - a resident shim's record whose leader is gone but whose container member
//     is alive under EXACTLY the recorded ChildPid/ChildStartUnixNano is ours
//     by the container's identity: selected for kill (the shim crashed and
//     nothing re-attached the pod);
//   - a record whose non-empty group has NO leader member (Pid == pgid absent —
//     the leader exited, a grandchild keeps the group alive) is keep-and-warn:
//     kept and surfaced by the caller as an alerting Warn, never killed (see the
//     keep-and-warn ceiling in the file header). The caller drops it instead,
//     unsignalled, when the members are proven not to be the pod's
//     (leaderlessGroupNotPods);
//   - processes with no record are invisible here by construction — a bystander
//     can never be selected.
//
// why exact EQUALITY IS safe (and must not be loosened): the leader pid equals
// the pgid only while the original SETSID leader lives, and XNU's p_starttime is
// an immutable fork timestamp — an NTP step or clock adjustment never mutates a
// live process's recorded start. So a pgid the kernel later recycles to an
// unrelated leader always reports a strictly different start. A tolerance window
// ("start >= floor", or "within N ms") would re-open the recycled-pgid hole and
// let the reap SIGKILL an unrelated root process group. Do not soften this.
//
// kill, drop, and keepWarn are disjoint; an inspection-failed (retry) record
// appears in none.
func startupPodReapDecision(records []podProcRecord, owned map[int]bool, procGroup procGroupInspector) (kill, drop, keepWarn []podProcRecord) {
	for _, rec := range records {
		if rec.Pgid <= 1 {
			// Never possible from listPodProcRecords (it quarantines these),
			// but the kill path is root-privileged: refuse defensively.
			drop = append(drop, rec)
			continue
		}
		if owned[rec.Pgid] {
			continue
		}
		if rec.StartUnixNano == 0 {
			// No recorded identity: can never be proven ours, so never killable.
			drop = append(drop, rec)
			continue
		}
		members, ok := procGroup(rec.Pgid)
		if !ok {
			continue // keep: retry next start
		}
		if len(members) == 0 {
			drop = append(drop, rec)
			continue
		}
		leader, found := leaderMember(members, rec.Pgid)
		if !found {
			// A resident shim's group whose shim died: the container's own
			// recorded identity, matched exactly, proves the group is still ours
			// without its leader.
			if childIsRecordedInstance(rec, members) {
				kill = append(kill, rec)
				continue
			}
			// Leader (Pid == pgid) gone, group alive via a grandchild: we cannot
			// prove the group is still ours. Keep-and-warn — never kill, never
			// drop (see the header ceiling).
			keepWarn = append(keepWarn, rec)
			continue
		}
		if leader.StartUnixNano != rec.StartUnixNano {
			// pgid recycled to a new leader (immutable start differs): not ours.
			drop = append(drop, rec)
			continue
		}
		kill = append(kill, rec)
	}
	return kill, drop, keepWarn
}

// leaderlessGroupNotPods reports whether members, the live members of rec's
// group with no leader among them, are proven not to be the pod's: the kernel
// recycled the pgid to a stranger whose leader has exited too. It only ever
// ends a record or a refusal, never authorizes a signal.
//
// The proof is that no member runs under a Seatbelt policy. A pod's container
// always does (the exec-shim refuses to run it otherwise), every descendant
// inherits the policy, and no process can drop it. What the policy query says
// about a process that is exiting is not known, and a member may fork a child
// the listing missed. So after the queries every member must still be running
// (the process table, which tells a zombie), and a second listing of the group
// must name exactly the same processes.
//
// Every doubt answers false, which keeps the record: no policy probe or process
// table, a failed query or read, a zombie, a group whose members changed, and a
// sandboxed member, even one that is not the pod's. So does a resident shim's
// group whose container was not recorded or is a member: the shim is not
// sandboxed, and its container is not until the exec-shim has applied the
// profile.
func (r *Runtime) leaderlessGroupNotPods(rec podProcRecord, members []supervisor.ProcMember) bool {
	if r.policyProbe == nil || r.procTable == nil || len(members) == 0 {
		return false
	}
	if _, found := leaderMember(members, rec.Pgid); found {
		return false
	}
	if (rec.ShimDir != "" && rec.ChildPid == 0) || childIsRecordedInstance(rec, members) {
		return false
	}
	for _, m := range members {
		if m.Pid <= 1 {
			return false
		}
		sandboxed, _, ok := r.policyProbe(m.Pid, sandbox.PolicyReadMetadata, r.podReapRoot())
		if !ok || sandboxed {
			return false
		}
	}
	listed := memberStarts(members)
	entries, ok := r.procTable()
	if !ok {
		return false
	}
	running := make(map[int]int64, len(listed))
	for _, e := range entries {
		if e.Pgid != rec.Pgid {
			continue
		}
		if e.Zombie {
			return false
		}
		running[e.Pid] = e.StartUnixNano
	}
	if !maps.Equal(listed, running) {
		return false
	}
	again, ok := r.procGroup(rec.Pgid)
	return ok && maps.Equal(listed, memberStarts(again))
}

// memberStarts maps each member's pid to its start time.
func memberStarts(members []supervisor.ProcMember) map[int]int64 {
	starts := make(map[int]int64, len(members))
	for _, m := range members {
		starts[m.Pid] = m.StartUnixNano
	}
	return starts
}

// notPodsReason is the reason logged when a record is dropped, or a create
// allowed, because of leaderlessGroupNotPods.
const notPodsReason = "the group has no leader and none of its members runs under a sandbox policy, as every process of a pod does"

// maxLoggedMembers bounds the member pids one log line names.
const maxLoggedMembers = 16

// loggedMembers is the pids of the first maxLoggedMembers members.
func loggedMembers(members []supervisor.ProcMember) []int {
	pids := make([]int, 0, min(len(members), maxLoggedMembers))
	for _, m := range members[:min(len(members), maxLoggedMembers)] {
		pids = append(pids, m.Pid)
	}
	return pids
}

// leaderMember returns the group member that is the process-group LEADER
// (Pid == pgid) and whether such a member exists. The leader pid equals the pgid
// only while the original SETSID leader lives, so a matching Pid combined with a
// matching immutable start time is proof the group is still our exact recorded
// instance.
func leaderMember(members []supervisor.ProcMember, pgid int) (supervisor.ProcMember, bool) {
	for _, m := range members {
		if m.Pid == pgid {
			return m, true
		}
	}
	return supervisor.ProcMember{}, false
}

// groupIsRecordedInstance re-probes rec's group and reports whether its leader
// member still exactly matches the record (Pid == Pgid and start == recorded
// start). It runs immediately before signalGroup to shrink the probe→kill TOCTOU
// window to a single syscall: between the decision and the signal the leader
// could exit (and the pgid be recycled + repopulated), and an ESRCH observed
// after the signal cannot distinguish "already gone" from "recycled to an
// unrelated group", so this pre-check is the real narrowing.
func (r *Runtime) groupIsRecordedInstance(rec podProcRecord) bool {
	members, ok := r.procGroup(rec.Pgid)
	if !ok || len(members) == 0 {
		return false
	}
	leader, found := leaderMember(members, rec.Pgid)
	if !found {
		return childIsRecordedInstance(rec, members)
	}
	return leader.StartUnixNano == rec.StartUnixNano
}

// childIsRecordedInstance reports whether members include a resident shim's
// container under EXACTLY its recorded identity (ChildPid and
// ChildStartUnixNano, both recorded). It is the leader rule's exact-equality
// predicate applied to the container: the "do not soften" note on
// startupPodReapDecision holds for it unchanged.
func childIsRecordedInstance(rec podProcRecord, members []supervisor.ProcMember) bool {
	if rec.ShimDir == "" || rec.ChildPid <= 1 || rec.ChildStartUnixNano == 0 {
		return false
	}
	for _, m := range members {
		if m.Pid == rec.ChildPid {
			return m.StartUnixNano == rec.ChildStartUnixNano
		}
	}
	return false
}

// attachDecision splits the durable records into the ones AttachPod may adopt
// and the rest, which stay for ReapOrphanedPods. It is pure (the unit gate,
// TestAttachPopulatesOwnedBeforeTheStartupReap, drives it over a fake process
// table).
//
// A record is adoptable iff ALL of:
//   - startupPodReapDecision, run with nothing owned, puts it in the KILL bucket:
//     its leader (Pid == Pgid) is alive with EXACTLY the recorded StartUnixNano.
//     This is the reap's own predicate, reused rather than restated, so adoption
//     can never be looser than the kill it replaces — no window, no tolerance
//     (see the "do not soften" note on startupPodReapDecision). A keep-and-warn
//     group (leader gone), a recycled pgid, a dead group, a zero-identity record
//     and an uninspectable group are therefore never adopted;
//   - startTime(pgid), the per-pid probe recordPodProc used at spawn, reports
//     the same exact start: the two sysctl derivations are bit-identical, so a
//     disagreement means the leader changed between the probes;
//   - the record's RuntimeVersion equals fingerprint, and fingerprint is not
//     empty (a daemon that cannot name its own build adopts nothing).
//
// A resident shim's record whose shim died but whose container lives is not
// adoptable but DEGRADED: the reap's kill bucket admits it by the container's
// exact recorded identity (its leader is gone), the per-pid probe of ChildPid
// reports exactly ChildStartUnixNano, and the fingerprint matches. AttachPod
// watches such a container by that identity with no shim behind it.
//
// adopt, degraded and remaining partition records; nothing is dropped. The
// caller keys ownership by the record's Pgid, which is the adopted leader's pid —
// the same key space the reap's owned set is built in (containerPgids of the
// registered pods), so an attached group is excluded from the reap by
// construction.
func attachDecision(records []podProcRecord, procGroup procGroupInspector, startTime procStartTime, fingerprint string) (adopt, degraded, remaining []podProcRecord) {
	kill, _, _ := startupPodReapDecision(records, nil, procGroup)
	live := make(map[recordKey]bool, len(kill))
	for _, rec := range kill {
		live[keyOf(rec)] = true
	}
	for _, rec := range records {
		if fingerprint != "" && rec.RuntimeVersion == fingerprint && live[keyOf(rec)] {
			if start, ok := startTime(rec.Pgid); ok && start == rec.StartUnixNano {
				adopt = append(adopt, rec)
				continue
			}
			if leaderGone(rec, procGroup) {
				if start, ok := startTime(rec.ChildPid); ok && start == rec.ChildStartUnixNano && rec.ChildPid > 1 {
					degraded = append(degraded, rec)
					continue
				}
			}
		}
		remaining = append(remaining, rec)
	}
	return adopt, degraded, remaining
}

// recordKey names one record file: a pod's group by its exact leader
// instance. A record itself is not comparable (it carries Survivors).
type recordKey struct {
	podID string
	pgid  int
	start int64
}

func keyOf(rec podProcRecord) recordKey {
	return recordKey{podID: rec.PodID, pgid: rec.Pgid, start: rec.StartUnixNano}
}

// leaderGone reports whether rec's group is inspectable and has no leader
// member: the shape in which only the container's identity can vouch for it.
func leaderGone(rec podProcRecord, procGroup procGroupInspector) bool {
	members, ok := procGroup(rec.Pgid)
	if !ok || len(members) == 0 {
		return false
	}
	_, found := leaderMember(members, rec.Pgid)
	return !found
}

// DeferVMSweep tells the next ReapOrphanedPods to leave the vm host helpers a
// previous daemon run left behind running instead of killing the ones no
// attach claimed. The node calls it when it could not read which pods are
// bound to it (the apiserver did not answer the startup list): an unclaimed
// helper may then be a running pod's, and killing it would be a hard stop of a
// pod nothing decided to stop. Native pods are unaffected, as is every later
// start. It must be called before ReapOrphanedPods to have any effect.
func (r *Runtime) DeferVMSweep(reason string) {
	r.mu.Lock()
	r.vmSweepDeferred, r.vmSweepDeferReason = true, reason
	r.mu.Unlock()
}

// ReapOrphanedPods reaps pod process groups recorded by a previous daemon run,
// exactly once per Runtime, before CreatePod is served (a sibling of the network
// startup reconcile). Unlike that reconcile it degrades rather than fails
// closed: reaping a best-effort orphan store is not a scheduling precondition,
// so an unreadable store alerts + skips the reap and lets Serve continue rather
// than propagating an error that would exit main and launchd-crash-loop the
// node. It always returns nil (the once/sticky wrapper is retained for the
// exactly-once semantics). Kills are SIGKILL to the whole group with no grace
// period: the orphans' supervising reapers died with the previous daemon, so
// there is no graceful-stop path left to run.
//
// It is exported because it has two call sites: the standalone daemon's
// Server.Serve (grpcserver.go), and the embedded k3sm node path, which drives
// this Runtime by direct RPC and never runs Serve — the same reason the network
// startup reconcile needs an explicit call on the embedded path. The sticky
// exactly-once semantics make the two call sites safe to combine: whichever runs
// first performs the reap, the other observes the cached result.
//
// ORDERING INVARIANT (pod re-adoption): on the embedded path the provider calls
// AttachPod for every pod bound to this node BEFORE it calls this. A group a pod
// was attached to is owned — its pgid is in the owned set this reap skips — so it
// survives; every record nothing attached is reaped exactly as before. An
// AttachPod that arrives after this reap has begun is refused (podReapStarted),
// never raced against the kill.
func (r *Runtime) ReapOrphanedPods() error {
	r.podReapOnce.Do(func() {
		r.podReapErr = r.reapOrphanedPodsOnce()
		// The exposure sweep rides the same once-after-attach hook, and only
		// once attaches are closed (podReapStarted): before that, a pod not yet
		// re-attached would look deleted.
		r.mu.Lock()
		closed := r.podReapStarted
		r.mu.Unlock()
		if closed {
			r.sweepExposures()
			r.reportUnheldPodDirs()
		}
	})
	return r.podReapErr
}

func (r *Runtime) reapOrphanedPodsOnce() error {
	// the VM sweep RIDES the same exactly-once-before-SERVE HOOK, and is
	// deliberately a separate store with a separate decision (pkg/sandbox's
	// vmReapDecision). The policy is the same — a pod survives a daemon restart
	// when the node re-attached it, and is killed when nothing did — and so is
	// the ordering: AttachPod's vm branch adopts a helper (sandbox AdoptVM)
	// before this runs, and the sweep kills every recorded helper no attach
	// claimed. It runs FIRST because an unclaimed helper holds a whole machine,
	// and it never fails the daemon (it degrades exactly as this reap does).
	r.mu.Lock()
	deferVM, deferReason := r.vmSweepDeferred, r.vmSweepDeferReason
	r.mu.Unlock()
	if deferVM {
		// The caller could not tell which vm pods still exist (DeferVMSweep), so
		// a helper nothing attached may be a running pod's. None is killed: the
		// helpers stay detached for the next start, and CreatePod refuses a pod
		// whose helper still runs (ErrVMHelperUnadoptable) rather than boot a
		// second guest beside it.
		r.log.Warn("startup vm orphan sweep deferred: vm host helpers left by the previous run are kept running for the next start",
			"reason", deferReason)
	} else if err := r.vmBackend.ReapOrphanVMs(); err != nil {
		r.log.Error("startup vm orphan sweep failed; a previous run's guests may still be running", "err", err)
	}

	store, err := readPodReapStore(r.podReapRoot(), r.log)
	if err != nil {
		// The reap store ROOT is present but unreadable (a persistent I/O or
		// permission fault on a best-effort orphan store). Reaping is degraded,
		// but taking down every CreatePod indefinitely — main exits, launchd
		// KeepAlive respawns, the same fault recurs — is a whole-node outage far
		// worse than a leaked orphan. ALERT and skip the reap; Serve continues.
		r.log.Error("startup pod reap skipped: reap store root unreadable, orphaned pods may leak (reaping is best-effort, not a scheduling precondition)",
			"root", r.podReapRoot(), "err", err)
		// Attaches stay open and no cleanup that needs the reap runs, but a
		// delete must not read the missing reap as "nothing is left".
		r.mu.Lock()
		r.podReapSkipped = true
		r.mu.Unlock()
		return nil
	}
	r.mu.Lock()
	// From here on AttachPod refuses (see podReapStarted): the owned snapshot
	// below is the last moment an adopted pod can still be excluded.
	r.podReapStarted = true
	owned := make(map[int]bool)
	adopted := make(map[string]bool)
	for id, p := range r.pods {
		for _, pgid := range p.containerPgids() {
			owned[pgid] = true
		}
		if p.adopted {
			adopted[id] = true
		}
	}
	r.mu.Unlock()
	sweepIDs := startupSweepPodIDs(store.records, store.overLimit, adopted)

	records, pinned := r.reapRecordedSurvivors(store.records)
	kill, drop, keepWarn := startupPodReapDecision(records, owned, r.procGroup)
	// done are the records whose group needs nothing more. Their files stay
	// until the descendant sweeps below have ended: until then they are all that
	// names their pod to the next start, should this one die or a write fail.
	var done []podProcRecord
	for _, rec := range kill {
		if !r.mayReapGroup(rec.Pgid) {
			r.log.Warn("startup pod reap: refusing to signal a recorded process group that is out of range or the daemon's own (record kept)",
				"pod", rec.PodID, "container", rec.Container, "pgid", rec.Pgid)
			continue
		}
		// Pre-signal re-probe (shrink TOCTOU): re-verify the exact
		// (Pid == Pgid && start == recorded) identity immediately before the
		// signal, so the probe→kill window is one syscall rather than the whole
		// decision+log loop. If the group no longer matches (the leader exited,
		// or the pgid was recycled since the decision) skip the signal and KEEP
		// the record for the next start to re-evaluate — never SIGKILL a group we
		// can no longer prove is ours.
		if !r.groupIsRecordedInstance(rec) {
			r.log.Warn("startup pod reap: skipping kill, group no longer matches recorded instance",
				"pod", rec.PodID, "container", rec.Container, "pgid", rec.Pgid)
			continue
		}
		r.log.Info("reaping orphaned pod process group",
			"pod", rec.PodID, "container", rec.Container, "pgid", rec.Pgid)
		// supervisor.SignalGroup returns nil for an already-gone group (ESRCH),
		// so a non-nil error is a real failure (e.g. EPERM under a posture
		// change that left the orphan owned by another uid): log it and KEEP
		// the record so the next daemon start retries. This is deliberately
		// fail-OPEN — an un-killable orphan must not brick the daemon.
		if err := r.signalGroup(rec.Pgid, killSignal); err != nil {
			r.log.Warn("reap orphaned pod process group",
				"pod", rec.PodID, "pgid", rec.Pgid, "err", err)
			continue
		}
		if !pinned[keyOf(rec)] {
			done = append(done, rec)
		}
	}
	for _, rec := range keepWarn {
		if members, ok := r.procGroup(rec.Pgid); ok && r.leaderlessGroupNotPods(rec, members) {
			// Pinned: a recorded survivor still lives outside the group, and
			// reapRecordedSurvivors has warned that the record is kept.
			if !pinned[keyOf(rec)] {
				r.log.Warn("startup pod reap: dropping a record whose process group is not the pod's (nothing signalled)",
					"pod", rec.PodID, "container", rec.Container, "pgid", rec.Pgid,
					"reason", notPodsReason, "members", loggedMembers(members), "memberCount", len(members))
				done = append(done, rec)
			}
			continue
		}
		// keep-and-warn: the leader (Pid == pgid) is gone but the group is still
		// alive via a grandchild. We cannot prove the group is still ours, so we
		// neither kill (a recycled pgid may host an unrelated leader's children)
		// nor drop (the leak is real). The record is kept and re-warns every
		// Serve — an intentional, alerting, bounded-safety trade (header ceiling).
		r.log.Warn("orphaned pod process group leaked: leader gone but group still alive via a descendant (kept, not killed; will re-warn each start)",
			"pod", rec.PodID, "container", rec.Container, "pgid", rec.Pgid)
	}
	for _, rec := range drop {
		if !pinned[keyOf(rec)] {
			done = append(done, rec)
		}
	}
	// The previous run's pods that nothing re-attached may have left processes
	// outside every recorded group: a setsid descendant whose parent exited.
	// Each still runs under its pod's Seatbelt policy. Only processes
	// that started before this run are candidates, so a pod this run created
	// under the same id is never touched; SIGKILL at once, as for the groups.
	// The monotonic cutoff decides where it can be read: the wall-clock one
	// compares a time taken in this process with the kernel's start times, and
	// a clock step between the two would misplace a process. What the sweep
	// leaves alive is recorded by exact instance for the next start.
	//
	// A sweep that could not look (inDoubt) keeps a record too, even
	// with no survivor to name: a pod no record names is not swept again. The
	// kept record is taken out of done whether or not its rewrite worked, so a
	// failed write leaves the old one. Such a record is marked
	// (PodReapRecord.Unswept), and a create of the pod id in this run sweeps
	// again before it touches anything (sweepUnsweptPod).
	kept := make(map[recordKey]bool)
	for _, podID := range sweepIDs {
		swept := r.sweepPodDescendants(context.Background(), podID,
			podSweep{bornBefore: r.startedAtNano, bornBeforeMono: r.startedAtMono})
		if len(swept.survivors) == 0 && !swept.inDoubt() {
			continue
		}
		i := slices.IndexFunc(records, func(rec podProcRecord) bool { return rec.PodID == podID })
		if i < 0 {
			// A directory over the entry limit, with no usable record among the
			// entries that were read: no group to file the survivors under. The
			// directory stays, so the next start sweeps the pod again.
			if len(swept.survivors) > 0 {
				r.log.Warn("processes of a pod survived the startup sweep and are not recorded: the pod has no usable reap record",
					"pod", podID, "count", len(swept.survivors))
			}
			if swept.inDoubt() {
				r.rememberUnswept(podID) // no record to mark
			}
			continue
		}
		kept[keyOf(records[i])] = true
		r.recordStartupSurvivors(records[i], swept)
	}
	for _, rec := range done {
		if !kept[keyOf(rec)] {
			r.removePodProcRecord(rec.PodID, rec.Pgid)
		}
	}
	for _, f := range store.quarantine {
		r.log.Warn("removing malformed reap record", "path", f)
		r.reapStoreMu.Lock()
		r.withPodReapDirLocked(filepath.Base(filepath.Dir(f)), func(_, d *os.File) {
			_ = removePodReapEntry(d, filepath.Base(f), 0)
		})
		r.reapStoreMu.Unlock()
	}
	r.sweepEmptyPodReapDirs()
	r.sweepStaleSandboxProfiles()
	r.sweepStaleShimDirs()
	r.sweepStaleSignStaging()
	// The pods the node did not re-attach are untracked from here on, so their
	// artifact holds end, broken or not, and what only they held is released.
	// The reap takes no context (it runs once, from Serve's start hook); the
	// release reads and removes only local state.
	r.sweepArtifactHolds()
	r.releaseArtifactHolds(context.Background(), "", 0)
	return nil
}

// survivorPoll is how often reapRecordedSurvivors re-checks the survivors it
// killed.
const survivorPoll = 50 * time.Millisecond

// reapRecordedSurvivors finishes what a container's tree sweep could not: each
// survivor a record names (PodReapRecord.Survivors) is SIGKILLed by pid while it
// is still exactly the recorded instance (its start time equals the recorded
// one; a recycled pid is never signalled) AND its session is still the
// recorded one and is not this daemon's own, and the reap waits, bounded by the
// exit-observation grace, for them to be gone. A record whose survivors are all
// gone is rewritten without them and returned for the ordinary decision; one
// with a survivor still alive is rewritten naming only those and returned
// pinned, which the caller never removes. Records without survivors pass
// through untouched.
//
// The record drives a root kill, so every survivor is re-checked against the
// live process before a signal: never the daemon itself or pid <= 1, the
// start time exactly the recorded one, and the session (getsid) exactly the
// recorded Sid and not the daemon's own session. A survivor failing any of
// these is not the recorded instance: it is skipped (logged once at Debug),
// never signalled, and not kept.
//
// One exception to "not kept": when the record's group has members but no
// leader, a survivor still alive under its recorded start is kept whatever its
// session is now, still unsignalled. It may be a process of the pod that called
// setsid again, and once the group is proven a stranger's
// (leaderlessGroupNotPods) nothing else would keep the record.
func (r *Runtime) reapRecordedSurvivors(records []podProcRecord) ([]podProcRecord, map[recordKey]bool) {
	pinned := map[recordKey]bool{}
	self := os.Getpid()
	selfSid, selfSidOK := r.procSession(self)
	why := func(s ReapSurvivor) string {
		if s.Pid <= 1 || s.Pid > maxReapPid || s.Pid == self {
			return "the pid is the daemon's own or out of range"
		}
		start, ok := r.procStart(s.Pid)
		if !ok || start != s.StartUnixNano {
			return "gone, or the pid now names another process"
		}
		sid, ok := r.procSession(s.Pid)
		switch {
		case !ok || s.Sid <= 0 || sid != s.Sid:
			return "its session is not the recorded one"
		case !selfSidOK || sid == selfSid:
			return "it is in the daemon's own session"
		}
		return ""
	}
	alive := func(s ReapSurvivor) bool { return why(s) == "" }
	var pending []int
	for i, rec := range records {
		if len(rec.Survivors) == 0 {
			continue
		}
		for _, s := range rec.Survivors {
			if reason := why(s); reason != "" {
				r.log.Debug("not signalling a recorded survivor: not the recorded instance",
					"pod", rec.PodID, "container", rec.Container, "pid", s.Pid, "why", reason)
				continue
			}
			r.log.Info("reaping a recorded survivor of a stopped container's process tree",
				"pod", rec.PodID, "container", rec.Container, "pid", s.Pid)
			if err := r.killProcess(s.Pid, syscall.SIGKILL); err != nil {
				r.log.Warn("kill a recorded survivor", "pod", rec.PodID, "pid", s.Pid, "err", err)
			}
		}
		pending = append(pending, i)
	}
	deadline := time.Now().Add(r.exitObservationGrace())
	for _, i := range pending {
		rec := records[i]
		var left []ReapSurvivor
		for _, s := range rec.Survivors {
			for alive(s) && time.Now().Before(deadline) {
				time.Sleep(survivorPoll)
			}
			if alive(s) {
				left = append(left, s)
			}
		}
		if len(left) < len(rec.Survivors) && leaderGone(rec, r.procGroup) {
			left = nil
			for _, s := range rec.Survivors {
				if s.Pid <= 1 || s.Pid > maxReapPid || s.Pid == self || s.StartUnixNano == 0 {
					continue
				}
				if start, ok := r.procStart(s.Pid); ok && start == s.StartUnixNano {
					left = append(left, s)
				}
			}
		}
		rec.Survivors = left
		if len(left) > 0 {
			pinned[keyOf(rec)] = true
			r.log.Warn("recorded survivors of a stopped container's process tree are still alive (kept, will retry each start)",
				"pod", rec.PodID, "container", rec.Container, "survivors", len(left))
		}
		if err := r.writePodProcRecord(rec); err != nil {
			r.log.Warn("rewrite a reap record's survivors", "pod", rec.PodID, "err", err)
			pinned[keyOf(rec)] = true
		}
		records[i] = rec
	}
	return records, pinned
}

// sweepStaleSignStaging removes the signed-copy temp files a previous daemon run
// left in the sign staging dir (a crash between the copy and the rename into the
// pod rootfs). Everything there is stale by construction for the reason
// sweepStaleSandboxProfiles gives: this runs in the exactly-once startup reap,
// before CreatePod is served, so this daemon has signed nothing yet.
// Best-effort, like the sweeps around it.
func (r *Runtime) sweepStaleSignStaging() {
	removed, err := image.SweepSignStaging(r.cache.SignStagingDir())
	if err != nil {
		r.log.Warn("startup sign-staging sweep incomplete; stale signed copies may remain", "removed", removed, "err", err)
	}
	if removed > 0 {
		r.log.Info("swept stale signed copies left by a previous daemon run", "removed", removed)
	}
}

// sweepStaleShimDirs removes every resident-shim dir no registered pod owns. It
// runs where sweepStaleSandboxProfiles runs and for the same reason: after the
// reap, every shim a previous daemon started is either attached (its dir is in
// its pod's shimDirs) or killed or leaked, and a dir nothing owns is the
// leftover of a pod deleted while no daemon ran. Best-effort.
func (r *Runtime) sweepStaleShimDirs() {
	entries, err := os.ReadDir(r.shimRoot())
	if err != nil {
		return
	}
	owned := map[string]bool{}
	r.mu.Lock()
	pods := make([]*pod, 0, len(r.pods))
	for _, p := range r.pods {
		pods = append(pods, p)
	}
	r.mu.Unlock()
	for _, p := range pods {
		p.mu.Lock()
		for _, dir := range p.shimDirs {
			owned[dir] = true
		}
		p.mu.Unlock()
	}
	for _, e := range entries {
		dir := filepath.Join(r.shimRoot(), e.Name())
		if e.IsDir() && !owned[dir] {
			_ = os.RemoveAll(dir)
		}
	}
}

// ProfileSweeper is the optional seam a sandbox backend implements when it
// stages per-pod profiles on disk and can clear the ones a previous daemon
// incarnation left behind. *sandbox.ExecShimBackend satisfies it.
//
// It is deliberately NOT part of sandbox.Backend: staging is one backend's
// implementation detail (the vm rung stages nothing of the kind), and widening
// the spawn interface would force every test fake to grow a method that has
// nothing to do with what it fakes. The startup hook type-asserts and skips a
// backend that does not implement it.
type ProfileSweeper interface {
	// SweepStaleProfiles removes every staged profile left by a previous daemon
	// run and reports how many it removed. It logs nothing; the caller does.
	SweepStaleProfiles() (int, error)
}

// Ensure the staging backend satisfies the optional seam, so a signature change
// in pkg/sandbox is a compile error here rather than a silently skipped sweep.
var _ ProfileSweeper = (*sandbox.ExecShimBackend)(nil)

// sweepStaleSandboxProfiles clears the per-pod Seatbelt profiles a previous
// daemon incarnation staged and never removed. WrapCommand's cleanup closure
// removes a profile when the pod process exits, so a daemon killed without
// teardown (`launchctl kickstart -k`, `bootout`, a crash) leaks exactly one file
// per live pod, forever — nothing else on the node ever removes them.
//
// Everything present is stale BY CONSTRUCTION, which is why there is no mtime or
// age heuristic: this runs inside the exactly-once startup reap, AFTER the pod
// process reap above, so every process group a previous daemon spawned has been
// SIGKILLed or recorded as leaked (the keep-and-warn ceiling) — and a leaked
// shim cannot still need its profile, because the shim reads the file exactly
// once at the top of its main, before it applies the sandbox and execs. Nothing
// this daemon staged can be present either: the reap completes before CreatePod
// is served. Moving this call after that point would break the argument, not
// merely weaken it.
//
// It degrades rather than fails, exactly as the reap around it does: a sweep
// failure leaks disk, and taking the node down over it would be the larger
// outage.
func (r *Runtime) sweepStaleSandboxProfiles() {
	sweeper, ok := r.backend.(ProfileSweeper)
	if !ok {
		return
	}
	removed, err := sweeper.SweepStaleProfiles()
	if err != nil {
		r.log.Warn("startup sandbox-profile sweep incomplete; stale per-pod profiles may remain", "removed", removed, "err", err)
	}
	if removed > 0 {
		r.log.Info("swept stale per-pod sandbox profiles left by a previous daemon run", "removed", removed)
	}
}

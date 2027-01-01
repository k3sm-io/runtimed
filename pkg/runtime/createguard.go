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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
	"k3sm.io/runtimed/pkg/volume"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// ErrPodCreateInFlight is returned (wrapped, gRPC code Aborted) by CreatePod
// for a pod id that another CreatePod has not finished with: from that create's
// registry check until it has registered the pod or unwound its failure.
//
// Two creates of one id would write into one rootfs, and the one that failed
// would remove the pod dir under the other. The second is refused before it
// touches anything, so the first is left as it was. It does not wait for the
// first, which may take as long as an image pull. Nothing here retries: a later
// CreatePod answers with the registered pod, or creates it if the first failed.
//
// The returned error carries the pod id and this sentinel only, for the reason
// ErrPodGroupStillAlive gives.
var ErrPodCreateInFlight = errors.New("runtime: another create of the pod is in flight")

// podCreateInFlightError is ErrPodCreateInFlight for one pod id. It is a type
// so that the wire code is Aborted, a conflict the caller may retry.
type podCreateInFlightError struct{ podID string }

func (e *podCreateInFlightError) Error() string {
	return fmt.Sprintf("create pod %s: %v", e.podID, ErrPodCreateInFlight)
}

func (e *podCreateInFlightError) Unwrap() error { return ErrPodCreateInFlight }

// GRPCStatus is the status the gRPC server sends for this error.
func (e *podCreateInFlightError) GRPCStatus() *status.Status {
	return status.New(codes.Aborted, e.Error())
}

// ErrPodGroupStillAlive is returned (wrapped) by CreatePod for a pod id whose
// recorded process group may still be alive and is not owned by a pod this
// runtime has registered.
//
// Such a group comes from an earlier run or from this one. The startup reap
// leaves an earlier run's group running in several cases: its leader is gone
// but a descendant lives (keep-and-warn), the pre-signal re-probe no longer
// matched, the kill failed, or the reap store could not be read. Within one
// run, a delete or a refused create keeps the record of a container whose tree
// left survivors.
//
// The group is never that of another create still in flight, which has recorded
// groups no registered pod owns: CreatePod refuses a second create of an id with
// ErrPodCreateInFlight before this check, whether or not the first has recorded
// a group yet. A create racing a DeletePod does not get this far either:
// errPodDirRemoving refuses it until the delete has retired the pod's records.
//
// A create for the same id writes into the pod's rootfs, which those processes
// may still use, and a create that fails removes the pod dir under them, so it
// is refused instead. Nothing is torn down and nothing is signalled, except by
// the repeated sweep below. Nothing here retries either: the check runs once per
// CreatePod, so a refused pod is created only when the caller calls CreatePod
// again after the group and its recorded survivors are gone (or the record is
// removed, see docs/runbook-leaked-process-groups.md).
//
// A pod id whose startup sweep for descendants could not look
// (podSweepResult.inDoubt) is swept again first, which kills what it finds
// (sweepUnsweptPod). When that sweep cannot look either, the create is refused
// with ErrPodNotSwept instead.
//
// FAIL CLOSED per pod id: a record directory for this id that exists but
// cannot be read or holds anything the daemon does not write there
// (readPodReapRecordsIn), a recorded group that cannot be inspected, or a live
// leader under a record with no leader identity refuses too.
//
// A group with no record is invisible to this check by construction. Two
// windows leave a recorded group in that state:
//   - the startup reap and DeletePod remove a group's record once the group is
//     signalled, without checking that it is empty, so a create can run beside
//     processes that are still exiting;
//   - the startup reap drops a record with no leader start unsignalled, because
//     it can never prove the group is the pod's (startupPodReapDecision), and a
//     group that is still alive then runs on with no record.
//
// The returned error carries the pod id and this sentinel only. A caller may
// publish it in the pod's status, which anyone holding pods/get can read, so
// the record directory, the process group and the reason go to the daemon log.
var ErrPodGroupStillAlive = errors.New("runtime: a recorded process group of the pod is still alive")

// ErrPodNotSwept is returned (wrapped) by CreatePod for a pod id whose old
// processes could not be looked for when the daemon last swept the pod, and still
// cannot: the process table could not be read, or the policy probe gave no usable
// answer. The text names neither; the daemon log says which. Nothing says that one is
// alive, and nothing says that none is, so the create is refused as it is for
// ErrPodGroupStillAlive, and a later CreatePod looks again (sweepUnsweptPod).
//
// It matches ErrPodGroupStillAlive too (errors.Is), though its text does not say
// so: a caller that waits on that refusal for the old processes to go must wait
// on this one. The reverse does not hold.
//
// The returned error carries the pod id and this sentinel only, for the reason
// ErrPodGroupStillAlive gives.
var ErrPodNotSwept error = podNotSweptError{}

// podNotSweptError is the type of ErrPodNotSwept.
type podNotSweptError struct{}

func (podNotSweptError) Error() string {
	return "runtime: the pod's earlier processes could not be looked for, so one may still be alive"
}

func (podNotSweptError) Unwrap() error { return ErrPodGroupStillAlive }

// liveRecordedGroup is one recorded group the create guard found alive.
type liveRecordedGroup struct {
	pgid      int
	container string
	// survivors are the recorded survivors still alive under their exact
	// recorded start.
	survivors []int
	// why names the evidence the group is alive.
	why string
	// notPods are the members of a leaderless group proven not to be the pod's
	// (leaderlessGroupNotPods), nil otherwise.
	notPods []supervisor.ProcMember
}

// refuseBesideLiveNativeGroup returns ErrPodGroupStillAlive (wrapped) when a
// reap record for podID names a group no registered pod owns that is, or may
// be, still alive, and nil otherwise. The group may be an earlier run's, or
// this run's (see ErrPodGroupStillAlive). Refusing is the intended answer in
// every case, because the rootfs may be in use. It never signals anything and
// never retries; creating the pod later is up to the caller. It logs what it
// found, because the error leaves that out.
//
// An id that is not a legal pod id is returned as that error, without
// ErrPodGroupStillAlive: retrying it cannot succeed.
//
// It must run before createPod: a createPod failure removes the pod dir, which
// would delete the rootfs the live group uses.
func (r *Runtime) refuseBesideLiveNativeGroup(podID string) error {
	records, dir, err := r.podReapRecordsForCreate(podID)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return nil
	}
	owned := r.ownedPgids()
	var notPods []liveRecordedGroup
	for _, rec := range records {
		g, alive := r.recordedGroupAlive(rec, owned[rec.Pgid])
		if !alive {
			if len(g.notPods) > 0 {
				notPods = append(notPods, g)
			}
			continue
		}
		r.log.Warn("not creating a pod while a recorded process group of it is still alive (not signalled)",
			"pod", podID, "container", g.container, "pgid", g.pgid, "survivors", g.survivors, "why", g.why, "recordDir", dir)
		return fmt.Errorf("create pod %s: %w", podID, ErrPodGroupStillAlive)
	}
	// Logged only now, when no other record refuses the create.
	for _, g := range notPods {
		r.log.Warn("creating a pod beside a recorded process group that is not the pod's (not signalled)",
			"pod", podID, "container", g.container, "pgid", g.pgid,
			"reason", notPodsReason, "members", loggedMembers(g.notPods), "memberCount", len(g.notPods), "recordDir", dir)
	}
	return nil
}

// podReapRecordsForCreate returns podID's reap records and their directory, or
// the error that refuses the create: ErrPodGroupStillAlive (wrapped) for records
// that cannot be read, which it logs, and the plain error for an id that is not
// a legal pod id.
func (r *Runtime) podReapRecordsForCreate(podID string) (records []podProcRecord, dir string, err error) {
	dir, err = r.podReapDir(podID)
	if err != nil {
		return nil, "", fmt.Errorf("create pod %s: reap record dir: %w", podID, err)
	}
	records, err = r.readPodReapRecordsIn(podID, dir)
	if err != nil {
		r.log.Warn("not creating a pod whose process-group records cannot be read: a recorded group may still be alive",
			"pod", podID, "recordDir", dir, "err", err)
		return nil, "", fmt.Errorf("create pod %s: %w", podID, ErrPodGroupStillAlive)
	}
	return records, dir, nil
}

// oldClaimLayoutError is CreatePod's refusal of a pod whose kept rootfs holds
// files at the mount path of a claim subPath (volume.ErrOldSubPathLayout). It
// carries the pod id and a fixed text; the mount path is in the daemon log. The
// code is FailedPrecondition: a retry cannot succeed until the pod is deleted,
// which removes the rootfs.
type oldClaimLayoutError struct{ podID string }

func (e *oldClaimLayoutError) Error() string {
	return fmt.Sprintf("create pod %s: %v, left there by an earlier run of the pod; copy out what is needed, then delete the pod, which deletes them",
		e.podID, volume.ErrOldSubPathLayout)
}

func (e *oldClaimLayoutError) Unwrap() error { return volume.ErrOldSubPathLayout }

// GRPCStatus is the status the gRPC server sends for this error.
func (e *oldClaimLayoutError) GRPCStatus() *status.Status {
	return status.New(codes.FailedPrecondition, e.Error())
}

// clearOldClaimLayout clears the links an earlier version placed for box's claim
// subPaths from a rootfs that is used again (volume.Binder.ClearOldSubPathLinks),
// or refuses the create with oldClaimLayoutError, having removed nothing.
//
// It must run before createPod, whose failure removes the pod dir and with it
// the files the refusal is about, and after refuseBesideLiveNativeGroup, so that
// no process of the pod uses the rootfs. A box createPod will refuse, and a vm
// pod, whose rootfs never held such a link, are left to createPod.
func (r *Runtime) clearOldClaimLayout(box *runtimev1.PodBox) error {
	if !hasPersistentVolume(box) || volume.CheckNesting(box) != nil {
		return nil
	}
	selected, err := sandbox.SelectBackend(box.GetSandboxProfile().GetBackend(), os.Geteuid() == 0, r.backend.Available(), r.vmBackend.Available())
	if err != nil || selected == runtimev1.SandboxBackend_SANDBOX_BACKEND_VM {
		return nil
	}
	rootfs, err := r.rootfsPath(box)
	if err != nil {
		return nil
	}
	if _, err := r.binder.Plan(box); err != nil {
		return nil
	}
	err = r.binder.ClearOldSubPathLinks(box, rootfs)
	if err == nil {
		return nil
	}
	r.log.Warn("not creating a pod whose directory from an earlier version could not be cleared for its claim subPaths",
		"pod", box.GetPodId(), "err", err)
	if errors.Is(err, volume.ErrOldSubPathLayout) {
		return &oldClaimLayoutError{podID: box.GetPodId()}
	}
	return fmt.Errorf("create pod %s: the pod's directory could not be checked; the daemon log has the cause", box.GetPodId())
}

// The two limits below, and the functions that apply them, are shared by every
// reader of the reap store: the create guard, the startup reap
// (readPodReapStore) and retainPodProcRecord.

// maxPodReapRecordBytes bounds the read of one reap record. A record is a few
// hundred bytes plus under 100 for each survivor it names, so this leaves room
// for thousands of survivors.
const maxPodReapRecordBytes = 1 << 20

// maxPodReapDirEntries bounds how many entries a reader accepts in one pod's
// reap record directory, of any kind. The daemon keeps one record for
// each running container, and one for each stopped container whose tree left
// survivors or whose process group was not seen empty at its exit, until
// DeletePod or the next startup reap retires it, or a later container start in
// the pod finds its processes gone. That start is refused when the directory is
// full (addPodProcRecord). The writes that apply no limit (writePodProcRecord)
// seldom add an entry, so the daemon's own records all but never go over it.
// The create guard refuses the pod id over it; the startup reap acts on as many
// entries as this and leaves the rest.
const maxPodReapDirEntries = 256

// openPodReapDir opens dir, one pod's reap record directory or the store root
// that holds them. It refuses anything but a directory: a symlink in the final
// component is not followed.
func openPodReapDir(dir string) (*os.File, error) {
	return os.OpenFile(dir, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
}

// readPodReapDirEntries lists the opened reap record directory d, in directory
// order. over reports that it holds more than maxPodReapDirEntries entries; then
// only that many are returned, and no more than one past them is ever read.
func readPodReapDirEntries(d *os.File) (entries []fs.DirEntry, over bool, err error) {
	for len(entries) <= maxPodReapDirEntries {
		batch, err := d.ReadDir(maxPodReapDirEntries + 1 - len(entries))
		entries = append(entries, batch...)
		if errors.Is(err, io.EOF) {
			return entries, false, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
	return entries[:maxPodReapDirEntries], true, nil
}

// openPodReapEntry opens the entry name of the opened directory d for reading,
// with flags added. A symlink is not followed. name must be a single path
// component.
func openPodReapEntry(d *os.File, name string, flags int) (*os.File, error) {
	path := filepath.Join(d.Name(), name)
	for {
		fd, err := unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|flags, 0)
		if err == nil {
			return os.NewFile(uintptr(fd), path), nil
		}
		if !errors.Is(err, unix.EINTR) {
			return nil, &fs.PathError{Op: "openat", Path: path, Err: err}
		}
	}
}

// readPodReapRecordFile reads the reap record file name in the opened
// directory d, so the file comes from the directory that was checked. It
// refuses anything but a regular file of at most maxPodReapRecordBytes: a
// symlink is not followed, a FIFO cannot block the open, and the type is
// checked on the open descriptor. name must be a single path component.
func readPodReapRecordFile(d *os.File, name string) ([]byte, error) {
	f, err := openPodReapEntry(d, name, unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read only: nothing to lose on close
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%s)", st.Mode().Type())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPodReapRecordBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPodReapRecordBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxPodReapRecordBytes)
	}
	return data, nil
}

// maxReapPid is the largest process or process-group id the reap acts on: a pid
// is a signed 32-bit number, and a larger value would wrap on its way to the
// kernel, possibly to process group 1 or 0.
const maxReapPid = math.MaxInt32

// parsePodReapPgid returns the process group a record's file name gives:
// <pgid>.json, where pgid is at most ten decimal digits with no sign and no
// leading zero, from 2 to maxReapPid.
func parsePodReapPgid(name string) (int, error) {
	digits, ok := strings.CutSuffix(name, ".json")
	if !ok || digits == "" || len(digits) > 10 || digits[0] == '0' || strings.Trim(digits, "0123456789") != "" {
		return 0, errors.New("the file name is not a process group number")
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("the file name is not a process group number: %w", err)
	}
	if n < 2 || n > maxReapPid {
		return 0, fmt.Errorf("the file name is not a process group number from 2 to %d", maxReapPid)
	}
	return int(n), nil
}

// checkPodReapRecordIdentity returns an error when rec, read from the file name
// in podID's reap record directory, has a file name that is not a usable process
// group (parsePodReapPgid), names another group than that, or names another pod. A record that names no pod is accepted: the
// directory says whose it is. The error leaves the other pod's id out, because
// the file is untrusted and the id may be of any length.
func checkPodReapRecordIdentity(rec podProcRecord, podID, name string) error {
	pgid, err := parsePodReapPgid(name)
	if err != nil {
		return fmt.Errorf("reap record %q names process group %d: %w", name, rec.Pgid, err)
	}
	if pgid != rec.Pgid {
		return fmt.Errorf("reap record %q names process group %d", name, rec.Pgid)
	}
	if rec.PodID != "" && rec.PodID != podID {
		return fmt.Errorf("reap record %q names another pod", name)
	}
	return nil
}

// readPodReapRecordsIn returns the reap records in dir, podID's reap record
// directory (podReapDir). A missing directory is no record. The files are read
// as untrusted input, and everything the daemon does not itself write there is
// an error, which the caller treats as a doubt:
//   - a directory that cannot be read, is not a directory (openPodReapDir) or
//     holds too many entries (readPodReapDirEntries);
//   - an entry that is neither a record nor the regular tmp file of an
//     interrupted write, which is skipped;
//   - a record file that cannot be read (readPodReapRecordFile), does not
//     parse, or names a pgid <= 1, another group than its file name does or
//     another pod (checkPodReapRecordIdentity). It cannot say which group to
//     check. The next startup reap removes one that does not parse or names a
//     pgid <= 1. No startup reap removes one that names another group or pod.
//
// A field this build does not know is not an error: a newer build may have
// written the record.
func (r *Runtime) readPodReapRecordsIn(podID, dir string) ([]podProcRecord, error) {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	d, err := openPodReapDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open reap record dir: %w", err)
	}
	defer func() { _ = d.Close() }() // read only: nothing to lose on close
	entries, over, err := readPodReapDirEntries(d)
	if err != nil {
		return nil, fmt.Errorf("read reap record dir: %w", err)
	}
	if over {
		return nil, fmt.Errorf("read reap record dir: more than %d entries", maxPodReapDirEntries)
	}
	var records []podProcRecord
	for _, e := range entries {
		name := e.Name()
		if !isPodReapRecordName(name) {
			// Writers hold reapStoreMu, so a tmp file here is debris.
			if e.Type().IsRegular() && strings.HasSuffix(name, podReapTmpSuffix) {
				continue
			}
			return nil, fmt.Errorf("unrecognised entry %q in the reap record dir", name)
		}
		data, err := readPodReapRecordFile(d, name)
		if err != nil {
			return nil, fmt.Errorf("read reap record %q: %w", name, err)
		}
		var rec podProcRecord
		if err := json.Unmarshal(data, &rec); err != nil {
			return nil, fmt.Errorf("parse reap record %q: %w", name, err)
		}
		if err := checkPodReapRecordIdentity(rec, podID, name); err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	return records, nil
}

// ownedPgids is the set of process groups the runtime's registered pods own,
// the same set the startup reap skips.
func (r *Runtime) ownedPgids() map[int]bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	owned := make(map[int]bool)
	for _, p := range r.pods {
		for _, pgid := range p.containerPgids() {
			owned[pgid] = true
		}
	}
	return owned
}

// recordedGroupAlive reports whether rec's group, or a survivor it names, is
// or may be alive. Unlike provenGroupMembers it does not need the leader: a
// non-empty group whose leader is gone is exactly the leaked shape this guard
// exists for, so it counts as alive. Two shapes are read as a recycled pgid
// that is not this pod's, when no recorded container or survivor matches: a
// live leader with a start other than a recorded, non-zero one, and a group
// without a leader whose every member is proven not to be the pod's
// (leaderlessGroupNotPods). A record with
// no leader start (recordPodProc writes 0 when the leader's start could not
// be read) cannot tell a recycled pgid from its own leader, so a live leader
// under it counts as alive.
//
// owned says a registered pod owns the group rec.Pgid names now, so the group
// is no evidence against this create. The survivors still are: they are named
// by their own pid and start, and the kernel may have given the number of
// their emptied group to a registered pod's container.
func (r *Runtime) recordedGroupAlive(rec podProcRecord, owned bool) (liveRecordedGroup, bool) {
	g := liveRecordedGroup{pgid: rec.Pgid, container: rec.Container}
	for _, s := range rec.Survivors {
		if s.Pid <= 1 || s.StartUnixNano == 0 {
			continue
		}
		if start, ok := r.procStart(s.Pid); ok && start == s.StartUnixNano {
			g.survivors = append(g.survivors, s.Pid)
		}
	}
	if owned {
		g.why = "recorded survivors alive"
		return g, len(g.survivors) > 0
	}
	members, ok := r.procGroup(rec.Pgid)
	switch {
	case !ok:
		g.why = "group cannot be inspected"
		return g, true
	case len(members) == 0:
		if len(g.survivors) > 0 {
			g.why = "recorded survivors alive"
			return g, true
		}
		return g, false
	}
	leader, found := leaderMember(members, rec.Pgid)
	switch {
	case !found && r.leaderlessGroupNotPods(rec, members):
		g.why, g.notPods = "recorded survivors alive", members
		return g, len(g.survivors) > 0
	case !found:
		g.why = "leader gone, group not empty"
		return g, true
	case rec.StartUnixNano == 0:
		g.why = "leader alive, no recorded leader identity"
		return g, true
	case leader.StartUnixNano == rec.StartUnixNano:
		g.why = "recorded leader alive"
		return g, true
	case childIsRecordedInstance(rec, members):
		g.why = "recorded container alive"
		return g, true
	case len(g.survivors) > 0:
		g.why = "recorded survivors alive"
		return g, true
	}
	// A live leader with another start: the kernel recycled the pgid.
	return g, false
}

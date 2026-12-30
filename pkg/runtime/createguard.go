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
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
// is refused instead. Nothing is torn down and nothing is signalled. Nothing
// here retries either: the check runs once per CreatePod, so a refused pod is
// created only when the caller calls CreatePod again after the group and its
// recorded survivors are gone (or the record is removed, see
// docs/runbook-leaked-process-groups.md).
//
// FAIL CLOSED per pod id: a record directory for this id that exists but
// cannot be read, a record file in it that cannot be read, a recorded group
// that cannot be inspected, or a live leader under a record with no leader
// identity refuses too. A group with no record is invisible to this check by
// construction.
//
// The returned error carries the pod id and this sentinel only. A caller may
// publish it in the pod's status, which anyone holding pods/get can read, so
// the record directory, the process group and the reason go to the daemon log.
var ErrPodGroupStillAlive = errors.New("runtime: a recorded process group of the pod is still alive")

// liveRecordedGroup is one recorded group the create guard found alive.
type liveRecordedGroup struct {
	pgid      int
	container string
	// survivors are the recorded survivors still alive under their exact
	// recorded start.
	survivors []int
	// why names the evidence the group is alive.
	why string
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
	dir, err := r.podReapDir(podID)
	if err != nil {
		return fmt.Errorf("create pod %s: reap record dir: %w", podID, err)
	}
	records, err := r.readPodReapRecordsIn(dir)
	if err != nil {
		r.log.Warn("not creating a pod whose process-group records cannot be read: a recorded group may still be alive",
			"pod", podID, "recordDir", dir, "err", err)
		return fmt.Errorf("create pod %s: %w", podID, ErrPodGroupStillAlive)
	}
	if len(records) == 0 {
		return nil
	}
	owned := r.ownedPgids()
	for _, rec := range records {
		g, alive := r.recordedGroupAlive(rec, owned[rec.Pgid])
		if !alive {
			continue
		}
		r.log.Warn("not creating a pod while a recorded process group of it is still alive (not signalled)",
			"pod", podID, "container", g.container, "pgid", g.pgid, "survivors", g.survivors, "why", g.why, "recordDir", dir)
		return fmt.Errorf("create pod %s: %w", podID, ErrPodGroupStillAlive)
	}
	return nil
}

// maxPodReapRecordBytes bounds the read of one reap record. A record is a few
// hundred bytes plus under 100 for each survivor it names, so this leaves room
// for thousands of survivors.
const maxPodReapRecordBytes = 1 << 20

// readPodReapRecordFile reads one reap record file. It refuses anything but a
// regular file of at most maxPodReapRecordBytes: a symlink in the final
// component is not followed, a FIFO cannot block the open, and the type is
// checked on the open descriptor.
func readPodReapRecordFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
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

// readPodReapRecordsIn returns the well-formed reap records in dir, one pod's
// reap record directory (podReapDir). A missing directory is no record. A
// directory, or a record file in it, that exists but cannot be read
// (readPodReapRecordFile) is an error: the caller treats it as a doubt. A file
// that does not parse, or names a pgid <= 1, identifies no group and is skipped
// (the startup reap quarantines it).
func (r *Runtime) readPodReapRecordsIn(dir string) ([]podProcRecord, error) {
	r.reapStoreMu.Lock()
	defer r.reapStoreMu.Unlock()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read reap record dir: %w", err)
	}
	var records []podProcRecord
	for _, e := range entries {
		if e.IsDir() || !isPodReapRecordName(e.Name()) {
			continue
		}
		data, err := readPodReapRecordFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("read reap record %s: %w", e.Name(), err)
		}
		var rec podProcRecord
		if err := json.Unmarshal(data, &rec); err != nil || rec.Pgid <= 1 {
			continue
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
// exists for, so it counts as alive. Only a live leader with a start other
// than a recorded, non-zero one, and no recorded container or survivor
// matching, is read as a recycled pgid that is not this pod's. A record with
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

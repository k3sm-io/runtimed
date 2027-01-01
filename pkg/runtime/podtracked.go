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
	"errors"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"
)

// unadoptedHelperChecker is the fail-closed form of unadoptedHelperProber: it
// reports a vm reap store or record it cannot read as an error rather than as
// "no helper runs". podUntracked prefers it, because its answer decides a
// removal (DeletePod) as well as a GC skip. *sandbox.VMBackend has it.
type unadoptedHelperChecker interface {
	ProbeUnadoptedHelper(podID string) (pid int, running bool, err error)
}

// The shipped backend must report the doubt, or an unreadable store reads as
// an untracked pod.
var _ unadoptedHelperChecker = (*sandbox.VMBackend)(nil)

// vmPodHolder is the vm backend capability that says it still holds a pod's
// helper live. A vm pod's DeletePod forgets the pod before it stops the
// helper, so for that whole stop only the backend knows the pod is live.
type vmPodHolder interface {
	Holds(podID string) bool
}

// The shipped backend must say so, or a second DeletePod during the first
// one's guest stop would find the pod untracked.
var _ vmPodHolder = (*sandbox.VMBackend)(nil)

// endCreatingLocked ends one in-flight CreatePod for podID. r.mu must be held.
func (r *Runtime) endCreatingLocked(podID string) {
	if r.creating[podID] <= 1 {
		delete(r.creating, podID)
		return
	}
	r.creating[podID]--
}

// podUntracked reports whether this daemon PROVABLY holds nothing for podID,
// which is the only condition under which the image GC may skip a pod dir that
// has no reachability record (image.UntrackedPodFunc). Every doubt answers
// false, which keeps that dir fatal to the prune:
//
//   - before the startup reap has run, AttachPod may still adopt any pod, so
//     absence from the registry proves nothing yet, and when it was skipped
//     because its store could not be read, nothing does for the whole run;
//   - a registered pod (CreatePod or AttachPod) is live;
//   - a CreatePod in flight is building the dir and has not written the
//     record yet;
//   - a durable process record under the pod-reap store names a process group
//     a previous run left, and a reap-store read error is a doubt (a reap
//     directory with no record file in it is not a record);
//   - a pod whose last sweep could not look may have a process
//     that no record names (podUnswept);
//   - a vm backend that still holds the pod's helper live (a guest being
//     stopped by a DeletePod that already forgot the pod) holds the pod;
//   - a vm host helper that still runs for the pod, unadopted, holds a guest,
//     and a vm reap store or record that cannot be read may name one (records
//     are named by process group, so any unread record may be this pod's).
func (r *Runtime) podUntracked(id image.PodID) bool {
	untracked, _ := r.podTracking(id)
	return untracked
}

// errPodReapStoreUnreadable is podTracking's doubt when the pod-reap store, or a
// record in it, cannot be read for the pod. What a record would say is then
// unknown, a mark that the pod is still to be swept included. It is also the
// doubt about every pod the daemon does not hold once the startup reap was
// skipped over an unreadable store (Runtime.podReapSkipped).
var errPodReapStoreUnreadable = errors.New("the pod reap store cannot be read")

// errPodUnswept is podTracking's doubt when the last sweep for the pod's
// processes could not look (podUnswept).
var errPodUnswept = errors.New("the pod's processes could not be looked for, so one may still run")

// errPodStillRunning is why a deleted pod that was swept again is still held: the
// sweep could look, and something of the pod is alive (settleUnswept).
var errPodStillRunning = errors.New("a process of the pod may still be alive after it was looked for again")

// podTracking is podUntracked with the doubt behind a false, if any: an error
// when it answered false because a store could not be read or parsed (the pod
// reap store, also when that is why the startup reap was skipped, or the vm reap
// store through ProbeUnadoptedHelper) or because the pod is still to be swept
// for processes (errPodUnswept), and nil when something provably holds the pod or the startup reap has not run. A caller
// that skips a cleanup on a doubt says so; one held pod is not news.
func (r *Runtime) podTracking(id image.PodID) (untracked bool, doubt error) {
	podID := id.String()
	r.mu.Lock()
	_, live := r.pods[podID]
	inFlight := r.creating[podID] > 0
	reaped, skipped := r.podReapStarted, r.podReapSkipped
	r.mu.Unlock()
	if live || inFlight {
		return false, nil
	}
	if !reaped {
		if skipped {
			return false, errPodReapStoreUnreadable
		}
		return false, nil
	}
	// Asked before the store is listed: a remembered pod is unswept whatever the
	// store says.
	unswept, readable := r.podUnswept(podID)
	if unswept {
		return false, errPodUnswept
	}
	has, ok := r.podHasReapRecord(podID)
	if !ok || has && !readable {
		return false, errPodReapStoreUnreadable
	}
	if has {
		return false, nil
	}
	if h, ok := r.vmBackend.(vmPodHolder); ok && h.Holds(podID) {
		return false, nil
	}
	switch vb := r.vmBackend.(type) {
	case unadoptedHelperChecker:
		_, running, err := vb.ProbeUnadoptedHelper(podID)
		if err != nil {
			return false, err
		}
		if running {
			return false, nil
		}
	case unadoptedHelperProber:
		if _, running := vb.UnadoptedHelper(podID); running {
			return false, nil
		}
	}
	return true, nil
}

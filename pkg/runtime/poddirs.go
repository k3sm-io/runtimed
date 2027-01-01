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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/files"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/pathsafe"
	"k3sm.io/runtimed/pkg/volume"
)

// podDirRemoveBounds bounds one pod dir's removal. Depth matches the other
// whole-tree removals of pod-written trees (xcodecache); Entries is unbounded,
// as os.RemoveAll was, because a pod's dir is removed whole however many files
// it holds. Unlock is what lets the unprivileged service user remove a tree
// the pod made read-only.
var podDirRemoveBounds = pathsafe.TreeBounds{Depth: 1024, Unlock: true}

// removePodTree removes dir, a direct child of podsRoot, and everything below
// it, relative to a descriptor for podsRoot. No link below podsRoot is
// followed, and a directory or file the pod made read-only or immutable is
// unlocked before its entries are removed (pathsafe.TreeBounds.Unlock). A dir
// that is not there is not an error.
func removePodTree(podsRoot, dir string) error {
	name, err := filepath.Rel(podsRoot, dir)
	if err != nil || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
		return fmt.Errorf("remove pod dir %s: not a direct child of %s", dir, podsRoot)
	}
	fd, err := unix.Open(podsRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("remove pod dir %s: open %s: %w", dir, podsRoot, err)
	}
	defer unix.Close(fd)
	if err := pathsafe.RemoveTreeAt(fd, name, podDirRemoveBounds); err != nil {
		return fmt.Errorf("remove pod dir %s: %w", dir, err)
	}
	return nil
}

// removePodDirOrWarn removes podID's dir and logs a failure with the dir's
// path and the error. A dir it could not remove stays on disk, and the
// startup report (reportUnheldPodDirs) counts it.
func (r *Runtime) removePodDirOrWarn(podID string) {
	if err := r.removePodDir(podID); err != nil {
		path, _ := r.podDir(podID)
		r.log.Warn("remove pod dir", "pod", podID, "path", path, "err", err)
	}
}

// volumeShapeRefusals are the refusals of how a pod mounts its claims, or of what
// a claim subPath names, that an earlier version admitted at least in part. The
// last entry is a failed look at the claim, which another pod on it can cause.
var volumeShapeRefusals = []error{
	volume.ErrNestedMount,
	volume.ErrMountPathConflict,
	volume.ErrSubPathInvalid,
	volume.ErrSubPathNotPlain,
	volume.ErrSubPathMissing,
	volume.ErrSubPathSpelling,
	volume.ErrSubPathDirTooLarge,
	volume.ErrSubPathChanged,
	volume.ErrSubPathWalk,
}

// refusedForVolumeShape reports whether err, a failure of createPod, is one of
// volumeShapeRefusals.
//
// THE RULE: a create refused for a volume-shape reason never deletes a pod
// directory that existed before the create began. Such a directory is an earlier
// run's, and may hold the only copy of what that run wrote outside its claims.
// The pod may have run before, and be refused for a rule that is new or for
// what another pod did to the claim, so its owner must be able to copy the files
// out. Deleting the pod removes the directory. A new refusal of this kind
// belongs in the list. Any other failed create still removes the directory, so
// that a retry starts clean, except one whose unwind could not look for the
// pod's processes (Runtime.unsweptPods).
func refusedForVolumeShape(err error) bool {
	return slices.ContainsFunc(volumeShapeRefusals, func(refusal error) bool { return errors.Is(err, refusal) })
}

// podDirExists reports whether anything is at podID's dir. When that cannot be
// told it says so too, which is the answer that deletes nothing.
func (r *Runtime) podDirExists(podID string) bool {
	dir, err := r.podDir(podID)
	if err != nil {
		return false // an illegal id never had a dir
	}
	_, err = os.Lstat(dir)
	return !errors.Is(err, fs.ErrNotExist)
}

// errPodDirRemoving refuses a CreatePod while a DeletePod removes the same
// pod's dir as untracked.
var errPodDirRemoving = errors.New("runtime: the pod's dir is being removed by a delete of the same pod")

// tryRemoveUntrackedPodDir removes the dir of a pod DeletePod was asked to
// delete but this daemon does not hold: one not re-attached after a restart
// (a pod that had finished before it), or one deleted while the node was
// down. DeletePod names a pod the cluster is deleting, so its uid is gone;
// the dir is still removed only when podUntracked proves nothing here holds
// it, which also refuses before the startup reap has run.
//
// The pod is marked removingDir from before that check until the removal
// ends, so a CreatePod for it either began first (and podUntracked sees it in
// flight) or is refused (errPodDirRemoving); none can build a dir this then
// deletes. A second DeletePod meanwhile leaves the removal to the first.
//
// A pod that is still to be swept for processes (errPodUnswept) is swept here,
// under that mark, unless the caller is a reclaim, which stops nothing. The dir
// is then removed like any other, or kept on settleUnswept's doubt.
//
// A dir kept on podTracking's doubt (a store that could not be read or parsed,
// or a pod still to be swept) is logged once at Warn with the pod and the reason,
// so a cleanup the doubt disables is visible. The doubt is returned too; it is
// nil whenever the dir was removed, or kept for any other reason.
func (r *Runtime) tryRemoveUntrackedPodDir(ctx context.Context, podID, reclaimID string) (removed bool, doubt error) {
	id, err := image.ParsePodID(podID)
	if err != nil {
		return false, nil
	}
	r.mu.Lock()
	if _, live := r.pods[podID]; live || r.creating[podID] > 0 || r.removingDir[podID] {
		r.mu.Unlock()
		return false, nil
	}
	r.removingDir[podID] = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.removingDir, podID)
		r.mu.Unlock()
	}()
	untracked, doubt := r.podTracking(id)
	if reclaimID == "" && errors.Is(doubt, errPodUnswept) {
		if doubt = r.settleUnswept(ctx, podID); doubt == nil {
			untracked, doubt = r.podTracking(id)
		}
	}
	if doubt != nil {
		r.log.Warn("not removing a deleted pod's dir: whether something still holds the pod cannot be told",
			"pod", podID, "reason", doubt)
	}
	if !untracked {
		return false, doubt
	}
	if reclaimID != "" {
		fd, err := unix.Open(r.cache.PodsRoot(), pathsafe.DirFlags, 0)
		if err != nil {
			return false, nil
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if unix.Fstatat(fd, podID, &st, unix.AT_SYMLINK_NOFOLLOW) != nil {
			return false, nil
		}
		limit, ok := files.CheckReclaim(id, &st, reclaimID, time.Now())
		if !ok || ctx.Err() != nil {
			return false, nil
		}
		if err := pathsafe.RemoveVerifiedTreeAt(ctx, fd, podID, st, limit, podDirRemoveBounds); err != nil {
			r.log.Warn("reclaim failed", "pod", podID)
			return false, nil
		}
		r.removePodUserDirLinks(podID)
		r.log.Info("reclaimed pod directory", "pod", podID)
	} else {
		r.removePodDirOrWarn(podID)
	}
	return true, nil
}

// reportedPodDirNames is how many of the dirs reportUnheldPodDirs counts it
// also names, so the operator has a list without a line per dir.
const reportedPodDirNames = 20

// reportUnheldPodDirs counts, once at startup, the pod dirs under the pods
// root that podUntracked accepts, and logs one Info line with the total, the
// first reportedPodDirNames of their names (the pod UIDs, in name order) and
// how many entries it skipped. It removes nothing.
//
// The count is an upper bound on the leaked dirs, not a list of them: at
// startup an untracked dir is not proof that its pod is gone, because a pod
// whose attach failed is re-created by the node in its existing dir, emptyDir
// data included, and such a pod is counted. Only DeletePod, which names a pod
// being deleted, removes a dir (removeUntrackedPodDir).
//
// It is skipped while a create is in flight, as sweepExposures is: that create
// may be building a dir the registry does not yet name.
func (r *Runtime) reportUnheldPodDirs() {
	r.mu.Lock()
	creating := len(r.creating) > 0
	r.mu.Unlock()
	if creating {
		r.log.Info("startup pod dir report skipped: a pod create is in flight")
		return
	}
	root := r.cache.PodsRoot()
	entries, err := os.ReadDir(root)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.log.Warn("startup pod dir report", "root", root, "err", err)
		}
		return
	}
	var names []string
	unheld, skipped := 0, 0
	for _, e := range entries {
		if !r.unheldPodDir(root, e.Name()) {
			skipped++
			continue
		}
		if unheld++; len(names) < reportedPodDirNames {
			names = append(names, e.Name())
		}
	}
	r.log.Info("startup pod dir report: pod dirs no pod holds yet, an upper bound on leaked dirs (a pod the node re-creates after a failed attach is counted); none is removed",
		"root", root, "unheld", unheld, "first", strings.Join(names, ","), "skipped", skipped)
}

// unheldPodDir reports whether name under root is a pod dir podUntracked
// accepts: not a dot-name (.Spotlight-V100 and the like), a valid pod id, a
// real directory (a link is never one), and provably held by nothing here.
func (r *Runtime) unheldPodDir(root, name string) bool {
	if strings.HasPrefix(name, ".") {
		return false
	}
	id, err := image.ParsePodID(name)
	if err != nil {
		return false
	}
	fi, err := os.Lstat(filepath.Join(root, name))
	if err != nil || !fi.IsDir() {
		return false
	}
	return r.podUntracked(id)
}

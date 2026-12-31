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

package volume

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// ErrNestedMount reports a pod with a mount path below a volume that is linked
// into place. An error that wraps it also wraps ErrInvalid.
var ErrNestedMount = errors.New("nested mount")

// ErrMountPathConflict reports a pod that mounts two different parts of its
// claims at one mount path, or a claim subPath where the pod's rootfs holds
// something else, such as another volume. An error that wraps it also wraps ErrInvalid.
var ErrMountPathConflict = errors.New("mount path conflict")

// nestMount is one container mount as CheckNesting compares it.
type nestMount struct {
	volume string
	// path is where the mount's entry goes, relative to the pod rootfs, clean
	// and absolute.
	path string
	// linked is set when that entry is a symlink to a directory outside the
	// pod rootfs.
	linked bool
	// claim and subPath are what a claim mount selects; claim is empty for any
	// other mount.
	claim, subPath string
}

// CheckNesting refuses (ErrNestedMount) a pod in which any mount would be placed
// below a claim, an exposure or an image volume. Each of those is a symlink at
// its mount path, so the entry below it would belong inside the volume's own
// content. It touches no filesystem and is the host-process spine's check: a vm
// pod's guest has real mounts.
//
// It covers what pkg/mount's plan-time check does not see:
//
//   - A claim is compared at its mount path, which is where Bind links it. Its
//     subPath says what the link points at, not where it is.
//   - Paths are compared segment by segment without regard to case, because the
//     default APFS volume is case-insensitive and /DATA/x is below /data there.
//     On a case-sensitive volume those are different places, so a pod that would
//     work is refused; the reverse, admitting two paths that are one place, is
//     what must not happen. The folding is Unicode simple folding
//     (strings.EqualFold). Spellings only the filesystem treats as equal, such
//     as composed and decomposed accents, are left to placeLink, which follows
//     no link whatever the names are.
//
// Before any comparison, a mount path or subPath with a ".." segment and an
// absolute subPath are refused with ErrInvalid, on every volume mount
// (checkMountSpelling).
//
// Two mounts at one path are not nested. They are refused
// (ErrMountPathConflict) when both are claims, they select different
// directories and one of them has a subPath: the containers share one rootfs,
// so the path can link to one of the two only, and a container would write into
// the other's directory. Two whole claims at one path are admitted, and the last
// link wins. Any other pair is not this check's to judge, nor is a volume mount that names no volume or an empty path. A host path is not
// placed in the rootfs at all, so it is skipped.
func CheckNesting(box *runtimev1.PodBox) error {
	volumes := make(map[string]*runtimev1.Volume, len(box.GetVolumes()))
	for _, v := range box.GetVolumes() {
		volumes[v.GetName()] = v
	}
	var mounts []nestMount
	for _, cs := range [][]*runtimev1.Container{box.GetInitContainers(), box.GetContainers()} {
		for _, c := range cs {
			for _, m := range c.GetVolumeMounts() {
				if err := checkMountSpelling(m); err != nil {
					return err
				}
				v, ok := volumes[m.GetName()]
				if !ok || v.GetHostPath() != nil || strings.TrimSpace(m.GetMountPath()) == "" {
					continue
				}
				n := nestMount{volume: m.GetName(), path: filepath.Join("/", m.GetMountPath())}
				switch {
				case v.GetPersistentVolumeClaim() != nil:
					sub, err := claimSubPath(m)
					if err != nil {
						return err
					}
					if err := checkSubPathPrintable(m); err != nil {
						return err
					}
					n.claim, n.subPath = v.GetPersistentVolumeClaim().GetClaimName(), sub
					n.linked = true
				case v.GetExpose() != nil, v.GetImage() != nil:
					n.linked = true
				}
				mounts = append(mounts, n)
			}
		}
	}
	for _, outer := range mounts {
		if !outer.linked {
			continue
		}
		for _, inner := range mounts {
			if strictlyUnderFold(inner.path, outer.path) {
				return fmt.Errorf("%w: %w: mount path %s (volume %s) is nested under %s (volume %s, a linked volume): a mount below it is refused",
					ErrInvalid, ErrNestedMount, inner.path, inner.volume, outer.path, outer.volume)
			}
			if claimConflict(outer, inner) {
				return fmt.Errorf("%w: %w: mount path %s is used for volume %s with subPath %q and for volume %s with subPath %q: the pod's containers share one file tree",
					ErrInvalid, ErrMountPathConflict, outer.path, outer.volume, outer.subPath, inner.volume, inner.subPath)
			}
		}
	}
	return nil
}

// claimConflict reports whether a and b are claim mounts at one path, compared as
// strictlyUnderFold does, that select different directories, at least one of
// them by a subPath.
func claimConflict(a, b nestMount) bool {
	if a.claim == "" || b.claim == "" || (a.subPath == "" && b.subPath == "") {
		return false
	}
	return strings.EqualFold(a.path, b.path) && (a.claim != b.claim || a.subPath != b.subPath)
}

// checkMountSpelling refuses (ErrInvalid) a mount path or subPath with a ".."
// segment, and an absolute subPath. The checks that compare mount paths clean
// them against "/", while a link is placed at the path joined to the rootfs; with
// a ".." the two can name different places, so the comparison would not be about
// the path that is used. A name that only contains dots, such as "..data", is
// kept.
func checkMountSpelling(m *runtimev1.VolumeMount) error {
	if hasDotDot(m.GetMountPath()) {
		return fmt.Errorf("%w: volume %q: mount path %q must not contain a %q segment", ErrInvalid, m.GetName(), m.GetMountPath(), "..")
	}
	return checkSubPathSpelling(m)
}

// checkSubPathSpelling is the subPath half of checkMountSpelling.
func checkSubPathSpelling(m *runtimev1.VolumeMount) error {
	if hasDotDot(m.GetSubPath()) {
		return fmt.Errorf("%w: %w: volume %q: subPath %q must not contain a %q segment", ErrInvalid, ErrSubPathInvalid, m.GetName(), m.GetSubPath(), "..")
	}
	if filepath.IsAbs(m.GetSubPath()) {
		return fmt.Errorf("%w: %w: volume %q: subPath %q must be relative", ErrInvalid, ErrSubPathInvalid, m.GetName(), m.GetSubPath())
	}
	return nil
}

// hasDotDot reports whether a segment of path, as written, is "..".
func hasDotDot(path string) bool {
	return slices.Contains(strings.Split(path, "/"), "..")
}

// strictlyUnderFold reports whether path is below prefix and not prefix itself,
// comparing segments as underFold does. Both are clean absolute paths.
func strictlyUnderFold(path, prefix string) bool {
	if path == "/" {
		return false
	}
	if prefix == "/" {
		return true
	}
	return strings.Count(path, "/") > strings.Count(prefix, "/") && underFold(path, prefix)
}

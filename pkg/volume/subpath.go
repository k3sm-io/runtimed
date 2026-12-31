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
	"io/fs"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/pathsafe"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// ErrSubPathNotPlain reports that a claim mount's subPath leads through a symlink
// or anything else that is not a directory, or ends at something other than a
// directory or a regular file. An error that wraps it also wraps ErrInvalid.
var ErrSubPathNotPlain = errors.New("subPath does not lead through plain directories in the claim")

// claimSubPath returns the part of its claim that m selects, clean and
// relative, or "" for the whole claim. A subPath that is absolute or has a ".."
// segment is ErrInvalid.
func claimSubPath(m *runtimev1.VolumeMount) (string, error) {
	if err := checkSubPathSpelling(m); err != nil {
		return "", err
	}
	if sub := filepath.Clean(m.GetSubPath()); sub != "." {
		return sub, nil
	}
	return "", nil
}

// planGrants fills in the GrantDirs of bindings, box's claim volumes, from the
// mounts of its containers. It reads no disk, so a subPath that names a file is
// listed as a directory until splitFileGrants.
//
// The decision is per claim, not per volume, because two volumes may name one
// claim. When every mount of a claim has a subPath, each of its volumes grants
// the subdirectories its own mounts select. When one mount takes the whole
// claim, or nothing mounts it, its volumes grant the claim's DataDir.
//
// This is not per-container confinement. A pod has one profile, so every
// container may reach the union of what the pod's containers mount: a container
// that mounts one subPath reaches the others, and an init container that mounts
// the whole claim opens all of it to every container.
func planGrants(box *runtimev1.PodBox, bindings []Binding) error {
	claims := make(map[string]string, len(bindings)) // volume name -> claim name
	for _, bd := range bindings {
		claims[bd.VolumeName] = bd.ClaimName
	}
	mounted := map[string]bool{}  // by claim name
	whole := map[string]bool{}    // by claim name
	subs := map[string][]string{} // by volume name
	for _, cs := range [][]*runtimev1.Container{box.GetInitContainers(), box.GetContainers()} {
		for _, c := range cs {
			for _, m := range c.GetVolumeMounts() {
				claim, ok := claims[m.GetName()]
				if !ok {
					continue
				}
				sub, err := claimSubPath(m)
				if err != nil {
					return err
				}
				mounted[claim] = true
				if sub == "" {
					whole[claim] = true
					continue
				}
				subs[m.GetName()] = append(subs[m.GetName()], sub)
			}
		}
	}
	for i := range bindings {
		bd := &bindings[i]
		if whole[bd.ClaimName] || !mounted[bd.ClaimName] {
			bd.GrantDirs = []string{bd.DataDir}
			continue
		}
		for _, sub := range subs[bd.VolumeName] {
			bd.GrantDirs = append(bd.GrantDirs, filepath.Join(bd.DataDir, sub))
		}
		slices.Sort(bd.GrantDirs)
		bd.GrantDirs = slices.Compact(bd.GrantDirs)
	}
	return nil
}

// splitFileGrants moves each of the bindings' GrantDirs that is a regular file in
// its claim to GrantFiles. It follows no link and changes nothing on disk. An
// entry that is missing, or is anything but a regular file, stays a directory
// grant.
func splitFileGrants(bindings []Binding) error {
	for i := range bindings {
		bd := &bindings[i]
		var dirs, files []string
		for _, p := range bd.GrantDirs {
			rel, err := filepath.Rel(bd.DataDir, p)
			if err != nil {
				return fmt.Errorf("claim %s: %w", bd.ClaimName, err)
			}
			file := false
			if rel != "." {
				if file, err = isClaimFile(bd.DataDir, rel); err != nil {
					return fmt.Errorf("inspect subPath %q of claim %s: %w", rel, bd.ClaimName, err)
				}
			}
			if file {
				files = append(files, p)
			} else {
				dirs = append(dirs, p)
			}
		}
		bd.GrantDirs, bd.GrantFiles = dirs, files
	}
	return nil
}

// isClaimFile reports whether sub, a clean relative path, is a regular file in
// the claim at dataDir, reached through plain directories.
func isClaimFile(dataDir, sub string) (bool, error) {
	claim, err := unix.Open(dataDir, pathsafe.DirFlags, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("open the claim directory: %w", err)
	}
	defer unix.Close(claim)
	parent, err := pathsafe.OpenDirFrom(claim, ".", filepath.Dir(sub), false, 0)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, pathsafe.ErrSymlinkedPath) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(parent)
	return isRegularAt(parent, filepath.Base(sub))
}

// isRegularAt reports whether name in the open directory dirfd is a regular
// file, without following a link. A missing name is false.
func isRegularAt(dirfd int, name string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	return uint32(st.Mode)&unix.S_IFMT == unix.S_IFREG, nil
}

// ensureSubPath makes sure sub, a clean relative path, is a directory or a
// regular file of the claim at dataDir. A regular file is accepted as the last
// component only, and is left as it is. Missing components, the last included,
// are created as directories with the claim directory's owner, group and
// permission bits, as the kubelet does.
//
// What is in a claim was written by pods, so the path is walked one descriptor
// at a time and no link in it is followed. A component that is a link is refused
// (ErrSubPathNotPlain) wherever it points, inside the claim too: the profile
// names the subPath by path, and the kernel judges an access by the path a
// link resolves to, so only a path without links is the one the profile grants. Another pod on the claim may still replace a component afterwards.
// That redirects the link, not the grant: the pod is judged by what its own
// profile allows at the new target.
//
// Errors name paths relative to the claim, never dataDir.
func ensureSubPath(dataDir, sub string) error {
	dir, err := unix.Open(dataDir, pathsafe.DirFlags, 0)
	if err != nil {
		return fmt.Errorf("open the claim directory: %w", err)
	}
	defer func() { unix.Close(dir) }()
	var claim unix.Stat_t
	if err := unix.Fstat(dir, &claim); err != nil {
		return fmt.Errorf("inspect the claim directory: %w", err)
	}
	names := strings.Split(sub, string(filepath.Separator))
	for i, name := range names {
		next, err := openOrCreateDir(dir, name, &claim)
		if err != nil {
			if errors.Is(err, pathsafe.ErrSymlinkedPath) {
				if i == len(names)-1 {
					file, statErr := isRegularAt(dir, name)
					if statErr != nil {
						return fmt.Errorf("subPath %q: %w", sub, statErr)
					}
					if file {
						return nil
					}
				}
				return fmt.Errorf("%w: %w: subPath %q: %w", ErrInvalid, ErrSubPathNotPlain, sub, err)
			}
			return fmt.Errorf("subPath %q: %w", sub, err)
		}
		unix.Close(dir)
		dir = next
	}
	return nil
}

// openOrCreateDir opens the directory name in the open directory parent without
// following a link. A missing one is created with the owner, group and
// permission bits of claim; one that exists is left as it is.
func openOrCreateDir(parent int, name string, claim *unix.Stat_t) (int, error) {
	fd, err := pathsafe.OpenDirFrom(parent, ".", name, false, 0)
	if !errors.Is(err, fs.ErrNotExist) {
		return fd, err
	}
	perm := uint32(claim.Mode) & 0o777
	mkErr := unix.Mkdirat(parent, name, perm)
	if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
		return -1, fmt.Errorf("create %s: %w", name, mkErr)
	}
	fd, err = pathsafe.OpenDirFrom(parent, ".", name, false, 0)
	if err != nil || mkErr != nil {
		return fd, err // mkErr is EEXIST: another pod's create made it first
	}
	if err := matchClaim(fd, perm, claim); err != nil {
		unix.Close(fd)
		_ = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR) // best effort: the error returned is the cause
		return -1, fmt.Errorf("give %s the claim's owner and mode: %w", name, err)
	}
	return fd, nil
}

// matchClaim gives the new directory fd the owner and group of claim, when they
// differ, and the permission bits perm, which the umask may have cut.
func matchClaim(fd int, perm uint32, claim *unix.Stat_t) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != claim.Uid || st.Gid != claim.Gid {
		if err := unix.Fchown(fd, int(claim.Uid), int(claim.Gid)); err != nil {
			return err
		}
	}
	return unix.Fchmod(fd, perm)
}

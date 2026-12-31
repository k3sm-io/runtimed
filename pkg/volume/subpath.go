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
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/pathsafe"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// ErrSubPathNotPlain reports that a claim mount's subPath leads through a symlink
// or anything else that is not a directory, or ends at something other than a
// directory or a regular file. An error that wraps it also wraps ErrInvalid.
var ErrSubPathNotPlain = errors.New("subPath does not lead through plain directories in the claim")

// ErrSubPathMissing reports that a claim mount's subPath is not in the claim and
// may not be created: the claim or the mount is read-only, or a container is
// starting in a pod that exists. An error that wraps it also wraps ErrInvalid.
var ErrSubPathMissing = errors.New("subPath does not exist in the claim; only a writable mount creates it, when the pod is created")

// ErrSubPathSpelling reports that a claim mount's subPath reaches an entry of the
// claim whose name differs from it in case or Unicode form. An error that wraps
// it also wraps ErrInvalid.
var ErrSubPathSpelling = errors.New("subPath differs from the name in the claim in letter case or Unicode form")

// ErrSubPathInvalid reports a subPath refused for its text alone: absolute, with
// a ".." segment, or with a character that is not printable. An error that wraps
// it also wraps ErrInvalid.
var ErrSubPathInvalid = errors.New("invalid subPath")

// ErrSubPathDirTooLarge reports that a directory of the claim on the way to a
// subPath has more than maxSpellingEntries entries and the subPath's name was
// not among those read. An error that wraps it also wraps ErrInvalid.
var ErrSubPathDirTooLarge = errors.New("a directory in the claim has too many entries to check the spelling of the subPath")

// maxSpellingEntries bounds how many entries of one directory checkEntryName
// reads. Pods write what is in a claim, and the check runs at every start.
const maxSpellingEntries = 65536

// ErrSubPathChanged reports that a claim mount's subPath was a file when the pod
// was created and is now a directory, or the reverse. An error that wraps it
// also wraps ErrInvalid.
var ErrSubPathChanged = errors.New("subPath changed between a file and a directory since the pod was created")

// ErrSubPathWalk reports that a system call failed on the way to a claim mount's
// subPath, such as a component this process may not open. Another pod on the
// claim can cause that, and so can the host, so an error that wraps it does not
// wrap ErrInvalid.
var ErrSubPathWalk = errors.New("the subPath could not be looked up in the claim")

// checkSubPathPrintable refuses (ErrInvalid) a subPath with a character a
// profile would not carry as written: one that is not printable, or bytes that
// are not UTF-8. The profile quotes paths with %q, which escapes exactly those,
// and the escapes are Go's, not the profile language's.
func checkSubPathPrintable(m *runtimev1.VolumeMount) error {
	notPrintable := func(r rune) bool { return !strconv.IsPrint(r) }
	if sp := m.GetSubPath(); !utf8.ValidString(sp) || strings.ContainsFunc(sp, notPrintable) {
		return fmt.Errorf("%w: %w: volume %q: subPath %q must contain only printable characters", ErrInvalid, ErrSubPathInvalid, m.GetName(), sp)
	}
	return nil
}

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
					return fmt.Errorf("%w: inspect subPath %q of claim %s: %w", ErrSubPathWalk, rel, bd.ClaimName, err)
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

// CheckMounts checks again, for a container about to start, or to be adopted,
// what Bind checked when the pod was created: that each claim subPath c mounts is
// still a path of plain directories, spelled as in the claim, and still the kind
// (file or directory) that bindings grant. It creates and changes nothing.
//
// The mount is a link by name, and a kubelet bind mount is not: another pod that
// may write the claim can put a symlink in the subPath's place, and this pod's
// writes then go to whatever its own profile allows at the link's target. The
// check finds such a change at a start. It does not prevent one made later.
func CheckMounts(bindings []Binding, c *runtimev1.Container) error {
	for _, m := range c.GetVolumeMounts() {
		for _, bd := range bindings {
			if bd.VolumeName != m.GetName() {
				continue
			}
			sub, err := claimSubPath(m)
			if err != nil {
				return err
			}
			if sub == "" {
				continue
			}
			file, err := ensureSubPath(bd.DataDir, sub, false)
			if err != nil {
				return fmt.Errorf("volume %q: %w", m.GetName(), err)
			}
			// Neither list names it when the whole claim is granted: then
			// either kind is covered.
			path := filepath.Join(bd.DataDir, sub)
			if (file && slices.Contains(bd.GrantDirs, path)) || (!file && slices.Contains(bd.GrantFiles, path)) {
				return fmt.Errorf("%w: %w: volume %q: subPath %q", ErrInvalid, ErrSubPathChanged, m.GetName(), sub)
			}
		}
	}
	return nil
}

// ensureSubPath makes sure sub, a clean relative path, is a directory or a
// regular file of the claim at dataDir, and reports whether it is a file. A
// regular file is accepted as the last component only, and is left as it is.
//
// With create set, missing components, the last included, are created as
// directories with the claim directory's owner, group and permission bits, as
// the kubelet does. Without it a missing component is ErrSubPathMissing.
//
// What is in a claim was written by pods, so the path is walked one descriptor
// at a time and no link in it is followed. A component that is a link is refused
// (ErrSubPathNotPlain) wherever it points, inside the claim too: the profile
// names the subPath by path, and the kernel judges an access by the path a
// link resolves to, so only a path without links is the one the profile grants.
// For the same reason each component must be spelled as its entry is on disk
// (ErrSubPathSpelling): the default APFS volume opens other spellings too.
//
// Another pod on the claim may still replace a component afterwards. That
// redirects the link, not the grant: the pod is judged by what its own profile
// allows at the new target. CheckMounts looks again at each start.
//
// Every error wraps either ErrInvalid, for a refusal, or ErrSubPathWalk, for a
// system call that failed. Errors name paths relative to the claim, never dataDir.
func ensureSubPath(dataDir, sub string, create bool) (file bool, err error) {
	defer func() {
		if err != nil && !errors.Is(err, ErrInvalid) {
			err = fmt.Errorf("%w: %w", ErrSubPathWalk, err)
		}
	}()
	dir, err := unix.Open(dataDir, pathsafe.DirFlags, 0)
	if err != nil {
		return false, fmt.Errorf("open the claim directory: %w", err)
	}
	defer func() { unix.Close(dir) }()
	var claim unix.Stat_t
	if err := unix.Fstat(dir, &claim); err != nil {
		return false, fmt.Errorf("inspect the claim directory: %w", err)
	}
	names := strings.Split(sub, string(filepath.Separator))
	for i, name := range names {
		next, created, err := openOrCreateDir(dir, name, &claim, create)
		switch {
		case errors.Is(err, pathsafe.ErrSymlinkedPath):
			regular := false
			if i == len(names)-1 {
				var statErr error
				if regular, statErr = isRegularAt(dir, name); statErr != nil {
					return false, fmt.Errorf("subPath %q: %w", sub, statErr)
				}
			}
			if !regular {
				return false, fmt.Errorf("%w: %w: subPath %q: %w", ErrInvalid, ErrSubPathNotPlain, sub, err)
			}
			return true, checkEntryName(dir, name, sub, maxSpellingEntries)
		case !create && errors.Is(err, fs.ErrNotExist):
			return false, fmt.Errorf("%w: %w: subPath %q", ErrInvalid, ErrSubPathMissing, sub)
		case err != nil:
			return false, fmt.Errorf("subPath %q: %w", sub, err)
		}
		if !created {
			if err := checkEntryName(dir, name, sub, maxSpellingEntries); err != nil {
				unix.Close(next)
				return false, err
			}
		}
		unix.Close(dir)
		dir = next
	}
	return false, nil
}

// checkEntryName returns ErrSubPathSpelling unless the open directory dirfd has
// an entry whose name is name, byte for byte. The caller has just opened name
// there, so an entry with another name is what the filesystem took it for. When
// the directory has more than limit entries and name is not among those read,
// the answer is not known and it returns ErrSubPathDirTooLarge.
func checkEntryName(dirfd int, name, sub string, limit int) error {
	d, err := openForListing(dirfd)
	if err != nil {
		return fmt.Errorf("list the claim for subPath %q: %w", sub, err)
	}
	defer d.Close()
	for seen := 0; ; {
		names, err := d.Readdirnames(min(256, limit+1-seen))
		if slices.Contains(names, name) {
			return nil
		}
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: %w: subPath %q", ErrInvalid, ErrSubPathSpelling, sub)
		}
		if err != nil {
			return fmt.Errorf("list the claim for subPath %q: %w", sub, err)
		}
		if seen += len(names); seen > limit {
			return fmt.Errorf("%w: %w: subPath %q: more than %d entries beside %q", ErrInvalid, ErrSubPathDirTooLarge, sub, limit, name)
		}
	}
}

// openForListing opens the directory dirfd again, so that listing it moves no
// offset of the caller's descriptor. The caller closes the result.
func openForListing(dirfd int) (*os.File, error) {
	fd, err := unix.Openat(dirfd, ".", pathsafe.DirFlags, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "."), nil
}

// openOrCreateDir opens the directory name in the open directory parent without
// following a link, and reports whether it created it. With create set, a
// missing one is created with the owner, group and permission bits of claim;
// one that exists is left as it is.
func openOrCreateDir(parent int, name string, claim *unix.Stat_t, create bool) (fd int, created bool, err error) {
	fd, err = pathsafe.OpenDirFrom(parent, ".", name, false, 0)
	if !create || !errors.Is(err, fs.ErrNotExist) {
		return fd, false, err
	}
	perm := uint32(claim.Mode) & 0o777
	mkErr := unix.Mkdirat(parent, name, perm)
	if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
		return -1, false, fmt.Errorf("create %s: %w", name, mkErr)
	}
	fd, err = pathsafe.OpenDirFrom(parent, ".", name, false, 0)
	if err != nil || mkErr != nil {
		return fd, false, err // mkErr is EEXIST: another pod's create made it first
	}
	if err := matchClaim(fd, perm, claim); err != nil {
		unix.Close(fd)
		_ = unix.Unlinkat(parent, name, unix.AT_REMOVEDIR) // best effort: the error returned is the cause
		return -1, false, fmt.Errorf("give %s the claim's owner and mode: %w", name, err)
	}
	return fd, true, nil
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

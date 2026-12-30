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
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/pathsafe"
)

// ErrMountPathNotPlain reports that a directory on the way to a mount path, or
// the pod rootfs itself, is a symlink or not a directory, so the volume's link
// cannot be placed there. An error that wraps it also wraps ErrInvalid.
var ErrMountPathNotPlain = errors.New("mount path does not lead through plain directories")

// placeLink makes rel, a clean path below rootfs, a symlink to target.
//
// rootfs is the daemon's own path and is opened by path, refused if its last
// component is a link. The parents of rel are then opened from it one component
// at a time without following a link (pathsafe.OpenDirFrom), created 0755 (under
// the umask) when missing, and refused with ErrMountPathNotPlain when one is a
// link or not a directory. The entry itself is examined, replaced and created
// relative to the parent's descriptor:
//
//   - nothing there: the link is created;
//   - a symlink, whatever it points at: it is unlinked and created again (an
//     idempotent re-bind), and what it pointed at is not touched;
//   - a directory, a file or anything else: ErrInvalid, and it is left as it was.
//
// Errors name paths as the pod sees them, never target or rootfs.
func placeLink(rootfs, rel, target string) error {
	podPath := filepath.Join("/", rel)
	if err := os.MkdirAll(rootfs, 0o755); err != nil {
		return fmt.Errorf("create pod rootfs: %w", withoutPath(err))
	}
	root, err := unix.Open(rootfs, pathsafe.DirFlags, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			return fmt.Errorf("%w: %w: the pod rootfs: %w", ErrInvalid, ErrMountPathNotPlain, err)
		}
		return fmt.Errorf("open pod rootfs: %w", err)
	}
	defer unix.Close(root)

	parent, err := pathsafe.OpenDirFrom(root, "/", filepath.Dir(rel), true, 0o755)
	if err != nil {
		if errors.Is(err, pathsafe.ErrSymlinkedPath) {
			return fmt.Errorf("%w: %w: %w", ErrInvalid, ErrMountPathNotPlain, err)
		}
		return fmt.Errorf("open the parent of mount path %s: %w", podPath, err)
	}
	defer unix.Close(parent)

	name := filepath.Base(rel)
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if uint32(st.Mode)&unix.S_IFMT != unix.S_IFLNK {
			return fmt.Errorf("%w: mount path %s already exists and is not a symlink", ErrInvalid, podPath)
		}
		if err := unix.Unlinkat(parent, name, 0); err != nil {
			return fmt.Errorf("replace the link at mount path %s: %w", podPath, err)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("lstat mount path %s: %w", podPath, err)
	}
	if err := unix.Symlinkat(target, parent, name); err != nil {
		return fmt.Errorf("create the link at mount path %s: %w", podPath, err)
	}
	return nil
}

// withoutPath returns the cause of an *fs.PathError, dropping the path it names,
// and any other error unchanged.
func withoutPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

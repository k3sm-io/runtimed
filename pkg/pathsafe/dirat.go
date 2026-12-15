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

package pathsafe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// DirFlags opens a directory for a descriptor-relative walk: never through a
// symlink, never blocking, never as a controlling terminal, closed on exec.
const DirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC

// OpenDirFrom opens rel below the open directory dirfd one component at a time,
// each with O_NOFOLLOW relative to the directory above it, and returns the
// last one's descriptor (the caller closes it; dirfd stays the caller's). It is
// the handle-held counterpart of RefuseSymlinkedPath: what it returns IS the
// directory the walk reached, whatever a name along the way means afterwards.
//
// A component that is a symlink or anything but a directory is refused with
// ErrSymlinkedPath, wrapping unix.ELOOP for a symlink and unix.ENOTDIR for
// anything else, and a ".." with ErrPathOutsideRoot. A missing component is
// created with mode when create is set (subject to the umask), and otherwise
// returned as an error satisfying errors.Is(err, fs.ErrNotExist). basePath is
// dirfd's path, for messages only. An empty or "." rel returns a new
// descriptor for dirfd itself.
func OpenDirFrom(dirfd int, basePath, rel string, create bool, mode uint32) (int, error) {
	fd, err := unix.Openat(dirfd, ".", DirFlags, 0)
	if err != nil {
		return -1, fmt.Errorf("open %s: %w", basePath, err)
	}
	cur := basePath
	for _, c := range strings.Split(filepath.Clean(rel), string(filepath.Separator)) {
		if c == "" || c == "." {
			continue
		}
		if c == ".." {
			unix.Close(fd)
			return -1, fmt.Errorf("%w: %q leaves %s", ErrPathOutsideRoot, rel, basePath)
		}
		cur = filepath.Join(cur, c)
		next, err := openChildDir(fd, c, create, mode)
		unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("%s: %w", cur, err)
		}
		fd = next
	}
	return fd, nil
}

// openChildDir opens the directory name under dirfd without following a link,
// creating it first when it is missing and create is set.
func openChildDir(dirfd int, name string, create bool, mode uint32) (int, error) {
	fd, err := unix.Openat(dirfd, name, DirFlags, 0)
	if errors.Is(err, unix.ENOENT) && create {
		if err = unix.Mkdirat(dirfd, name, mode); err == nil || errors.Is(err, unix.EEXIST) {
			fd, err = unix.Openat(dirfd, name, DirFlags, 0)
		}
	}
	switch {
	case err == nil:
		return fd, nil
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOTDIR):
		// Darwin answers ENOTDIR for a symlink opened O_DIRECTORY|O_NOFOLLOW
		// as for a file, so the entry is examined to say which it is: the
		// error wraps unix.ELOOP for a link and unix.ENOTDIR otherwise.
		var st unix.Stat_t
		if unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && uint32(st.Mode)&unix.S_IFMT == unix.S_IFLNK {
			return -1, fmt.Errorf("%w: a symlink: %w", ErrSymlinkedPath, unix.ELOOP)
		}
		return -1, fmt.Errorf("%w: not a directory: %w", ErrSymlinkedPath, unix.ENOTDIR)
	default:
		return -1, err
	}
}

// TreeBounds bounds a RemoveTreeAt. Depth is how many directories deep the
// removal may go, counting name itself as 1, and must be positive; Entries is
// how many entries (files, links and directories, name included) it may
// remove, 0 for no bound.
//
// Unlock lets the removal take a tree its owner made read-only, which a
// process that is not root otherwise cannot empty: each directory is given
// owner rwx before its entries are removed, and the user immutable and
// append-only flags are cleared from a directory and from a regular file with
// a single link. Every change goes through a descriptor opened with
// O_NOFOLLOW and checked to be the entry the walk recorded, or, for a
// directory that cannot be opened, through fchmodat with AT_SYMLINK_NOFOLLOW
// after the same check (openDirForRemoval names the race that leaves), so it
// never reaches through a link. A file with a
// second link keeps its flags, since the other link may be outside the tree;
// its unlink then fails and is reported. Unlocking is best effort: a change
// the kernel refuses is left to the removal that follows to report.
//
// Unlock also keeps the removal on one device: every entry must be on the
// device name itself is on, so a directory with another mounted there is
// neither entered, changed nor removed; the removal stops at it with
// ErrCrossDevice, naming it, and leaves it in place.
type TreeBounds struct {
	Depth, Entries int
	Unlock         bool

	// devOf is the device check's seam: the device an entry's stat names.
	// Nil is the stat's own st_dev; a test sets it, because a mount point is
	// not a unit-test fixture.
	devOf func(st *unix.Stat_t) uint64
	// guard is shared by every subtree of a verified removal.
	guard *removalGuard
}

// ErrTreeTooLarge is returned by RemoveTreeAt when the tree passes its
// TreeBounds. What was not yet removed is left on disk.
var ErrTreeTooLarge = errors.New("tree is larger than its bound")

// ErrCrossDevice is returned by RemoveTreeAt with Unlock when the tree holds
// an entry on another device than its root (a mount point). That entry and
// what is below it are left on disk.
var ErrCrossDevice = errors.New("tree crosses onto another device")

// stDev is the device an entry's stat names.
func stDev(st *unix.Stat_t) uint64 { return uint64(st.Dev) }

// removalGuard enforces the runtime deadline and remaining logical bytes.
type removalGuard struct {
	ctx       context.Context
	dev       uint64
	remaining int64
}

func (g *removalGuard) charge(st *unix.Stat_t) error {
	if g == nil {
		return nil
	}
	if err := g.ctx.Err(); err != nil {
		return err
	}
	if uint32(st.Mode)&unix.S_IFMT == unix.S_IFREG {
		if st.Size < 0 || st.Size > g.remaining {
			return ErrTreeTooLarge
		}
		g.remaining -= st.Size
	}
	return nil
}

// RemoveVerifiedTreeAt keeps the checked directory open while emptying it.
// A rename cannot redirect the walk. If the name changes, leave it alone.
// Cancellation or growth past the measured size can leave a partial tree.
func RemoveVerifiedTreeAt(ctx context.Context, parent int, name string, want unix.Stat_t, limit int64, b TreeBounds) error {
	if limit < 0 || b.Depth < 2 || !b.Unlock || name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return unix.EINVAL
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var pst unix.Stat_t
	if err := unix.Fstat(parent, &pst); err != nil {
		return err
	}
	if pst.Dev != want.Dev {
		return ErrCrossDevice
	}
	fd, err := unix.Openat(parent, name, DirFlags, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var got unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil {
		return err
	}
	if !sameDir(&got, &want) || got.Ctim != want.Ctim {
		return ErrSymlinkedPath
	}
	if err := unlockDir(fd, &want); err != nil {
		return err
	}
	b.Depth--
	b.guard = &removalGuard{ctx: ctx, dev: stDev(&want), remaining: limit}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		batch, err := unix.Openat(fd, ".", DirFlags, 0)
		if err != nil {
			return err
		}
		d := os.NewFile(uintptr(batch), name)
		names, err := d.Readdirnames(removeBatch)
		_ = d.Close()
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if len(names) == 0 {
			break
		}
		for _, child := range names {
			if err := RemoveTreeAt(fd, child, b); err != nil {
				return err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Fstatat(parent, name, &got, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if !sameDir(&got, &want) {
		return ErrSymlinkedPath
	}
	return unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
}

// stepOpts carries the choices for one walk.
type stepOpts struct {
	guard  *removalGuard
	unlock bool
	// onDev, when set, reports whether an entry is on the tree's device.
	onDev func(st *unix.Stat_t) bool
}

// crossDevice reports an entry the device guard refuses, as ErrCrossDevice.
func (o stepOpts) crossDevice(st *unix.Stat_t, name string) error {
	if o.onDev == nil || o.onDev(st) {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrCrossDevice, name)
}

// removeBatch is how many names RemoveTreeAt reads from a directory at once.
const removeBatch = 256

// RemoveTreeAt removes name and everything below it, relative to the open
// directory dirfd. It never follows a link: a link is unlinked as a link, and
// each directory is opened with O_NOFOLLOW relative to its parent's
// descriptor, so a component swapped for a link while it runs is refused
// rather than descended. A name that is not there is not an error.
//
// It is iterative and holds a small, constant number of descriptors whatever
// the tree's shape: it keeps the path from name to the directory it is
// emptying as names, re-opens that directory from dirfd one component at a
// time for each step, reads at most removeBatch names, unlinks the
// non-directories among them and descends into the first directory. A tree
// deeper or larger than b stops it with ErrTreeTooLarge, the rest left on
// disk. Entries found gone while it runs count too, so the number of steps
// is bounded by Entries times Depth however the tree changes underneath.
func RemoveTreeAt(dirfd int, name string, b TreeBounds) error {
	if b.Depth < 1 {
		return fmt.Errorf("remove %s: no depth bound", name)
	}
	opts := stepOpts{unlock: b.Unlock, guard: b.guard}
	if b.Unlock {
		var root unix.Stat_t
		if err := unix.Fstatat(dirfd, name, &root, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			return fmt.Errorf("remove %s: %w", name, err)
		}
		devOf := b.devOf
		if devOf == nil {
			devOf = stDev
		}
		rootDev := devOf(&root)
		if b.guard != nil && rootDev != b.guard.dev {
			return ErrCrossDevice
		}
		opts.onDev = func(st *unix.Stat_t) bool { return devOf(st) == rootDev }
	}
	path := []string{name}
	removed := 0
	count := func() error {
		if removed++; b.Entries > 0 && removed > b.Entries {
			return fmt.Errorf("%w: more than %d entries under %s", ErrTreeTooLarge, b.Entries, name)
		}
		return nil
	}
	for len(path) > 0 {
		if b.guard != nil {
			if err := b.guard.ctx.Err(); err != nil {
				return err
			}
		}
		pfd, err := openPathAt(dirfd, path[:len(path)-1], b.guard)
		if errors.Is(err, unix.ENOENT) {
			// An ancestor went away while this ran; what was below it went
			// with it. Counted like a removal, so a pod racing names in and
			// out cannot keep the loop going.
			if err := count(); err != nil {
				return err
			}
			path = path[:len(path)-1]
			continue
		}
		if err != nil {
			return fmt.Errorf("remove %s: %w", strings.Join(path, "/"), err)
		}
		leaf := path[len(path)-1]
		sub, done, err := removeStep(pfd, leaf, opts, count)
		unix.Close(pfd)
		if err != nil {
			return fmt.Errorf("remove %s: %w", strings.Join(path, "/"), err)
		}
		switch {
		case done:
			path = path[:len(path)-1]
		case sub != "":
			if len(path)+1 > b.Depth {
				return fmt.Errorf("%w: %s nests more than %d deep", ErrTreeTooLarge, name, b.Depth)
			}
			path = append(path, sub)
		}
	}
	return nil
}

// removeStep makes one step of RemoveTreeAt on leaf, an entry of the open
// directory pfd: a non-directory is unlinked (done); a directory has up to
// removeBatch of its non-directory entries unlinked and returns its first
// subdirectory to descend into, or, empty, is removed itself (done).
// Every removal, and every entry found gone, is counted, so each step that
// does not descend counts at least once. An entry on another device than the
// tree's (o.onDev) is refused before anything is done to it or below it.
func removeStep(pfd int, leaf string, o stepOpts, count func() error) (sub string, done bool, err error) {
	unlock := o.unlock
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", true, count()
		}
		return "", false, err
	}
	if err := o.crossDevice(&st, leaf); err != nil {
		return "", false, err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		if err := count(); err != nil {
			return "", false, err
		}
		if err := o.guard.charge(&st); err != nil {
			return "", false, err
		}
		if unlock {
			unlockFile(pfd, leaf, &st)
		}
		if err := unix.Unlinkat(pfd, leaf, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return "", false, err
		}
		return "", true, nil
	}
	fd, err := openDirForRemoval(pfd, leaf, &st, unlock)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", true, count()
		}
		return "", false, err
	}
	d := os.NewFile(uintptr(fd), leaf)
	names, rerr := d.Readdirnames(removeBatch)
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		d.Close()
		return "", false, rerr
	}
	for _, n := range names {
		var cst unix.Stat_t
		if err := unix.Fstatat(fd, n, &cst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				if err := count(); err != nil {
					d.Close()
					return "", false, err
				}
				continue
			}
			d.Close()
			return "", false, err
		}
		if err := o.crossDevice(&cst, n); err != nil {
			d.Close()
			return "", false, err
		}
		if uint32(cst.Mode)&unix.S_IFMT == unix.S_IFDIR {
			d.Close()
			return n, false, nil
		}
		if err := count(); err != nil {
			d.Close()
			return "", false, err
		}
		if err := o.guard.charge(&cst); err != nil {
			d.Close()
			return "", false, err
		}
		if unlock {
			unlockFile(fd, n, &cst)
		}
		if err := unix.Unlinkat(fd, n, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			d.Close()
			return "", false, err
		}
	}
	d.Close()
	if len(names) > 0 {
		return "", false, nil // more may follow; the next step reads again
	}
	if err := count(); err != nil {
		return "", false, err
	}
	if err := o.guard.charge(&st); err != nil {
		return "", false, err
	}
	if err := unix.Unlinkat(pfd, leaf, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return "", false, err
	}
	return "", true, nil
}

// ownerRWX is the permission a directory needs for its owner to list,
// search and empty it.
const ownerRWX = 0o700

// openDirForRemoval opens the directory leaf under pfd for RemoveTreeAt; st
// is the walk's Fstatat of leaf (not following a link). With unlock set:
//
//   - a directory that cannot be opened for lack of permission (mode 000:
//     opening a directory for reading needs read permission on it, which no
//     descriptor-relative open avoids) is first Fstatat'd again and must still
//     be a directory with the dev and inode the walk recorded; only then is it
//     given owner rwx (its own mode plus 0700) through fchmodat with
//     AT_SYMLINK_NOFOLLOW, and opened again. That chmod acts on a name, so a
//     race remains between the re-check and the chmod: a process that can
//     still write the parent could swap the name in that window for a hard
//     link to a file it may link, which would gain owner rwx. RemoveTreeAt's
//     callers remove trees whose writers have stopped, which closes it in
//     practice;
//   - the opened directory must be the one the walk recorded (dev and inode),
//     or it is refused with ErrSymlinkedPath; it is then unlocked through its
//     descriptor (unlockDir).
func openDirForRemoval(pfd int, leaf string, st *unix.Stat_t, unlock bool) (int, error) {
	fd, err := unix.Openat(pfd, leaf, DirFlags, 0)
	if !unlock {
		return fd, err
	}
	if errors.Is(err, unix.EACCES) {
		var now unix.Stat_t
		if serr := unix.Fstatat(pfd, leaf, &now, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
			return -1, serr
		}
		if !sameDir(&now, st) {
			return -1, fmt.Errorf("%w: %s changed during the removal", ErrSymlinkedPath, leaf)
		}
		if unix.Fchmodat(pfd, leaf, uint32(now.Mode)&0o7777|ownerRWX, unix.AT_SYMLINK_NOFOLLOW) == nil {
			fd, err = unix.Openat(pfd, leaf, DirFlags, 0)
		}
	}
	if err != nil {
		return -1, err
	}
	if err := unlockDir(fd, st); err != nil {
		unix.Close(fd)
		return -1, fmt.Errorf("%s: %w", leaf, err)
	}
	return fd, nil
}

// sameDir reports whether a and b describe the same directory: both
// directories, same device and inode.
func sameDir(a, b *unix.Stat_t) bool {
	return uint32(a.Mode)&unix.S_IFMT == unix.S_IFDIR && uint32(b.Mode)&unix.S_IFMT == unix.S_IFDIR &&
		a.Dev == b.Dev && a.Ino == b.Ino
}

// unlockDir clears the user lock flags of the open directory fd and gives
// its owner rwx, so its entries can be removed. fd must be the directory the
// walk recorded as want (dev and inode), or nothing is changed and it is
// refused with ErrSymlinkedPath. Otherwise best effort: a refused change
// surfaces as the removal's own error.
func unlockDir(fd int, want *unix.Stat_t) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if !sameDir(&st, want) {
		return fmt.Errorf("%w: the directory changed during the removal", ErrSymlinkedPath)
	}
	clearLockFlags(fd, &st)
	if mode := uint32(st.Mode); mode&ownerRWX != ownerRWX {
		_ = unix.Fchmod(fd, mode&0o7777|ownerRWX) // best effort, see above
	}
	return nil
}

// openPathAt opens the directory reached from dirfd through names, each
// opened with O_NOFOLLOW relative to the one before; no names opens dirfd
// itself. A component that is a link or not a directory is refused.
func openPathAt(dirfd int, names []string, guard *removalGuard) (int, error) {
	fd, err := unix.Openat(dirfd, ".", DirFlags, 0)
	if err != nil {
		return -1, err
	}
	for _, n := range names {
		next, err := openChildDir(fd, n, false, 0)
		if err == nil && guard != nil {
			var st unix.Stat_t
			err = unix.Fstat(next, &st)
			if err == nil && stDev(&st) != guard.dev {
				err = ErrCrossDevice
			}
			if err != nil {
				unix.Close(next)
			}
		}
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

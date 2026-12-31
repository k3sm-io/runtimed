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
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/pathsafe"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// ErrOldSubPathLayout reports that the mount path of a claim subPath is a
// directory in the pod's kept rootfs that holds more than the link an earlier
// version placed there, so it cannot make way for the link that belongs there.
var ErrOldSubPathLayout = errors.New("the pod's directory holds files at the mount path of a claim subPath")

// ClearOldSubPathLinks removes, from the rootfs of a pod that is being created
// again, what an earlier version left at the mount path of a claim subPath: it
// linked the claim's root at mountPath/subPath, so mountPath is a directory
// there, where Bind now places a link.
//
// It removes an empty directory at the mount path, or one that holds nothing but
// the directories of the subPath and that link, and nothing else. A link that
// does not point at the claim's directory, or any other entry, is something the
// pod wrote: it is ErrOldSubPathLayout, and then no mount path is touched. A
// mount path that is missing, a link, or not reached through plain directories
// is left for Bind to judge.
//
// It must run before anything is rendered into rootfs, so that an empty
// directory at the mount path is never another volume's, and with no process of
// the pod alive. It walks by descriptor and follows no link.
func (b *Binder) ClearOldSubPathLinks(box *runtimev1.PodBox, rootfs string) error {
	bindings, err := b.Plan(box)
	if err != nil {
		return err
	}
	dataDirs := make(map[string]string, len(bindings)) // volume name -> claim dir
	for _, bd := range bindings {
		dataDirs[bd.VolumeName] = bd.DataDir
	}
	root, err := unix.Open(filepath.Clean(rootfs), pathsafe.DirFlags, 0)
	if err != nil {
		if notPlainOrMissing(err) {
			return nil
		}
		return fmt.Errorf("open pod rootfs: %w", err)
	}
	defer unix.Close(root)

	// Every mount is judged before the first is cleared.
	for _, remove := range []bool{false, true} {
		for _, cs := range [][]*runtimev1.Container{box.GetInitContainers(), box.GetContainers()} {
			for _, c := range cs {
				for _, m := range c.GetVolumeMounts() {
					dataDir, ok := dataDirs[m.GetName()]
					if !ok {
						continue
					}
					sub, err := claimSubPath(m)
					if err != nil {
						return err
					}
					mountPath := filepath.Join("/", m.GetMountPath())
					if sub == "" || mountPath == "/" {
						continue
					}
					if err := clearOldMount(root, mountPath, sub, dataDir, remove); err != nil {
						return fmt.Errorf("mount path %s of volume %q: %w", mountPath, m.GetName(), err)
					}
				}
			}
		}
	}
	return nil
}

// clearOldMount judges, and with remove set clears, one mount path below the
// open rootfs root.
func clearOldMount(root int, mountPath, sub, dataDir string, remove bool) error {
	parent, err := pathsafe.OpenDirFrom(root, "/", strings.TrimPrefix(filepath.Dir(mountPath), "/"), false, 0)
	if err != nil {
		if notPlainOrMissing(err) {
			return nil
		}
		return err
	}
	defer unix.Close(parent)
	name := filepath.Base(mountPath)
	var st unix.Stat_t
	if err := unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	switch uint32(st.Mode) & unix.S_IFMT {
	case unix.S_IFLNK:
		return nil
	case unix.S_IFDIR:
		return clearOldChain(parent, name, strings.Split(sub, string(filepath.Separator)), dataDir, remove)
	}
	return ErrOldSubPathLayout
}

// clearOldChain judges the directory name in the open directory parent: it must
// be empty or hold rest[0] alone, which is the next directory of the chain or,
// when it is the last of rest, a link to dataDir. With remove set it removes
// them, innermost first. A removal takes empty directories only, so an entry
// made meanwhile fails it.
func clearOldChain(parent int, name string, rest []string, dataDir string, remove bool) error {
	dir, err := pathsafe.OpenDirFrom(parent, ".", name, false, 0)
	if err != nil {
		if errors.Is(err, pathsafe.ErrSymlinkedPath) {
			return ErrOldSubPathLayout
		}
		return err
	}
	defer unix.Close(dir)
	d, err := openForListing(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	switch {
	case len(names) == 0:
	case len(names) > 1 || names[0] != rest[0]:
		return ErrOldSubPathLayout
	case len(rest) > 1:
		if err := clearOldChain(dir, rest[0], rest[1:], dataDir, remove); err != nil {
			return err
		}
	default:
		if err := clearOldLink(dir, rest[0], dataDir, remove); err != nil {
			return err
		}
	}
	if remove {
		return unix.Unlinkat(parent, name, unix.AT_REMOVEDIR)
	}
	return nil
}

// clearOldLink judges, and with remove set removes, the entry name in the open
// directory dir: it must be a link to exactly dataDir.
func clearOldLink(dir int, name, dataDir string, remove bool) error {
	buf := make([]byte, len(dataDir)+1) // one more, to tell a longer target
	n, err := unix.Readlinkat(dir, name, buf)
	if errors.Is(err, unix.EINVAL) {
		return ErrOldSubPathLayout // not a link
	}
	if err != nil {
		return err
	}
	if string(buf[:n]) != dataDir {
		return ErrOldSubPathLayout
	}
	if remove {
		return unix.Unlinkat(dir, name, 0)
	}
	return nil
}

// notPlainOrMissing reports whether err says that a directory is missing, or
// that a link or a file is in its place.
func notPlainOrMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, pathsafe.ErrSymlinkedPath) ||
		errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR)
}

//go:build darwin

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

import "golang.org/x/sys/unix"

// The BSD file flags the Unlock option clears. Linux and the other platforms
// this package also builds for (the guest init is cross-built for linux) have
// no such flags in their stat, so this half of the unlock is darwin-only
// (dirat_other.go is the no-op).

// userLockFlags are the file flags an owner may set that stop an entry, or
// the entries of a directory, from being removed: uchg and uappnd.
const userLockFlags = unix.UF_IMMUTABLE | unix.UF_APPEND

// clearLockFlags clears the user lock flags of the open directory fd, which
// st (its Fstat) describes. Best effort, as unlockDir is.
func clearLockFlags(fd int, st *unix.Stat_t) {
	if st.Flags&userLockFlags != 0 {
		_ = unix.Fchflags(fd, int(st.Flags&^userLockFlags)) // best effort, see unlockDir
	}
}

// unlockFile clears the user lock flags of name under dirfd, which st (its
// Fstatat without following) describes, so it can be unlinked. Only a regular
// file with a single link is changed, through a descriptor opened with
// O_NOFOLLOW and checked to be the same file st describes: a second link may
// be outside the tree, and its flags are not this removal's to clear. Best
// effort: a file left locked fails its unlink, which reports it.
func unlockFile(dirfd int, name string, st *unix.Stat_t) {
	if st.Flags&userLockFlags == 0 || uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		return
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	var fst unix.Stat_t
	if unix.Fstat(fd, &fst) != nil || fst.Dev != st.Dev || fst.Ino != st.Ino || fst.Nlink != 1 {
		return
	}
	_ = unix.Fchflags(fd, int(fst.Flags&^userLockFlags)) // best effort, see above
}

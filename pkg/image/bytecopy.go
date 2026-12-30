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

package image

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// byteCopyFrom copies the open file in to name inside the open directory dir,
// preserving permission bits. name must not exist; a link at name is refused,
// never followed.
//
// On a copy or close error the partial file is removed: MaterializeTree keeps
// any regular file it finds, so a truncated one would stay in the tree. The
// removal is an unlinkat(2) of name relative to dir, like the create, so it
// resolves no path, follows no link, and never removes a directory swapped in
// at name.
func byteCopyFrom(in, dir *os.File, name string) error {
	info, err := in.Stat()
	if err != nil {
		return err
	}
	dirfd := int(dir.Fd())
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(info.Mode().Perm()))
	if err != nil {
		return &os.PathError{Op: "openat", Path: filepath.Join(dir.Name(), name), Err: err}
	}
	out := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), name))
	_, err = copyContent(out, in)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		return nil
	}
	if uerr := unix.Unlinkat(dirfd, name, 0); uerr != nil && !errors.Is(uerr, unix.ENOENT) {
		return errors.Join(err, &os.PathError{Op: "unlinkat", Path: out.Name(), Err: uerr})
	}
	return err
}

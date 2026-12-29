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
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// OpenRootNoFollow opens the directory dir as an os.Root without following a
// link at dir's last component, which os.OpenRoot alone would follow. It is for
// a root whose own name an untrusted writer can replace, such as a pod's rootfs.
// A link there, or a directory swapped in while it is being opened, fails with
// ErrSymlinkedPath. The components above the last are the caller's to trust.
func OpenRootNoFollow(dir string) (*os.Root, error) {
	return openRootNoFollow(dir, nil)
}

// openRootNoFollow is OpenRootNoFollow with a hook run between its two opens,
// which tests use to swap dir in exactly that window. The standard library has
// no os.Root constructor that refuses a link or takes a descriptor, so the
// directory is opened without following one first and the Root must then hold
// that same directory.
func openRootNoFollow(dir string, betweenOpens func()) (*os.Root, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		// Darwin and Linux differ on the errno for a link here, so ask lstat.
		if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s is a link: %w", ErrSymlinkedPath, dir, err)
		}
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only directory handle
	if betweenOpens != nil {
		betweenOpens()
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	want, err := f.Stat()
	if err == nil {
		err = SameRoot(root, want)
	}
	if err != nil {
		return nil, errors.Join(err, root.Close())
	}
	return root, nil
}

// SameRoot fails with ErrSymlinkedPath unless root holds the directory want
// describes.
func SameRoot(root *os.Root, want fs.FileInfo) error {
	got, err := root.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(got, want) {
		return fmt.Errorf("%w: %s was replaced by another directory", ErrSymlinkedPath, root.Name())
	}
	return nil
}

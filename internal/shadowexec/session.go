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

package shadowexec

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"k3sm.io/runtimed/pkg/shadowset"
)

// The interposer's rebase configuration, which the runtime puts in a
// container's environment beside DirEnv.
const (
	rootfsEnv = "K3SM_ROOTFS"
	mountsEnv = "K3SM_MOUNT_PATHS"
)

// ErrNoCopy reports an exec of a host binary that cannot work in a pod without
// its re-signed copy (shadowset.IsRequired) on a node with no usable copy.
var ErrNoCopy = errors.New("the node has no usable re-signed copy of it, and the original cannot work in a pod; run sudo k3sm install on the node")

// Session is the exec rewrite of one exec session, configured from the
// session's environment exactly as the interposer configures itself. The exec
// shim starts with an empty environment, so no interposer is loaded in it, and
// it applies the first exec's rewrite itself: without that, a session of
// /bin/sh runs the host binary, which dyld gives no DYLD_* variables.
type Session struct {
	dir    string
	rebase func(string) string
	lstat  func(string) (Stat, error)
}

// ForSession reads a session's rewrite configuration through getenv (the value
// of a name in the session's environment, "" when unset). A session without the
// variables gets a Session that rewrites nothing.
func ForSession(getenv func(string) string) Session {
	s := Session{lstat: Lstat}
	if d := getenv(DirEnv); strings.HasPrefix(d, "/") {
		s.dir = trimSlashes(d)
	}
	if root := trimSlashes(getenv(rootfsEnv)); strings.HasPrefix(root, "/") && root != "/" {
		if mounted := MountRebaser(root, strings.Split(getenv(mountsEnv), ":")); mounted != nil {
			s.rebase = func(p string) string {
				// The interposer's two exceptions: a path already in the
				// rootfs, and one that climbs out of the mount with "..".
				clean := filepath.Clean(p)
				if p == root || strings.HasPrefix(p, root+"/") || mounted(clean) == clean {
					return p
				}
				return mounted(p)
			}
		}
	}
	return s
}

// Stat wraps stat so a path under one of the container's mounts is looked up
// where the mount is, as the interposer does for a process that loads it.
func (s Session) Stat(stat func(string) (fs.FileInfo, error)) func(string) (fs.FileInfo, error) {
	if s.rebase == nil {
		return stat
	}
	return func(p string) (fs.FileInfo, error) { return stat(s.rebase(p)) }
}

// Exec returns the file to exec for path and the argv the program sees
// (Rewrite's rules, a copy admitted by Verify). A Required host with no usable
// copy is refused with ErrNoCopy, as the interposer refuses it.
func (s Session) Exec(path string, argv []string) (string, []string, error) {
	x, ok := Rewrite(path, argv, Rules{
		Dir:      s.dir,
		ReadHead: ReadHead,
		Rebase:   s.rebase,
		Admit:    func(cp string) bool { return Verify(s.dir, cp, s.lstat) == nil },
	})
	if !ok {
		x = Exec{Path: path, Argv: argv}
	}
	if s.dir != "" && shadowset.IsRequired(x.Path) {
		return "", nil, fmt.Errorf("%s: %w", x.Path, ErrNoCopy)
	}
	return x.Path, x.Argv, nil
}

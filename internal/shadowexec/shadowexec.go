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

// Package shadowexec decides what an exec of a host binary becomes in a native
// pod: the node's re-signed copy of it (pkg/shadowset), the container's mounted
// file, or the path as sent. The daemon applies it to a container's command, and
// the exec shim applies it to an exec session's (ForSession); the path-rebase
// interposer (shim/pathrebase_shim.c) applies the same rules to every exec after
// that.
package shadowexec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/shadowset"
)

// DirEnv is the environment variable that hands Config.ShadowBinDir to
// the path-rebase interposer (shim/pathrebase_shim.c), which applies the same
// rewrite as Rewrite to every execve and posix_spawn inside the pod.
const DirEnv = "K3SM_SHADOW_DIR"

// ShebangMax is how much of a script the kernel reads for its "#!" line
// (XNU's IMG_SHSIZE); a first line longer than that is not one the kernel
// would follow either.
const ShebangMax = 512

// Exec is the rewritten exec: the file to exec and the argv the program
// sees (argv[0] included, which is NOT the file when bash runs as "sh").
type Exec struct {
	Path string
	Argv []string
	// Script reports that path is the interpreter of a script (rule 3), so
	// Path is the Mach-O the kernel would have run for it.
	Script bool
}

// Rules is the inputs of Rewrite beyond the exec itself.
type Rules struct {
	// Dir is Config.ShadowBinDir; empty disables the shadow copies.
	Dir string
	// ReadHead reads up to ShebangMax bytes of a regular file.
	ReadHead func(string) ([]byte, error)
	// Rebase maps a path under one of the container's mount prefixes to its
	// materialized copy, exactly as the interposer's k3sm_rebase does; nil is
	// the identity (no mounts, or no path shim).
	Rebase func(string) string
	// Admit is asked before a copy is used (the ownership check); nil admits.
	// A refused copy falls through to the next rule, as the interposer does.
	Admit func(copyPath string) bool
}

// Rewrite decides what an exec of path with argv becomes, in the same
// order the interposer's k3sm_plan_exec uses, and returns it (ok=false: exec
// unchanged).
//
// # Why
//
// dyld scrubs DYLD_* from the environment of a restricted process (a platform
// binary, or one carrying CS_RESTRICT), so a pod that starts through /bin/sh
// (or tar, cat, awk, ...) loses the DNS and path-rebase shims, and with them
// the per-namespace DNS precedence, the bind/connect source discipline and its
// mounted paths, for that process and every descendant. An ad-hoc re-signed
// copy of the same binary is neither, so the variables survive. The copies are
// made by the node installer, root-owned; which binaries have one is the
// shadowset list, the same one the interposer's generated table holds.
//
// # The rules
//
//  1. The target is rebased (rw.Rebase): a path under a mount prefix becomes
//     its materialized copy, as an open() of it would.
//  2. The rebased target has a copy (shadowset.CopyFor) and the copy is
//     admitted: exec the copy with argv unchanged, except that the /bin/sh
//     copy gets argv[0] "sh" unless argv[0] already ends in "sh" as a path
//     component ("/bin/sh" stays "/bin/sh"). Keeping argv[0] is what lets a
//     binary that dispatches on it (egrep, zcat, [) behave as its host name.
//  3. The rebased target is a script (its first two bytes are "#!"): when its
//     interpreter has a copy (a shell, or e.g. #!/usr/bin/awk -f: the
//     interposer applies the same table, so the two agree) and the copy is
//     admitted, exec the copy;
//     else, when the interpreter itself lies under a mount, exec its rebased
//     copy. Either way with the argv the kernel would have built,
//     [interp, arg?, script, argv[1:]...], where arg is everything after the
//     interpreter on the line as ONE argument (XNU's imgact_shell), interp
//     gets the same "sh" treatment, and script is the rebased path. The
//     kernel's own shebang follow happens inside execve, where no interposer
//     can see it, which is why the script is read here.
//  4. Otherwise the rebased target when the rebase moved it, else unchanged.
//
// Recursion is bounded to that one level: the interpreter is exec'd as a
// binary, never followed as a script here.
//
// TOCTOU: the script can change between this read and the exec. The cost is
// the pre-rewrite behaviour for that one exec (the kernel follows whatever
// shebang it then finds), never a wider grant: a rewrite only ever substitutes
// a node-owned copy of a binary the pod could already run, or a file the pod's
// own mount already exposes.
func Rewrite(path string, argv []string, rw Rules) (Exec, bool) {
	if len(argv) == 0 || (rw.Dir == "" && rw.Rebase == nil) {
		return Exec{}, false
	}
	rebase := rw.Rebase
	if rebase == nil {
		rebase = func(p string) string { return p }
	}
	admit := func(copyPath string) bool { return rw.Admit == nil || rw.Admit(copyPath) }
	target := rebase(path)

	if copyName, ok := shadowset.CopyFor(target); ok && rw.Dir != "" {
		if cp := filepath.Join(rw.Dir, copyName); admit(cp) {
			// The copy's appended arguments, exactly as the interposer
			// appends them (shadowset.AppendFor, k3sm_fill_argv).
			out := shadowset.AppendFor(copyName, argv)
			if target == "/bin/sh" {
				out[0] = asSh(out[0])
			}
			return Exec{Path: cp, Argv: out}, true
		}
	}
	// Unlike the interposer, a Required host (shadowset.IsRequired) whose copy
	// is refused is not refused here: the runtime's own spawn of a container
	// whose command is Xcode's xcodebuild falls through to the host binary,
	// with shadowExecFor's Warn naming sudo k3sm install, and the provider's
	// XcodebuildCopyUnavailable Event says so on the pod. Refusing would fail a
	// container start where the interposer fails one exec; the gap is recorded
	// rather than closed.
	if head, err := rw.ReadHead(target); err == nil {
		if interp, arg, ok := ParseShebang(head); ok {
			script := func(file, name string) (Exec, bool) {
				out := []string{name}
				if arg != "" {
					out = append(out, arg)
				}
				out = append(out, target)
				out = append(out, argv[1:]...)
				return Exec{Path: file, Argv: out, Script: true}, true
			}
			if copyName, ok := shadowset.CopyFor(interp); ok && rw.Dir != "" {
				if cp := filepath.Join(rw.Dir, copyName); admit(cp) {
					name := interp
					if interp == "/bin/sh" {
						name = asSh(interp)
					}
					return script(cp, name)
				}
			}
			if ri := rebase(interp); ri != interp {
				return script(ri, interp)
			}
		}
	}
	if target != path {
		return Exec{Path: target, Argv: append([]string{}, argv...)}, true
	}
	return Exec{}, false
}

// MountRebaser returns the Go twin of the interposer's k3sm_rebase for one
// container, rule for rule: rootfs and each prefix lose trailing slashes (never
// below one character), a prefix matches a path exactly or '/'-bounded (never
// a sibling like /etcX), the first match wins, and a result that would not fit
// PATH_MAX leaves the path unrewritten. It returns nil when the interposer's
// rebase would be disabled (rootfs not absolute, no absolute prefix).
func MountRebaser(rootfs string, mounts []string) func(string) string {
	if !strings.HasPrefix(rootfs, "/") {
		return nil
	}
	root := trimSlashes(rootfs)
	var prefixes []string
	for _, m := range mounts {
		if strings.HasPrefix(m, "/") {
			prefixes = append(prefixes, trimSlashes(m))
		}
	}
	if len(prefixes) == 0 {
		return nil
	}
	return func(p string) string {
		if !strings.HasPrefix(p, "/") {
			return p
		}
		for _, m := range prefixes {
			if !strings.HasPrefix(p, m) || (len(p) > len(m) && p[len(m)] != '/') {
				continue
			}
			if len(root)+len(p) >= pathMax {
				return p
			}
			return root + p
		}
		return p
	}
}

// pathMax is the interposer's buffer bound (PATH_MAX on darwin).
const pathMax = 1024

// trimSlashes drops trailing slashes, keeping at least one character.
func trimSlashes(s string) string {
	for len(s) > 1 && strings.HasSuffix(s, "/") {
		s = s[:len(s)-1]
	}
	return s
}

// asSh returns argv0 when its last path component is "sh", else "sh": bash
// decides POSIX mode from exactly that basename.
func asSh(argv0 string) string {
	if filepath.Base(argv0) == "sh" {
		return argv0
	}
	return "sh"
}

// ParseShebang parses a "#!interp [arg]" first line the way XNU does:
// optional blanks, the interpreter up to the next blank, then the rest of the
// line with surrounding blanks trimmed as a single argument. A head with no
// complete first line is not a shebang (the kernel would not follow it).
func ParseShebang(head []byte) (interp, arg string, ok bool) {
	if len(head) > ShebangMax {
		head = head[:ShebangMax]
	}
	if !bytes.HasPrefix(head, []byte("#!")) {
		return "", "", false
	}
	line, _, found := bytes.Cut(head[2:], []byte("\n"))
	if !found {
		return "", "", false
	}
	rest := strings.TrimLeft(string(line), " \t")
	interp = rest
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		interp = rest[:i]
		arg = strings.TrimRight(strings.TrimLeft(rest[i:], " \t"), " \t\r")
	}
	if interp == "" {
		return "", "", false
	}
	return interp, arg, true
}

// ReadHead reads the first ShebangMax bytes of path. It opens with
// O_NONBLOCK and reads only a regular file, so a FIFO or a device never blocks
// a container start (the interposer's probe does the same). A short file is
// not an error.
func ReadHead(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	buf := make([]byte, ShebangMax)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return buf[:n], nil
}

// Stat is what the trust check needs from an lstat: the owner and the
// raw mode (type and permission bits).
type Stat struct {
	UID  uint32
	Mode uint32
}

// Lstat is the production lstat for the trust check. It never follows a
// symlink, so a link is seen as a link and refused.
func Lstat(path string) (Stat, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return Stat{}, err
	}
	return Stat{UID: st.Uid, Mode: uint32(st.Mode)}, nil
}

// ErrUntrusted reports a shadow directory or copy that fails the
// ownership/type/mode check.
var ErrUntrusted = errors.New("shadow copy is not trusted")

// Verify checks the shadow directory and the chosen copy with lstat:
// each must be owned by uid 0, be a directory / a regular file (no symlink),
// and carry no group or other write bit. The error names the path and the
// property that failed.
//
// Why here, at the point of use: this exec is exempt from the signature gate
// (the copy is ad-hoc signed by design), and Seatbelt already lets a pod read
// and exec under /Library, so who may WRITE the directory and the file is the
// whole boundary. A copy some non-root identity could replace would be a code
// path into every pod that starts through a shell. The interposer
// (k3sm_trusted in shim/pathrebase_shim.c) applies the same check.
func Verify(dir, file string, lstat func(string) (Stat, error)) error {
	for _, c := range []struct {
		path    string
		wantDir bool
	}{{dir, true}, {file, false}} {
		st, err := lstat(c.path)
		if err != nil {
			return fmt.Errorf("%w: %s: lstat: %v", ErrUntrusted, c.path, err)
		}
		if st.UID != 0 {
			return fmt.Errorf("%w: %s: owned by uid %d, not root", ErrUntrusted, c.path, st.UID)
		}
		switch typ := st.Mode & unix.S_IFMT; {
		case typ == unix.S_IFLNK:
			return fmt.Errorf("%w: %s: is a symlink", ErrUntrusted, c.path)
		case c.wantDir && typ != unix.S_IFDIR:
			return fmt.Errorf("%w: %s: not a directory", ErrUntrusted, c.path)
		case !c.wantDir && typ != unix.S_IFREG:
			return fmt.Errorf("%w: %s: not a regular file", ErrUntrusted, c.path)
		}
		if st.Mode&(unix.S_IWGRP|unix.S_IWOTH) != 0 {
			return fmt.Errorf("%w: %s: group- or world-writable (mode %#o)", ErrUntrusted, c.path, st.Mode&0o7777)
		}
	}
	return nil
}

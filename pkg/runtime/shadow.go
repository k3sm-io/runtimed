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

package runtime

import (
	"errors"
	"io/fs"
	"path/filepath"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/internal/shadowexec"
	"k3sm.io/runtimed/pkg/shadowset"
)

// shadowExecFor applies shadowexec.Rewrite to a host-binary container. A copy is
// admitted only if shadowexec.Verify passes for the directory and the file; a
// refused copy (a missing one on a node whose install predates the shadow set,
// a damaged or tampered one) gets a Warn naming the path and the property, and
// the exec falls through to the next rule, ending at the host binary exactly as
// before this feature: never the unverified copy. The restricted-main-process
// detection then reports the lost shim. The Warn advises an install only when
// one could help: not for a tool this macOS release does not have.
//
// rebase is the container's mount rebase (shadowexec.MountRebaser), or nil.
func (r *Runtime) shadowExecFor(podID, container string, rb resolvedBinary, rebase func(string) string) (shadowexec.Exec, bool) {
	lstat := r.shadowLstat
	if lstat == nil {
		lstat = shadowexec.Lstat
	}
	return shadowexec.Rewrite(rb.path, rb.argv, shadowexec.Rules{
		Dir:      r.cfg.ShadowBinDir,
		ReadHead: shadowexec.ReadHead,
		Rebase:   rebase,
		Admit: func(copyPath string) bool {
			if err := shadowexec.Verify(r.cfg.ShadowBinDir, copyPath, lstat); err != nil {
				if tool, absent := absentSystemTool(copyPath, lstat); absent {
					r.log.Warn("shadow copy not used; the tool does not exist on this macOS release",
						"pod", podID, "container", container, "path", rb.path, "tool", tool, "copy", copyPath, "err", err)
					return false
				}
				r.log.Warn("shadow copy not used; running the host binary (run sudo k3sm install)",
					"pod", podID, "container", container, "path", rb.path, "copy", copyPath, "err", err)
				return false
			}
			return true
		},
	})
}

// absentSystemTool returns the host file the copy at copyPath is made from, and
// whether it is a macOS tool that this host does not have, so that no install
// can make the copy. Only a not-found lstat counts as absent. A Relink entry
// is never reported: it comes from the Xcode install, not from macOS.
func absentSystemTool(copyPath string, lstat func(string) (shadowexec.Stat, error)) (string, bool) {
	name := filepath.Base(copyPath)
	for _, e := range shadowset.Entries() {
		if e.Copy != name {
			continue
		}
		_, err := lstat(e.Source)
		return e.Source, !e.Relink && errors.Is(err, fs.ErrNotExist)
	}
	return "", false
}

// hostExecPlan decides, for a host-binary container, the exec argv handed to
// the exec-shim (argv[0] is the file to exec), the argv[0] override the pod
// sees ("" = none), and the path the signature gate answers for.
//
//   - A rewrite of a script (shadowexec.Rewrite rule 3) execs its interpreter: the
//     admitted shadow copy, gated on the host interpreter the shebang names
//     (the copy is node infrastructure, never pod code, the same rule as a
//     direct host shell), or an interpreter under a mount, gated as itself.
//   - A script left alone by the rewrite (no shadow set, the copy refused, or
//     an interpreter with no copy, e.g. #!/usr/bin/python3) is gated on its
//     interpreter as the shebang names it; a host-shell interpreter
//     (shadowset.IsShell) is also exec'd directly with the kernel's argv
//     [interp, arg?, script, args...]. A script is not a Mach-O and cannot
//     carry a signature, so gating the script itself rejected every script
//     entrypoint with "unsigned"; the interpreter is what runs. A
//     non-shell-interpreted script keeps being exec'd as itself (the kernel
//     follows its shebang) and gets the shim-inactive condition when its
//     interpreter is restricted, instead of failing the pod.
//   - A direct host binary rewritten to its copy keeps gating the binary the
//     pod named (the copy is node infrastructure, admitted by shadowexec.Verify);
//     any other host binary gates what is exec'd, which is the path the pod
//     named unless a mount rebase moved it.
//   - A file with no shebang is gated as itself, as before (and an unsigned
//     one is still rejected).
func (r *Runtime) hostExecPlan(box *runtimev1.PodBox, c *runtimev1.Container, rootfs string, rb resolvedBinary) (execArgv []string, argv0, gatePath string) {
	// The interposer rebases a mounted exec target; the spawn does the same so
	// the two agree (only where the interposer is injected).
	var rebase func(string) string
	if paths := containerMountPaths(box, c); r.cfg.PathShimPath != "" && len(paths) > 0 {
		rebase = shadowexec.MountRebaser(rootfs, paths)
	}
	execArgv, gatePath = rb.argv, rb.path
	if sx, ok := r.shadowExecFor(box.GetPodId(), c.GetName(), rb, rebase); ok {
		execArgv = append([]string{sx.Path}, sx.Argv[1:]...)
		if sx.Argv[0] != sx.Path {
			argv0 = sx.Argv[0]
		}
		isCopy := r.cfg.ShadowBinDir != "" && filepath.Dir(sx.Path) == r.cfg.ShadowBinDir
		switch {
		case sx.Script && isCopy:
			// The interpreter as the shebang names it (argv[0] of a script
			// rewrite, a shadowset exec path): the copy is node
			// infrastructure, never pod code, so the policy answers for the
			// host binary exactly as it does for a direct /bin/sh pod.
			return execArgv, argv0, sx.Argv[0]
		case sx.Script:
			// An interpreter under a mount: the rebased file is what runs.
			return execArgv, argv0, sx.Path
		case isCopy:
			return execArgv, argv0, rb.path
		}
		gatePath = sx.Path
	}
	// Not rewritten as a script: if what is exec'd is one, gate its
	// interpreter (and exec a host-shell interpreter directly).
	head, err := shadowexec.ReadHead(execArgv[0])
	if err != nil {
		return execArgv, argv0, gatePath
	}
	interp, arg, ok := shadowexec.ParseShebang(head)
	if !ok {
		return execArgv, argv0, gatePath
	}
	if shadowset.IsShell(interp) {
		out := []string{interp}
		if arg != "" {
			out = append(out, arg)
		}
		out = append(out, execArgv[0])
		out = append(out, execArgv[1:]...)
		return out, "", interp
	}
	return execArgv, argv0, interp
}

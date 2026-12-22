//go:build darwin && cgo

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

package execshim

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"k3sm.io/runtimed/internal/shadowexec"
	"k3sm.io/runtimed/pkg/supervisor"
)

// sessionSeam is the launch seam of an exec session a resident shim spawned: the
// container's seam with SandboxApply a no-op, because the session was forked by
// the confined shim and already runs under the shim profile — a second
// sandbox_apply fails on macOS, and the first cannot be undone.
type sessionSeam struct{ *podLaunchSeam }

// SandboxApply does nothing: the confinement is inherited (see sessionSeam).
func (sessionSeam) SandboxApply() error { return nil }

// RunExecSession is exec mode (supervisor.ShimModeExec): it applies the pod's
// rlimit plan and QoS band (the two launch-spec tokens) and execs argv marked
// pcontrol-KILL with the session's environment. A bare command name is
// resolved on that environment's PATH (supervisor.ResolveExecPath), while
// argv[0] stays the name the caller sent, as execvp does; the file is then
// rewritten as the pod's path interposer would (shadowexec.Session), so a
// session of /bin/sh runs the node's re-signed copy, as a container started
// through /bin/sh does. It never drops
// privilege — the resident shim already runs as the pod's credential — and
// applies no profile. Unlike the container's launch child, it sets the band
// from INSIDE the confinement, so the shim profile's self-only system-sched
// grant (sandbox.ShimProfile) is what admits the call; a refusal is the
// session's error. It returns only on error.
//
// With fromPayload (the argv carried supervisor.LaunchSpecToken) the session's
// environment is the launch payload on supervisor.LaunchSpecChildFD, exactly
// as in launch mode, and this process's own environ is empty and never
// consulted: a hardened-runtime build has its DYLD_* variables removed by
// dyld before main, so an environment that crossed through the environ would
// reach the command without the pod's path interposer. Without it the argv
// came from a resident shim that predates the payload (one still running
// across an upgrade), which hands the environment over in the environ; that
// session keeps the old behaviour so its exec does not start failing.
//
// It is reachable only as a confined exec session: it refuses to run unless
// this process is already sandboxed (requireConfined), because the
// environment it execs with may name a library, and outside a resident shim's
// confinement that library would load unconfined.
func RunExecSession(rlimits, qos string, argv []string, fromPayload bool) error {
	if err := requireConfined(selfSandboxed); err != nil {
		return err
	}
	env, err := execSessionEnv(fromPayload, supervisor.LaunchSpecChildFD)
	if err != nil {
		return err
	}
	if len(argv) == 0 {
		return errors.New("execshim: empty argv")
	}
	plan, err := supervisor.ParseRlimits(rlimits)
	if err != nil {
		return err
	}
	bg, err := supervisor.ParseQoS(qos)
	if err != nil {
		return err
	}
	// No daemon hand-off reaches an exec session: the session runs its
	// command as sent, with the session's environment.
	path, execArgv := argv[0], argv
	// A bare name (`kubectl cp` sends `tar`) is searched on the session's own
	// PATH; argv is untouched, so the program still sees the name it was given.
	// With the payload this process has no interposer loaded (its environ is
	// empty), so the rewrite an interposer applies to the session's first exec
	// is applied here: the node's re-signed copy of a host shell or tool, which
	// keeps the DYLD_* variables the host binary loses, and mounted paths. The
	// interposer that then loads into the command does the same for every later
	// exec. An older resident shim's session still has it in this process.
	var rewrite shadowexec.Session
	if fromPayload {
		rewrite = shadowexec.ForSession(func(name string) string { return envValue(env, name) })
	}
	path, err = supervisor.ResolveExecPath(path, envValue(env, "PATH"), rewrite.Stat(os.Stat))
	if err != nil {
		return err
	}
	if path, execArgv, err = rewrite.Exec(path, execArgv); err != nil {
		return fmt.Errorf("exec: %w", err)
	}
	seam := sessionSeam{&podLaunchSeam{path: path, argv: execArgv, env: env}}
	_, err = supervisor.RunLaunchSequence(seam, supervisor.LaunchSpec{Rlimits: plan, BgQoS: bg}, os.Geteuid())
	return err
}

// errExecPayloadHandoff refuses an exec-session payload that carries a
// launch-only hand-off: an exec session has no argv[0] override and no
// exec-sync pipe.
var errExecPayloadHandoff = errors.New("execshim: an exec session payload carries only the environment")

// execSessionEnv returns the environment an exec session's command runs with.
// fromPayload reads it from the launch payload on fd (closing fd whatever the
// outcome); otherwise it is this process's environ (a pre-payload resident
// shim's session). Either way it is deduplicated last-wins, as os/exec
// deduplicated the environment a resident shim handed over in the environ, so
// a duplicate name resolves to the same value on both routes.
func execSessionEnv(fromPayload bool, fd int) ([]string, error) {
	if !fromPayload {
		return dedupEnv(os.Environ()), nil
	}
	p, err := supervisor.ReadLaunchPayload(fd)
	if err != nil {
		return nil, fmt.Errorf("execshim: read the exec session payload: %w", err)
	}
	if p.Argv0 != "" || p.ExecSync {
		return nil, errExecPayloadHandoff
	}
	return dedupEnv(p.Env), nil
}

// dedupEnv keeps the last entry of each NAME, in the order of those last
// entries (os/exec's rule for Cmd.Env). An entry with no '=' is kept as is.
func dedupEnv(env []string) []string {
	seen := make(map[string]bool, len(env))
	out := make([]string, 0, len(env))
	for i := len(env) - 1; i >= 0; i-- {
		kv := env[i]
		name, _, ok := strings.Cut(kv, "=")
		if ok {
			if seen[name] {
				continue
			}
			seen[name] = true
		}
		out = append(out, kv)
	}
	slices.Reverse(out)
	return out
}

// envValue returns the value of name in env, or "" when it is unset.
func envValue(env []string, name string) string {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// errExecUnconfined refuses an exec session in a process no sandbox confines.
var errExecUnconfined = errors.New("execshim: exec mode runs only inside a resident shim's sandbox; this process is not sandboxed")

// requireConfined fails closed unless sandboxed reports this process already
// sandboxed: exec mode is forked by a resident shim after its sandbox_apply,
// and that is the only state in which the session's environment is safe to
// exec with. A non-root uid is not accepted instead: in the shipped
// unprivileged posture the daemon itself is non-root, so the uid says nothing
// about confinement.
func requireConfined(sandboxed func() (bool, error)) error {
	ok, err := sandboxed()
	if err != nil {
		return fmt.Errorf("execshim: check the exec session's confinement: %w", err)
	}
	if !ok {
		return errExecUnconfined
	}
	return nil
}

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

package sandbox

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"k3sm.io/runtimed/internal/nativepolicy"
)

// ShimSubdir is the parent of every container's resident-shim dir:
// <WorkDir>/run/shim/<id>/ holds a shim's sockets and its exit record. It is a
// CHILD of RunSubdir, so the run tree's protected file deny already covers it
// for every pod (TestShimSubdirIsInsideTheDeniedRunTree) and it needs no entry
// of its own in DaemonTreeSubdirs. What a file deny cannot stop is connect(2) on
// a socket, so every pod profile also carries one static
// (deny network-outbound (remote unix-socket (subpath <WorkDir>/run/shim)))
// in both firmlink forms (Generate): a confined pod can reach neither its own
// shim nor a sibling pod's.
//
// The deny is derived from the posture alone, so it is identical for every pod
// on the node and the pod profile's digest (the record AttachPod verifies)
// keeps its meaning: the per-container shim dirs never enter the pod profile.
const ShimSubdir = RunSubdir + "/shim"

// ShimRoot returns <workDir>/run/shim for a posture work-dir ("" means
// DefaultWorkDir), the root the daemon allocates shim dirs under.
func ShimRoot(workDir string) string {
	if workDir == "" {
		workDir = DefaultWorkDir
	}
	return filepath.Join(workDir, ShimSubdir)
}

// ErrInvalidShimGrant reports a ShimGrant whose paths are not absolute and
// clean, or a pod profile that is not one Generate rendered.
var ErrInvalidShimGrant = errors.New("sandbox: invalid shim grant")

// ShimGrant is what a resident shim needs beyond its container's pod profile:
// read access to its own shim dir.
type ShimGrant struct {
	// Dir is the container's shim dir (under ShimRoot).
	Dir string
}

// ShimProfile renders the resident shim's profile: podProfile, unchanged, plus
// one tier emitted AFTER everything in it (SBPL is last-match-wins). The shim
// applies it to itself after it spawned the container, which runs under
// podProfile alone; an exec session the shim forks INHERITS it, which is why the
// grant writes nothing.
//
// The grant is, exactly:
//
//   - file-read* on the shim dir (subpath), which the run tree's protected deny
//     would otherwise hide;
//   - file-ioctl on tty nodes: a tty exec session's controlling-terminal
//     ioctls on the slave the daemon handed over. This tier grants no
//     file-read or file-write on any tty; the only open the profile allows is
//     the pod profile's own pty tier (podPTY), which reaches a slave only
//     while it carries this sandbox's pty extension, so no process under this
//     profile can OPEN the daemon's terminal or another session's
//     (TestShimProfileReach, TestPodProfileAllocatesOnlyItsOwnPTY); the pod
//     profile's TIOCSTI and TIOCCONS deny is emitted again after it;
//   - signal to its own children and its own process group: the shim forwards
//     a TERM to its container, delivers the Signal RPC to the pod group it
//     leads, and kills an exec session whose stream ended. The container runs
//     under another sandbox instance, and without this a confined process may
//     signal nothing but itself (measured: EPERM). Neither target reaches a
//     process outside this pod's group or the shim's own children. The pod
//     profile carries the same pair since a native pod needs it too (Generate),
//     so this tier restates it. (target same-sandbox) is not used: measured on
//     macOS 27, it does distinguish two applications of identical profile text
//     (a process cannot signal another that applied the same text separately),
//     so it would not reach across pods, but it would also not reach between
//     the shim and its container, which apply different profiles, and it
//     scopes by sandbox instance rather than by the process tree the pod's
//     teardown already owns;
//   - system-sched on itself only: a BestEffort pod's exec session places
//     itself in the darwin background band (setpriority(PRIO_DARWIN_PROCESS,
//     0, PRIO_DARWIN_BG)) after the shim confined itself, and the pod profile
//     denies that call (measured: EPERM, the call admitted by system-sched and
//     by no process-info* operation). The container needs no such grant: its
//     launch child sets the band BEFORE it applies the pod profile. The
//     (target self) filter is enforced (measured: the same call on another
//     pid, and a renice of another pid, stay EPERM), so a session can change
//     only its own scheduling, which an unprivileged process may only lower
//     or toggle in and out of the background band (TestShimProfileReach).
//   - the member list of the process group the shim leads
//     (nativepolicy.ShimGroupRule), which the shim reads to signal every member
//     but itself. The shim fills in its own group id before it applies the
//     profile. Emitted only over a pod profile that refuses the process
//     sysctls (processInfoSysctlRule).
//
// It grants NO write of any kind. Everything the shim writes it opened before it
// confined itself (the exit record, the CRI log) or was handed as a descriptor
// (a rotated log, a pty slave), so an exec session — which can reach only what
// the profile names — can neither forge the exit record nor rewrite the log.
//
// No network rule is added: the shim's sockets are bound before it confines
// itself, and accept(2) on a pre-bound socket needs no grant (measured), so the
// shim profile's network scope is the pod profile's.
//
// The pod profile's keystore denies (keystoreDenyStanza) are emitted again
// after the grant, so they stay the profile's last rule, and a grant dir at or
// under a keystore name is refused. A pod profile that does not end with the
// keystore denies is refused with ErrInvalidShimGrant.
func ShimProfile(podProfile string, g ShimGrant) (string, error) {
	if err := Validate(podProfile); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidShimGrant, err)
	}
	if g.Dir == "" || !filepath.IsAbs(g.Dir) || filepath.Clean(g.Dir) != g.Dir || g.Dir == "/" {
		return "", fmt.Errorf("%w: %q is not an absolute clean path", ErrInvalidShimGrant, g.Dir)
	}
	keystore, forms, err := keystoreStanzaOf(podProfile)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidShimGrant, err)
	}
	for _, form := range forms {
		if underKeystoreName(g.Dir, form) {
			return "", fmt.Errorf("%w: %q names a keystore path under %q", ErrInvalidShimGrant, g.Dir, form)
		}
	}
	var b strings.Builder
	b.WriteString(podProfile)
	if !strings.HasSuffix(podProfile, "\n") {
		b.WriteString("\n")
	}
	b.WriteString(";; SHIM GRANT — the resident shim's own dir (read only), after the pod profile.\n")
	b.WriteString("(allow file-read*\n")
	writeFirmlinkSubpaths(&b, []string{g.Dir})
	b.WriteString("  )\n")
	b.WriteString(shimTTYIoctl)
	b.WriteString(podTTYIoctlDeny)
	b.WriteString(shimSignal)
	b.WriteString(shimSched)
	if strings.Contains(podProfile, processInfoSysctlRule) {
		b.WriteString(nativepolicy.ShimGroupRule)
	}
	b.WriteString(keystore)
	return b.String(), nil
}

// shimTTYIoctl is the grant's tty tier (see ShimProfile).
const shimTTYIoctl = "(allow file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))\n"

// shimSignal is the grant's signal tier (see ShimProfile).
const shimSignal = "(allow signal (target children))\n(allow signal (target pgrp))\n"

// shimSched is the grant's scheduling tier (see ShimProfile).
const shimSched = "(allow system-sched (target self))\n"

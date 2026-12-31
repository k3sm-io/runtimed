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
	"sync"

	"k3sm.io/runtimed/internal/nativepolicy"
)

// podProcessInfo is the native pod profile's process-information tier: a
// process reads information about the processes of its own sandbox instance. The
// scope is stated here in full.
//
//   - (target same-sandbox) is the sandbox instance, not the profile text: the
//     container's launch child applies the profile once, and every descendant
//     inherits that instance, including one that called setsid(2) or was
//     orphaned to launchd. Every other container is another instance, one of
//     the same pod included, as if each had its own pid namespace. An exec
//     session runs in the resident shim's instance, not the container's.
//   - process-info-codesignature is an operation of its own, which
//     process-info* does not cover.
//   - Per-process reads follow the instance; table reads name no single process
//     and are refused.
//
// Measured with sandbox-exec on macOS 27.2. It has two halves, and a host that
// compiles only one of them gets that one (decideProcessInfo).
const podProcessInfo = ";; process information: this sandbox instance only.\n" +
	processInfoInstanceRule + processInfoSysctlRule

const (
	// processInfoInstanceRule is the half that scopes the process-info
	// operations to the sandbox instance.
	processInfoInstanceRule = "(deny process-info* process-info-codesignature)\n" +
		"(allow process-info* process-info-codesignature (target same-sandbox))\n"
	// processInfoSysctlRule is the half that refuses the process sysctls.
	processInfoSysctlRule = "(deny sysctl-read (sysctl-name-prefix \"kern.proc.\") (sysctl-name-prefix \"kern.procargs\"))\n"
	// processInfoPartialNote heads the tier of a host that compiles one half.
	processInfoPartialNote = ";; process information: the one half of this tier that this macOS accepts.\n"
)

// processInfoMeasuredMajor is the first macOS major version podProcessInfo was
// measured on.
const processInfoMeasuredMajor = 27

// ErrProcessInfoRule reports a macOS whose libsandbox does not compile the whole
// of podProcessInfo although that version is expected to. No profile is
// rendered.
var ErrProcessInfoRule = errors.New("sandbox: this macOS does not accept the pod profile's process-information rule")

// ProcessInfoScope is how much of the process-information tier the pod profiles
// of a host carry. The zero value is none of it.
type ProcessInfoScope int

const (
	// ProcessInfoNotEnforced: the host compiles neither half.
	ProcessInfoNotEnforced ProcessInfoScope = iota
	// ProcessInfoInstanceOnly: only the process-info rule is in force; the
	// process sysctls are not refused.
	ProcessInfoInstanceOnly
	// ProcessInfoSysctlOnly: only the sysctl-read rule is in force; the
	// process-info operations are not scoped.
	ProcessInfoSysctlOnly
	// ProcessInfoEnforced: both halves are in force.
	ProcessInfoEnforced
)

// String names the scope. A partial one names the half that is in force.
func (s ProcessInfoScope) String() string {
	switch s {
	case ProcessInfoEnforced:
		return "enforced"
	case ProcessInfoInstanceOnly:
		return "partial: process-info only"
	case ProcessInfoSysctlOnly:
		return "partial: sysctl-read only"
	case ProcessInfoNotEnforced:
		return "not enforced"
	default:
		return fmt.Sprintf("unknown (%d)", int(s))
	}
}

// rules returns the profile text of the scope.
func (s ProcessInfoScope) rules() string {
	switch s {
	case ProcessInfoEnforced:
		return podProcessInfo
	case ProcessInfoInstanceOnly:
		return processInfoPartialNote + processInfoInstanceRule
	case ProcessInfoSysctlOnly:
		return processInfoPartialNote + processInfoSysctlRule
	default:
		return ""
	}
}

// decideProcessInfo returns how much of the process-information tier a host of
// the given macOS major version carries, when its libsandbox answers compiles.
// Each half is compiled on its own.
//
// A profile with one rule libsandbox does not know applies to no pod at all. On
// a supported macOS older than processInfoMeasuredMajor that would stop every
// pod of the node, so there only a half that does not compile is left out, and
// the daemon warns (HostProcessInfoScope). From that version on, or when the
// version is unknown, both halves are expected to compile, so a refusal of
// either is ErrProcessInfoRule and the pod fails with that message.
//
// The sysctl half is compiled with the resident shim's group rule, because
// ShimProfile adds that rule to every profile carrying the half.
//
// A libsandbox that does not compile even the bare baseline says nothing about
// the rule (off darwin there is none), so the whole tier is rendered, and
// applying the profile fails closed with libsandbox's own message.
func decideProcessInfo(major func() (int, error), compiles func(string) bool) (ProcessInfoScope, error) {
	const baseline = "(version 1)\n(deny default)\n(import \"system.sb\")\n"
	instance := compiles(baseline + processInfoInstanceRule)
	sysctl := compiles(baseline + processInfoSysctlRule + nativepolicy.ForShimGroup(nativepolicy.ShimGroupRule, 1))
	if (instance && sysctl) || !compiles(baseline) {
		return ProcessInfoEnforced, nil
	}
	v, err := major()
	if err != nil {
		return ProcessInfoNotEnforced, fmt.Errorf("%w: %w", ErrProcessInfoRule, err)
	}
	if v >= processInfoMeasuredMajor {
		return ProcessInfoNotEnforced, fmt.Errorf("%w (macOS %d)", ErrProcessInfoRule, v)
	}
	switch {
	case instance:
		return ProcessInfoInstanceOnly, nil
	case sysctl:
		return ProcessInfoSysctlOnly, nil
	default:
		return ProcessInfoNotEnforced, nil
	}
}

// processInfoTier is decideProcessInfo for this host, decided once per process,
// so every profile a daemon renders agrees. A variable so a test can stand in
// for another host.
var processInfoTier = sync.OnceValues(func() (ProcessInfoScope, error) {
	return decideProcessInfo(darwinMajorVersion, sbplCompiles)
})

// HostProcessInfoScope reports how much of the process-information tier the pod
// profiles this process renders carry. Less than ProcessInfoEnforced with a nil
// error is a macOS older than the one the rule was measured on that does not
// accept all of it; the caller reports that. An error is what every Generate on
// this host returns.
func HostProcessInfoScope() (ProcessInfoScope, error) {
	return processInfoTier()
}

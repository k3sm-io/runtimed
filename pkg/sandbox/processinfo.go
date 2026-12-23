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
// Measured with sandbox-exec on macOS 27.2.
const podProcessInfo = ";; process information: this sandbox instance only.\n" +
	"(deny process-info* process-info-codesignature)\n" +
	"(allow process-info* process-info-codesignature (target same-sandbox))\n" +
	"(deny sysctl-read (sysctl-name-prefix \"kern.proc.\") (sysctl-name-prefix \"kern.procargs\"))\n"

// processInfoMeasuredMajor is the first macOS major version podProcessInfo was
// measured on.
const processInfoMeasuredMajor = 27

// ErrProcessInfoRule reports a macOS whose libsandbox does not compile
// podProcessInfo although that version is expected to. No profile is rendered.
var ErrProcessInfoRule = errors.New("sandbox: this macOS does not accept the pod profile's process-information rule")

// decideProcessInfo returns the process-information tier for a host of the given
// macOS major version whose libsandbox answers compiles: podProcessInfo wherever
// it compiles.
//
// A profile with one rule libsandbox does not know applies to no pod at all. On
// a supported macOS older than processInfoMeasuredMajor that would stop every
// pod of the node, so there the tier is left out ("") and the daemon warns
// (ProcessInfoScoped). From that version on, or when the version is unknown, the
// rule is expected to compile, so a refusal is ErrProcessInfoRule and the pod
// fails with that message.
//
// A libsandbox that does not compile even the bare baseline says nothing about
// the rule (off darwin there is none), so the tier is rendered, and applying the
// profile fails closed with libsandbox's own message.
func decideProcessInfo(major func() (int, error), compiles func(string) bool) (string, error) {
	const baseline = "(version 1)\n(deny default)\n(import \"system.sb\")\n"
	if compiles(baseline+podProcessInfo+nativepolicy.ForShimGroup(nativepolicy.ShimGroupRule, 1)) || !compiles(baseline) {
		return podProcessInfo, nil
	}
	v, err := major()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProcessInfoRule, err)
	}
	if v >= processInfoMeasuredMajor {
		return "", fmt.Errorf("%w (macOS %d)", ErrProcessInfoRule, v)
	}
	return "", nil
}

// processInfoTier is decideProcessInfo for this host, decided once per process,
// so every profile a daemon renders agrees. A variable so a test can stand in
// for another host.
var processInfoTier = sync.OnceValues(func() (string, error) {
	return decideProcessInfo(darwinMajorVersion, sbplCompiles)
})

// ProcessInfoScoped reports whether the pod profiles this process renders carry
// the process-information tier. It is false with a nil error on a macOS older
// than the one the rule was measured on that does not accept it; the caller logs
// that. An error is what every Generate on this host returns.
func ProcessInfoScoped() (bool, error) {
	tier, err := processInfoTier()
	return tier != "", err
}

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

// Package nativepolicy holds the bundled-service restriction every native Seatbelt profile
// carries when it is applied.
package nativepolicy

import (
	"errors"
	"strconv"
	"strings"
)

// DenyBundledServices overrides the grant system.sb imports for bundled XPC services.
// It matches bundled-service names on either lookup route, by xpc-service-name or by
// global-name. Named global services that are not bundled services (the DNS resolver
// pair a profile grants by exact global-name) are unaffected.
//
// SBPL is last-match-wins, so any mach-lookup allow written AFTER this line, whether
// by xpc-service-name, global-name or global-name-prefix, re-opens the bundled
// services it matches. That is why ForApplication checks what follows the line rather
// than only whether it is present. A confined tool may still need one service: on
// macOS 27.x Metal compiles in a bundled service, so the generator re-allows exactly
// MetalCompilerServiceAllow after this line, for allow_gpu pods only.
const DenyBundledServices = "(deny mach-lookup (xpc-service-name-prefix \"\"))\n"

// MetalCompilerServiceAllow is the one mach-lookup allow a profile may carry after
// DenyBundledServices and still be applied unchanged: the exact re-allow of Metal's
// bundled compiler service that the generator (pkg/sandbox) emits for allow_gpu pods.
// It is defined here, not in pkg/sandbox, because pkg/sandbox imports this package.
const MetalCompilerServiceAllow = "(allow mach-lookup (xpc-service-name \"com.apple.MTLCompilerService\"))\n"

// denyLine is DenyBundledServices as one profile line, without its newline.
var denyLine = strings.TrimSuffix(DenyBundledServices, "\n")

// metalAllowLine is MetalCompilerServiceAllow as one profile line, without its newline.
var metalAllowLine = strings.TrimSuffix(MetalCompilerServiceAllow, "\n")

// ForApplication returns the profile the exec-shim hands to libsandbox.
//
// The contract: a profile is returned unchanged only when it contains
// DenyBundledServices as a whole line AND every line after the last such line that
// mentions mach-lookup is either a deny or exactly MetalCompilerServiceAllow. That is
// the shape the generator produces: the deny, then for a GPU pod the one narrow
// re-allow, which appending the deny again would void. Any other profile gets the deny
// appended as its final rule: one stored by an older daemon (no deny line), and one
// with a later mach-lookup allow or a mach-lookup line this check cannot classify (a
// token inside a multi-line form, different spacing). Appending is the fail-closed
// outcome: it also voids a Metal re-allow in such a profile, which is intended for a
// profile the generator did not produce.
//
// libsandbox consumes a C string, so an embedded NUL is refused before compilation.
func ForApplication(profile string) (string, error) {
	if strings.IndexByte(profile, 0) >= 0 {
		return "", errors.New("native sandbox profile contains a NUL byte")
	}
	if denyHolds(profile) {
		return profile, nil
	}
	return profile + "\n" + DenyBundledServices, nil
}

// denyHolds reports whether profile carries DenyBundledServices as a whole line and
// nothing after its last occurrence can re-open a bundled-service lookup.
func denyHolds(profile string) bool {
	lines := strings.Split(profile, "\n")
	last := -1
	for i, line := range lines {
		if line == denyLine {
			last = i
		}
	}
	if last < 0 {
		return false
	}
	for _, line := range lines[last+1:] {
		if !strings.Contains(line, "mach-lookup") || line == metalAllowLine {
			continue
		}
		// A single-form deny line. A line that also carries an allow form, or one
		// that does not begin at column 0 with "(deny ", is not classified.
		if strings.HasPrefix(line, "(deny ") && !strings.Contains(line, "allow") {
			continue
		}
		return false
	}
	return true
}

// HasDeny reports whether profile contains DenyBundledServices as a whole line.
func HasDeny(profile string) bool {
	for _, line := range strings.Split(profile, "\n") {
		if line == denyLine {
			return true
		}
	}
	return false
}

// shimGroupPlaceholder stands for the resident shim's process group id in
// ShimGroupRule. It is no number, so a profile applied without ForShimGroup
// names no process group.
const shimGroupPlaceholder = "SHIM-GROUP"

// ShimGroupRule lets the resident shim list the members of the one process
// group it leads, which is the pod's: its group signal goes to every member but
// itself. The daemon renders the profile before the shim exists, so the group id
// is a placeholder the shim fills in with ForShimGroup.
const ShimGroupRule = "(allow sysctl-read (sysctl-name \"kern.proc.pgrp." + shimGroupPlaceholder + "\"))\n"

// ForShimGroup returns profile with every ShimGroupRule naming process group
// pgid. A profile without the rule (one an older daemon stored) is returned
// unchanged.
func ForShimGroup(profile string, pgid int) string {
	return strings.ReplaceAll(profile, ShimGroupRule,
		strings.Replace(ShimGroupRule, shimGroupPlaceholder, strconv.Itoa(pgid), 1))
}

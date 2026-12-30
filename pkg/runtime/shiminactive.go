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
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/supervisor"
)

// ShimInactiveConditionType is the pod-condition type runtimed publishes when
// a container's main process was exec'd as a restricted binary, so dyld
// dropped DYLD_INSERT_LIBRARIES and neither the DNS shim nor the path-rebase
// shim is loaded in it. It rides PodStatus.conditions, the same path
// GuestStatsConditionType takes, with status TRUE and a message the node turns
// into a Warning Event; runtimed has no API client and creates no Event.
//
// It is qualified for the reason GuestStatsConditionType is: it is not one of
// the four condition types the kubelet owns.
const ShimInactiveConditionType = "k3sm.io/shim-inactive"

// ShimInactiveReason is the condition's reason: the main process's own
// code-signing flags, read from the kernel, say dyld will scrub DYLD_*
// (a platform binary, or CS_RESTRICT).
const ShimInactiveReason = "RestrictedMainProcess"

// ShimInactiveHardenedReason is the condition's reason when the only cause is
// the hardened runtime (CS_RUNTIME): dyld ignores DYLD_* for such a process
// unless the binary carries the
// com.apple.security.cs.allow-dyld-environment-variables entitlement. The
// entitlement blob is NOT read, so a hardened binary that does carry it is
// reported inactive although the shim may in fact load: a false positive on
// the safe side (a warning about a loss that did not happen, never silence
// about one that did). When a pod has containers of both kinds, the condition
// carries ShimInactiveReason and each container's message names its own cause.
const ShimInactiveHardenedReason = "HardenedRuntimeMainProcess"

// ShimInactiveLibraryValidationReason is the condition's reason when the only
// cause is library validation (CS_REQUIRE_LV or CS_FORCED_LV): dyld keeps
// DYLD_INSERT_LIBRARIES but refuses to map the shim dylib, which is ad-hoc
// signed and carries no Team ID.
const ShimInactiveLibraryValidationReason = "LibraryValidationMainProcess"

// ShimInactiveUnknownReason is the condition's reason when whether the shim
// loaded could not be determined: the exec was not observed, or the
// code-signing flags could not be read. It is reported as loudly as a shim
// known not to have loaded (see supervisor.ClassifyShimLoad).
const ShimInactiveUnknownReason = "ShimLoadUnknown"

// ShimInactiveRestrictedChildReason is the condition's reason when the only
// cause is that a container's processes ran platform binaries the pod shim
// cannot load into (dyld scrubs DYLD_* from them), as reported by the path
// shim from inside the pod (childreport.go). It is advisory: the pod can
// forge or suppress the report. It ranks below every main-process reason.
const ShimInactiveRestrictedChildReason = "RestrictedChildProcess"

// shimReasonRank orders the condition reasons for a pod whose containers have
// different ones: the highest-ranked reason any container has is the pod's.
var shimReasonRank = map[string]int{
	ShimInactiveRestrictedChildReason:   1,
	ShimInactiveUnknownReason:           2,
	ShimInactiveLibraryValidationReason: 3,
	ShimInactiveHardenedReason:          4,
	ShimInactiveReason:                  5,
}

// execObserveTimeout bounds how long a container start waits for the
// exec-shim to exec the pod binary before it gives up on the detection
// (supervisor.Process.ObserveExec). The shim's launch sequence is
// milliseconds; the bound only matters for a shim that never execs.
const execObserveTimeout = 2 * time.Second

// shimInactive is a container's restricted-main-process verdict, written once
// by the exec observer (observeShim) and read, like it is written, under pod.mu.
type shimInactive struct {
	inactive bool
	reason   string // the condition reason (one of the ShimInactive*Reason constants)
	message  string
	at       time.Time
}

// restrictedFlags names the csflags bits in flags that make dyld scrub DYLD_*,
// or "" when there are none.
func restrictedFlags(flags uint32) string {
	return supervisor.CSFlagNames(flags & (supervisor.CSPlatformBinary | supervisor.CSRestrict))
}

// shimProgram names c's main process for the condition message, in the pod's
// own words, quoted and bounded: command[0] as the spec gives it, or the image
// reference when the spec leaves the program to the image. The file that was
// exec'd is a host path (inside the pod rootfs, or the node's shadow copy), so
// it is for the daemon log only.
func shimProgram(c *runtimev1.Container) string {
	if cmd := c.GetCommand(); len(cmd) > 0 {
		return image.QuoteBounded(cmd[0], maxReplyNameBytes)
	}
	return "image " + image.QuoteBounded(c.GetImage(), maxReplyNameBytes)
}

// shimInactiveMessage is the condition message for one container: it names
// BOTH losses, because the shim carries the bind/connect source discipline as
// well as DNS, and no node resolver restores the former.
func shimInactiveMessage(container, program, bits string) string {
	return fmt.Sprintf("container %s: pod shim inactive for a restricted main process (%s, %s): "+
		"per-namespace DNS precedence and bind/connect source discipline are unavailable; "+
		"FQDN and name.ns.svc resolve through the node resolver", container, program, bits)
}

// shimUnknownMessage is the condition message for a container whose shim load
// could not be determined: it names both possible losses.
func shimUnknownMessage(container, program, cause string) string {
	return fmt.Sprintf("container %s: whether the pod shim loaded into the main process (%s) is unknown (%s): "+
		"per-namespace DNS precedence and bind/connect source discipline may be unavailable; "+
		"FQDN and name.ns.svc may resolve through the node resolver", container, program, cause)
}

// shimCondition maps a Loud shim-load verdict to its condition reason and
// message. program is the main process as shimProgram names it, never a host
// path the pod did not write.
func shimCondition(container, program string, ld supervisor.ShimLoad) (string, string) {
	if ld.Verdict == supervisor.ShimUnknown {
		return ShimInactiveUnknownReason, shimUnknownMessage(container, program, ld.Cause)
	}
	if bits := restrictedFlags(ld.Flags); bits != "" {
		return ShimInactiveReason, shimInactiveMessage(container, program, bits)
	}
	if ld.Flags&supervisor.CSRuntime != 0 {
		return ShimInactiveHardenedReason, shimInactiveMessage(container, program, "CS_RUNTIME: hardened runtime; the shim loads only if "+
			"the binary carries com.apple.security.cs.allow-dyld-environment-variables")
	}
	return ShimInactiveLibraryValidationReason, shimInactiveMessage(container, program,
		supervisor.CSFlagNames(ld.Flags)+": library validation rejects the ad-hoc-signed shim dylib")
}

// observeShim returns the exec observer for a container whose environment
// asks dyld to insert a shim, or nil when there is nothing to observe (no
// shim requested, or detection disabled). The observer runs on the
// container's reaper goroutine (supervisor.Process.ObserveExec), after the
// exec-shim has exec'd the pod binary (or the exec-sync wait gave up) and
// before the reaper can collect it, so the pid cannot have been reused. It
// classifies the load with supervisor.ClassifyShimLoad; no handshake producer
// exists yet, so the classification is by the code-signing hint alone
// (HandshakeUnsupported). A Loud verdict (unloaded, or unknown: the exec was
// not observed or csops failed, ESRCH included) is logged at Warn, recorded in
// cp.shim under p.mu and, once the pod is registered, published as a MODIFIED
// status so the condition reaches the node without waiting for the next
// transition. path is the file exec'd on the host: the log line names it, the
// condition names the program as the pod wrote it (shimProgram).
func (r *Runtime) observeShim(p *pod, cp *containerProc, path string, env []string) func(pid int, observed bool) {
	if r.codeSignStatus == nil || !envHasName(env, dyldInsertEnv) {
		return nil
	}
	podID, container, program := p.box.GetPodId(), cp.name, shimProgram(cp.spec)
	ins := supervisor.CodeSignFunc(r.codeSignStatus)
	return func(pid int, observed bool) {
		ld := supervisor.ClassifyShimLoad(ins, pid, observed, supervisor.HandshakeUnsupported)
		ld.Log(r.log, podID, container, path)
		if !ld.Loud() {
			return
		}
		reason, msg := shimCondition(container, program, ld)
		p.mu.Lock()
		cp.shim = shimInactive{inactive: true, reason: reason, message: msg, at: time.Now()}
		p.mu.Unlock()
		// A pod still being created is published (ADDED) by createPod after it
		// registers, and that snapshot is taken after the write above.
		if cur, ok := r.lookupPod(podID); ok && cur == p {
			r.publish(runtimev1.PodStatusEventType_POD_STATUS_EVENT_TYPE_MODIFIED, r.podStatus(p))
		}
	}
}

// shimInactiveConditionLocked renders the pod's shim-inactive verdicts as one
// condition, or nil when no container has one. Its reason is the
// highest-precedence reason any container has: Restricted > Hardened >
// LibraryValidation > Unknown > RestrictedChild. A container with both a
// main-process verdict and reported children keeps its main-process reason
// and message, with the children's clause appended. The caller holds p.mu.
func shimInactiveConditionLocked(p *pod) *runtimev1.PodCondition {
	var msgs []string
	var first time.Time
	reason := ""
	note := func(r string, at time.Time) {
		if shimReasonRank[r] > shimReasonRank[reason] {
			reason = r
		}
		if first.IsZero() || at.Before(first) {
			first = at
		}
	}
	for _, cp := range p.containers {
		child := len(cp.childShim.names) > 0
		switch {
		case cp.shim.inactive && child:
			msgs = append(msgs, cp.shim.message+"; "+childShimMessage(cp.name, cp.childShim.names))
			note(cp.shim.reason, cp.shim.at)
		case cp.shim.inactive:
			msgs = append(msgs, cp.shim.message)
			note(cp.shim.reason, cp.shim.at)
		case child:
			msgs = append(msgs, childShimMessage(cp.name, cp.childShim.names))
			note(ShimInactiveRestrictedChildReason, cp.childShim.at)
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return &runtimev1.PodCondition{
		Type:               ShimInactiveConditionType,
		Status:             runtimev1.ConditionStatus_CONDITION_STATUS_TRUE,
		LastProbeTime:      timestamppb.New(first),
		LastTransitionTime: timestamppb.New(first),
		Reason:             reason,
		Message:            strings.Join(msgs, "; "),
	}
}

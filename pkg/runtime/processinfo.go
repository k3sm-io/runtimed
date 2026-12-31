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
	"log/slog"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/pkg/sandbox"
)

// ConditionProcessInfoScoped is the RuntimeCondition Type GetRuntimeInfo
// appends, FALSE, when this macOS does not accept the whole of the pod profile's
// process-information rule. It is additive and is present only in that state.
const ConditionProcessInfoScoped = "ProcessInfoScoped"

// The condition's Reason tokens.
const (
	reasonProcessInfoPartial     = "PartlyEnforced"
	reasonProcessInfoNotEnforced = "NotEnforced"
	// reasonProcessInfoRefused: no profile is rendered, so no native pod starts.
	reasonProcessInfoRefused = "RuleRefused"
)

// processInfoDegraded is the fixed sentence the daemon logs at startup, and
// reports in the condition, when native pods run without the whole rule.
const processInfoDegraded = "this macOS does not accept the whole process-information rule, so a native pod may be able to read another pod's arguments and environment; update macOS"

// processInfoState is the host's process-information scope, evaluated once in
// New and immutable. err is why no native pod profile can be rendered.
type processInfoState struct {
	scope sandbox.ProcessInfoScope
	err   error
}

// log emits the one startup line of a host that does not enforce the whole rule.
func (s processInfoState) log(log *slog.Logger) {
	switch {
	case s.err != nil:
		log.Error("native pods will fail to start: the pod profile cannot be rendered on this macOS", "err", s.err)
	case s.scope != sandbox.ProcessInfoEnforced:
		log.Warn(processInfoDegraded, "scope", s.scope.String())
	}
}

// condition renders the degraded-state condition, or nil when the whole rule is
// enforced.
func (s processInfoState) condition() *runtimev1.RuntimeCondition {
	c := &runtimev1.RuntimeCondition{
		Type:    ConditionProcessInfoScoped,
		Status:  runtimev1.ConditionStatus_CONDITION_STATUS_FALSE,
		Reason:  reasonProcessInfoPartial,
		Message: s.scope.String() + ": " + processInfoDegraded,
	}
	switch {
	case s.err != nil:
		c.Reason = reasonProcessInfoRefused
		c.Message = "native pods will fail to start: " + s.err.Error()
	case s.scope == sandbox.ProcessInfoEnforced:
		return nil
	case s.scope == sandbox.ProcessInfoNotEnforced:
		c.Reason = reasonProcessInfoNotEnforced
	}
	return c
}

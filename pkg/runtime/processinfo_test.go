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
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/pkg/sandbox"
)

// TestProcessInfoScopeReported pins what the daemon says about a host that does
// not enforce the whole process-information rule: one startup line, and a FALSE
// condition that names the scope and leaves Healthy alone. A host that enforces
// it gets neither.
func TestProcessInfoScopeReported(t *testing.T) {
	const refused = "native pods will fail to start"
	for _, tc := range []struct {
		name       string
		scope      sandbox.ProcessInfoScope
		err        error
		wantReason string // "" for no condition and no line
		wantLevel  string
		wantText   string
		wantScope  string
	}{
		{name: "enforced", scope: sandbox.ProcessInfoEnforced},
		{"process-info only", sandbox.ProcessInfoInstanceOnly, nil, "PartlyEnforced", "WARN", processInfoDegraded, "partial: process-info only"},
		{"sysctl-read only", sandbox.ProcessInfoSysctlOnly, nil, "PartlyEnforced", "WARN", processInfoDegraded, "partial: sysctl-read only"},
		{"neither", sandbox.ProcessInfoNotEnforced, nil, "NotEnforced", "WARN", processInfoDegraded, "not enforced"},
		{"refused", sandbox.ProcessInfoNotEnforced, sandbox.ErrProcessInfoRule, "RuleRefused", "ERROR", refused, sandbox.ErrProcessInfoRule.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			rt := newTestRuntimeCfg(t,
				Config{Logger: slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))},
				Deps{ProcessInfoScope: func() (sandbox.ProcessInfoScope, error) { return tc.scope, tc.err }})
			var c *runtimev1.RuntimeCondition
			for range 2 { // a report repeats the condition, never the line
				info, err := rt.GetRuntimeInfo(context.Background(), &runtimev1.GetRuntimeInfoRequest{})
				if err != nil {
					t.Fatalf("GetRuntimeInfo: %v", err)
				}
				if info.GetHealthy() != rt.backend.Available() {
					t.Errorf("Healthy = %v, want the backend's own answer", info.GetHealthy())
				}
				c = findCondition(info, ConditionProcessInfoScoped)
			}
			var lines []string
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, processInfoDegraded) || strings.Contains(line, refused) {
					lines = append(lines, line)
				}
			}
			if tc.wantReason == "" {
				if c != nil || len(lines) != 0 {
					t.Fatalf("condition %v and lines %q, want neither", c, lines)
				}
				return
			}
			if len(lines) != 1 || !strings.Contains(lines[0], "level="+tc.wantLevel) ||
				!strings.Contains(lines[0], tc.wantText) || !strings.Contains(lines[0], tc.wantScope) {
				t.Errorf("startup lines %q, want one at %s with %q and %q", lines, tc.wantLevel, tc.wantText, tc.wantScope)
			}
			if c.GetStatus() != runtimev1.ConditionStatus_CONDITION_STATUS_FALSE || c.GetReason() != tc.wantReason ||
				!strings.Contains(c.GetMessage(), tc.wantText) || !strings.Contains(c.GetMessage(), tc.wantScope) {
				t.Errorf("condition = %v, want FALSE %s with %q and %q", c, tc.wantReason, tc.wantText, tc.wantScope)
			}
		})
	}
}

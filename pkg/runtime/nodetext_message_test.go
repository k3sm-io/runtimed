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
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"k3sm.io/runtimed/pkg/supervisor"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The node text planted at each site: a host path, a uid and a second line, none
// of which the pod's owner wrote.
const (
	plantedNodePath = "/private/var/planted-node-root/pods/bin"
	plantedNodeUID  = "uid 48151"
	plantedNodeLine = "planted-second-line"
	plantedNodeText = plantedNodePath + " is owned by " + plantedNodeUID + "\n" + plantedNodeLine
)

// plantedHelperBackend is a fakeVMBackend whose helper left output behind.
type plantedHelperBackend struct {
	*fakeVMBackend
	output string
}

func (b *plantedHelperBackend) VMHelperOutput(string) string { return b.output }

// TestVMAndShimMessagesCarryNoNodeText pins that a host helper's output, the
// host path of an exec'd binary and a guest transport error stay in the daemon
// log: the pod's owner reads a fixed sentence, or the program as the pod wrote
// it, with the reason and code unchanged.
func TestVMAndShimMessagesCarryNoNodeText(t *testing.T) {
	const (
		podID        = "pod-node-text"
		helperExited = "the vm host helper exited unexpectedly, so the pod's guest is gone; the daemon log has the cause"
		// logBound is the most helper output one log line carries.
		logBound = 8 << 10
	)

	// addRunningVMPod registers a vm pod whose container "app" is Running.
	addRunningVMPod := func(t *testing.T, rt *Runtime) *pod {
		t.Helper()
		p := addVMPod(t, rt, podID, "app")
		p.mu.Lock()
		p.guestContainerLocked("app", "").State = &runtimev1.ContainerState{
			Running: &runtimev1.ContainerStateRunning{StartedAt: nowProto()}}
		p.mu.Unlock()
		return p
	}
	podStatus := func(t *testing.T, rt *Runtime) *runtimev1.PodStatus {
		t.Helper()
		resp, err := rt.GetPodStatus(context.Background(), &runtimev1.GetPodStatusRequest{PodId: podID})
		if err != nil || resp.GetError() != nil {
			t.Fatalf("GetPodStatus: %v / %v", err, resp.GetError())
		}
		return resp.GetStatus()
	}
	// helperExit ends the pod's helper, which left output, and returns the pod's
	// message and its container's.
	helperExit := func(output string) func(*testing.T, Config) []string {
		return func(t *testing.T, cfg Config) []string {
			done := make(chan struct{})
			close(done)
			rt := newTestRuntimeCfg(t, cfg, Deps{VMBackend: &plantedHelperBackend{
				fakeVMBackend: &fakeVMBackend{available: true, done: map[string]chan struct{}{podID: done}},
				output:        output,
			}})
			p := addRunningVMPod(t, rt)
			rt.watchVMHelperExit(context.Background(), p)

			st := podStatus(t, rt)
			if st.GetPhase() != runtimev1.PodPhase_POD_PHASE_FAILED || st.GetReason() != "VMHostExited" {
				t.Errorf("pod = %v/%q, want FAILED/VMHostExited", st.GetPhase(), st.GetReason())
			}
			if len(st.GetContainerStatuses()) != 1 {
				t.Fatalf("container statuses = %v, want one", st.GetContainerStatuses())
			}
			term := st.GetContainerStatuses()[0].GetState().GetTerminated()
			if term.GetReason() != "VMHostExited" || term.GetExitCode() != 255 {
				t.Errorf("container = %q/%d, want VMHostExited/255", term.GetReason(), term.GetExitCode())
			}
			return []string{st.GetMessage(), term.GetMessage()}
		}
	}
	// shimVerdict observes a loud verdict on a main process exec'd from the
	// planted path and returns the condition's message.
	shimVerdict := func(edit func(*runtimev1.Container), flags uint32, observed bool, reason string) func(*testing.T, Config) []string {
		return func(t *testing.T, cfg Config) []string {
			rt := newTestRuntimeCfg(t, cfg, Deps{
				Spawner:        &fakeSpawner{},
				CodeSignStatus: func(int) (uint32, error) { return flags, nil },
			})
			box := hostBinBox(rt, podID)
			edit(box.Containers[0])
			mustCreatePod(t, rt, box)
			p, ok := rt.lookupPod(podID)
			if !ok {
				t.Fatal("the created pod is not registered")
			}
			p.mu.Lock()
			cp := p.containers[0]
			p.mu.Unlock()
			obs := rt.observeShim(p, cp, plantedNodeText, []string{dyldInsertEnv + "=" + testShim})
			if obs == nil {
				t.Fatal("no exec observer for a container that asks for the shim")
			}
			obs(1234, observed)

			for _, c := range podStatus(t, rt).GetConditions() {
				if c.GetType() == ShimInactiveConditionType {
					if c.GetReason() != reason {
						t.Errorf("condition reason = %q, want %q", c.GetReason(), reason)
					}
					return []string{c.GetMessage()}
				}
			}
			t.Fatal("the loud verdict produced no condition")
			return nil
		}
	}
	command := func(c *runtimev1.Container) {
		c.Image, c.Command = NativeImage, []string{"/usr/bin/python3", "app.py"}
	}
	fromImage := func(c *runtimev1.Container) { c.Image = "/usr/bin/python3" }

	cases := []struct {
		name string
		// run drives the site and returns every text a client receives.
		run func(t *testing.T, cfg Config) []string
		// want is in each of them.
		want string
		// logged is in the daemon log beside the planted path, uid and line.
		logged string
		// omitted is not in the daemon log: what the bound cut.
		omitted string
	}{
		{
			name:   "vm host helper exit",
			run:    helperExit(plantedNodeText),
			want:   helperExited,
			logged: "helper_output=",
		},
		{
			name:    "vm host helper exit with an output over the log bound",
			run:     helperExit("planted-first-line\n" + strings.Repeat("x", logBound) + plantedNodeText),
			want:    helperExited,
			logged:  "helper_output=",
			omitted: "planted-first-line",
		},
		{
			name:   "restricted main process named by the pod's command",
			run:    shimVerdict(command, supervisor.CSRestrict, true, ShimInactiveReason),
			want:   `("/usr/bin/python3", CS_RESTRICT)`,
			logged: "binary=",
		},
		{
			name:   "hardened main process named by the image",
			run:    shimVerdict(fromImage, supervisor.CSRuntime, true, ShimInactiveHardenedReason),
			want:   `(image "/usr/bin/python3", CS_RUNTIME`,
			logged: "binary=",
		},
		{
			name:   "library validation",
			run:    shimVerdict(command, supervisor.CSRequireLV, true, ShimInactiveLibraryValidationReason),
			want:   `("/usr/bin/python3", CS_REQUIRE_LV`,
			logged: "binary=",
		},
		{
			name:   "exec not observed",
			run:    shimVerdict(command, 0, false, ShimInactiveUnknownReason),
			want:   `("/usr/bin/python3") is unknown (exec not observed)`,
			logged: "binary=",
		},
		{
			name: "vm container restart over a dead guest transport",
			run: func(t *testing.T, cfg Config) []string {
				rt := newTestRuntimeCfg(t, cfg, Deps{
					VMBackend: &fakeVMBackend{available: true},
					GuestDialer: func(context.Context, string) (net.Conn, error) {
						return nil, fmt.Errorf("dial unix %s", plantedNodeText)
					},
				})
				addRunningVMPod(t, rt)
				resp, err := rt.RestartContainer(context.Background(),
					&runtimev1.RestartContainerRequest{PodId: podID, Container: "app"})
				if err != nil {
					t.Fatalf("RestartContainer: %v", err)
				}
				if got := codes.Code(resp.GetError().GetCode()); got != codes.Unavailable {
					t.Errorf("code = %v, want Unavailable", got)
				}
				if got := resp.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_INTERNAL {
					t.Errorf("failure_reason = %v, want INTERNAL", got)
				}
				return []string{resp.GetError().GetMessage()}
			},
			want:   "restart " + podID + "/app: the pod's guest agent is unavailable or its connection was lost; the daemon log has the cause",
			logged: "code=Unavailable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
			for _, got := range tc.run(t, cfg) {
				if !strings.Contains(got, tc.want) {
					t.Errorf("client text = %q, want it to contain %q", got, tc.want)
				}
				for _, node := range []string{plantedNodePath, plantedNodeUID, plantedNodeLine, "\n"} {
					if strings.Contains(got, node) {
						t.Errorf("client text %q carries node text %q", got, node)
					}
				}
			}
			// One record carries the whole cause: its newline is escaped.
			var record string
			for _, line := range strings.Split(logs.String(), "\n") {
				if strings.Contains(line, plantedNodePath) {
					record = line
				}
			}
			for _, part := range []string{plantedNodePath, plantedNodeUID, plantedNodeLine, tc.logged} {
				if !strings.Contains(record, part) {
					t.Errorf("daemon log record %q does not carry %q", record, part)
				}
			}
			if tc.omitted != "" && strings.Contains(logs.String(), tc.omitted) {
				t.Errorf("the daemon log carries %q, which is over the bound", tc.omitted)
			}
		})
	}
}

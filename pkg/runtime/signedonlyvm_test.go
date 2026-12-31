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
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestSignedOnlyPodNeverRunsInAGuest drives CreatePod for pods routed to the vm
// backend, by request or by the ladder when Seatbelt is unavailable. Nothing
// checks a signature in a guest, so a signed-only pod is refused before a
// machine is made, while the same pod under the default policy still reaches
// the vm backend.
func TestSignedOnlyPodNeverRunsInAGuest(t *testing.T) {
	const (
		signedOnly = runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED
		adhocOK    = runtimev1.SignaturePolicy_SIGNATURE_POLICY_ADHOC_OK
		vm         = runtimev1.SandboxBackend_SANDBOX_BACKEND_VM
		unnamed    = runtimev1.SandboxBackend_SANDBOX_BACKEND_UNSPECIFIED
	)
	tests := []struct {
		name       string
		policy     runtimev1.SignaturePolicy
		requested  runtimev1.SandboxBackend
		seatbelt   bool
		wantReason runtimev1.FailureReason
		wantErr    error // nil: the pod must reach the vm backend
	}{
		{
			name: "signed-only, vm requested", policy: signedOnly, requested: vm, seatbelt: true,
			wantReason: runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX, wantErr: errVMSignedOnlyUnsupported,
		},
		{
			name: "signed-only, Seatbelt unavailable", policy: signedOnly, requested: unnamed,
			wantReason: runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP, wantErr: errSignedOnlyNeedsSeatbelt,
		},
		{name: "default policy, vm requested", policy: adhocOK, requested: vm, seatbelt: true},
		{name: "default policy, Seatbelt unavailable", policy: adhocOK, requested: unnamed},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vmb := &fakeVMBackend{available: true}
			cfg, d := vmPodConfig(t, Deps{Backend: fakeBackend{available: tc.seatbelt}, VMBackend: vmb})
			rt := newTestRuntimeCfg(t, cfg, d)
			box := vmPodBox(rt, "pod-signed-only", 0)
			box.SignaturePolicy = tc.policy
			box.SandboxProfile.Backend = tc.requested

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatalf("CreatePod transport error: %v", err)
			}
			created, _ := vmb.created()
			if tc.wantErr == nil {
				// The fake then fails the boot, which is not under test.
				if created != 1 {
					t.Errorf("CreateVM called %d times, want 1; reply: %v", created, resp.GetError())
				}
				return
			}
			if created != 0 {
				t.Errorf("CreateVM called %d times; a signed-only pod must not reach a guest", created)
			}
			if got := resp.GetFailureReason(); got != tc.wantReason {
				t.Errorf("reason = %v, want %v", got, tc.wantReason)
			}
			msg := resp.GetError().GetMessage()
			if !strings.Contains(msg, tc.wantErr.Error()) {
				t.Errorf("reply = %q, want it to say %q", msg, tc.wantErr)
			}
			if strings.Contains(msg, cfg.Root) {
				t.Errorf("reply = %q names the daemon's root", msg)
			}
		})
	}
}

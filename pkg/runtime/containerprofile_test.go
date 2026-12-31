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
	"errors"
	"path/filepath"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/pkg/supervisor"
)

const containerScopeHead = ";; CONTAINER SCOPE"

// credentialScopeBox is a pod whose main container mounts a secret and a config
// map and whose sidecar mounts the config map only.
func credentialScopeBox(rt *Runtime, podID string) *runtimev1.PodBox {
	box := hostBinBox(rt, podID)
	box.Volumes = []*runtimev1.Volume{
		{Name: "key", Secret: &runtimev1.SecretVolumeSource{SecretName: "key"}},
		{Name: "conf", ConfigMap: &runtimev1.ConfigMapVolumeSource{Name: "conf"}},
	}
	conf := &runtimev1.VolumeMount{Name: "conf", MountPath: "/etc/conf"}
	box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "key", MountPath: "/etc/key"}, conf}
	box.Containers = append(box.Containers, &runtimev1.Container{
		Name: "side", Image: "/bin/sleep", VolumeMounts: []*runtimev1.VolumeMount{conf},
	})
	return box
}

// TestCredentialVolumeScopedToItsContainers pins that each container of a pod
// runs under the pod's profile narrowed to its own credential mounts, that an
// exec session into it does too, and that the reap record carries the digest of
// that profile.
func TestCredentialVolumeScopedToItsContainers(t *testing.T) {
	be := &recordingExecBackend{}
	w := newBlockingWaiter()
	// Both containers' groups are live: a start prunes the records of empty ones.
	groups := fakeGroups{members: map[int][]supervisor.ProcMember{1001: {mem(1001, 1)}, 1002: {mem(1002, 1)}}}
	rt := newTestRuntime(t, Deps{Backend: be, Waiter: w, Resolver: fakeResolver{}, ProcGroup: groups.inspect})
	const podID = "pod-cred-scope"
	mustCreatePod(t, rt, credentialScopeBox(rt, podID))
	defer func() { w.release(1001); w.release(1002) }()

	rt.mu.Lock()
	pod := rt.pods[podID].profile
	rt.mu.Unlock()
	be.mu.Lock()
	profiles := append([]string(nil), be.profiles...)
	be.mu.Unlock()
	if len(profiles) != 2 {
		t.Fatalf("wrapped %d containers, want 2", len(profiles))
	}
	main, side := profiles[0], profiles[1]
	if main != pod {
		t.Error("main mounts every credential of the pod; its profile differs from the pod's")
	}
	tier, ok := strings.CutPrefix(side, pod)
	if !ok || !strings.HasPrefix(tier, containerScopeHead) {
		t.Fatalf("side's profile is not the pod's plus the container scope:\n%s", tier)
	}
	rootfs := derivedRootfs(t, rt, podID)
	if key := filepath.Join(rootfs, "etc", "key"); !strings.Contains(tier, "(subpath \""+key+"\")") {
		t.Errorf("side may reach %s:\n%s", key, tier)
	}
	if conf := filepath.Join(rootfs, "etc", "conf"); strings.Contains(tier, conf) {
		t.Errorf("side is denied the config map it mounts:\n%s", tier)
	}

	records, _, err := rt.listPodProcRecords()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"main": profileDigest(main), "side": profileDigest(side)}
	if len(records) != len(want) {
		t.Fatalf("records = %+v, want one per container", records)
	}
	for _, rec := range records {
		if rec.ProfileSHA256 != want[rec.Container] {
			t.Errorf("container %s recorded digest %s, want its own profile's %s", rec.Container, rec.ProfileSHA256, want[rec.Container])
		}
	}

	for name, wantProfile := range map[string]string{"main": main, "side": side} {
		ctx, cancel := context.WithCancel(context.Background())
		st := newFakeExecStream(ctx)
		st.feed(&runtimev1.ExecRequest{PodId: podID, Container: name, Command: []string{"/bin/echo", "ok"}})
		st.closeSend()
		if err := rt.Exec(st); err != nil {
			t.Errorf("exec into %s: %v", name, err)
		} else if be.lastProfile() != wantProfile {
			t.Errorf("exec into %s ran under a profile other than the container's", name)
		}
		cancel()
	}
}

// TestAttachPodChecksEachContainersProfile pins that a re-attach compares every
// record with its own container's profile: it adopts a pod whose containers run
// under different profiles, and refuses one whose container was started under
// the pod's profile without the narrowing.
func TestAttachPodChecksEachContainersProfile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		narrow bool
	}{{"each container's own profile", true}, {"the pod's profile for every container", false}} {
		t.Run(tc.name, func(t *testing.T) {
			groups := fakeGroups{members: map[int][]supervisor.ProcMember{100: {mem(100, 5000)}, 200: {mem(200, 5000)}}}
			rt := newTestRuntime(t, Deps{
				ProcGroup:     groups.inspect,
				ProcStartTime: func(int) (int64, bool) { return 5000, true },
				AdoptedWaiter: unknownExitWaiter{newBlockingWaiter()},
			})
			box := credentialScopeBox(rt, "p1")
			pod, _, err := rt.boxProfile(box)
			if err != nil {
				t.Fatal(err)
			}
			for i, c := range box.GetContainers() {
				profile := pod
				if tc.narrow {
					if profile, err = rt.containerProfile(box, pod, c); err != nil {
						t.Fatal(err)
					}
				}
				seedPodProcRecord(t, rt, podProcRecord{
					PodID: "p1", Container: c.GetName(), Pgid: 100 * (i + 1), StartUnixNano: 5000, ProfileSHA256: profileDigest(profile),
				})
			}
			_, err = rt.AttachPod(context.Background(), box)
			if tc.narrow && err != nil {
				t.Fatalf("AttachPod: %v", err)
			}
			if !tc.narrow && !errors.Is(err, ErrNothingToAttach) {
				t.Fatalf("AttachPod: err = %v, want ErrNothingToAttach", err)
			}
		})
	}
}

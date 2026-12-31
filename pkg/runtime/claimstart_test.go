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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/runtimed/pkg/supervisor"
	"k3sm.io/runtimed/pkg/volume"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// claimSubPathBox is a host-binary pod that mounts claim pgdata's jobs/x at
// /jobs, and the claim's directory.
func claimSubPathBox(t *testing.T, rt *Runtime, podID string) (*runtimev1.PodBox, string) {
	t.Helper()
	box := hostBinBox(rt, podID)
	box.Volumes = []*runtimev1.Volume{pvcVolume()}
	box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "data", MountPath: "/jobs", SubPath: "jobs/x"}}
	dataDir, err := rt.binder.Class().DataDir(box.GetNamespace(), "pgdata")
	if err != nil {
		t.Fatal(err)
	}
	return box, dataDir
}

// redirect puts a symlink where the claim's jobs/x is, as another pod on the
// claim could.
func redirect(t *testing.T, dataDir string) {
	t.Helper()
	sub := filepath.Join(dataDir, "jobs", "x")
	if err := os.Remove(sub); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(t.TempDir(), sub); err != nil {
		t.Fatal(err)
	}
}

// TestStartChecksClaimSubPaths pins that a container restart looks at its claim
// subPath again: one replaced by a link since the create is not started, and the
// client reads why without a host path.
func TestStartChecksClaimSubPaths(t *testing.T) {
	for _, redirected := range []bool{false, true} {
		name := "unchanged"
		if redirected {
			name = "replaced by a link"
		}
		t.Run(name, func(t *testing.T) {
			sp, w := &fakeSpawner{}, newBlockingWaiter()
			rt := newTestRuntime(t, Deps{Spawner: sp, Waiter: w})
			rt.signalGroup = (&recordingSignalGroup{onKill: func(pid int) { w.release(pid) }}).signal
			box, dataDir := claimSubPathBox(t, rt, "pod-claimstart")
			mustCreatePod(t, rt, box)
			defer w.release(1002)
			if redirected {
				redirect(t, dataDir)
			}

			resp, err := rt.RestartContainer(context.Background(), &runtimev1.RestartContainerRequest{PodId: "pod-claimstart", Container: "main"})
			if err != nil {
				t.Fatalf("RestartContainer: %v", err)
			}
			sp.mu.Lock()
			spawns := len(sp.specs)
			sp.mu.Unlock()
			if !redirected {
				if resp.GetError() != nil || spawns != 2 {
					t.Errorf("restart = %v with %d spawns, want a second spawn", resp.GetError(), spawns)
				}
				return
			}
			if resp.GetError() == nil || spawns != 1 {
				t.Errorf("restart = %v with %d spawns, want a refusal and no new spawn", resp.GetError(), spawns)
			}
			msg := resp.GetError().GetMessage()
			if !strings.Contains(msg, volume.ErrSubPathNotPlain.Error()) {
				t.Errorf("message %q does not say %q", msg, volume.ErrSubPathNotPlain)
			}
			if strings.Contains(msg, rt.cfg.Root) {
				t.Errorf("message %q names a host path", msg)
			}
		})
	}
}

// TestAttachChecksClaimSubPaths pins the same check on a re-attach, which the
// profile digest cannot make: the profile names the subPath by path.
func TestAttachChecksClaimSubPaths(t *testing.T) {
	for _, redirected := range []bool{false, true} {
		name := "unchanged"
		if redirected {
			name = "replaced by a link"
		}
		t.Run(name, func(t *testing.T) {
			groups := fakeGroups{members: map[int][]supervisor.ProcMember{100: {mem(100, 5000)}}}
			rt := newTestRuntime(t, Deps{
				ProcGroup:     groups.inspect,
				ProcStartTime: func(int) (int64, bool) { return 5000, true },
				AdoptedWaiter: unknownExitWaiter{newBlockingWaiter()},
			})
			box, dataDir := claimSubPathBox(t, rt, "p1")
			if err := os.MkdirAll(filepath.Join(dataDir, "jobs", "x"), 0o755); err != nil {
				t.Fatal(err)
			}
			pod, _, err := rt.boxProfile(box)
			if err != nil {
				t.Fatal(err)
			}
			profile, err := rt.containerProfile(box, pod, box.GetContainers()[0])
			if err != nil {
				t.Fatal(err)
			}
			seedPodProcRecord(t, rt, podProcRecord{
				PodID: "p1", Container: "main", Pgid: 100, StartUnixNano: 5000, ProfileSHA256: profileDigest(profile),
			})
			if redirected {
				redirect(t, dataDir)
			}

			_, err = rt.AttachPod(context.Background(), box)
			if !redirected {
				if err != nil {
					t.Errorf("AttachPod: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrNothingToAttach) || !errors.Is(err, volume.ErrSubPathNotPlain) {
				t.Errorf("AttachPod = %v, want ErrNothingToAttach and ErrSubPathNotPlain", err)
			}
		})
	}
}

// TestCreatePodOverTheOldClaimLayout pins the recreate of a pod whose rootfs an
// earlier version laid out, with the claim linked at mountPath/subPath: it
// succeeds, unless the pod wrote files at the mount path. Then the create is an
// RPC error, so that the pod dir, and those files with it, is not removed.
func TestCreatePodOverTheOldClaimLayout(t *testing.T) {
	for _, stray := range []bool{false, true} {
		name := "only the old link"
		if stray {
			name = "a file beside it"
		}
		t.Run(name, func(t *testing.T) {
			w := newBlockingWaiter()
			rt := newTestRuntime(t, Deps{Waiter: w})
			defer w.release(1001)
			const podID = "pod-oldlayout"
			box, dataDir := claimSubPathBox(t, rt, podID)
			mountDir := filepath.Join(derivedRootfs(t, rt, podID), "jobs")
			oldLink := filepath.Join(mountDir, "jobs", "x")
			for _, d := range []string{dataDir, filepath.Dir(oldLink)} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(dataDir, oldLink); err != nil {
				t.Fatal(err)
			}
			result := filepath.Join(mountDir, "result")
			if stray {
				if err := os.WriteFile(result, []byte("kept"), 0o644); err != nil {
					t.Fatal(err)
				}
			}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if !stray {
				if err != nil || resp.GetError() != nil {
					t.Fatalf("CreatePod = %v, %v", resp.GetError(), err)
				}
				if dst, err := os.Readlink(mountDir); err != nil || dst != filepath.Join(dataDir, "jobs", "x") {
					t.Errorf("mount path -> %q (%v), want the claim's jobs/x", dst, err)
				}
				return
			}
			if !errors.Is(err, volume.ErrOldSubPathLayout) || status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("CreatePod = %v, %v; want ErrOldSubPathLayout as FailedPrecondition", resp, err)
			}
			if strings.Contains(err.Error(), rt.cfg.Root) {
				t.Errorf("the refusal names a host path: %v", err)
			}
			if got, err := os.ReadFile(result); err != nil || string(got) != "kept" {
				t.Errorf("the pod's file = %q (%v), want it kept", got, err)
			}
			if dst, err := os.Readlink(oldLink); err != nil || dst != dataDir {
				t.Errorf("the old link -> %q (%v), want it kept", dst, err)
			}
		})
	}
}

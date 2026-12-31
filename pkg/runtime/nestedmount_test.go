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
	"io/fs"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestCreatePodRefusesMountsNestedInAClaim pins that a pod with a mount below a
// claim's link, by a mount path that differs only in case, or with two different
// claim subPaths at one mount path, is refused as an invalid box before it has a
// rootfs, a claim directory or a process.
func TestCreatePodRefusesMountsNestedInAClaim(t *testing.T) {
	claim := func(name, claimName string) *runtimev1.Volume {
		return &runtimev1.Volume{Name: name, PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: claimName}}
	}
	vm := func(name, path, subPath string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: name, MountPath: path, SubPath: subPath}
	}
	for _, tc := range []struct {
		name       string
		init, main []*runtimev1.VolumeMount
		want       string
	}{
		{name: "subPath of the same claim in another container",
			init: []*runtimev1.VolumeMount{vm("one", "/data", "")}, main: []*runtimev1.VolumeMount{vm("one", "/data", "x/y")}, want: "mount path conflict"},
		{name: "subPath of another claim in another container",
			init: []*runtimev1.VolumeMount{vm("one", "/data", "")}, main: []*runtimev1.VolumeMount{vm("two", "/data", "x/y")}, want: "mount path conflict"},
		{name: "case-variant mount path in one container",
			main: []*runtimev1.VolumeMount{vm("one", "/data", ""), vm("one", "/DATA/x/y", "")}, want: "is nested under"},
		{name: "case-variant mount path of another claim",
			main: []*runtimev1.VolumeMount{vm("one", "/data", ""), vm("two", "/Data/x", "")}, want: "is nested under"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			const podID = "pod-nested"
			box := hostBinBox(rt, podID)
			box.Volumes = []*runtimev1.Volume{claim("one", "claim-one"), claim("two", "claim-two")}
			box.Containers[0].VolumeMounts = tc.main
			if tc.init != nil {
				box.InitContainers = []*runtimev1.Container{{Name: "init", Image: "/bin/sleep", VolumeMounts: tc.init}}
			}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatalf("CreatePod: %v", err)
			}
			if got := codes.Code(resp.GetError().GetCode()); got != codes.InvalidArgument {
				t.Errorf("code = %v, want InvalidArgument", got)
			}
			if got := resp.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX {
				t.Errorf("reason = %v, want INVALID_POD_BOX", got)
			}
			msg := resp.GetError().GetMessage()
			if !strings.Contains(msg, tc.want) {
				t.Errorf("refusal %q does not say %q", msg, tc.want)
			}
			if strings.Contains(msg, rt.cfg.Root) {
				t.Errorf("refusal %q names a host path", msg)
			}
			if n := len(rt.spawner.(*fakeSpawner).specs); n != 0 {
				t.Errorf("%d containers were spawned for a refused pod", n)
			}
			dataDir, err := rt.binder.Class().DataDir(box.GetNamespace(), "claim-one")
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range []string{derivedRootfs(t, rt, podID), dataDir} {
				if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s exists after a refused create (err %v)", p, err)
				}
			}
		})
	}
}

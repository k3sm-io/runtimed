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

package mount

import (
	"path/filepath"
	"slices"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestUnmountedCredentials pins which credential mount paths are named for a
// container: those of every credential selection of the pod its own volumeMounts
// do not name, and no other volume's.
func TestUnmountedCredentials(t *testing.T) {
	vm := func(name, path, sub string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: name, MountPath: path, SubPath: sub}
	}
	box := &runtimev1.PodBox{
		Volumes: []*runtimev1.Volume{
			{Name: "key", Secret: &runtimev1.SecretVolumeSource{SecretName: "key"}},
			{Name: "token", Projected: &runtimev1.ProjectedVolumeSource{Sources: []*runtimev1.VolumeProjection{
				{ServiceAccountToken: &runtimev1.ServiceAccountTokenProjection{Path: "token"}},
			}}},
			{Name: "conf", ConfigMap: &runtimev1.ConfigMapVolumeSource{Name: "conf"}},
			{Name: "work", EmptyDir: &runtimev1.EmptyDirVolumeSource{}},
		},
		InitContainers: []*runtimev1.Container{
			{Name: "init", VolumeMounts: []*runtimev1.VolumeMount{vm("key", "/init/key", ""), vm("work", "/work", "")}},
		},
		Containers: []*runtimev1.Container{
			{Name: "all", VolumeMounts: []*runtimev1.VolumeMount{
				vm("key", "/etc/key", ""), vm("token", "/run/token", ""), vm("conf", "/etc/conf", ""), vm("work", "/work", ""),
			}},
			{Name: "none"},
			{Name: "sub", VolumeMounts: []*runtimev1.VolumeMount{vm("key", "/etc/one", "one")}},
		},
	}
	const vol = "/pods/p/rootfs"
	for name, tc := range map[string]struct {
		c    *runtimev1.Container
		want []string
	}{
		"a selection mounted at another path is mounted": {box.InitContainers[0], []string{"/etc/one", "/run/token"}},
		"every whole volume, not the subPath selection":  {box.Containers[0], []string{"/etc/one"}},
		"no mounts: every credential, no other volume":   {box.Containers[1], []string{"/etc/key", "/etc/one", "/init/key", "/run/token"}},
		"a subPath does not reach the whole volume":      {box.Containers[2], []string{"/etc/key", "/init/key", "/run/token"}},
		"an ephemeral container is judged by its own mounts": {
			&runtimev1.Container{Name: "debug", VolumeMounts: []*runtimev1.VolumeMount{vm("token", "/run/token", "")}},
			[]string{"/etc/key", "/etc/one", "/init/key"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := UnmountedCredentials(box, vol, tc.c)
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, p := range tc.want {
				want = append(want, filepath.Join(vol, p))
			}
			if !slices.Equal(got, want) {
				t.Errorf("UnmountedCredentials = %v, want %v", got, want)
			}
		})
	}
	t.Run("a box that does not plan is an error", func(t *testing.T) {
		bad := &runtimev1.PodBox{Containers: []*runtimev1.Container{{Name: "c", VolumeMounts: []*runtimev1.VolumeMount{vm("missing", "/x", "")}}}}
		if _, err := UnmountedCredentials(bad, vol, bad.Containers[0]); err == nil {
			t.Error("want an error for an undefined volume")
		}
	})
}

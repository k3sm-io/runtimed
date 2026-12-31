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

package volume

import (
	"errors"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestCheckNesting pins which pods the plan-time check refuses: any mount below a
// linked volume, at the path the link is really placed at and whatever the case,
// and two different parts of the pod's claims at one path.
func TestCheckNesting(t *testing.T) {
	volumes := []*runtimev1.Volume{
		{Name: "claim", PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "one"}},
		{Name: "other", PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "two"}},
		{Name: "share", Expose: &runtimev1.ExposeVolumeSource{}},
		{Name: "model", Image: &runtimev1.ImageVolumeSource{}},
		{Name: "scratch", EmptyDir: &runtimev1.EmptyDirVolumeSource{}},
		{Name: "host", HostPath: &runtimev1.HostPathVolumeSource{}},
	}
	vm := func(name, path, subPath string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: name, MountPath: path, SubPath: subPath}
	}
	for _, tc := range []struct {
		name string
		// a is the init container's mount, b the main container's.
		a, b *runtimev1.VolumeMount
		want error // nil means admitted
	}{
		{"claim, and its subPath at the same mount path", vm("claim", "/data", ""), vm("claim", "/data", "x"), ErrMountPathConflict},
		{"the same, in the other order", vm("claim", "/data", "x"), vm("claim", "/data", ""), ErrMountPathConflict},
		{"claim, and another claim's subPath", vm("claim", "/data", ""), vm("other", "/data", "x/y"), ErrMountPathConflict},
		{"one subPath below another", vm("claim", "/data", "a"), vm("claim", "/data", "a/b"), ErrMountPathConflict},
		{"mount path below a subPath", vm("claim", "/data", "a"), vm("other", "/data/a/b", ""), ErrNestedMount},
		{"case-variant mount path", vm("claim", "/data", ""), vm("claim", "/DATA/x/y", ""), ErrNestedMount},
		{"case-variant subPath", vm("claim", "/data", "Logs"), vm("claim", "/data", "logs/old"), ErrMountPathConflict},
		{"non-ASCII case variant", vm("claim", "/donn\u00e9es", ""), vm("claim", "/DONN\u00c9ES/x", ""), ErrNestedMount},
		{"emptyDir below a claim, case variant", vm("claim", "/data", ""), vm("scratch", "/Data/tmp", ""), ErrNestedMount},
		{"claim below an exposure, case variant", vm("share", "/run/s", ""), vm("claim", "/Run/s/x", ""), ErrNestedMount},
		{"claim below an image volume, case variant", vm("model", "/model", ""), vm("claim", "/Model/x", ""), ErrNestedMount},
		{"below a claim at the root", vm("claim", "/", ""), vm("scratch", "/tmp", ""), ErrNestedMount},

		{"sibling subPaths at one path", vm("claim", "/data", "a"), vm("claim", "/data", "b"), ErrMountPathConflict},
		{"sibling subPaths, case-variant mount path", vm("claim", "/data", "a"), vm("claim", "/DATA", "b"), ErrMountPathConflict},

		{"sibling subPaths at two paths", vm("claim", "/a", "a"), vm("claim", "/b", "b"), nil},
		{"one subPath at one path, two spellings", vm("claim", "/data", "a/b"), vm("claim", "/data", "./a//b/"), nil},
		{"a subPath that is the whole claim", vm("claim", "/data", "."), vm("claim", "/data", ""), nil},
		{"a claim's subPath is not part of its path", vm("claim", "/data", "a"), vm("scratch", "/a", ""), nil},
		{"a longer name is not below", vm("claim", "/data", ""), vm("claim", "/database/x", ""), nil},
		{"the same claim at the same path", vm("claim", "/data", ""), vm("claim", "/data", ""), nil},
		{"the same claim at two paths", vm("claim", "/a", ""), vm("claim", "/b", ""), nil},
		{"claim in an emptyDir", vm("scratch", "/work", ""), vm("claim", "/work/data", ""), nil},
		{"an emptyDir's subPath is not part of its path", vm("claim", "/data/x", ""), vm("scratch", "/data", "x/y"), nil},
		{"host path below a claim", vm("claim", "/data", ""), vm("host", "/data/x", ""), nil},
		{"undefined volume", vm("claim", "/data", ""), vm("missing", "/data/x", ""), nil},
		// Not folded here; placeLink refuses the second link where the filesystem
		// treats the spellings as one (TestNestedMountDoesNotFollowALinkInClaimContent).
		{"composed and decomposed accents", vm("claim", "/donn\u00e9es", ""), vm("claim", "/donne\u0301es/x", ""), nil},
		// Current behaviour: admitted, and the last link wins (TestBindTwoClaimsAtOnePath).
		{"two claims at one path", vm("claim", "/data", ""), vm("other", "/data", ""), nil},
		{"empty mount path", vm("claim", "/data", ""), vm("other", "", "data/x"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckNesting(&runtimev1.PodBox{
				Volumes:        volumes,
				InitContainers: []*runtimev1.Container{{Name: "init", VolumeMounts: []*runtimev1.VolumeMount{tc.a}}},
				Containers:     []*runtimev1.Container{{Name: "main", VolumeMounts: []*runtimev1.VolumeMount{tc.b}}},
			})
			if tc.want == nil {
				if err != nil {
					t.Fatalf("CheckNesting = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("CheckNesting = %v, want %v and ErrInvalid", err, tc.want)
			}
		})
	}
}

// TestMountPathSpellingRefused pins that a ".." segment or an absolute subPath is
// refused before mount paths are compared, by the nesting check and, in a pod
// with an exposure, by the exposure overlap rule, which also runs without it.
func TestMountPathSpellingRefused(t *testing.T) {
	const dotDot, absolute = `must not contain a ".." segment`, "must be relative"
	claim := &runtimev1.Volume{Name: "claim", PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "one"}}
	scratch := &runtimev1.Volume{Name: "scratch", EmptyDir: &runtimev1.EmptyDirVolumeSource{}}
	share := &runtimev1.Volume{Name: "share", Expose: &runtimev1.ExposeVolumeSource{}}
	vm := func(name, path, subPath string) *runtimev1.VolumeMount {
		return &runtimev1.VolumeMount{Name: name, MountPath: path, SubPath: subPath}
	}
	for _, tc := range []struct {
		name  string
		mount *runtimev1.VolumeMount
		want  string // "" means the spelling is accepted
	}{
		{"claim that leaves the rootfs and comes back", vm("claim", "/../rootfs/data", ""), dotDot},
		{"the same with a subPath", vm("claim", "/../rootfs/data", "x"), dotDot},
		{"exposure that leaves the rootfs and comes back", vm("share", "/../rootfs/data", ""), dotDot},
		{"claim whose dot-dot stays inside", vm("claim", "/a/../b", ""), dotDot},
		{"trailing dot-dot", vm("claim", "/a/..", ""), dotDot},
		{"dot-dot subPath", vm("claim", "/a", "../data"), dotDot},
		{"emptyDir with a dot-dot", vm("scratch", "/a/../b", ""), dotDot},
		{"absolute subPath", vm("claim", "/a", "/x"), absolute},
		{"names that only contain dots", vm("claim", "/a/..data", "b..c/..."), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			box := &runtimev1.PodBox{
				Namespace: "prod", Name: "demo",
				Volumes: []*runtimev1.Volume{claim, scratch, share},
				Containers: []*runtimev1.Container{{
					Name:         "main",
					VolumeMounts: []*runtimev1.VolumeMount{vm("share", "/run/s", ""), tc.mount},
				}},
			}
			_, planErr := PlanExposures(box, t.TempDir())
			for check, err := range map[string]error{"CheckNesting": CheckNesting(box), "PlanExposures": planErr} {
				if tc.want == "" {
					if err != nil {
						t.Errorf("%s = %v, want nil", check, err)
					}
					continue
				}
				if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("%s = %v, want ErrInvalid saying %q", check, err, tc.want)
				}
			}
		})
	}
}

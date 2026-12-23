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

package sandbox

import (
	"errors"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestContainerProfile pins the container tier: the pod profile unchanged when
// there is nothing to deny, else the pod profile, one deny naming both firmlink
// forms of each path, and the keystore denies again as the last rule, so
// ShimProfile still accepts the result. A path or profile it cannot trust is
// refused.
func TestContainerProfile(t *testing.T) {
	const vol = "/var/lib/k3sm/pods/p1/rootfs"
	pod, err := Generate(&runtimev1.SandboxProfile{DataVolumePath: vol}, GenerateOptions{
		ReadOnlyPaths: []string{vol + "/etc/key", vol + "/run/token"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ContainerProfile(pod, nil); err != nil || got != pod {
		t.Fatalf("no paths: changed the profile (err %v)", err)
	}

	got, err := ContainerProfile(pod, []string{vol + "/etc/key"})
	if err != nil {
		t.Fatal(err)
	}
	tier, ok := strings.CutPrefix(got, pod)
	if !ok {
		t.Fatal("the pod profile is not the container profile's prefix")
	}
	keystore, _, err := keystoreStanzaOf(pod)
	if err != nil {
		t.Fatal(err)
	}
	want := ";; CONTAINER SCOPE: the pod's credential mounts this container does not mount.\n" +
		"(deny file-read* file-read-metadata file-test-existence file-write* file-link\n" +
		"  (subpath \"" + vol + "/etc/key\")\n" +
		"  (subpath \"/private" + vol + "/etc/key\")\n" +
		"  )\n" + keystore
	if tier != want {
		t.Errorf("container tier:\n%s\nwant:\n%s", tier, want)
	}
	shim, err := ShimProfile(got, ShimGrant{Dir: "/var/lib/k3sm/run/shim/a"})
	if err != nil {
		t.Fatalf("ShimProfile refused a container profile: %v", err)
	}
	if !strings.HasPrefix(shim, got) {
		t.Error("the shim profile does not extend the container's")
	}

	for name, tc := range map[string]struct {
		profile string
		path    string
	}{
		"relative path":         {pod, "etc/key"},
		"unclean path":          {pod, vol + "/../key"},
		"root":                  {pod, "/"},
		"not a pod profile":     {"(version 1)\n(allow default)\n", vol + "/etc/key"},
		"keystore denies ended": {pod + "(allow file-read*)\n", vol + "/etc/key"},
	} {
		if _, err := ContainerProfile(tc.profile, []string{tc.path}); !errors.Is(err, ErrInvalidContainerScope) {
			t.Errorf("%s: err = %v, want ErrInvalidContainerScope", name, err)
		}
	}
}

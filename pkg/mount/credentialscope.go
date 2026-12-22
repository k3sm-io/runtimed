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
	"sort"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// UnmountedCredentials returns, sorted, the paths under dataVol of every
// credential volume selection (credentialSource: a secret, or a projected volume
// carrying a secret or a ServiceAccount token) that container c does not mount:
// the input to sandbox.ContainerProfile. A pod's containers share one data
// volume, so a selection is on disk for all of them; upstream, a container sees
// only the volumes its own volumeMounts name.
//
// The unit is the selection (volume plus subPath), not the path: a container
// that mounts it at any path reaches its files at the first mount path through
// a symlink (placeAlias), so none of that selection's paths is returned for it.
// Two selections of one volume are two copies on disk and are judged apart.
//
// It renders nothing and reads only box and c, through the same walk Materialize
// uses, so a daemon re-attaching to a pod derives the paths its create did. c
// need not be one of box's containers: an ephemeral container is judged by its
// own volumeMounts, which add no mount to the pod.
func UnmountedCredentials(box *runtimev1.PodBox, dataVol string, c *runtimev1.Container) ([]string, error) {
	plans, err := planMounts(box, filepath.Clean(dataVol))
	if err != nil {
		return nil, err
	}
	mounted := make(map[seenMount]bool, len(c.GetVolumeMounts()))
	for _, vm := range c.GetVolumeMounts() {
		mounted[selectionOf(vm)] = true
	}
	var out []string
	for _, pm := range plans {
		if !credentialSource(pm.vol) || mounted[selectionOf(pm.mount)] {
			continue
		}
		out = append(out, pm.dest)
		out = append(out, aliasDests(pm.aliases)...)
	}
	sort.Strings(out)
	return out, nil
}

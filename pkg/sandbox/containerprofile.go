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
	"fmt"
	"path/filepath"
	"strings"
)

// ErrInvalidContainerScope reports a ContainerProfile path that is not absolute
// and clean, or a pod profile that is not one Generate rendered.
var ErrInvalidContainerScope = errors.New("sandbox: invalid container scope")

// ContainerProfile renders one container's profile: podProfile, unchanged, plus
// one deny emitted AFTER everything in it (SBPL is last-match-wins) for the
// credential mounts the container does not mount (mount.UnmountedCredentials).
// Under it the container can neither read, stat, write nor hard-link anything at
// or below those paths, while a container that mounts them runs under a profile
// without the deny.
//
// It only ever denies, so a container's profile is never wider than its pod's.
// The mounts' parent directories stay readable and keep the pod profile's rename
// deny (readOnlyAncestors), so a path cannot be moved out from under the rule.
//
// With no path it returns podProfile byte for byte: the containers of a pod whose
// credential mounts are common to all of them share one profile and one digest.
//
// The pod profile's keystore denies are emitted again after the deny, as
// ShimProfile does, so they stay the profile's last rule and ShimProfile accepts
// the result. A podProfile that does not end with them is refused.
func ContainerProfile(podProfile string, unmounted []string) (string, error) {
	if len(unmounted) == 0 {
		return podProfile, nil
	}
	if err := Validate(podProfile); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidContainerScope, err)
	}
	for _, p := range unmounted {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || p == "/" {
			return "", fmt.Errorf("%w: %q is not an absolute clean path", ErrInvalidContainerScope, p)
		}
	}
	keystore, _, err := keystoreStanzaOf(podProfile)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidContainerScope, err)
	}
	var b strings.Builder
	b.WriteString(podProfile)
	b.WriteString(";; CONTAINER SCOPE: the pod's credential mounts this container does not mount.\n")
	b.WriteString("(deny file-read* file-read-metadata file-test-existence file-write* file-link\n")
	writeFirmlinkSubpaths(&b, dedupeSorted(unmounted))
	b.WriteString("  )\n")
	b.WriteString(keystore)
	return b.String(), nil
}

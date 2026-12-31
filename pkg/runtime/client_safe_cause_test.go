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
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"

	"k3sm.io/runtimed/pkg/artifact"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/volume"
)

// clientSafeCauseCases names every sentinel of clientSafeCauses with its text
// spelled out, so a reworded sentinel is read again for host detail here.
var clientSafeCauseCases = []struct {
	name     string
	sentinel error
	text     string
}{
	{"destination link", image.ErrDestinationLink, "image: materialize destination holds a link or non-directory the tree cannot use"},
	{"sign target", image.ErrSignTarget, "image: sign target is not a regular file inside its root"},
	{"pod references invalid", image.ErrPodReferencesInvalid, "image: pod reachability record is not a valid record"},
	{"pod references too large", image.ErrPodReferencesTooLarge, "image: pod reachability record is too large"},
	{"too many layers", image.ErrTooManyLayers, "image: refusing the manifest, it names too many layers"},
	{"manifest too large", image.ErrManifestTooLarge, "image: refusing the manifest, its bytes exceed the manifest size cap"},
	{"config size", image.ErrConfigSizeRejected, "image: refusing the manifest, its declared config size is out of range"},
	{"backend unavailable", sandbox.ErrBackendUnavailable, "sandbox: requested backend unavailable; refusing to downgrade"},
	{"protected path", sandbox.ErrProtectedPath, "sbpl: extra path is under a protected deny-set"},
	{"denied port", sandbox.ErrInvalidDeniedPort, "sbpl: denied_local_ports entry is not a TCP port"},
	{"toolchain dir", sandbox.ErrXcodeToolchainDir, "sbpl: invalid xcode toolchain dir"},
	{"config map missing", errConfigMapNotFound, "volume: a ConfigMap the pod requires does not exist"},
	{"secret missing", errSecretNotFound, "volume: a Secret the pod requires does not exist"},
	{"source key missing", errSourceKeyNotFound, "volume: a key the pod selects is not in its ConfigMap or Secret"},
	{"undefined volume", errVolumeUndefined, "volume: a volume mount names a volume the pod does not define"},
	{"mount path conflict", errMountPathConflict, "volume: two volume mounts use the same mount path"},
	{"sub path invalid", errSubPathInvalid, "volume: a volume mount has a subPath that is not a clean relative path"},
	{"sub path missing", errSubPathNotFound, "volume: a volume mount has a subPath that is not in its volume"},
	{"mount path not plain", volume.ErrMountPathNotPlain, "mount path does not lead through plain directories"},
	{"claim dir not plain", volume.ErrClaimDirNotPlain, "claim directory is not a plain directory"},
	{"sub path not plain", volume.ErrSubPathNotPlain, "subPath does not lead through plain directories in the claim"},
	{"sub path not in the claim", volume.ErrSubPathMissing, "subPath does not exist in the claim; only a writable mount creates it, when the pod is created"},
	{"sub path spelling", volume.ErrSubPathSpelling, "subPath differs from the name in the claim in letter case or Unicode form"},
	{"sub path changed", volume.ErrSubPathChanged, "subPath changed between a file and a directory since the pod was created"},
	{"sub path directory too large", volume.ErrSubPathDirTooLarge, "a directory in the claim has too many entries to check the spelling of the subPath"},
	{"claim binding", volume.ErrInvalid, "volume: invalid persistent-volume binding"},
}

// withHostPath wraps cause in the shape a daemon error has: a host path before
// it and a file error naming another after it.
func withHostPath(cause error) error {
	return fmt.Errorf("prepare %s/rootfs: %w: %w", unwrappedMarker, cause,
		&fs.PathError{Op: "openat", Path: unwrappedMarker + "/etc", Err: fs.ErrPermission})
}

// TestClientSafeCauseIsPublished pins that a failure caused by a listed
// sentinel publishes its fixed sentence followed by the sentinel's text and
// nothing else of the chain, whether the sentence is the stage's or the
// error's own, on the reply and on the Waiting message.
func TestClientSafeCauseIsPublished(t *testing.T) {
	if got, want := len(clientSafeCauses), len(clientSafeCauseCases); got != want {
		t.Errorf("clientSafeCauses has %d entries, the cases cover %d", got, want)
	}
	const own = `container "main" could not be prepared; the daemon log has the cause`
	for _, tc := range clientSafeCauseCases {
		t.Run(tc.name, func(t *testing.T) {
			chain := withHostPath(tc.sentinel)
			for _, form := range []struct {
				name     string
				err      error
				stage    failureStage
				sentence string
			}{
				{"create stage", chain, stageCreate, stageCreate.sentence()},
				{"start stage", chain, stageStart, stageStart.sentence()},
				{"own sentence", withClientMessage(own, chain), stageStart, own},
			} {
				want := strconv.Quote(form.sentence + ": " + tc.text)
				for what, got := range map[string]string{
					"reply":           startErrorReply(form.stage, form.err),
					"Waiting message": boundedFailureMessage(form.stage, form.err),
				} {
					if got != want {
						t.Errorf("%s %s = %s, want %s", form.name, what, got, want)
					}
					if m := absHostPath.FindString(got); m != "" {
						t.Errorf("%s %s %s carries the path %q", form.name, what, got, m)
					}
				}
			}
		})
	}
}

// TestClientSafeCauseSurvivesALongReference pins the byte cap of both
// renderers when the sentence names an image reference longer than the cap:
// the sentence is cut and the sentinel's text is kept whole.
func TestClientSafeCauseSurvivesALongReference(t *testing.T) {
	ref := "example.test/" + strings.Repeat("a", 2*maxReplyMessageBytes) + ":v1"
	for _, tc := range clientSafeCauseCases {
		t.Run(tc.name, func(t *testing.T) {
			err := withClientMessage(fmt.Sprintf("image %q could not be prepared; the daemon log has the cause", ref),
				withHostPath(tc.sentinel))
			for _, r := range []struct {
				what  string
				got   string
				limit int
			}{
				{"reply", startErrorReply(stageStart, err), maxReplyMessageBytes},
				{"Waiting message", boundedFailureMessage(stageStart, err), maxWaitingMessageBytes},
			} {
				plain, uerr := strconv.Unquote(r.got)
				if uerr != nil {
					t.Fatalf("%s %s is not one quoted string: %v", r.what, r.got, uerr)
				}
				if len(plain) != r.limit {
					t.Errorf("%s is %d bytes, want the cap %d", r.what, len(plain), r.limit)
				}
				if !strings.HasPrefix(plain, `image "example.test/aaa`) || !strings.HasSuffix(plain, "a...: "+tc.text) {
					t.Errorf("%s = %s, want a cut sentence and then %q", r.what, r.got, tc.text)
				}
				if strings.Contains(plain, "MARKER") {
					t.Errorf("%s %s carries the host path", r.what, r.got)
				}
			}
		})
	}
}

// TestUnlistedCauseKeepsTheFixedSentence pins the list as closed: an error
// outside it, a sentinel included, publishes the fixed sentence alone. A
// message its constructor finished (unquoted) is not extended even by a listed
// cause.
func TestUnlistedCauseKeepsTheFixedSentence(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"plain error", errors.New("input/output error")},
		{"signature rejected", image.ErrSignatureRejected},
		{"no isolation", sandbox.ErrNoIsolation},
		{"artifact namesake of a listed sentinel", artifact.ErrTooManyLayers},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := withHostPath(tc.err)
			want := strconv.Quote(stageStart.sentence())
			if got := startErrorReply(stageStart, err); got != want {
				t.Errorf("reply = %s, want %s", got, want)
			}
			if got := boundedFailureMessage(stageStart, err); got != want {
				t.Errorf("Waiting message = %s, want %s", got, want)
			}
		})
	}

	t.Run("unquoted message", func(t *testing.T) {
		const want = "init container setup could not be waited for; the daemon log has the cause"
		err := initStepError("setup", 0, withHostPath(image.ErrDestinationLink), "")
		if got := startErrorReply(stageCreate, err); got != want {
			t.Errorf("reply = %s, want %s", got, want)
		}
		if got := boundedFailureMessage(stageCreate, err); got != strconv.Quote(want) {
			t.Errorf("Waiting message = %s, want %q", got, want)
		}
	})
}

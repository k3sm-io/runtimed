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
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/hostshare"
)

func hostPathPod(path string, mounted bool) *runtimev1.PodBox {
	box := &runtimev1.PodBox{
		PodId:      "p1",
		Volumes:    []*runtimev1.Volume{{Name: "code", HostPath: &runtimev1.HostPathVolumeSource{Path: path}}},
		Containers: []*runtimev1.Container{{Name: "c"}},
	}
	if mounted {
		box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "code", MountPath: path}}
	}
	return box
}

// TestHostSharesAreTheNodesDecision pins that the runtime decides a hostPath
// volume itself, from its configured allowlist file, and never from the
// request: with no file configured, a missing file or a file the daemon user
// could have written, a mounted hostPath volume is refused, so a CreatePod
// sent straight to the socket gets nothing the provider would not give.
func TestHostSharesAreTheNodesDecision(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	share := filepath.Join(dir, "share")
	if err := os.Mkdir(share, 0o755); err != nil {
		t.Fatal(err)
	}
	userFile := filepath.Join(dir, "shares")
	if err := os.WriteFile(userFile, []byte("rw "+share+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, file string
		want       error
	}{
		{"no_file_configured", "", hostshare.ErrNotShared},
		{"missing_file", filepath.Join(dir, "absent"), hostshare.ErrNotShared},
		{"user_written_file", userFile, hostshare.ErrUnsafeFile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &Runtime{cfg: Config{HostSharesFile: tc.file}, log: slog.New(slog.DiscardHandler)}
			if os.Geteuid() == 0 && tc.want == hostshare.ErrUnsafeFile {
				t.Skip("running as root: the test's own file is root-owned")
			}
			if _, err := r.hostShares(hostPathPod(share, true)); !errors.Is(err, tc.want) {
				t.Errorf("hostShares = %v, want %v", err, tc.want)
			}
		})
	}
	t.Run("unmounted_reads_nothing", func(t *testing.T) {
		t.Parallel()
		r := &Runtime{cfg: Config{HostSharesFile: userFile}, log: slog.New(slog.DiscardHandler)}
		if got, err := r.hostShares(hostPathPod(share, false)); err != nil || got != nil {
			t.Errorf("hostShares(unmounted) = %v, %v, want nil, nil", got, err)
		}
	})
}

// TestHostShareMountIsNeverRebased pins that a host share's mount path is
// left out of the path-rebase shim's prefixes: the pod reaches the real host
// path, and rebasing it into the pod's data volume would hide the share.
func TestHostShareMountIsNeverRebased(t *testing.T) {
	t.Parallel()
	box := hostPathPod("/Users/dev/Code/app", true)
	box.Volumes = append(box.Volumes, &runtimev1.Volume{Name: "cfg", EmptyDir: &runtimev1.EmptyDirVolumeSource{}})
	box.Containers[0].VolumeMounts = append(box.Containers[0].VolumeMounts, &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/app"})
	got := strings.Join(containerMountPaths(box, box.Containers[0]), ":")
	if got != "/etc/app" {
		t.Errorf("containerMountPaths = %q, want only the emptyDir mount", got)
	}
}

// treeFiles is a hostshare.FileChecker that finds host paths under a test
// directory, on a volume that folds case.
type treeFiles string

func (root treeFiles) Lstat(p string) (os.FileInfo, error) {
	return os.Lstat(filepath.Join(string(root), p))
}

func (treeFiles) FoldsCase(string) bool { return true }

// TestNotSharedRefusalDoesNotTellMissingFromLinked drives CreatePod with
// hostPath volumes the node does not share. The pod's owner can plant a link in
// a share it writes, so every path outside the share, by its own name or through
// a link, gets one text: it does not say whether anything exists there. The
// daemon log says which it was. A path really inside the share keeps its reason.
func TestNotSharedRefusalDoesNotTellMissingFromLinked(t *testing.T) {
	const app = "/Users/dev/Code/app"
	const refused = "invalid pod box: pod pod-share: hostshare: hostPath volume is not shared by this node: volume \"code\": "
	const outside = refused + "no host share entry for namespace \"default\" covers this path, or the path has a symlink in it; " +
		"name a path with no symlink, and the node admin adds an entry with `sudo k3sm share add`, or a delegated user with `k3sm share add`"

	root := t.TempDir()
	for _, dir := range []string{app + "/sub", "/Users/bob/keys"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, app, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"out":      filepath.Join(root, "/Users/bob/keys"),
		"dangling": filepath.Join(root, "/Users/bob/none"),
		"up":       filepath.Join(root, "/Users/bob"),
		"in":       "sub",
		// These end at app/sub only if the directory they pass exists.
		"back":     "../../../bob/keys/../../dev/Code/app/sub",
		"backnone": "../../../bob/none/../../dev/Code/app/sub",
	} {
		if err := os.Symlink(target, filepath.Join(root, app, link)); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name, path string
		want       string
		// logged is what the daemon log says of the refusal.
		logged string
	}{
		{"not shared, exists", "/Users/bob/keys", outside, "no entry covers /Users/bob/keys"},
		{"not shared, missing", "/Users/bob/none", outside, "no entry covers /Users/bob/none"},
		{"link to a path that exists", app + "/out", outside, "symlink at " + app + "/out"},
		{"link to a missing path", app + "/dangling", outside, "symlink at " + app + "/dangling"},
		{"existing path behind a link", app + "/up/keys", outside, "symlink at " + app + "/up"},
		{"missing path behind a link", app + "/up/none", outside, "symlink at " + app + "/up"},
		{"link inside the share", app + "/in", outside, "symlink at " + app + "/in"},
		{"link back through a directory that exists", app + "/back", outside, "symlink at " + app + "/back"},
		{"link back through a missing directory", app + "/backnone", outside, "symlink at " + app + "/backnone"},
		{"missing inside the share", app + "/nope", refused + "the path does not exist on this node", "the path does not exist on this node"},
		{"file inside the share", app + "/file", refused + "the path is not a directory", "the path is not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{})
			logs := &lockedBuffer{}
			rt.log = slog.New(slog.NewTextHandler(logs, nil))
			rt.cfg.HostSharesFile = "node-shares"
			rt.loadShares = func(string) (hostshare.Effective, error) {
				return hostshare.Effective{Entries: []hostshare.Entry{{Mode: hostshare.ModeReadWrite, Path: app}}}, nil
			}
			rt.shareFiles = treeFiles(root)
			box := hostBinBox(rt, "pod-share")
			box.Volumes = []*runtimev1.Volume{{Name: "code", HostPath: &runtimev1.HostPathVolumeSource{Path: tc.path}}}
			box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "code", MountPath: tc.path}}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := resp.GetFailureReason(), runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX; got != want {
				t.Errorf("failure_reason = %v, want %v", got, want)
			}
			if got, want := resp.GetError().GetMessage(), strconv.Quote(tc.want); got != want {
				t.Errorf("message = %s, want %s", got, want)
			}
			if got := logs.String(); !strings.Contains(got, tc.logged) {
				t.Errorf("the daemon log does not say %q:\n%s", tc.logged, got)
			}
		})
	}
}

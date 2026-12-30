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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/volume"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// absentSources is a mount.Resolver with no object to serve. Its errors name a
// host path, as a resolver's may.
type absentSources struct{ fakeResolver }

func (absentSources) ConfigMap(context.Context, string, string) (mount.SourceData, error) {
	return mount.SourceData{}, fmt.Errorf("look in %s: %w", unwrappedMarker, fs.ErrNotExist)
}

func (absentSources) Secret(context.Context, string, string) (mount.SourceData, error) {
	return mount.SourceData{}, fmt.Errorf("look in %s: %w", unwrappedMarker, fs.ErrNotExist)
}

// The volumes the refusal cases mount. fakeResolver serves the key "app.conf"
// for every ConfigMap and "id_rsa" for every Secret.
func cmVolume(items ...*runtimev1.KeyToPath) *runtimev1.Volume {
	return &runtimev1.Volume{Name: "cfg", ConfigMap: &runtimev1.ConfigMapVolumeSource{Name: "app", Items: items}}
}

func pvcVolume() *runtimev1.Volume {
	return &runtimev1.Volume{Name: "data", PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "pgdata"}}
}

func emptyDirVolume(name string) *runtimev1.Volume {
	return &runtimev1.Volume{Name: name, EmptyDir: &runtimev1.EmptyDirVolumeSource{}}
}

// notSpecRefusals are the entries of clientSafeCauses that report the state of
// the pod's own directory, not its spec. TestClientSafeCauseIsPublished covers
// their text.
var notSpecRefusals = []error{
	image.ErrDestinationLink,
	image.ErrSignTarget,
	image.ErrPodReferencesInvalid,
	image.ErrPodReferencesTooLarge,
}

// TestSpecRefusalsReachTheClientWithoutHostPaths drives every refusal of the
// pod's own spec in clientSafeCauses through CreatePod and pins what the client
// reads: the fixed sentence, then the text of that refusal, and no path. Every
// such entry of the list must have a case, so an entry nothing raises, or whose
// producer stops wrapping it, fails here.
func TestSpecRefusalsReachTheClientWithoutHostPaths(t *testing.T) {
	const rootfsSetup = runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP
	const sandboxSetup = runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP
	const invalidBox = runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX
	const imageRefused = runtimev1.FailureReason_FAILURE_REASON_IMAGE_NO_PLATFORM_MATCH
	missingKey := &runtimev1.KeyToPath{Key: "absent.conf", Path: "absent.conf"}
	mounts := func(box *runtimev1.PodBox, vols []*runtimev1.Volume, ms ...*runtimev1.VolumeMount) {
		box.Volumes = vols
		box.Containers[0].VolumeMounts = ms
	}
	manifestLimit := func(cause error) Deps {
		return Deps{Puller: &fakePuller{err: fmt.Errorf("read %s/blob: %w: 9 over 8", unwrappedMarker, cause)}}
	}
	pulled := func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
		box.Containers[0].Image = "app"
	}

	covered := map[error]bool{}
	for i, tc := range []struct {
		name string
		// vm drives the vm spine; otherwise the host-process one.
		vm     bool
		deps   Deps
		setup  func(t *testing.T, rt *Runtime, box *runtimev1.PodBox)
		cause  error
		reason runtimev1.FailureReason
		// waiting is set for a container-class failure: the pod is created and
		// the refusal is on its container's Waiting state.
		waiting bool
	}{
		{
			name: "backend unavailable",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				box.SandboxProfile.Backend = runtimev1.SandboxBackend_SANDBOX_BACKEND_VM
			},
			cause: sandbox.ErrBackendUnavailable, reason: sandboxSetup,
		},
		{
			name: "config map missing", deps: Deps{Resolver: absentSources{}},
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{cmVolume()}, &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/cfg"})
			},
			cause: errConfigMapNotFound, reason: rootfsSetup,
		},
		{
			name: "secret missing", deps: Deps{Resolver: absentSources{}},
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{{Name: "key", Secret: &runtimev1.SecretVolumeSource{SecretName: "git"}}},
					&runtimev1.VolumeMount{Name: "key", MountPath: "/etc/key"})
			},
			cause: errSecretNotFound, reason: rootfsSetup,
		},
		{
			name: "config map key missing", deps: Deps{Resolver: fakeResolver{}},
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{cmVolume(missingKey)}, &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/cfg"})
			},
			cause: errSourceKeyNotFound, reason: rootfsSetup,
		},
		{
			name: "projected secret key missing", deps: Deps{Resolver: fakeResolver{}},
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{{Name: "all", Projected: &runtimev1.ProjectedVolumeSource{
					Sources: []*runtimev1.VolumeProjection{{Secret: &runtimev1.SecretProjection{Name: "git", Items: []*runtimev1.KeyToPath{missingKey}}}},
				}}}, &runtimev1.VolumeMount{Name: "all", MountPath: "/etc/all"})
			},
			cause: errSourceKeyNotFound, reason: rootfsSetup,
		},
		{
			name: "vm config map key missing", vm: true,
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{cmVolume(missingKey)}, &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/cfg"})
			},
			cause: errSourceKeyNotFound, reason: rootfsSetup,
		},
		{
			name: "undefined volume",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{emptyDirVolume("tmp")}, &runtimev1.VolumeMount{Name: "nope", MountPath: "/work"})
			},
			cause: errVolumeUndefined, reason: rootfsSetup,
		},
		{
			name: "vm undefined volume", vm: true,
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{emptyDirVolume("tmp")}, &runtimev1.VolumeMount{Name: "nope", MountPath: "/work"})
			},
			cause: errVolumeUndefined, reason: invalidBox,
		},
		{
			name: "mount path conflict",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{emptyDirVolume("a"), emptyDirVolume("b")},
					&runtimev1.VolumeMount{Name: "a", MountPath: "/work"}, &runtimev1.VolumeMount{Name: "b", MountPath: "/work"})
			},
			cause: errMountPathConflict, reason: rootfsSetup,
		},
		{
			name: "vm sub path invalid", vm: true,
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{cmVolume()}, &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/cfg", SubPath: "../up"})
			},
			cause: errSubPathInvalid, reason: invalidBox,
		},
		{
			name: "sub path missing", deps: Deps{Resolver: fakeResolver{}},
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{cmVolume()}, &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/cfg", SubPath: "absent.conf"})
			},
			cause: errSubPathNotFound, reason: rootfsSetup,
		},
		{
			// The claim's link belongs below a file another volume put there.
			name: "claim below a file", deps: Deps{Resolver: fakeResolver{}},
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{cmVolume(), pvcVolume()},
					&runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/app", SubPath: "app.conf"},
					&runtimev1.VolumeMount{Name: "data", MountPath: "/etc/app/data"})
			},
			cause: volume.ErrMountPathNotPlain, reason: rootfsSetup,
		},
		{
			name: "claim dir is a file",
			setup: func(t *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				dir := filepath.Join(rt.binder.Class().BasePath, "default")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "pgdata"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				mounts(box, []*runtimev1.Volume{pvcVolume()}, &runtimev1.VolumeMount{Name: "data", MountPath: "/data"})
			},
			cause: volume.ErrClaimDirNotPlain, reason: rootfsSetup,
		},
		{
			// An emptyDir already holds the claim's mount path.
			name: "claim mount path taken",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				mounts(box, []*runtimev1.Volume{emptyDirVolume("tmp"), pvcVolume()},
					&runtimev1.VolumeMount{Name: "tmp", MountPath: "/data"}, &runtimev1.VolumeMount{Name: "data", MountPath: "/data"})
			},
			cause: volume.ErrInvalid, reason: rootfsSetup,
		},
		{
			name: "protected extra path",
			setup: func(_ *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				box.SandboxProfile.ExtraReadPaths = []string{filepath.Join(rt.cache.PodsRoot(), "another-pod")}
			},
			cause: sandbox.ErrProtectedPath, reason: sandboxSetup,
		},
		{
			name: "denied port out of range",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				box.SandboxProfile.DeniedLocalPorts = []uint32{70000}
			},
			cause: sandbox.ErrInvalidDeniedPort, reason: sandboxSetup,
		},
		{
			name: "toolchain dir is not a developer dir",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				box.SandboxProfile.XcodeToolchainDir = "/Applications/Xcode.app"
			},
			cause: sandbox.ErrXcodeToolchainDir, reason: sandboxSetup,
		},
		{
			name: "too many layers", deps: manifestLimit(image.ErrTooManyLayers), setup: pulled,
			cause: image.ErrTooManyLayers, reason: imageRefused, waiting: true,
		},
		{
			name: "manifest too large", deps: manifestLimit(image.ErrManifestTooLarge), setup: pulled,
			cause: image.ErrManifestTooLarge, reason: imageRefused, waiting: true,
		},
		{
			name: "config size", deps: manifestLimit(image.ErrConfigSizeRejected), setup: pulled,
			cause: image.ErrConfigSizeRejected, reason: imageRefused, waiting: true,
		},
	} {
		covered[tc.cause] = true
		t.Run(tc.name, func(t *testing.T) {
			podID := fmt.Sprintf("pod-spec-refusal-%d", i)
			var rt *Runtime
			var box *runtimev1.PodBox
			if tc.vm {
				tc.deps.VMBackend = &fakeVMBackend{available: true, bootOK: true}
				cfg, d := vmPodConfig(t, tc.deps)
				rt = newTestRuntimeCfg(t, cfg, d)
				box = vmPodBox(rt, podID, 0)
			} else {
				rt = newTestRuntime(t, tc.deps)
				box = hostBinBox(rt, podID)
			}
			tc.setup(t, rt, box)

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			msg, reason := resp.GetError().GetMessage(), resp.GetFailureReason()
			if tc.waiting {
				if resp.GetError() != nil {
					t.Fatalf("CreatePod failed: %v; want the container Waiting", resp.GetError())
				}
				w := statusNamed(t, rt, podID, "main").GetState().GetWaiting()
				msg, reason = w.GetMessage(), w.GetFailureReason()
			}
			if reason != tc.reason {
				t.Errorf("failure_reason = %v, want %v", reason, tc.reason)
			}
			plain, err := strconv.Unquote(msg)
			if err != nil {
				t.Fatalf("message %q is not one quoted string: %v", msg, err)
			}
			if want := "; the daemon log has the cause: " + tc.cause.Error(); !strings.HasSuffix(plain, want) {
				t.Errorf("message %q does not end in %q", plain, want)
			}
			for _, leak := range []string{"/", "MARKER", rt.cfg.Root, rt.cache.Root()} {
				if strings.Contains(msg, leak) {
					t.Errorf("message %q carries %q", msg, leak)
				}
			}
		})
	}

	for _, cause := range notSpecRefusals {
		covered[cause] = true
	}
	for _, cause := range clientSafeCauses {
		if !covered[cause] {
			t.Errorf("clientSafeCauses entry %q has no case here", cause)
		}
	}
}

// failingSources is a mount.Resolver whose ConfigMap fetch fails with err.
type failingSources struct {
	fakeResolver
	err error
}

func (f failingSources) ConfigMap(context.Context, string, string) (mount.SourceData, error) {
	return mount.SourceData{}, f.err
}

// TestHostFaultIsNotReportedAsASpecRefusal pins the closed side of the volume
// refusals: a failure the host caused publishes the fixed sentence alone, even
// when its error matches fs.ErrNotExist or the spec has a fault as well.
func TestHostFaultIsNotReportedAsASpecRefusal(t *testing.T) {
	missingFile := &fs.PathError{Op: "open", Path: unwrappedMarker, Err: syscall.ENOENT}
	mountOf := &runtimev1.VolumeMount{Name: "cfg", MountPath: "/etc/cfg"}
	box := &runtimev1.PodBox{
		Volumes: []*runtimev1.Volume{cmVolume(&runtimev1.KeyToPath{Key: "absent.conf", Path: "absent.conf"})},
		Containers: []*runtimev1.Container{{
			Name: "main", VolumeMounts: []*runtimev1.VolumeMount{mountOf},
		}},
	}
	for _, tc := range []struct {
		name     string
		resolver mount.Resolver
		// err is the materialization's failure; nil takes the fetch's own.
		err error
	}{
		{"fetch misses a host file", failingSources{err: missingFile}, nil},
		{"fetch fails", failingSources{err: errors.New("connection refused")}, nil},
		{"write fails beside a missing key", fakeResolver{}, fmt.Errorf("write: %w", &fs.PathError{Op: "write", Path: unwrappedMarker, Err: syscall.ENOSPC})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec := recordSources(tc.resolver)
			_, err := r.ConfigMap(context.Background(), "default", "app")
			if tc.err != nil {
				err = tc.err
			}
			want := strconv.Quote(stageCreate.sentence())
			if got := startErrorReply(stageCreate, rec.mark(box, err, false)); got != want {
				t.Errorf("reply = %s, want %s", got, want)
			}
		})
	}

	t.Run("control", func(t *testing.T) {
		r, rec := recordSources(fakeResolver{})
		if _, err := r.ConfigMap(context.Background(), "default", "app"); err != nil {
			t.Fatal(err)
		}
		if err := rec.mark(box, errors.New("no such key"), false); !errors.Is(err, errSourceKeyNotFound) {
			t.Errorf("mark = %v, want %v", err, errSourceKeyNotFound)
		}
	})
}

// TestOptionalSourceStaysOptional pins that the recording resolver keeps the
// answer pkg/mount skips an optional source by.
func TestOptionalSourceStaysOptional(t *testing.T) {
	v := cmVolume(&runtimev1.KeyToPath{Key: "absent.conf", Path: "absent.conf"})
	v.ConfigMap.Optional = true
	box := subPathBox(v, "/etc/cfg", "")
	r, _ := recordSources(absentSources{})
	if _, err := mount.Materialize(context.Background(), box, filepath.Join(t.TempDir(), "rootfs"), "", r); err != nil {
		t.Fatalf("Materialize refused a missing optional ConfigMap: %v", err)
	}
}

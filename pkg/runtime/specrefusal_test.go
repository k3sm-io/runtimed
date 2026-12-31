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
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"google.golang.org/grpc/codes"

	"k3sm.io/runtimed/pkg/hostshare"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/pathsafe"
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
// the pod's own directory or claim, not its spec. TestClientSafeCauseIsPublished covers
// their text.
var notSpecRefusals = []error{
	image.ErrDestinationLink,
	image.ErrSignTarget,
	image.ErrPodReferencesInvalid,
	image.ErrPodReferencesTooLarge,
	// Raised on a case- or normalization-insensitive volume only
	// (volume.TestSubPathSpelling), at a later start only
	// (volume.TestCheckMounts), and for a very large directory only
	// (volume.TestSpellingCheckIsBounded).
	volume.ErrSubPathSpelling,
	volume.ErrSubPathChanged,
	volume.ErrSubPathDirTooLarge,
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
			name: "claim subPath through a link",
			setup: func(t *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				dir := filepath.Join(rt.binder.Class().BasePath, "default", "pgdata")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(t.TempDir(), filepath.Join(dir, "jobs")); err != nil {
					t.Fatal(err)
				}
				mounts(box, []*runtimev1.Volume{pvcVolume()}, &runtimev1.VolumeMount{Name: "data", MountPath: "/data", SubPath: "jobs"})
			},
			cause: volume.ErrSubPathNotPlain, reason: rootfsSetup,
		},
		{
			name: "missing subPath of a read-only claim",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				claim := pvcVolume()
				claim.PersistentVolumeClaim.ReadOnly = true
				mounts(box, []*runtimev1.Volume{claim}, &runtimev1.VolumeMount{Name: "data", MountPath: "/data", SubPath: "jobs"})
			},
			cause: volume.ErrSubPathMissing, reason: rootfsSetup,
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

// TestHostFaultWinsOverAPlanRefusal pins the order of the two: a mount of a
// volume the pod does not define is refused by its own text, but when the host
// failed as well, the client reads the fixed sentence alone.
func TestHostFaultWinsOverAPlanRefusal(t *testing.T) {
	box := &runtimev1.PodBox{
		Volumes: []*runtimev1.Volume{cmVolume()},
		Containers: []*runtimev1.Container{{
			Name: "main", VolumeMounts: []*runtimev1.VolumeMount{{Name: "nope", MountPath: "/work"}},
		}},
	}
	generic := stageCreate.sentence()
	noSpace := &fs.PathError{Op: "write", Path: unwrappedMarker, Err: syscall.ENOSPC}
	for _, tc := range []struct {
		name     string
		resolver mount.Resolver
		err      error
		want     string
	}{
		{"plan fault alone", fakeResolver{}, errors.New("undefined volume"), generic + ": " + errVolumeUndefined.Error()},
		{"with a file error", fakeResolver{}, fmt.Errorf("write: %w", noSpace), generic},
		{"with a system call error", fakeResolver{}, fmt.Errorf("write: %w", syscall.EIO), generic},
		{"with a failed fetch", failingSources{err: errors.New("connection refused")}, errors.New("undefined volume"), generic},
		{"with a file error beside a listed cause", fakeResolver{}, fmt.Errorf("%w: %w", errSecretNotFound, noSpace), generic},
	} {
		for _, vm := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, vm %t", tc.name, vm), func(t *testing.T) {
				r, rec := recordSources(tc.resolver)
				// The record keeps the outcome; the failure under test is tc.err.
				_, _ = r.ConfigMap(context.Background(), "default", "app")
				err := rec.mark(box, tc.err, vm)
				if got, want := startErrorReply(stageCreate, err), strconv.Quote(tc.want); got != want {
					t.Errorf("reply = %s, want %s", got, want)
				}
				if !errors.Is(err, tc.err) {
					t.Errorf("mark = %v, which dropped %v from the chain the daemon logs", err, tc.err)
				}
			})
		}
	}
}

// seedFrom is a volume.TemplateResolver that names one template for every claim.
type seedFrom string

func (s seedFrom) Template(context.Context, string, string) (string, bool, error) {
	return string(s), true, nil
}

// TestBindHostFaultIsNotReportedAsASpecRefusal drives the failures of binding a
// claim and an exposure through CreatePod. pkg/volume returns volume.ErrInvalid
// for a fault of the node and for a refusal of the spec: the first publishes the
// fixed sentence alone, the second still names the cause.
func TestBindHostFaultIsNotReportedAsASpecRefusal(t *testing.T) {
	const rootfsSetup = runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP
	const invalidBox = runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX
	// The daemon makes this directory in every pod's rootfs, so no volume can be
	// linked there.
	const taken = "/" + podTmpDirName
	generic := strconv.Quote(stageCreate.sentence())

	claim := func(box *runtimev1.PodBox, name, claimName, mountPath string) {
		box.Volumes = append(box.Volumes, &runtimev1.Volume{
			Name: name, PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: claimName},
		})
		box.Containers[0].VolumeMounts = append(box.Containers[0].VolumeMounts, &runtimev1.VolumeMount{Name: name, MountPath: mountPath})
	}
	seed := func(rt *Runtime, template string) {
		rt.binder = volume.NewBinder(rt.binder.Class(), image.ByteCopier{}, seedFrom(template), rt.log)
	}
	removeRoot := func(t *testing.T, rt *Runtime) {
		if err := os.Remove(hostshare.ExposeRoot(rt.cfg.Root)); err != nil {
			t.Fatal(err)
		}
	}

	for i, tc := range []struct {
		name string
		// expose gives the pod one exposure volume, its first mount.
		expose bool
		setup  func(t *testing.T, rt *Runtime, box *runtimev1.PodBox)
		reason runtimev1.FailureReason
		// says are the texts of a refusal's message; none means the message is
		// the fixed sentence alone.
		says []string
	}{
		{
			name: "claim template missing",
			setup: func(_ *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				seed(rt, filepath.Join(rt.cfg.Root, "no-template"))
				claim(box, "data", "pgdata", "/data")
			},
			reason: rootfsSetup,
		},
		{
			// No system call fails here, so the error holds no errno.
			name: "claim template is a file",
			setup: func(t *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				template := filepath.Join(rt.cfg.Root, "template")
				if err := os.WriteFile(template, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				seed(rt, template)
				claim(box, "data", "pgdata", "/data")
			},
			reason: rootfsSetup,
		},
		{
			name: "claim template path empty beside a taken mount path",
			setup: func(t *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				if err := os.MkdirAll(filepath.Join(rt.binder.Class().BasePath, "default", "kept"), 0o755); err != nil {
					t.Fatal(err)
				}
				seed(rt, "")
				claim(box, "kept", "kept", taken)
				claim(box, "data", "pgdata", "/data")
			},
			reason: rootfsSetup,
		},
		{
			name: "claim mount path taken",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				claim(box, "data", "pgdata", taken)
			},
			reason: rootfsSetup, says: []string{volume.ErrInvalid.Error()},
		},
		{
			name: "claim mount path empty",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				claim(box, "data", "pgdata", "")
			},
			reason: rootfsSetup, says: []string{volume.ErrInvalid.Error()},
		},
		{
			name: "exposures root missing", expose: true,
			setup:  func(t *testing.T, rt *Runtime, _ *runtimev1.PodBox) { removeRoot(t, rt) },
			reason: rootfsSetup,
		},
		{
			name: "exposures root is a link", expose: true,
			setup: func(t *testing.T, rt *Runtime, _ *runtimev1.PodBox) {
				removeRoot(t, rt)
				if err := os.Symlink(t.TempDir(), hostshare.ExposeRoot(rt.cfg.Root)); err != nil {
					t.Fatal(err)
				}
			},
			reason: rootfsSetup,
		},
		{
			// Refused by the same check as a directory another uid owns, which
			// a test cannot make without privilege.
			name: "exposures namespace dir is a file", expose: true,
			setup: func(t *testing.T, rt *Runtime, _ *runtimev1.PodBox) {
				if err := os.WriteFile(filepath.Join(hostshare.ExposeRoot(rt.cfg.Root), "default"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			reason: rootfsSetup,
		},
		{
			name: "exposures root missing beside a taken mount path", expose: true,
			setup: func(t *testing.T, rt *Runtime, box *runtimev1.PodBox) {
				removeRoot(t, rt)
				box.Containers[0].VolumeMounts[0].MountPath = taken
			},
			reason: rootfsSetup,
		},
		{
			name: "exposure mount path taken", expose: true,
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox) {
				box.Containers[0].VolumeMounts[0].MountPath = taken
			},
			reason: invalidBox, says: []string{volume.ErrInvalid.Error()},
		},
		{
			name: "no ExposeACL wired", expose: true,
			setup:  func(_ *testing.T, rt *Runtime, _ *runtimev1.PodBox) { rt.exposeACL = nil },
			reason: invalidBox, says: []string{hostshare.ErrNotExposed.Error(), volume.ErrNoExposeACL.Error()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			podID := fmt.Sprintf("pod-bind-fault-%d", i)
			var rt *Runtime
			var box *runtimev1.PodBox
			if tc.expose {
				rt = exposeRuntime(t, &recordingACL{}, nil, exposeGrant)
				box = exposeBoxFor(rt, podID)
			} else {
				rt = newTestRuntime(t, Deps{})
				box = hostBinBox(rt, podID)
			}
			tc.setup(t, rt, box)

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if got := resp.GetFailureReason(); got != tc.reason {
				t.Errorf("failure_reason = %v, want %v", got, tc.reason)
			}
			msg := resp.GetError().GetMessage()
			if len(tc.says) == 0 && msg != generic {
				t.Errorf("message = %s, want %s", msg, generic)
			}
			for _, want := range tc.says {
				if !strings.Contains(msg, want) {
					t.Errorf("message %s does not say %q", msg, want)
				}
			}
			if strings.Contains(msg, "/") {
				t.Errorf("message %s names a path", msg)
			}
		})
	}
}

// TestExposureNodeFaultBesideATakenMountPathStaysGeneric binds an exposure whose
// directory an earlier pod left behind a linked parent, at a mount path that is
// taken. The bind stops at the link, which is the node's fault, so the client
// reads the fixed sentence alone although the spec has a fault too. The daemon
// log keeps the cause.
func TestExposureNodeFaultBesideATakenMountPathStaysGeneric(t *testing.T) {
	const taken = "/" + podTmpDirName
	for i, tc := range []struct {
		name string
		// link is the linked parent, relative to the exposures root, and left
		// the leftover directory, relative to what the link points at.
		link, left string
	}{
		{"exposures root is a link", ".", "default/p/sockets"},
		{"namespace directory is a link", "default", "p/sockets"},
		{"pod directory is a link", "default/p", "sockets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := exposeRuntime(t, &recordingACL{}, nil, exposeGrant)
			logs := &lockedBuffer{}
			rt.log = slog.New(slog.NewTextHandler(logs, nil))
			box := exposeBoxFor(rt, fmt.Sprintf("pod-leftover-%d", i))
			box.Containers[0].VolumeMounts[0].MountPath = taken

			target := filepath.Join(t.TempDir(), "elsewhere")
			if err := os.MkdirAll(filepath.Join(target, tc.left), 0o711); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(hostshare.ExposeRoot(rt.cfg.Root), tc.link)
			if tc.link == "." {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(filepath.Dir(link), 0o711); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			if !isPlainDir(exposeLeaf(t, rt)) {
				t.Fatal("the leftover directory is not reached through the link")
			}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := resp.GetFailureReason(), runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP; got != want {
				t.Errorf("failure_reason = %v, want %v", got, want)
			}
			msg := resp.GetError().GetMessage()
			if want := strconv.Quote(stageCreate.sentence()); msg != want {
				t.Errorf("message = %s, want %s", msg, want)
			}
			if got := logs.String(); !strings.Contains(got, link+" is a symlink or not a directory") {
				t.Errorf("the daemon log does not name %s:\n%s", link, got)
			}
		})
	}
}

// TestExposureGrantsLoadFaultStaysGeneric drives CreatePod's decision on an
// exposure. Grants the node cannot load are its own fault: the client reads the
// fixed sentence alone and the daemon log names the file. A refusal of the spec
// still tells the owner what was refused, without the uid the node resolved.
func TestExposureGrantsLoadFaultStaysGeneric(t *testing.T) {
	const rootfsSetup = runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP
	const invalidBox = runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX
	const refused = "invalid pod box: pod pod-grants: hostshare: exposure is not admitted: volume \"sockets\": "
	generic := stageCreate.sentence()
	writeFile := func(t *testing.T, file string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		// Not left to the umask.
		if err := os.Chmod(file, mode); err != nil {
			t.Fatal(err)
		}
	}
	fromFile := func(rt *Runtime) { rt.exposeGrants = nil }
	// addLate adds a second exposure, "late", to a system account.
	addLate := func(box *runtimev1.PodBox) {
		box.Volumes = append(box.Volumes, &runtimev1.Volume{
			Name: "late", Expose: &runtimev1.ExposeVolumeSource{User: "jane", Uid: 200, ReadWrite: true},
		})
		box.Containers[0].VolumeMounts = append(box.Containers[0].VolumeMounts, &runtimev1.VolumeMount{Name: "late", MountPath: "/var/run/late"})
	}

	for _, tc := range []struct {
		name string
		// setup puts the node's grants file at file, or edits the pod.
		setup  func(t *testing.T, rt *Runtime, box *runtimev1.PodBox, file string)
		reason runtimev1.FailureReason
		want   string
		// logged is what the daemon log says beside the file, for a load
		// fault, or of the refusal.
		logged string
	}{
		{
			name: "file writable by others",
			setup: func(t *testing.T, rt *Runtime, _ *runtimev1.PodBox, file string) {
				writeFile(t, file, 0o666)
				fromFile(rt)
			},
			reason: rootfsSetup, want: generic, logged: "is group- or other-writable",
		},
		{
			name: "file of another uid",
			setup: func(t *testing.T, rt *Runtime, _ *runtimev1.PodBox, file string) {
				if os.Geteuid() == 0 {
					t.Skip("running as root: the test's own file is root-owned")
				}
				writeFile(t, file, 0o600)
				fromFile(rt)
			},
			reason: rootfsSetup, want: generic, logged: fmt.Sprintf("owned by uid %d, not 0", os.Geteuid()),
		},
		{
			name: "file is a link",
			setup: func(t *testing.T, rt *Runtime, _ *runtimev1.PodBox, file string) {
				if err := os.Symlink(t.TempDir(), file); err != nil {
					t.Fatal(err)
				}
				fromFile(rt)
			},
			reason: rootfsSetup, want: generic, logged: hostshare.ErrUnsafeFile.Error(),
		},
		{
			// Only a root-owned file is parsed, so the parse is fed directly.
			name: "malformed entry",
			setup: func(_ *testing.T, rt *Runtime, _ *runtimev1.PodBox, _ string) {
				rt.exposeGrants = func() ([]hostshare.ExposeGrant, error) {
					f, err := hostshare.ParseFile(strings.NewReader("rw /Users/bob/.keys\n"))
					return f.Exposes, err
				}
			},
			reason: rootfsSetup, want: generic, logged: "/Users/bob/.keys",
		},
		{
			name: "no grant",
			setup: func(_ *testing.T, rt *Runtime, _ *runtimev1.PodBox, _ string) {
				rt.exposeGrants = func() ([]hostshare.ExposeGrant, error) { return nil, nil }
			},
			reason: invalidBox,
			want: refused + "no exposure grant lets namespace default expose to jane; " +
				"the node admin adds one with `sudo k3sm expose allow --user jane --namespace default`",
			logged: "no exposure grant lets namespace default expose to jane",
		},
		{
			name: "account of another name",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox, _ string) {
				box.Volumes[0].Expose.User = "someone"
			},
			reason: invalidBox, want: refused + `"someone" is not the account name of a user on this node`,
			logged: "uid 501 is not the account",
		},
		{
			name: "account no name is found for",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox, _ string) {
				box.Volumes[0].Expose.Uid = 777
			},
			reason: invalidBox, want: refused + `"jane" is not the account name of a user on this node`,
			logged: "uid 777 is not the account",
		},
		{
			name: "system account",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox, _ string) {
				box.Volumes[0].Expose.Uid = 200
			},
			reason: invalidBox, want: refused + `"jane" is not the account name of a user on this node`,
			logged: "(uid 200) is not a user account",
		},
		{
			// The decision stops at the first exposure, so the fault of the
			// second is not what refused the pod.
			name: "no grant beside a later system account",
			setup: func(_ *testing.T, rt *Runtime, box *runtimev1.PodBox, _ string) {
				rt.exposeGrants = func() ([]hostshare.ExposeGrant, error) { return nil, nil }
				addLate(box)
			},
			reason: invalidBox,
			want: refused + "no exposure grant lets namespace default expose to jane; " +
				"the node admin adds one with `sudo k3sm expose allow --user jane --namespace default`",
			logged: "no exposure grant lets namespace default expose to jane",
		},
		{
			name: "system account after an admitted exposure",
			setup: func(_ *testing.T, _ *Runtime, box *runtimev1.PodBox, _ string) {
				addLate(box)
			},
			reason: invalidBox,
			want:   strings.Replace(refused, "sockets", "late", 1) + `"jane" is not the account name of a user on this node`,
			logged: "(uid 200) is not a user account",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := exposeRuntime(t, &recordingACL{}, nil, exposeGrant)
			logs := &lockedBuffer{}
			rt.log = slog.New(slog.NewTextHandler(logs, nil))
			file := filepath.Join(t.TempDir(), "node-shares")
			rt.cfg.HostSharesFile = file
			box := exposeBoxFor(rt, "pod-grants")
			tc.setup(t, rt, box, file)

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if got := resp.GetFailureReason(); got != tc.reason {
				t.Errorf("failure_reason = %v, want %v", got, tc.reason)
			}
			if got, want := resp.GetError().GetMessage(), strconv.Quote(tc.want); got != want {
				t.Errorf("message = %s, want %s", got, want)
			}
			got := logs.String()
			if !strings.Contains(got, tc.logged) {
				t.Errorf("the daemon log does not say %q:\n%s", tc.logged, got)
			}
			if tc.reason == rootfsSetup && !strings.Contains(got, file) {
				t.Errorf("the daemon log does not name %s:\n%s", file, got)
			}
		})
	}
}

// TestNodeFaultsAreNeverPublishedAsInvalidPodBox drives CreatePod into each fault
// of the node met while it decides what the spec asks for. errInvalidPodBox
// publishes the whole text of what it wraps, so such a fault must not be one: the
// client reads the fixed sentence alone, and the daemon log has the cause.
func TestNodeFaultsAreNeverPublishedAsInvalidPodBox(t *testing.T) {
	writeShares := func(t *testing.T, rt *Runtime, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(rt.cfg.HostSharesFile, []byte("rw /Users/bob/.keys\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Not left to the umask.
		if err := os.Chmod(rt.cfg.HostSharesFile, mode); err != nil {
			t.Fatal(err)
		}
	}
	hostPath := func(rt *Runtime) *runtimev1.PodBox {
		const path = "/Users/dev/Code/app"
		box := hostBinBox(rt, "pod-node-fault")
		box.Volumes = []*runtimev1.Volume{{Name: "code", HostPath: &runtimev1.HostPathVolumeSource{Path: path}}}
		box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "code", MountPath: path}}
		return box
	}
	expose := func(rt *Runtime) *runtimev1.PodBox { return exposeBoxFor(rt, "pod-node-fault") }

	for _, tc := range []struct {
		name string
		box  func(rt *Runtime) *runtimev1.PodBox
		// setup stages the fault. Config.HostSharesFile names an absent file.
		setup func(t *testing.T, rt *Runtime)
		// logged is the cause in the daemon log.
		logged string
		// noFile is set when the fault is not of Config.HostSharesFile, which
		// the daemon log otherwise names.
		noFile bool
	}{
		{
			name:   "host shares writable by others",
			box:    hostPath,
			setup:  func(t *testing.T, rt *Runtime) { writeShares(t, rt, 0o666) },
			logged: "is group- or other-writable",
		},
		{
			name: "host shares of another uid",
			box:  hostPath,
			setup: func(t *testing.T, rt *Runtime) {
				if os.Geteuid() == 0 {
					t.Skip("running as root: the test's own file is root-owned")
				}
				writeShares(t, rt, 0o600)
			},
			logged: fmt.Sprintf("owned by uid %d, not 0", os.Geteuid()),
		},
		{
			name: "host shares are a link",
			box:  hostPath,
			setup: func(t *testing.T, rt *Runtime) {
				if err := os.Symlink(t.TempDir(), rt.cfg.HostSharesFile); err != nil {
					t.Fatal(err)
				}
			},
			logged: hostshare.ErrUnsafeFile.Error(),
		},
		{
			// Only a root-owned file is parsed, and a test cannot make one, so
			// this reads a system file that is no list of shares.
			name: "host shares malformed",
			box:  hostPath,
			setup: func(t *testing.T, rt *Runtime) {
				const file = "/etc/shells"
				if _, err := hostshare.LoadEffective(file); !errors.Is(err, hostshare.ErrInvalidEntry) {
					t.Skipf("%s is not a root-owned file with a malformed entry here: %v", file, err)
				}
				rt.cfg.HostSharesFile = file
			},
			logged: hostshare.ErrInvalidEntry.Error(),
		},
		{
			name: "exposure grants writable by others",
			box:  expose,
			setup: func(t *testing.T, rt *Runtime) {
				rt.exposeGrants = nil
				writeShares(t, rt, 0o666)
			},
			logged: "is group- or other-writable",
		},
		{
			name:   "exposures data root not absolute",
			box:    expose,
			setup:  func(_ *testing.T, rt *Runtime) { rt.cfg.DataRoot = "node-root/data" },
			logged: "node-root/data", noFile: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := exposeRuntime(t, &recordingACL{}, nil, exposeGrant)
			logs := &lockedBuffer{}
			rt.log = slog.New(slog.NewTextHandler(logs, nil))
			rt.cfg.HostSharesFile = filepath.Join(t.TempDir(), "node-shares")
			box := tc.box(rt)
			tc.setup(t, rt)

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := resp.GetFailureReason(), runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP; got != want {
				t.Errorf("failure_reason = %v, want %v", got, want)
			}
			if got := codes.Code(resp.GetError().GetCode()); got != codes.Internal {
				t.Errorf("code = %v, want %v", got, codes.Internal)
			}
			if got, want := resp.GetError().GetMessage(), strconv.Quote(stageCreate.sentence()); got != want {
				t.Errorf("message = %s, want %s", got, want)
			}
			got := logs.String()
			if !strings.Contains(got, tc.logged) {
				t.Errorf("the daemon log does not say %q:\n%s", tc.logged, got)
			}
			if !tc.noFile && !strings.Contains(got, rt.cfg.HostSharesFile) {
				t.Errorf("the daemon log does not name %s:\n%s", rt.cfg.HostSharesFile, got)
			}
		})
	}
}

// TestExposureRefusalNamingNoVolumeIsNotPublished pins that a refusal whose text
// names none of the pod's exposures, so cannot be checked for the uid the node
// resolved, publishes a constant instead of that text.
func TestExposureRefusalNamingNoVolumeIsNotPublished(t *testing.T) {
	box := &runtimev1.PodBox{PodId: "pod-unnamed", Volumes: []*runtimev1.Volume{
		{Name: "sockets", Expose: &runtimev1.ExposeVolumeSource{User: "jane", Uid: 501}},
	}}
	refusal := fmt.Errorf("%w: uid 501 at %s", hostshare.ErrNotExposed, unwrappedMarker)
	err := exposureRefusal(box, nil, refusal)
	want := strconv.Quote("invalid pod box: pod pod-unnamed: hostshare: exposure is not admitted; the daemon log has the cause")
	if got := startErrorReply(stageCreate, err); got != want {
		t.Errorf("reply = %s, want %s", got, want)
	}
	if !errors.Is(err, errInvalidPodBox) || !errors.Is(err, refusal) || !strings.Contains(err.Error(), refusal.Error()) {
		t.Errorf("err = %v, want errInvalidPodBox with the refusal %v in its text", err, refusal)
	}
}

// TestExposureBindFailurePublishesConstants pins what a client reads for a
// bindExposures failure itself, past the checks CreatePod makes before it: a
// refusal's constant text and nothing of its chain, or the fixed sentence alone
// when the chain holds a host fault.
func TestExposureBindFailurePublishesConstants(t *testing.T) {
	const invalidBox = runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX
	const rootfsSetup = runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP
	const refused = "invalid pod box: the pod's exposures could not be bound; the daemon log has the cause: "
	inRootfs := func(cause error) error {
		return fmt.Errorf("%s: %w: %w: %w", unwrappedMarker, volume.ErrInvalid, volume.ErrMountPathNotPlain,
			fmt.Errorf("%w: %w", pathsafe.ErrSymlinkedPath, cause))
	}
	rt := exposeRuntime(t, nil, nil, exposeGrant)
	box := exposeBoxFor(rt, "pod-bind")
	exps, err := rt.authorizeExposures(box)
	if err != nil {
		t.Fatal(err)
	}
	rootfs := t.TempDir()
	_, noACL := rt.bindExposures(context.Background(), box, rootfs, exps)
	if !errors.Is(noACL, volume.ErrNoExposeACL) {
		t.Fatalf("bindExposures = %v, want %v", noACL, volume.ErrNoExposeACL)
	}
	// The mount path is taken, which the spec would be refused for. foreign is an
	// exposure whose directory stands, below directories another uid (root) owns,
	// so only the check on those directories shows the fault is the node's.
	if err := os.MkdirAll(filepath.Join(rootfs, "var/run/svcd"), 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := []hostshare.Exposure{{Volume: "sockets", Dir: "/usr/bin", UID: 501, User: "jane", ReadWrite: true}}

	for _, tc := range []struct {
		name   string
		err    error
		reason runtimev1.FailureReason
		want   string
		// exps are the exposures bound, nil for the authorized ones.
		exps []hostshare.Exposure
	}{
		{"no ExposeACL", noACL, invalidBox, refused + "hostshare: exposure is not admitted", nil},
		{"not admitted, naming a path", fmt.Errorf("%w: %s", hostshare.ErrNotExposed, unwrappedMarker), invalidBox, refused + "hostshare: exposure is not admitted", nil},
		{"file on the way to the mount path", inRootfs(syscall.ENOTDIR), invalidBox, refused + "mount path does not lead through plain directories", nil},
		{"file on the way beside a system call error", errors.Join(inRootfs(syscall.ENOTDIR), syscall.EIO), rootfsSetup, stageCreate.sentence(), nil},
		{"not admitted beside a file error", withHostPath(hostshare.ErrNotExposed), rootfsSetup, stageCreate.sentence(), nil},
		{"directory of another uid", fmt.Errorf("%w: %s is owned by uid 4242, not this runtime", volume.ErrInvalid, unwrappedMarker), rootfsSetup, stageCreate.sentence(), foreign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bound := exps
			if tc.exps != nil {
				if os.Geteuid() == 0 {
					t.Skip("running as root: the system directories are this uid's own")
				}
				// A denied read reads as a fault too, which would pass this row
				// without the ownership check it is about.
				for _, dir := range []string{"/", "/usr", "/usr/bin"} {
					if !isPlainDir(dir) {
						t.Skipf("%s cannot be read as a directory here, so the ownership check is not reached", dir)
					}
				}
				bound = tc.exps
			}
			reason, err := exposureBindFailure(box, rootfs, bound, tc.err)
			if reason != tc.reason {
				t.Errorf("reason = %v, want %v", reason, tc.reason)
			}
			if got, want := startErrorReply(stageCreate, err), strconv.Quote(tc.want); got != want {
				t.Errorf("reply = %s, want %s", got, want)
			}
			if !errors.Is(err, tc.err) || !strings.Contains(err.Error(), tc.err.Error()) {
				t.Errorf("err = %v, which dropped %v from the text the daemon logs", err, tc.err)
			}
		})
	}
}

// TestExposureParentsUsable pins the ownership half of the check on the
// directories above an exposure, which a test cannot stage without privilege.
func TestExposureParentsUsable(t *testing.T) {
	leaf := filepath.Join(t.TempDir(), "expose", "default", "p", "sockets")
	if err := os.MkdirAll(filepath.Dir(leaf), 0o711); err != nil {
		t.Fatal(err)
	}
	if uid := os.Geteuid(); !exposureParentsUsable(leaf, uid) {
		t.Errorf("directories owned by uid %d are not usable by it", uid)
	} else if exposureParentsUsable(leaf, uid+1) {
		t.Errorf("directories owned by uid %d are usable by uid %d", uid, uid+1)
	}
}

// TestVMClaimProvisionHostFaultIsNotReportedAsASpecRefusal drives a vm pod's
// claim failures through CreatePod: a fault of the node publishes the fixed
// sentence alone, a refusal adds its constant text.
func TestVMClaimProvisionHostFaultIsNotReportedAsASpecRefusal(t *testing.T) {
	for i, tc := range []struct {
		name  string
		setup func(t *testing.T, rt *Runtime)
		// cause is the text after the fixed sentence, "" for none.
		cause string
	}{
		{
			name: "claim template is a file",
			setup: func(t *testing.T, rt *Runtime) {
				template := filepath.Join(rt.cfg.Root, "template")
				if err := os.WriteFile(template, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				rt.binder = volume.NewBinder(rt.binder.Class(), image.ByteCopier{}, seedFrom(template), rt.log)
			},
		},
		{
			name: "claim template path empty",
			setup: func(_ *testing.T, rt *Runtime) {
				rt.binder = volume.NewBinder(rt.binder.Class(), image.ByteCopier{}, seedFrom(""), rt.log)
			},
		},
		{
			name: "claim dir is a file",
			setup: func(t *testing.T, rt *Runtime) {
				dir := filepath.Join(rt.binder.Class().BasePath, "default")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "pgdata"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			cause: ": " + volume.ErrClaimDirNotPlain.Error(),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, d := vmPodConfig(t, Deps{VMBackend: &fakeVMBackend{available: true, bootOK: true}})
			rt := newTestRuntimeCfg(t, cfg, d)
			podID := fmt.Sprintf("pod-vm-claim-%d", i)
			box := vmPodBox(rt, podID, 0)
			box.Volumes = []*runtimev1.Volume{pvcVolume()}
			box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "data", MountPath: "/data"}}
			tc.setup(t, rt)

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := resp.GetFailureReason(), runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP; got != want {
				t.Errorf("failure_reason = %v, want %v", got, want)
			}
			want := strconv.Quote("pod " + podID + ": its persistent volumes could not be provisioned; the daemon log has the cause" + tc.cause)
			if got := resp.GetError().GetMessage(); got != want {
				t.Errorf("message = %s, want %s", got, want)
			}
		})
	}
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

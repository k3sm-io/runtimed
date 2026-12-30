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
	"testing"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/volume"

	runtimev1 "k3sm.io/apis/runtime/v1"
	storagev1 "k3sm.io/apis/storage/v1"
)

// configFailWorld is an imageWorld whose pulls succeed but whose image config
// cannot be read.
type configFailWorld struct{ *imageWorld }

func (configFailWorld) ImageRunConfig(*runtimev1.ImageManifest) (image.ImageRunConfig, error) {
	return image.ImageRunConfig{}, configReadErr
}

// materializeFailWorld is an imageWorld whose pulls succeed but whose
// rootfs materialization fails with an error naming a host store path.
type materializeFailWorld struct{ *imageWorld }

// materializeDetail marks the store path a failed materialization names.
const materializeDetail = "MATERIALIZE-DETAIL"

func (materializeFailWorld) MaterializeTree(context.Context, *runtimev1.ImageManifest, image.UnpackPolicy, string) (*image.MaterializeResult, error) {
	return nil, &fs.PathError{Op: "mkdir", Path: "/var/k3sm/snapshots/" + materializeDetail, Err: fs.ErrPermission}
}

// artifactDetail marks the artifact store path a failed image volume names.
const artifactDetail = "ARTIFACT-DETAIL"

// readOnlyPodDirPuller makes podDir unwritable before each pull. The pod's empty
// image record is written by then, so what fails is recording the pulled image
// in it, with an error naming podDir.
type readOnlyPodDirPuller struct {
	Puller
	podDir string
}

func (p readOnlyPodDirPuller) Pull(ctx context.Context, ref string, cred *image.RegistryCredential, policy image.PlatformPolicy, pull runtimev1.ImagePullPolicy) (*image.PullResult, error) {
	if err := os.Chmod(p.podDir, 0o500); err != nil {
		return nil, err
	}
	return p.Puller.Pull(ctx, ref, cred, policy, pull)
}

// artifactRef is the image volume reference a vm pod mounts.
const artifactRef = artifactTestHost + "/models/tiny:v1"

// consoleDetail marks the console log path a failed vm boot names.
const consoleDetail = "CONSOLE-DETAIL"

// TestVMStartFailureMessageHidesHostPaths pins what a vm pod's CreatePod
// reply says when one of its host-side steps fails: a fixed sentence naming
// only what the pod wrote (container name, image reference, pod id), while the
// daemon's one Error line carries the full error with the host path. A
// container's failure keeps the "container <name>:" token a consumer
// attributes it by, at the start of the sentence.
func TestVMStartFailureMessageHidesHostPaths(t *testing.T) {
	const ref = "example.test/vmapp:v1"
	type env struct {
		rt     *Runtime
		vmb    *fakeVMBackend
		box    *runtimev1.PodBox
		podDir string
	}
	for i, tc := range []struct {
		name  string
		world func(w *imageWorld) Unpacker
		setup func(t *testing.T, e env)
		// pod is set for a pod-level failure, whose sentence starts with
		// "pod <id>:"; otherwise it starts with "container app:".
		pod bool
		// artifact is set for an image volume's refusal: the box mounts
		// one, the reply begins, unquoted, with artifact (the stable reason
		// and the "pod <id> image volume <name>:" token the provider reads).
		artifact string
		deps     func(d *Deps)
		reason   runtimev1.FailureReason
		sentence string
		created  int
		marker   string
		wants    func(e env) []string
	}{
		{
			name: "pull",
			world: func(w *imageWorld) Unpacker {
				w.failsWith(ref, &fs.PathError{Op: "open", Path: "/var/k3sm/blobs/PULL-DETAIL/sha256", Err: fs.ErrPermission})
				return w
			},
			reason:   runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			sentence: "could not be pulled; the daemon log has the cause",
			marker:   "PULL-DETAIL",
			wants:    func(env) []string { return []string{"pull image", fs.ErrPermission.Error()} },
		},
		{
			name:     "config-read",
			world:    func(w *imageWorld) Unpacker { return configFailWorld{w} },
			reason:   runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			sentence: "could not be read; the daemon log has the cause",
			marker:   configDetail,
			wants:    func(env) []string { return []string{"read image config for", fs.ErrPermission.Error()} },
		},
		{
			name:     "materialize",
			world:    func(w *imageWorld) Unpacker { return materializeFailWorld{w} },
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "could not be materialized; the daemon log has the cause",
			marker:   materializeDetail,
			wants: func(e env) []string {
				return []string{"materialize image", filepath.Join(e.podDir, "rootfs"), fs.ErrPermission.Error()}
			},
		},
		{
			// The pod dir turns read-only during the pull: the pulled image
			// cannot be added to the pod's record, naming the pod dir.
			name: "image-record",
			setup: func(t *testing.T, e env) {
				e.rt.puller = readOnlyPodDirPuller{Puller: e.rt.puller, podDir: e.podDir}
				t.Cleanup(func() { _ = os.Chmod(e.podDir, 0o750) })
			},
			reason:   runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			sentence: "could not be recorded for the pod; the daemon log has the cause",
			marker:   "record image references for pod",
			wants:    func(e env) []string { return []string{e.podDir, fs.ErrPermission.Error()} },
		},
		{
			// A file where the pod dir belongs.
			name: "pod-dir",
			setup: func(t *testing.T, e env) {
				if err := os.MkdirAll(filepath.Dir(e.podDir), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(e.podDir, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			pod:      true,
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "its directory could not be created; the daemon log has the cause",
			marker:   "create pod dir",
			wants:    func(e env) []string { return []string{e.podDir} },
		},
		{
			// A pod dir the daemon cannot write: the pod's empty image record,
			// written before any pull, cannot be created in it.
			name: "pod-references",
			setup: func(t *testing.T, e env) {
				if err := os.MkdirAll(filepath.Dir(e.podDir), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(e.podDir, 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(e.podDir, 0o750) })
			},
			pod:      true,
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "its image references could not be recorded; the daemon log has the cause",
			marker:   "record image references for pod",
			wants:    func(e env) []string { return []string{e.podDir, fs.ErrPermission.Error()} },
		},
		{
			// A file where the rootfs share root belongs.
			name: "volume-shares",
			setup: func(t *testing.T, e env) {
				if err := os.MkdirAll(e.podDir, 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(e.podDir, "rootfs"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			pod:      true,
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "its volume shares could not be prepared; the daemon log has the cause",
			marker:   "materialize vm volume shares",
			wants:    func(e env) []string { return []string{filepath.Join(e.podDir, "rootfs")} },
		},
		{
			// A PV storage root inside the runtime socket tree: the share
			// plan refuses the PVC share, naming the share root and the run
			// dir.
			name: "share-plan",
			setup: func(t *testing.T, e env) {
				class := storagev1.DefaultLocalPathClass()
				class.BasePath = filepath.Join(e.rt.cfg.Root, "run", "storage")
				e.rt.binder = volume.NewBinder(class, image.APFSCloner{}, nil, e.rt.log)
				e.box.Volumes = []*runtimev1.Volume{{
					Name:                  "data",
					PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "pgdata"},
				}}
				e.box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "data", MountPath: "/data"}}
			},
			pod:      true,
			reason:   runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			sentence: "its volume share plan could not be computed; the daemon log has the cause",
			marker:   "vm volume share plan for pod",
			wants:    func(e env) []string { return []string{filepath.Join(e.rt.cfg.Root, "run")} },
		},
		{
			// A file where the PV storage root belongs: the claim's namespace
			// dir cannot be inspected.
			name: "provision",
			setup: func(t *testing.T, e env) {
				e.box.Volumes = []*runtimev1.Volume{{
					Name:                  "data",
					PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "pgdata"},
				}}
				e.box.Containers[0].VolumeMounts = []*runtimev1.VolumeMount{{Name: "data", MountPath: "/data"}}
				if err := os.WriteFile(filepath.Join(e.rt.cfg.Root, "storage"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			pod:      true,
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "its persistent volumes could not be provisioned; the daemon log has the cause",
			marker:   "provision persistent volumes",
			wants: func(e env) []string {
				return []string{filepath.Join(e.rt.cfg.Root, "storage", "default")}
			},
		},
		{
			// The backend names the console log of the guest that did not
			// come up.
			name: "create-vm",
			setup: func(_ *testing.T, e env) {
				e.vmb.err = fmt.Errorf("guest did not come up; console log %s: %w",
					"/var/k3sm/pods/"+consoleDetail+"/console.log", errors.New("boot timed out"))
			},
			pod:      true,
			reason:   runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
			sentence: "its vm could not be created; the daemon log has the cause",
			created:  1,
			marker:   consoleDetail,
			wants:    func(env) []string { return []string{"create vm for pod", "boot timed out"} },
		},
		{
			// The fetch fails with an error naming the artifact store.
			name:     "artifact-pull",
			artifact: "ArtifactPullRefused: pod %s image volume model:",
			deps: func(d *Deps) {
				d.ArtifactPuller = &scriptedArtifactPuller{err: &fs.PathError{Op: "open", Path: "/var/k3sm/artifacts/" + artifactDetail + "/blob", Err: fs.ErrPermission}}
			},
			reason:   runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			sentence: "could not be fetched; the daemon log has the cause",
			marker:   artifactDetail,
			wants:    func(env) []string { return []string{"image volume model", fs.ErrPermission.Error()} },
		},
		{
			// The daemon could not open its artifact views at start.
			name:     "artifact-views",
			artifact: "ArtifactMountRefused: pod %s:",
			deps:     func(d *Deps) { d.ArtifactPuller = &scriptedArtifactPuller{} },
			setup: func(_ *testing.T, e env) {
				e.rt.views = nil
				e.rt.viewsErr = &fs.PathError{Op: "mkdir", Path: "/var/k3sm/views/" + artifactDetail, Err: fs.ErrPermission}
			},
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "artifact views are unavailable on this node; the daemon log has the cause",
			marker:   artifactDetail,
			wants:    func(env) []string { return []string{"artifact views unavailable", fs.ErrPermission.Error()} },
		},
		{
			// The fetched manifest cannot be added to the pod's hold.
			name:     "artifact-hold",
			artifact: "ArtifactMountRefused: pod %s image volume model:",
			deps:     func(d *Deps) { d.ArtifactPuller = refusedHoldPuller() },
			reason:   runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			sentence: "could not be recorded in the pod's artifact hold; the daemon log has the cause",
			marker:   "record the mounted manifest in the pod's hold",
			wants:    func(env) []string { return []string{"image volume model"} },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			podID := fmt.Sprintf("pod-vm-start-msg-%d", i)
			w := newImageWorld(map[string]image.ImageRunConfig{ref: {Entrypoint: []string{"/app"}}})
			var u Unpacker = w
			if tc.world != nil {
				u = tc.world(w)
			}
			logs := &lockedBuffer{}
			vmb := &fakeVMBackend{available: true, bootOK: true}
			deps := Deps{VMBackend: vmb, Puller: w, Unpacker: u}
			if tc.deps != nil {
				tc.deps(&deps)
			}
			cfg, d := vmPodConfig(t, deps)
			cfg.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			rt := newTestRuntimeCfg(t, cfg, d)
			box := vmBoxWith(rt, podID, nil, []*runtimev1.Container{{Name: "app", Image: ref}})
			if tc.artifact != "" {
				box.Volumes = append(box.Volumes, &runtimev1.Volume{
					Name:  "model",
					Image: &runtimev1.ImageVolumeSource{Reference: artifactRef},
				})
				box.Containers[0].VolumeMounts = append(box.Containers[0].VolumeMounts,
					&runtimev1.VolumeMount{Name: "model", MountPath: "/models"})
			}
			id, err := image.ParsePodID(podID)
			if err != nil {
				t.Fatal(err)
			}
			e := env{rt: rt, vmb: vmb, box: box, podDir: rt.cache.PodDir(id)}
			if tc.setup != nil {
				tc.setup(t, e)
			}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if resp.GetError() == nil {
				t.Fatal("CreatePod succeeded through a failing host-side step")
			}
			if got := resp.GetFailureReason(); got != tc.reason {
				t.Errorf("failure_reason = %v, want %v", got, tc.reason)
			}
			if n, _ := vmb.created(); n != tc.created {
				t.Errorf("CreateVM called %d times, want %d", n, tc.created)
			}
			msg := resp.GetError().GetMessage()
			prefix, subject := "container app:", ref
			if tc.pod {
				prefix, subject = "pod "+podID+":", podID
			}
			if tc.artifact != "" {
				prefix, subject = fmt.Sprintf(tc.artifact, podID), podID
			}
			assertNoHostPaths(t, "CreatePod error", msg, prefix, subject, tc.sentence,
				rt.cfg.Root, rt.cache.Root(), e.podDir, "/var/k3sm", "PULL-DETAIL", configDetail,
				consoleDetail, materializeDetail, artifactDetail)
			if tc.artifact != "" {
				// The provider matches an image volume's refusal by its
				// leading text, so this reply is not quoted.
				if !strings.HasPrefix(msg, prefix) {
					t.Errorf("CreatePod error %s does not start with %q", msg, prefix)
				}
			} else if plain, err := strconv.Unquote(msg); err != nil || !strings.HasPrefix(plain, prefix) {
				t.Errorf("CreatePod error %s does not start with %q (unquote: %v)", msg, prefix, err)
			}
			assertLoggedOnceAt(t, logs.String(), "level=ERROR", tc.marker, tc.wants(e))
		})
	}
}

// TestWrappedStartErrorsReachClientRenderers takes the image-record,
// shim-directory and process-record start errors through resolveFailed and
// the client renderers, and drives the image-record and process-record sites
// end to end, so a caller between the wrapper and the reply cannot put the
// host path back.
func TestWrappedStartErrorsReachClientRenderers(t *testing.T) {
	const imageRef = "example.test/app:v1"

	// Classified the way resolveBinary classifies, rendered the way the
	// Waiting message and the RPC replies render.
	t.Run("classified", func(t *testing.T) {
		const detail = "HOST-DETAIL"
		cause := &fs.PathError{Op: "open", Path: "/cache/" + detail + "/rec", Err: fs.ErrPermission}
		for _, tc := range []struct {
			name   string
			reason runtimev1.FailureReason
			err    error
			want   string
		}{
			{"image record", runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL, imageRecordError(imageRef, cause),
				`image "` + imageRef + `" could not be recorded for the pod; the daemon log has the cause`},
			{"shim dir", runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP, shimDirStartError("main", cause),
				`container "main" could not be started: its shim could not be prepared; the daemon log has the cause`},
			{"process record", runtimev1.FailureReason_FAILURE_REASON_SPAWN, procRecordStartError("main", cause),
				`container "main" could not be started: its process record could not be written; the daemon log has the cause`},
		} {
			err := resolveFailed(tc.reason, tc.err)
			if got := resolveFailureReason(err); got != tc.reason {
				t.Errorf("%s: reason = %v, want %v", tc.name, got, tc.reason)
			}
			if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), detail) {
				t.Errorf("%s: the classified error lost its cause: %v", tc.name, err)
			}
			want := fmt.Sprintf("%q", tc.want)
			if got := boundedFailureMessage(stageStart, err); got != want {
				t.Errorf("%s: Waiting message = %s, want %s", tc.name, got, want)
			}
			if got := startErrorReply(stageStart, err); got != want {
				t.Errorf("%s: reply = %s, want %s", tc.name, got, want)
			}
			if got := createFailure(tc.reason, err).GetError().GetMessage(); strings.Contains(got, detail) {
				t.Errorf("%s: CreatePod reply %q carries the host path", tc.name, got)
			}
		}
	})

	// A pod dir that turns read-only during the pull fails the record with an
	// error naming the pod dir under the cache root.
	t.Run("image-record", func(t *testing.T) {
		const podID = "pod-image-record-msg"
		logs := &lockedBuffer{}
		cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
		rt := newTestRuntimeCfg(t, cfg, Deps{
			Signer:  &scriptedSigner{check: func(string) error { return nil }},
			Spawner: &fakeSpawner{},
			Puller: &fakePuller{
				manifest:   &runtimev1.ImageManifest{Reference: imageRef, Config: &runtimev1.Descriptor{Digest: "sha256:" + hexRun('c')}},
				descriptor: &runtimev1.Descriptor{Digest: "sha256:" + hexRun('d')},
			},
			Unpacker: &treeUnpacker{
				files:  map[string]string{"bin/app": "payload"},
				runCfg: image.ImageRunConfig{Entrypoint: []string{"/bin/app"}},
			},
		})
		box := hostBinBox(rt, podID)
		box.Containers = []*runtimev1.Container{{Name: "main", Image: imageRef}}
		rootfs := derivedRootfs(t, rt, podID)
		id, err := image.ParsePodID(podID)
		if err != nil {
			t.Fatal(err)
		}
		podDir := rt.cache.PodDir(id)
		rt.puller = readOnlyPodDirPuller{Puller: rt.puller, podDir: podDir}
		t.Cleanup(func() { _ = os.Chmod(podDir, 0o750) })

		resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetError() != nil {
			t.Fatalf("CreatePod failed %v; the image record failure is container-class", resp.GetError())
		}
		const sentence = "could not be recorded for the pod; the daemon log has the cause"
		w := statusNamed(t, rt, podID, "main").GetState().GetWaiting()
		if w == nil {
			t.Fatal("container is not Waiting after a failed image record")
		}
		if got := w.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL {
			t.Errorf("failure_reason = %v, want IMAGE_PULL", got)
		}
		assertNoHostPaths(t, "waiting message", w.GetMessage(), imageRef, imageRef, sentence, rt.cache.Root(), podDir, rootfs)
		assertLoggedOnce(t, logs.String(), "record image references for pod", []string{podDir, fs.ErrPermission.Error()})

		sresp, err := rt.StartContainer(context.Background(), &runtimev1.StartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatal(err)
		}
		if sresp.GetError() == nil {
			t.Fatal("StartContainer succeeded through a failing image record")
		}
		assertNoHostPaths(t, "StartContainer error", sresp.GetError().GetMessage(),
			podID+"/main", imageRef, sentence, rt.cache.Root(), podDir, rootfs)
	})

	// The pod's reap record dir turned read-only under the daemon: the
	// restarted instance's process group cannot be recorded.
	t.Run("process-record", func(t *testing.T) {
		const podID = "pod-proc-record-msg"
		logs := &lockedBuffer{}
		cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
		wt := newBlockingWaiter()
		rt := newTestRuntimeCfg(t, cfg, Deps{
			Signer:  &scriptedSigner{check: func(string) error { return nil }},
			Spawner: &fakeSpawner{},
			Waiter:  wt,
			Puller: &fakePuller{
				manifest:   &runtimev1.ImageManifest{Reference: imageRef, Config: &runtimev1.Descriptor{Digest: "sha256:" + hexRun('c')}},
				descriptor: &runtimev1.Descriptor{Digest: "sha256:" + hexRun('d')},
			},
			Unpacker: &treeUnpacker{
				files:  map[string]string{"bin/app": "payload"},
				runCfg: image.ImageRunConfig{Entrypoint: []string{"/bin/app"}},
			},
		})
		box := hostBinBox(rt, podID)
		box.Containers = []*runtimev1.Container{{Name: "main", Image: imageRef}}
		rootfs := derivedRootfs(t, rt, podID)

		resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetError() != nil {
			t.Fatalf("CreatePod failed: %v", resp.GetError())
		}
		reapDir, err := rt.podReapDir(podID)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(reapDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(reapDir, 0o700) })

		go wt.release(1001) // the old instance exits when RestartContainer stops it
		rresp, err := rt.RestartContainer(context.Background(), &runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatal(err)
		}
		if rresp.GetError() == nil {
			t.Fatal("RestartContainer succeeded through a failing process record")
		}
		if got := rresp.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_SPAWN {
			t.Errorf("failure_reason = %v, want SPAWN", got)
		}
		assertNoHostPaths(t, "RestartContainer error", rresp.GetError().GetMessage(),
			podID+"/main", `container \"main\"`, "its process record could not be written; the daemon log has the cause",
			rt.cache.Root(), reapDir, rootfs)
		assertLoggedOnceAt(t, logs.String(), "level=ERROR", "record container main process group",
			[]string{reapDir, "permission denied"})
	})
}

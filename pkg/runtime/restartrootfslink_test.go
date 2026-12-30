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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	ggcrv1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/pathsafe"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// linkEscapeEntries is the image tree both subtests materialize: a file under a
// directory the pod can replace with a link, and the binary the command names.
func linkEscapeEntries() []caseEntry {
	return []caseEntry{
		{hdr: tar.Header{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755}},
		{hdr: tar.Header{Name: "etc/hostname", Typeflag: tar.TypeReg, Mode: 0o644}, data: "h"},
		{hdr: tar.Header{Name: "bin/", Typeflag: tar.TypeDir, Mode: 0o755}},
		{hdr: tar.Header{Name: "bin/app", Typeflag: tar.TypeReg, Mode: 0o755}, data: "x"},
	}
}

// pushOSImage is pushCaseImage with the config's os as a parameter: the native
// spine admits only a darwin image, so the linux/arm64 fixture never reaches
// the materialize this test is about.
func pushOSImage(t *testing.T, host, repo, osName string, entries []caseEntry) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.hdr
		hdr.Size = int64(len(e.data))
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("write header %s: %v", hdr.Name, err)
		}
		if _, err := tw.Write([]byte(e.data)); err != nil {
			t.Fatalf("write body %s: %v", hdr.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var img ggcrv1.Image
	if img, err = mutate.AppendLayers(empty.Image, layer); err != nil {
		t.Fatal(err)
	}
	cf, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cf = cf.DeepCopy()
	cf.OS, cf.Architecture = osName, "arm64"
	if img, err = mutate.ConfigFile(img, cf); err != nil {
		t.Fatal(err)
	}
	ref, err := name.ParseReference(host + "/" + repo + ":v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("push %s: %v", ref, err)
	}
	return ref.String()
}

// linkRig is the native-spine runtime plus what the assertions read: the
// spawner (how many spawns happened), the waiter (how many WaitExit calls are
// still blocked) and the daemon log (the full cause, host paths included).
type linkRig struct {
	rt     *Runtime
	spawn  *fakeSpawner
	waiter *trackingWaiter
	logs   *lockedBuffer
}

// spawns is how many processes the fake spawner has started so far.
func (lr linkRig) spawns() int {
	lr.spawn.mu.Lock()
	defer lr.spawn.mu.Unlock()
	return len(lr.spawn.specs)
}

// trackingWaiter is blockingWaiter with a count of the WaitExit calls still
// blocked, so a cleanup can show that no reaper outlives the rig.
type trackingWaiter struct {
	*blockingWaiter
	inFlight atomic.Int64
	// ended is set by releaseAll, under mu: a wait that starts later returns at
	// once, because nothing is left to release it.
	ended bool
}

func (w *trackingWaiter) WaitExit(ctx context.Context, pid int) (int, int, error) {
	w.inFlight.Add(1)
	defer w.inFlight.Add(-1)
	w.mu.Lock()
	if w.ended {
		defer w.mu.Unlock()
		return w.code, w.sig, nil
	}
	// Registered in the same critical section as the check, so releaseAll sees it.
	if _, ok := w.released[pid]; !ok {
		w.released[pid] = make(chan struct{})
	}
	w.mu.Unlock()
	return w.blockingWaiter.WaitExit(ctx, pid)
}

// releaseAll ends every wait not yet released, as the processes' exits would, and
// every later one: a reaper can reach WaitExit only after the cleanup began.
// It runs only at cleanup, when no verb can race it into a double release.
func (w *trackingWaiter) releaseAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.ended = true
	for _, ch := range w.released {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

// newNativeLinkRig is newCaseRig for the native spine: the real cache, puller
// and unpacker (a fake tree cannot follow a link), a fake spawner, and the
// restart seams of TestRestartContainerReExecs so a kill releases the waiter.
//
// Its cleanup releases every wait still blocked and closes the runtime
// (idempotent; newTestRuntimeCfg's own Close then finds it done), then fails
// the test if any WaitExit is still blocked: the blocking waiter's goroutines
// must end with the test, not leak into the next. The release is needed, not
// tidy: Close's supervision cancel does not reach the reaper of a replacement
// a successful RestartContainer spawned, so without it that wait outlives the
// test and Close spends its whole deadline on it.
func newNativeLinkRig(t *testing.T) linkRig {
	t.Helper()
	root := t.TempDir()
	cache, err := image.NewCache(root)
	if err != nil {
		t.Fatal(err)
	}
	unpacker, err := image.NewUnpacker(cache, image.WithCloner(image.ByteCopier{}))
	if err != nil {
		t.Fatal(err)
	}
	index, err := image.NewFileIndex(cache)
	if err != nil {
		t.Fatal(err)
	}
	puller, err := image.NewPuller(cache, image.RemoteFetch, index)
	if err != nil {
		t.Fatal(err)
	}
	w := &trackingWaiter{blockingWaiter: newBlockingWaiter()}
	sp := &fakeSpawner{}
	logs := &lockedBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	rt := newTestRuntimeCfg(t, Config{Root: root, Logger: logger}, Deps{
		Puller: puller, Unpacker: unpacker, Spawner: sp, Waiter: w, Cache: cache,
	})
	rec := &recordingSignalGroup{onKill: func(pid int) { w.release(pid) }}
	rt.signalGroup = rec.signal
	t.Cleanup(func() {
		w.releaseAll()
		if err := rt.Close(); err != nil {
			t.Errorf("close runtime: %v", err)
		}
		if n := w.inFlight.Load(); n != 0 {
			t.Errorf("%d WaitExit call(s) still blocked after the runtime closed", n)
		}
	})
	return linkRig{rt: rt, spawn: sp, waiter: w, logs: logs}
}

// assertRefusedByLink fails unless the verb was refused by a destination link:
// the response has the typed reason the image-resolve path returns for a
// materialize failure, that failure's fixed sentence and the sentinel's own
// text, with no host path, and the sentinel is in the daemon log too. Any other
// failure (a spawn error, a pull error) carries a different reason or message.
func (lr linkRig) assertRefusedByLink(t *testing.T, verb string, st *rpcstatus.Status, reason runtimev1.FailureReason) {
	t.Helper()
	if st == nil {
		t.Fatalf("%s reported success through a rootfs link", verb)
	}
	if reason != runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL {
		t.Errorf("%s failure_reason = %v, want %v (a materialize refusal)",
			verb, reason, runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL)
	}
	if want := "could not be prepared; the daemon log has the cause"; !strings.Contains(st.GetMessage(), want) {
		t.Errorf("%s error message = %q, want it to carry %q", verb, st.GetMessage(), want)
	}
	if want := image.ErrDestinationLink.Error(); !strings.Contains(st.GetMessage(), want) {
		t.Errorf("%s error message = %q, want it to carry %q", verb, st.GetMessage(), want)
	}
	if strings.Contains(st.GetMessage(), lr.rt.cfg.Root) {
		t.Errorf("%s error message = %q names a host path", verb, st.GetMessage())
	}
	if want := image.ErrDestinationLink.Error(); !strings.Contains(lr.logs.String(), want) {
		t.Errorf("the daemon log lacks the cause %q of the refused %s:\n%s", want, verb, lr.logs.String())
	}
}

// plantEtcLink does what a pod can do to its own rootfs: replace etc with a
// link to a directory outside it. It returns the victim and its snapshot.
func plantEtcLink(t *testing.T, rootfs string) (string, map[string]string) {
	t.Helper()
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "keep"), []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(rootfs, "etc")
	if err := os.RemoveAll(etc); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, etc); err != nil {
		t.Fatal(err)
	}
	return victim, snapshotDir(t, victim)
}

// snapshotDir maps every path under dir to its mode and bytes.
func snapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		val := info.Mode().String()
		if info.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			val += ":" + string(b)
		}
		out[rel] = val
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	return out
}

// assertVictimUntouched fails if the victim gained, lost or changed anything.
func assertVictimUntouched(t *testing.T, victim string, before map[string]string) {
	t.Helper()
	if _, err := os.Lstat(filepath.Join(victim, "hostname")); err == nil {
		t.Errorf("the materialize wrote hostname through the rootfs link into %s", victim)
	}
	after := snapshotDir(t, victim)
	if len(after) != len(before) {
		t.Errorf("victim changed: before %v, after %v", sortedKeys(before), sortedKeys(after))
		return
	}
	for k, v := range before {
		if after[k] != v {
			t.Errorf("victim entry %q changed: %q -> %q", k, v, after[k])
		}
	}
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// swapSigner is the production signer over a fake codesign (markerSigner) whose
// first Check runs swap: the point between the materialize and the signing where
// a sibling container can replace the rootfs name.
type swapSigner struct {
	markerSigner
	once *sync.Once
	swap func()
}

func (s swapSigner) Check(ctx context.Context, policy runtimev1.SignaturePolicy, path string) error {
	s.once.Do(s.swap)
	return s.markerSigner.Check(ctx, policy, path)
}

// TestRestartNeverSignsThroughAReplacedRootfs pins that the signing step stays in
// the directory the materialize filled. The rootfs name is replaced between the
// two; the restart must be refused by the signature gate, spawn nothing, and
// leave what the name now reaches untouched.
func TestRestartNeverSignsThroughAReplacedRootfs(t *testing.T) {
	host := testRegistryHost(t)
	for name, replace := range map[string]func(victim, rootfs string) error{
		"link":              os.Symlink,
		"another_directory": os.Rename,
	} {
		t.Run(name, func(t *testing.T) {
			lr := newNativeLinkRig(t)
			rt := lr.rt
			ref := pushOSImage(t, host, "esc/sign-"+name, "darwin", linkEscapeEntries())
			podID := "pod-esc-sign-" + strings.ReplaceAll(name, "_", "-")
			box := pullBox(rt, podID,
				&runtimev1.Container{Name: "main", Image: ref, Command: []string{"/bin/app"}})
			box.SignaturePolicy = adhocOK
			mustCreatePod(t, rt, box)
			rootfs := derivedRootfs(t, rt, podID)

			// The victim holds a program at the same path, on the same volume, so a
			// signing that followed the name would replace it.
			victim := filepath.Join(rt.cfg.Root, "victim")
			if err := os.MkdirAll(filepath.Join(victim, "bin"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(victim, "bin", "app"), []byte("victim"), 0o755); err != nil {
				t.Fatal(err)
			}
			snap := snapshotDir(t, victim)
			installFakeCodesign(t)
			rt.signer = swapSigner{
				markerSigner: markerSigner{defaultSigner{staging: rt.cache.SignStagingDir()}},
				once:         &sync.Once{},
				swap: func() {
					if err := os.Rename(rootfs, rootfs+".orig"); err != nil {
						t.Error(err)
					}
					if err := replace(victim, rootfs); err != nil {
						t.Error(err)
					}
				},
			}
			spawnsBefore := lr.spawns()

			resp, err := rt.RestartContainer(context.Background(),
				&runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
			if err != nil {
				t.Fatalf("RestartContainer: %v", err)
			}
			if _, err := os.Lstat(rootfs + ".orig"); err != nil {
				t.Fatalf("the rootfs was never replaced; the test is vacuous: %v", err)
			}
			if got, want := resp.GetFailureReason(), runtimev1.FailureReason_FAILURE_REASON_SIGNATURE_REJECTED; got != want {
				t.Errorf("failure_reason = %v, want %v", got, want)
			}
			if want := image.ErrSignTarget.Error(); !strings.Contains(resp.GetError().GetMessage(), want) {
				t.Errorf("error message = %q, want it to carry %q", resp.GetError().GetMessage(), want)
			}
			if msg := resp.GetError().GetMessage(); strings.Contains(msg, rt.cfg.Root) {
				t.Errorf("error message = %q names a host path", msg)
			}
			if want := image.ErrSignTarget.Error(); !strings.Contains(lr.logs.String(), want) {
				t.Errorf("the daemon log lacks the cause %q:\n%s", want, lr.logs.String())
			}
			if got := lr.spawns(); got != spawnsBefore {
				t.Errorf("spawns = %d after the refused restart, want %d", got, spawnsBefore)
			}
			// Through the name: the victim itself, or the link to it. The slash
			// makes the walk start behind the link.
			if after := snapshotDir(t, rootfs+string(filepath.Separator)); !maps.Equal(snap, after) {
				t.Errorf("victim changed: before %v, after %v", snap, after)
			}
		})
	}
}

// TestResolveImageExecPathRefusesALinkedRootfs pins that an exec session never
// resolves a program through a link at the rootfs's own name.
func TestResolveImageExecPathRefusesALinkedRootfs(t *testing.T) {
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "tool"), []byte("host"), 0o755); err != nil {
		t.Fatal(err)
	}
	rootfs := filepath.Join(t.TempDir(), "rootfs")
	if err := os.Symlink(victim, rootfs); err != nil {
		t.Fatal(err)
	}
	if got, _, err := resolveImageExecPath(rootfs, "/tool"); !errors.Is(err, pathsafe.ErrSymlinkedPath) {
		t.Fatalf("resolveImageExecPath = %q, %v; want ErrSymlinkedPath", got, err)
	}
}

// TestRestartContainerRefusesRootfsSymlinkEscape pins that re-materializing the
// image tree into a pod's rootfs never follows a link the pod put at one of the
// rootfs's directory components, and never keeps one the pod put in place of a
// file when it leads out of the rootfs: the daemon writes as itself, so following
// the first writes the tree's files wherever the pod pointed. The verb must report the
// destination-link refusal as its cause, spawn nothing, and leave the link's
// target byte-identical. A link that stays inside the rootfs is not refused,
// so the refusal is not a blanket failure of any rootfs holding a link.
func TestRestartContainerRefusesRootfsSymlinkEscape(t *testing.T) {
	host := testRegistryHost(t)

	t.Run("restart", func(t *testing.T) {
		lr := newNativeLinkRig(t)
		rt := lr.rt
		ref := pushOSImage(t, host, "esc/restart", "darwin", linkEscapeEntries())
		const podID = "pod-esc"
		mustCreatePod(t, rt, pullBox(rt, podID,
			&runtimev1.Container{Name: "main", Image: ref, Command: []string{"/bin/app"}}))
		rootfs := derivedRootfs(t, rt, podID)
		if _, err := os.Stat(filepath.Join(rootfs, "etc", "hostname")); err != nil {
			t.Fatalf("setup: the create did not materialize etc/hostname: %v", err)
		}
		before := statusNamed(t, rt, podID, "main").GetRestartCount()
		spawnsBefore := lr.spawns()
		victim, snap := plantEtcLink(t, rootfs)

		resp, err := rt.RestartContainer(context.Background(),
			&runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatalf("RestartContainer: %v", err)
		}
		lr.assertRefusedByLink(t, "RestartContainer", resp.GetError(), resp.GetFailureReason())
		if got := lr.spawns(); got != spawnsBefore {
			t.Errorf("spawns = %d after the refused restart, want %d (no spawn through the link)", got, spawnsBefore)
		}
		if got := statusNamed(t, rt, podID, "main").GetRestartCount(); got != before {
			t.Errorf("restart_count = %d, want %d (unchanged by a refused restart)", got, before)
		}
		assertVictimUntouched(t, victim, snap)
	})

	t.Run("start", func(t *testing.T) {
		lr := newNativeLinkRig(t)
		rt := lr.rt
		good := pushOSImage(t, host, "esc/good", "darwin", linkEscapeEntries())
		// Not pushed yet: the create leaves this container waiting on the pull,
		// so StartContainer is the verb that later materializes it.
		late := host + "/esc/late:v1"
		const podID = "pod-esc-start"
		mustCreatePod(t, rt, pullBox(rt, podID,
			&runtimev1.Container{Name: "good", Image: good, Command: []string{"/bin/app"}},
			&runtimev1.Container{Name: "late", Image: late, Command: []string{"/bin/app"}}))
		if st := statusNamed(t, rt, podID, "late").GetState(); st.GetWaiting() == nil {
			t.Fatalf("setup: late container should be waiting, got %v", st)
		}
		rootfs := derivedRootfs(t, rt, podID)
		if _, err := os.Stat(filepath.Join(rootfs, "etc", "hostname")); err != nil {
			t.Fatalf("setup: the create did not materialize etc/hostname: %v", err)
		}
		pushOSImage(t, host, "esc/late", "darwin", linkEscapeEntries())
		spawnsBefore := lr.spawns()
		victim, snap := plantEtcLink(t, rootfs)

		resp, err := rt.StartContainer(context.Background(),
			&runtimev1.StartContainerRequest{PodId: podID, Container: "late"})
		if err != nil {
			t.Fatalf("StartContainer: %v", err)
		}
		lr.assertRefusedByLink(t, "StartContainer", resp.GetError(), resp.GetFailureReason())
		if got := lr.spawns(); got != spawnsBefore {
			t.Errorf("spawns = %d after the refused start, want %d (no spawn through the link)", got, spawnsBefore)
		}
		assertVictimUntouched(t, victim, snap)
	})

	t.Run("program_replaced_by_an_outward_link", func(t *testing.T) {
		lr := newNativeLinkRig(t)
		rt := lr.rt
		ref := pushOSImage(t, host, "esc/program", "darwin", linkEscapeEntries())
		const podID = "pod-esc-program"
		mustCreatePod(t, rt, pullBox(rt, podID,
			&runtimev1.Container{Name: "main", Image: ref, Command: []string{"/bin/app"}}))
		// The pod points its own program at a file outside the rootfs. Keeping
		// that link would hand the target to the signing and spawn steps.
		victim := t.TempDir()
		target := filepath.Join(victim, "hosttool")
		if err := os.WriteFile(target, []byte("host"), 0o755); err != nil {
			t.Fatal(err)
		}
		app := filepath.Join(derivedRootfs(t, rt, podID), "bin", "app")
		if err := os.Remove(app); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, app); err != nil {
			t.Fatal(err)
		}
		snap := snapshotDir(t, victim)
		spawnsBefore := lr.spawns()

		resp, err := rt.RestartContainer(context.Background(),
			&runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatalf("RestartContainer: %v", err)
		}
		lr.assertRefusedByLink(t, "RestartContainer", resp.GetError(), resp.GetFailureReason())
		if got := lr.spawns(); got != spawnsBefore {
			t.Errorf("spawns = %d after the refused restart, want %d (the link's target must not run)", got, spawnsBefore)
		}
		assertVictimUntouched(t, victim, snap)
	})

	t.Run("in_root_link_still_restarts", func(t *testing.T) {
		lr := newNativeLinkRig(t)
		rt := lr.rt
		ref := pushOSImage(t, host, "esc/inroot", "darwin", linkEscapeEntries())
		const podID = "pod-esc-inroot"
		mustCreatePod(t, rt, pullBox(rt, podID,
			&runtimev1.Container{Name: "main", Image: ref, Command: []string{"/bin/app"}}))
		rootfs := derivedRootfs(t, rt, podID)
		if _, err := os.Stat(filepath.Join(rootfs, "etc", "hostname")); err != nil {
			t.Fatalf("setup: the create did not materialize etc/hostname: %v", err)
		}
		before := statusNamed(t, rt, podID, "main").GetRestartCount()
		spawnsBefore := lr.spawns()
		// A relative link to a sibling inside the rootfs: etc -> etc.real.
		etc := filepath.Join(rootfs, "etc")
		if err := os.Rename(etc, filepath.Join(rootfs, "etc.real")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("etc.real", etc); err != nil {
			t.Fatal(err)
		}

		resp, err := rt.RestartContainer(context.Background(),
			&runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatalf("RestartContainer: %v", err)
		}
		if e := resp.GetError(); e != nil {
			t.Fatalf("RestartContainer through an in-root link failed: %v (reason %v)", e, resp.GetFailureReason())
		}
		if got := statusNamed(t, rt, podID, "main").GetRestartCount(); got != before+1 {
			t.Errorf("restart_count = %d, want %d", got, before+1)
		}
		if got := lr.spawns(); got != spawnsBefore+1 {
			t.Errorf("spawns = %d, want %d (one re-spawn)", got, spawnsBefore+1)
		}
		if fi, err := os.Lstat(etc); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("etc is no longer the in-root link after the restart (lstat %v, err %v)", fi, err)
		}
		if _, err := os.Stat(filepath.Join(rootfs, "etc.real", "hostname")); err != nil {
			t.Errorf("etc.real/hostname missing after the restart: %v", err)
		}
	})

	t.Run("volume_over_an_image_directory_starts_and_restarts", func(t *testing.T) {
		lr := newNativeLinkRig(t)
		rt := lr.rt
		ref := pushOSImage(t, host, "esc/volume", "darwin", linkEscapeEntries())
		const podID = "pod-esc-volume"
		// The image ships etc/hostname; the claim is mounted over etc.
		box := pullBox(rt, podID, &runtimev1.Container{
			Name: "main", Image: ref, Command: []string{"/bin/app"},
			VolumeMounts: []*runtimev1.VolumeMount{{Name: "data", MountPath: "/etc"}},
		})
		box.Volumes = []*runtimev1.Volume{{
			Name:                  "data",
			PersistentVolumeClaim: &runtimev1.PersistentVolumeClaimVolumeSource{ClaimName: "c"},
		}}
		mustCreatePod(t, rt, box)
		etc := filepath.Join(derivedRootfs(t, rt, podID), "etc")
		resp, err := rt.RestartContainer(context.Background(),
			&runtimev1.RestartContainerRequest{PodId: podID, Container: "main"})
		if err != nil {
			t.Fatalf("RestartContainer: %v", err)
		}
		if e := resp.GetError(); e != nil {
			t.Fatalf("RestartContainer with a volume over etc failed: %v", e)
		}
		if fi, err := os.Lstat(etc); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("etc is not the volume link (lstat %v, err %v)", fi, err)
		}
		if ents, err := os.ReadDir(etc + string(filepath.Separator)); err != nil || len(ents) != 0 {
			t.Errorf("volume holds %d entries (err %v), want none: the image was written into it", len(ents), err)
		}
	})
}

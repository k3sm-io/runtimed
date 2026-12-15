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
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/sandbox"
)

// relaxPodTree undoes the locks the fixtures below put on a pod's tree, so a
// failed case still leaves a tree the test's temp dir cleanup can remove.
func relaxPodTree(t *testing.T, root string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			switch {
			case d.IsDir():
				_ = unix.Chflags(p, 0)
				_ = os.Chmod(p, 0o700)
			case d.Type().IsRegular():
				_ = unix.Chflags(p, 0)
			}
			return nil
		})
	})
}

// lockTree is a way a pod leaves its own tree that a process that is not root
// cannot remove with a plain os.RemoveAll.
type lockTree struct {
	name string
	lock func(t *testing.T, rootfs string)
}

var podTreeLocks = []lockTree{
	{"a read-only directory with a file inside", func(t *testing.T, rootfs string) {
		x := filepath.Join(rootfs, "x")
		mustMkdir(t, x)
		mustWrite(t, filepath.Join(x, "y"), "x")
		if err := os.Chmod(x, 0o555); err != nil {
			t.Fatal(err)
		}
	}},
	{"an unreadable directory with a file inside", func(t *testing.T, rootfs string) {
		x := filepath.Join(rootfs, "x")
		mustMkdir(t, x)
		mustWrite(t, filepath.Join(x, "y"), "x")
		if err := os.Chmod(x, 0o000); err != nil {
			t.Fatal(err)
		}
	}},
	{"an immutable file", func(t *testing.T, rootfs string) {
		f := filepath.Join(rootfs, "f")
		mustWrite(t, f, "x")
		if err := unix.Chflags(f, unix.UF_IMMUTABLE); err != nil {
			t.Fatal(err)
		}
	}},
}

// TestRemovePodDirReadOnlyTree is the leak's first cause: DeletePod ran a
// plain os.RemoveAll as the unprivileged service user, which stops at a
// directory the pod made read-only (or a file it made immutable), and the
// failure was only logged, so the whole pod dir stayed behind. The pod dir
// must be removed whole however the pod locked its tree.
func TestRemovePodDirReadOnlyTree(t *testing.T) {
	for _, tc := range podTreeLocks {
		t.Run(tc.name, func(t *testing.T) {
			w := newBlockingWaiter()
			rt := newTestRuntime(t, Deps{Waiter: w})
			rec := &recordingSignalGroup{onKill: func(pid int) { w.release(pid) }}
			rt.signalGroup = rec.signal

			const podID = "pod-ro"
			mustCreatePod(t, rt, hostBinBox(rt, podID))
			rootfs := derivedRootfs(t, rt, podID)
			podDir := filepath.Dir(rootfs)
			relaxPodTree(t, podDir)
			tc.lock(t, rootfs)

			if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
				t.Fatalf("DeletePod: %v", err)
			}
			if _, err := os.Lstat(podDir); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the pod dir survived DeletePod (stat err %v)", err)
			}
		})
	}
}

// TestDeletePodRemovesUntrackedPodDir is the leak's second cause: DeletePod
// for a pod this daemon does not hold (one not re-attached after a restart)
// removed nothing. It now removes the dir, read-only parts included, when
// podUntracked proves nothing here holds the pod, and keeps it on every doubt.
func TestDeletePodRemovesUntrackedPodDir(t *testing.T) {
	cases := []struct {
		name     string
		vm       VMBackend
		reap     bool
		track    func(t *testing.T, rt *Runtime, id string)
		wantGone bool
	}{
		{"untracked after the startup reap", nil, true, nil, true},
		{"before the startup reap", nil, false, nil, false},
		{"an in-flight create", nil, true, func(_ *testing.T, rt *Runtime, id string) {
			rt.mu.Lock()
			rt.creating[id]++
			rt.mu.Unlock()
		}, false},
		{"an unreadable vm reap store", unreadableVMStore{&fakeVMBackend{}}, true, nil, false},
		{"a vm helper the backend still holds live", heldVMBackend{&fakeVMBackend{}}, true, nil, false},
		{"a durable reap record", nil, true, func(t *testing.T, rt *Runtime, id string) {
			dir, err := rt.podReapDir(id)
			if err != nil {
				t.Fatalf("podReapDir: %v", err)
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir reap dir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "4242.json"), []byte("{}"), 0o600); err != nil {
				t.Fatalf("write reap record: %v", err)
			}
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := newTestRuntime(t, Deps{VMBackend: tc.vm})
			const podID = "pod-gone"
			pid := putUntrackedPodDir(t, rt, podID)
			podDir := rt.cache.PodDir(pid)
			relaxPodTree(t, podDir)
			podTreeLocks[0].lock(t, rt.cache.PodRootfs(pid))
			if tc.reap {
				if err := rt.ReapOrphanedPods(); err != nil {
					t.Fatalf("ReapOrphanedPods: %v", err)
				}
			}
			if tc.track != nil {
				tc.track(t, rt, podID)
			}

			if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
				t.Fatalf("DeletePod: %v", err)
			}
			_, err := os.Lstat(podDir)
			if gone := errors.Is(err, fs.ErrNotExist); gone != tc.wantGone {
				t.Errorf("pod dir gone = %v (stat err %v), want %v", gone, err, tc.wantGone)
			}
		})
	}
}

// unreadableVMStore is a vm backend whose reap store cannot be read, so it
// cannot tell whether a helper still runs for any pod.
type unreadableVMStore struct{ *fakeVMBackend }

func (unreadableVMStore) ProbeUnadoptedHelper(string) (int, bool, error) {
	return 0, false, sandbox.ErrVMRecordsUnreadable
}

// TestDeletePodLogsADoubt pins that a deleted pod's dir kept because a store
// cannot be read is visible: one Warn naming the pod and the reason. A dir
// kept because something provably holds the pod logs no such line.
func TestDeletePodLogsADoubt(t *testing.T) {
	cases := []struct {
		name     string
		vm       VMBackend
		creating bool
		wantWarn bool
	}{
		{"an unreadable vm reap store", unreadableVMStore{&fakeVMBackend{}}, false, true},
		{"an in-flight create", nil, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs lockedBuffer
			rt := newTestRuntimeCfg(t, Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, Deps{VMBackend: tc.vm})
			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatalf("ReapOrphanedPods: %v", err)
			}
			const podID = "pod-doubt"
			podDir := rt.cache.PodDir(putUntrackedPodDir(t, rt, podID))
			if tc.creating {
				rt.mu.Lock()
				rt.creating[podID]++
				rt.mu.Unlock()
			}

			if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
				t.Fatalf("DeletePod: %v", err)
			}
			if _, err := os.Lstat(podDir); err != nil {
				t.Errorf("the dir was removed despite the doubt: %v", err)
			}
			const msg = "not removing a deleted pod's dir"
			out := logs.String()
			n := strings.Count(out, msg)
			switch {
			case tc.wantWarn && n != 1:
				t.Errorf("%d doubt warnings, want 1:\n%s", n, out)
			case tc.wantWarn && (!strings.Contains(out, "level=WARN") || !strings.Contains(out, "pod="+podID) || !strings.Contains(out, sandbox.ErrVMRecordsUnreadable.Error())):
				t.Errorf("the doubt warning does not name the pod and the reason:\n%s", out)
			case !tc.wantWarn && n != 0:
				t.Errorf("a pod held by an in-flight create was logged as a doubt:\n%s", out)
			}
		})
	}
}

// heldVMBackend is a vm backend that still holds every pod's helper live, as
// the shipped one does while a DeletePod stops a guest it already forgot.
type heldVMBackend struct{ *fakeVMBackend }

func (heldVMBackend) Holds(string) bool { return true }

// probeHookVMBackend is a vm backend that runs hook inside podUntracked's
// helper probe, which is inside removeUntrackedPodDir's check-to-removal
// window, and reports no helper.
type probeHookVMBackend struct {
	*fakeVMBackend
	hook func(podID string)
}

func (b probeHookVMBackend) ProbeUnadoptedHelper(podID string) (int, bool, error) {
	b.hook(podID)
	return 0, false, nil
}

// TestCreatePodRefusedWhileItsDirIsRemoved pins the removingDir mark: a
// CreatePod for a pod whose dir a DeletePod is removing as untracked, arriving
// after the untracked check and before the removal, is refused, so the
// removal cannot delete the dir of a pod that was just created. The mark ends
// with the removal.
func TestCreatePodRefusedWhileItsDirIsRemoved(t *testing.T) {
	var (
		rt       *Runtime
		armed    bool
		innerErr error
		calls    int
	)
	vm := probeHookVMBackend{&fakeVMBackend{}, func(podID string) {
		if !armed {
			return
		}
		calls++
		_, innerErr = rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(rt, podID)})
	}}
	rt = newTestRuntime(t, Deps{VMBackend: vm})
	if err := rt.ReapOrphanedPods(); err != nil {
		t.Fatalf("ReapOrphanedPods: %v", err)
	}
	const podID = "pod-racing"
	podDir := rt.cache.PodDir(putUntrackedPodDir(t, rt, podID))
	armed = true

	if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID}); err != nil {
		t.Fatalf("DeletePod: %v", err)
	}
	if calls != 1 {
		t.Fatalf("precondition: the create ran %d times inside the removal window, want 1", calls)
	}
	if !errors.Is(innerErr, errPodDirRemoving) {
		t.Errorf("CreatePod inside the removal window = %v, want errPodDirRemoving", innerErr)
	}
	if _, ok := rt.lookupPod(podID); ok {
		t.Error("a pod was registered while its dir was being removed")
	}
	if _, err := os.Lstat(podDir); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the untracked dir survived: %v", err)
	}
	rt.mu.Lock()
	marks := len(rt.removingDir)
	rt.mu.Unlock()
	if marks != 0 {
		t.Errorf("removingDir holds %d marks after the removal, want 0", marks)
	}
}

// TestCreateVMPodRefusedOnUnreadableVMStore pins CreatePod's fail-closed check:
// with a vm reap store it cannot read, the backend cannot rule out a live
// helper sharing the pod dir, so the create is refused before anything is
// booted, with an error naming the store fix, and the existing pod dir a live
// guest may share is left whole (a failed create would have removed it).
func TestCreateVMPodRefusedOnUnreadableVMStore(t *testing.T) {
	vmb := &fakeVMBackend{available: true, bootOK: true}
	rt := newTestRuntime(t, Deps{
		VMBackend: unreadableVMStore{vmb},
		Network:   &guestNetworkerNetwork{cfg: testGuestNetwork(), ok: true},
		Resolver:  fakeResolver{},
	})
	const podID = "pod-vm-doubt"
	pid := putUntrackedPodDir(t, rt, podID)
	kept := filepath.Join(rt.cache.PodDir(pid), "kept")
	mustWrite(t, kept, "x")

	resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: vmPodBox(rt, podID, 5)})
	if !errors.Is(err, sandbox.ErrVMRecordsUnreadable) {
		t.Fatalf("CreatePod = (%v, %v), want a refusal wrapping ErrVMRecordsUnreadable", resp, err)
	}
	if !strings.Contains(err.Error(), "permissions") {
		t.Errorf("the refusal does not say to fix the store's permissions: %v", err)
	}
	vmb.mu.Lock()
	calls := vmb.createCalls
	vmb.mu.Unlock()
	if calls != 0 {
		t.Errorf("CreateVM called %d times beside an unreadable store, want 0", calls)
	}
	if _, ok := rt.lookupPod(podID); ok {
		t.Error("the refused pod was registered")
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the refused create removed the pod dir: %v", err)
	}
}

// reportLine is the startup pod dir report's summary, as the text handler
// writes it.
var reportLine = regexp.MustCompile(` unheld=(\d+) first=(\S*) skipped=(\d+)`)

// TestStartupSweepKeepsStalePodDirs pins that the startup pass over the pods
// root only reports: at startup an untracked dir may be a pod the node is
// about to re-create in place, emptyDir data included, so it counts the dirs
// podUntracked accepts, names the first reportedPodDirNames of them, and
// removes nothing. A link entry, its target, a dot-entry and a name that is no
// pod id are neither removed nor counted, and the pass stands down while a
// create is in flight.
func TestStartupSweepKeepsStalePodDirs(t *testing.T) {
	cases := []struct {
		name      string
		creating  bool
		extra     int // more unheld dirs, named after pod-stale
		wantTotal string
		wantNames int
	}{
		{"reports the unheld dir", false, 0, "1", 1},
		{"names at most twenty", false, 24, "25", reportedPodDirNames},
		{"stands down beside an in-flight create", true, 0, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs lockedBuffer
			rt := newTestRuntimeCfg(t, Config{Logger: slog.New(slog.NewTextHandler(&logs, nil))}, Deps{})
			podsRoot := rt.cache.PodsRoot()

			stale := rt.cache.PodDir(putUntrackedPodDir(t, rt, "pod-stale"))
			live := rt.cache.PodDir(putUntrackedPodDir(t, rt, "pod-live"))
			registerLivePod(rt, "pod-live")
			target := t.TempDir()
			mustWrite(t, filepath.Join(target, "kept"), "x")
			link := filepath.Join(podsRoot, "pod-link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			dot := filepath.Join(podsRoot, ".Spotlight-V100")
			notPod := filepath.Join(podsRoot, "Not_A_Pod")
			mustMkdir(t, dot)
			mustMkdir(t, notPod)
			keep := []string{stale, live, link, filepath.Join(target, "kept"), dot, notPod}
			for i := range tc.extra {
				keep = append(keep, rt.cache.PodDir(putUntrackedPodDir(t, rt, fmt.Sprintf("pod-x%02d", i))))
			}
			if tc.creating {
				creating := rt.cache.PodDir(putUntrackedPodDir(t, rt, "pod-new"))
				rt.mu.Lock()
				rt.creating["pod-new"]++
				rt.mu.Unlock()
				keep = append(keep, creating)
			}

			if err := rt.ReapOrphanedPods(); err != nil {
				t.Fatalf("ReapOrphanedPods: %v", err)
			}
			for _, p := range keep {
				if _, err := os.Lstat(p); err != nil {
					t.Errorf("%s did not survive the startup pass: %v", p, err)
				}
			}
			if fi, err := os.Lstat(link); err != nil || fi.Mode()&fs.ModeSymlink == 0 {
				t.Errorf("the link entry = %v (err %v), want it kept as a link", fi, err)
			}
			out := logs.String()
			if tc.creating {
				if !strings.Contains(out, "startup pod dir report skipped: a pod create is in flight") || reportLine.MatchString(out) {
					t.Errorf("the report did not stand down beside an in-flight create:\n%s", out)
				}
				return
			}
			m := reportLine.FindStringSubmatch(out)
			if m == nil {
				t.Fatalf("startup log lacks the pod dir report:\n%s", out)
			}
			if !strings.Contains(out, "pod dirs no pod holds yet, an upper bound") || strings.Contains(out, " stale=") {
				t.Errorf("the report does not present its count as an upper bound:\n%s", out)
			}
			if m[1] != tc.wantTotal {
				t.Errorf("unheld = %s, want %s", m[1], tc.wantTotal)
			}
			names := strings.Split(m[2], ",")
			if len(names) != tc.wantNames || names[0] != "pod-stale" {
				t.Errorf("first = %q, want %d names starting with pod-stale", m[2], tc.wantNames)
			}
			for _, n := range names {
				if n == "pod-live" || n == "pod-link" || strings.HasPrefix(n, ".") || n == "Not_A_Pod" {
					t.Errorf("the report names %q, which is not an unheld pod dir", n)
				}
			}
		})
	}
}

func TestReclaimNeverStopsTrackedPod(t *testing.T) {
	rt := newTestRuntime(t, Deps{})
	const uid = "live-pod"
	id := putUntrackedPodDir(t, rt, uid)
	if err := rt.ReapOrphanedPods(); err != nil {
		t.Fatal(err)
	}
	live := &pod{}
	rt.mu.Lock()
	rt.pods[uid] = live
	rt.mu.Unlock()
	_, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: "reclaim:" + uid + ":1:2:3"})
	rt.mu.Lock()
	kept := rt.pods[uid] == live && !rt.removingDir[uid]
	delete(rt.pods, uid)
	rt.mu.Unlock()
	if err == nil || !kept {
		t.Fatal("reclaim did not refuse a live pod")
	}
	if _, err := os.Stat(rt.cache.PodDir(id)); err != nil {
		t.Fatal(err)
	}
}

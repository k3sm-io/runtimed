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
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/image"
)

// plantedRecord is one kind of non-regular entry put where a pod's
// reachability record belongs. outside is a scratch dir off the pod tree.
type plantedRecord struct {
	name  string
	mode  fs.FileMode
	plant func(t *testing.T, record, outside string)
	// intact checks what the entry holds or points at; nil when it has neither.
	intact func(t *testing.T, record, outside string)
	// outsideIntact checks what the entry points at off the pod tree, which
	// must hold even once the entry itself is gone; nil when it points nowhere.
	outsideIntact func(t *testing.T, outside string)
}

// plantedRecords are the entries no create or restart may accept as a record.
func plantedRecords() []plantedRecord {
	targetIntact := func(t *testing.T, outside string) {
		t.Helper()
		wantRecordBytes(staleRecord)(t, nil, filepath.Join(outside, "target.json"))
	}
	targetAbsent := func(t *testing.T, outside string) {
		t.Helper()
		if _, err := os.Lstat(filepath.Join(outside, "absent.json")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("dangling link's target: %v, want it still absent", err)
		}
	}
	return []plantedRecord{
		{
			name: "directory",
			mode: fs.ModeDir,
			plant: func(t *testing.T, record, _ string) {
				writePodFile(t, filepath.Join(record, "keep"), "kept")
			},
			intact: func(t *testing.T, record, _ string) {
				t.Helper()
				wantRecordBytes("kept")(t, nil, filepath.Join(record, "keep"))
			},
		},
		{
			// The target is a valid record, so only the link itself is wrong.
			name: "symlink to a valid record",
			mode: fs.ModeSymlink,
			plant: func(t *testing.T, record, outside string) {
				target := filepath.Join(outside, "target.json")
				writePodFile(t, target, staleRecord)
				if err := os.Symlink(target, record); err != nil {
					t.Fatal(err)
				}
			},
			outsideIntact: targetIntact,
		},
		{
			// A write through the link would create the target.
			name: "dangling symlink",
			mode: fs.ModeSymlink,
			plant: func(t *testing.T, record, outside string) {
				if err := os.Symlink(filepath.Join(outside, "absent.json"), record); err != nil {
					t.Fatal(err)
				}
			},
			outsideIntact: targetAbsent,
		},
		{
			// No writer ever opens it: a blocking open would hang, which the go
			// test timeout catches.
			name: "fifo",
			mode: fs.ModeNamedPipe,
			plant: func(t *testing.T, record, _ string) {
				if err := syscall.Mkfifo(record, 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name:  "socket",
			mode:  fs.ModeSocket,
			plant: func(t *testing.T, record, _ string) { plantSocket(t, record) },
		},
	}
}

// plantSocket leaves a unix socket at path with nothing listening on it. It
// binds by a relative name because path is longer than darwin's 104-byte
// sun_path limit, so the test must not run in parallel.
func plantSocket(t *testing.T, path string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(path))
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Base(path), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	t.Chdir(wd)
}

// plantAt plants pr at record and returns a check that the very same entry is
// still there, neither replaced, followed nor written through.
func plantAt(t *testing.T, pr plantedRecord, record, outside string) func(t *testing.T) {
	t.Helper()
	pr.plant(t, record, outside)
	before, err := os.Lstat(record)
	if err != nil {
		t.Fatal(err)
	}
	if before.Mode().Type() != pr.mode {
		t.Fatalf("planted entry has type %v, want %v", before.Mode().Type(), pr.mode)
	}
	return func(t *testing.T) {
		t.Helper()
		after, err := os.Lstat(record)
		if err != nil {
			t.Fatalf("planted entry after the refusal: %v, want it left in place", err)
		}
		if !os.SameFile(before, after) || after.Mode() != before.Mode() {
			t.Errorf("planted entry after the refusal has mode %v, want the same entry with mode %v", after.Mode(), before.Mode())
		}
		if pr.intact != nil {
			pr.intact(t, record, outside)
		}
		if pr.outsideIntact != nil {
			pr.outsideIntact(t, outside)
		}
	}
}

// wantRootsIncomplete checks that the image GC still reports the bad entry
// while it stands, rather than reading the pod as one with no images.
func wantRootsIncomplete(t *testing.T, rt *Runtime) {
	t.Helper()
	if roots, err := rt.cache.Roots(); !errors.Is(err, image.ErrRootsIncomplete) || roots != nil {
		t.Errorf("Roots with the entry in place = (%v, %v), want no roots and ErrRootsIncomplete", roots, err)
	}
}

// TestPodReachabilityRecordRefusesNonRegularEntry pins that a non-regular entry
// where a pod's image reachability record (<pod dir>/images.json) belongs is
// refused on every path that reads the record, and is never followed or
// written through.
//
// Three paths read it. A native create and a vm create both check it through
// recordPodReferences before anything of the pod starts, and refuse with
// image.ErrPodReferencesInvalid. A native container's restart does not repeat
// that check: it reads the record only when the container's image is pulled,
// through recordPodImage, whose refusal does not carry that sentinel but, like
// the creates', names no host path in the reply. A
// host-binary container's restart and a vm container's restart (which happens
// inside the guest) never read it, so they have no rows.
//
// "Left in place" holds for the refusal, not for the whole CreatePod call: the
// check itself never touches the entry, but a failed CreatePod then removes the
// pod dir, as it does for any failed create, and the entry goes with it. So the
// create rows check the refusal on createPod, before that cleanup, and then
// check that CreatePod's cleanup removed the pod dir without following the
// entry and that a retry succeeds. A failed restart removes nothing.
func TestPodReachabilityRecordRefusesNonRegularEntry(t *testing.T) {
	const podID = "pod-planted"

	creates := []struct {
		name string
		// setup returns a runtime, a box for podID, and how many processes or
		// guests the runtime has started.
		setup func(t *testing.T) (*Runtime, *runtimev1.PodBox, func() int)
	}{
		{
			name: "native create",
			setup: func(t *testing.T) (*Runtime, *runtimev1.PodBox, func() int) {
				sp := &fakeSpawner{}
				rt := newTestRuntime(t, Deps{Spawner: sp, Waiter: newBlockingWaiter()})
				return rt, hostBinBox(rt, podID), func() int {
					sp.mu.Lock()
					defer sp.mu.Unlock()
					return len(sp.specs)
				}
			},
		},
		{
			name: "vm create",
			setup: func(t *testing.T) (*Runtime, *runtimev1.PodBox, func() int) {
				vmb := &fakeVMBackend{available: true, bootOK: true}
				cfg, d := vmPodConfig(t, Deps{VMBackend: vmb})
				rt := newTestRuntimeCfg(t, cfg, d)
				return rt, vmPodBox(rt, podID, 5), func() int {
					n, _ := vmb.created()
					return n
				}
			},
		},
	}
	for _, c := range creates {
		for _, pr := range plantedRecords() {
			t.Run(c.name+"/"+pr.name, func(t *testing.T) {
				rt, box, started := c.setup(t)
				podDir, err := rt.podDir(podID)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.MkdirAll(podDir, 0o755); err != nil {
					t.Fatal(err)
				}
				record := filepath.Join(podDir, image.PodReferencesName)
				outside := t.TempDir()
				wantInPlace := plantAt(t, pr, record, outside)

				_, reason, err := rt.createPod(context.Background(), box)
				if !errors.Is(err, image.ErrPodReferencesInvalid) {
					t.Fatalf("createPod = %v, want image.ErrPodReferencesInvalid", err)
				}
				if reason != runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP {
					t.Errorf("reason = %v, want ROOTFS_SETUP", reason)
				}
				wantInPlace(t)
				wantRootsIncomplete(t, rt)

				resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
				if err != nil || resp.GetError() == nil {
					t.Fatalf("CreatePod = (%v, %v), want a create failure", resp, err)
				}
				if n := started(); n != 0 {
					t.Errorf("%d processes or guests started beside a refused record, want 0", n)
				}
				wantPodDirGone(t, rt, record)
				if pr.outsideIntact != nil {
					pr.outsideIntact(t, outside)
				}

				mustCreatePod(t, rt, box)
				if fi, err := os.Lstat(record); err != nil || !fi.Mode().IsRegular() {
					t.Errorf("record after the retry = (%v, %v), want a regular file", fi, err)
				}
				if _, err := rt.cache.Roots(); err != nil {
					t.Errorf("Roots after the retry = %v, want nil", err)
				}
			})
		}
	}

	for _, pr := range plantedRecords() {
		t.Run("restart of a pulled container/"+pr.name, func(t *testing.T) {
			w := newBlockingWaiter()
			sp := &fakeSpawner{}
			rt := newTestRuntime(t, Deps{
				Spawner:  sp,
				Puller:   &fakePuller{},
				Unpacker: &fakeUnpacker{runCfg: image.ImageRunConfig{Cmd: []string{"/app"}}},
				Waiter:   w,
			})
			rec := &recordingSignalGroup{onKill: func(pid int) { w.release(pid) }}
			rt.signalGroup = rec.signal
			mustCreatePod(t, rt, pullBox(rt, podID, pulledContainer("main", pullRef)))

			podDir, err := rt.podDir(podID)
			if err != nil {
				t.Fatal(err)
			}
			record := filepath.Join(podDir, image.PodReferencesName)
			if err := os.Remove(record); err != nil {
				t.Fatalf("remove the record the create wrote: %v", err)
			}
			wantInPlace := plantAt(t, pr, record, t.TempDir())

			resp, err := rt.RestartContainer(context.Background(), &runtimev1.RestartContainerRequest{
				PodId: podID, Container: "main", Reason: "liveness probe failed",
			})
			if err != nil || resp.GetError() == nil {
				t.Fatalf("RestartContainer = (%v, %v), want a restart failure", resp, err)
			}
			if got := resp.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL {
				t.Errorf("reason = %v, want IMAGE_PULL, the reason a pull that cannot be recorded reports", got)
			}
			if msg := resp.GetError().GetMessage(); strings.Contains(msg, rt.cache.Root()) {
				t.Errorf("restart failure %q names a host path", msg)
			}
			sp.mu.Lock()
			spawns := len(sp.specs)
			sp.mu.Unlock()
			if spawns != 1 {
				t.Errorf("%d spawns, want only the first start's", spawns)
			}
			wantInPlace(t)
			wantRootsIncomplete(t, rt)
		})
	}
}

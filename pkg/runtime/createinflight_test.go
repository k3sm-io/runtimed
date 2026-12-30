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
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/supervisor"
)

// gatedSpawner holds the first Spawn until release is closed, after writing a
// file into the pod's rootfs and signalling entered: it stands for a create
// that has built its rootfs and has not registered the pod yet. With fail set,
// the held Spawn then fails, so that first create fails.
type gatedSpawner struct {
	fakeSpawner
	once    sync.Once
	place   string
	fail    bool
	entered chan struct{}
	release chan struct{}
}

func (g *gatedSpawner) Spawn(ctx context.Context, spec supervisor.SpawnSpec) (int, error) {
	first := false
	g.once.Do(func() { first = true })
	if first {
		if err := os.WriteFile(g.place, []byte("first"), 0o644); err != nil {
			return 0, err
		}
		close(g.entered)
		<-g.release
		if g.fail {
			return 0, errors.New("gated spawn failure")
		}
	}
	return g.fakeSpawner.Spawn(ctx, spec)
}

type inFlightResult struct {
	resp *runtimev1.CreatePodResponse
	err  error
}

// inFlightFixture is a runtime whose first CreatePod of podID is held inside
// its spawn.
type inFlightFixture struct {
	rt    *Runtime
	sp    *gatedSpawner
	net   *guardNetwork
	logs  *lockedBuffer
	podID string
	first chan inFlightResult
	// releaseFirst lets the held create go on. It may be called again.
	releaseFirst func()
}

func newInFlightFixture(t *testing.T, podID string, fail bool) *inFlightFixture {
	t.Helper()
	f := &inFlightFixture{
		sp:    &gatedSpawner{fail: fail, entered: make(chan struct{}), release: make(chan struct{})},
		net:   &guardNetwork{setup: map[string]int{}},
		logs:  &lockedBuffer{},
		podID: podID,
		first: make(chan inFlightResult, 1),
	}
	cfg := Config{Logger: slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	f.rt = newTestRuntimeCfg(t, cfg, Deps{Spawner: f.sp, Network: f.net})
	podDir, err := f.rt.podDir(podID)
	if err != nil {
		t.Fatal(err)
	}
	f.sp.place = filepath.Join(podDir, "rootfs", "placed-by-first")
	var once sync.Once
	f.releaseFirst = func() { once.Do(func() { close(f.sp.release) }) }
	t.Cleanup(f.releaseFirst)

	go func() {
		resp, err := f.create()
		f.first <- inFlightResult{resp, err}
	}()
	select {
	case <-f.sp.entered:
	case r := <-f.first:
		t.Fatalf("first CreatePod = (%v, %v) before its spawn", r.resp, r.err)
	case <-time.After(30 * time.Second):
		t.Fatal("first create never reached its spawn")
	}
	return f
}

func (f *inFlightFixture) create() (*runtimev1.CreatePodResponse, error) {
	return f.rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: hostBinBox(f.rt, f.podID)})
}

func (f *inFlightFixture) firstResult(t *testing.T) inFlightResult {
	t.Helper()
	select {
	case r := <-f.first:
		return r
	case <-time.After(30 * time.Second):
		t.Fatal("first create never returned")
		return inFlightResult{}
	}
}

// assertSecondRefused creates the pod again while the first create is held, and
// checks the refusal says only which pod was refused and left what the first
// create built in place.
func (f *inFlightFixture) assertSecondRefused(t *testing.T) {
	t.Helper()
	resp, err := f.create()
	if !errors.Is(err, ErrPodCreateInFlight) {
		t.Fatalf("second CreatePod = (%v, %v), want ErrPodCreateInFlight", resp, err)
	}
	if want := "create pod " + f.podID + ": " + ErrPodCreateInFlight.Error(); err.Error() != want {
		t.Errorf("refusal = %q, want exactly %q", err, want)
	}
	if got := status.Code(err); got != codes.Aborted {
		t.Errorf("refusal code = %v, want Aborted", got)
	}
	if logs := f.logs.String(); !strings.Contains(logs, "another create of it is in flight") || !strings.Contains(logs, "pod="+f.podID) {
		t.Errorf("daemon log does not record the refusal:\n%s", logs)
	}
	if b, err := os.ReadFile(f.sp.place); err != nil || string(b) != "first" {
		t.Errorf("file the first create placed = (%q, %v), want it intact", b, err)
	}
	if n := f.net.count(f.podID); n != 1 {
		t.Errorf("network setups = %d, want the first create's 1", n)
	}
}

func (f *inFlightFixture) assertNoClaims(t *testing.T) {
	t.Helper()
	f.rt.mu.Lock()
	defer f.rt.mu.Unlock()
	if n := len(f.rt.createClaims); n != 0 {
		t.Errorf("createClaims holds %d pods with no create in flight, want 0", n)
	}
}

// TestCreatePodRefusedWhileAnotherCreateIsInFlight pins that a second CreatePod
// of a pod id whose first create has not returned is refused with
// ErrPodCreateInFlight, on every attempt, and disturbs nothing the first built;
// and that the id can be created again once the first has returned.
func TestCreatePodRefusedWhileAnotherCreateIsInFlight(t *testing.T) {
	t.Run("the first create succeeds", func(t *testing.T) {
		f := newInFlightFixture(t, "pod-twice", false)
		f.assertSecondRefused(t)
		// The refused create did not release the first one's claim.
		f.assertSecondRefused(t)

		f.releaseFirst()
		r := f.firstResult(t)
		assertCreated(t, r.resp, r.err)
		if b, err := os.ReadFile(f.sp.place); err != nil || string(b) != "first" {
			t.Errorf("file the first create placed = (%q, %v), want it intact", b, err)
		}
		f.assertNoClaims(t)

		resp, err := f.create()
		assertCreated(t, resp, err)
		if got := resp.GetStatus().GetPodId(); got != f.podID {
			t.Errorf("repeated CreatePod status pod id = %q, want %q", got, f.podID)
		}
		if n := f.net.count(f.podID); n != 1 {
			t.Errorf("network setups = %d, want 1: the pod was built twice", n)
		}
	})

	t.Run("the first create fails", func(t *testing.T) {
		f := newInFlightFixture(t, "pod-retry", true)
		f.assertSecondRefused(t)

		f.releaseFirst()
		r := f.firstResult(t)
		if r.err != nil || r.resp.GetError() == nil {
			t.Fatalf("first CreatePod = (%v, %v), want a create failure", r.resp, r.err)
		}
		f.assertNoClaims(t)

		resp, err := f.create()
		assertCreated(t, resp, err)
		if _, ok := f.rt.lookupPod(f.podID); !ok {
			t.Error("pod not registered after the create that followed the failure")
		}
		if _, err := os.Stat(f.sp.place); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("file the failed create placed: stat err = %v, want it gone with its pod dir", err)
		}
	})
}

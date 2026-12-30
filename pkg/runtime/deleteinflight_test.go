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
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// gatedNetwork is a recordingNetwork whose Teardown waits for the gate, which
// holds a DeletePod inside its teardown. entered is closed when the first
// Teardown arrives.
type gatedNetwork struct {
	recordingNetwork

	enterOnce sync.Once
	gateOnce  sync.Once
	entered   chan struct{}
	gate      chan struct{}
}

func (n *gatedNetwork) Teardown(podID string) error {
	n.enterOnce.Do(func() { close(n.entered) })
	<-n.gate
	return n.recordingNetwork.Teardown(podID)
}

// openGate lets every held Teardown go on. It may be called again.
func (n *gatedNetwork) openGate() { n.gateOnce.Do(func() { close(n.gate) }) }

// waitSignalCtx closes waiting when something first asks for its Done channel,
// which a DeletePod does only when it starts to wait on a teardown in flight.
type waitSignalCtx struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *waitSignalCtx) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

type deleteResult struct {
	resp *runtimev1.DeletePodResponse
	err  error
}

// heldDeleteFixture is a runtime whose first DeletePod of podID is held inside
// its network teardown.
type heldDeleteFixture struct {
	rt    *Runtime
	net   *gatedNetwork
	logs  *lockedBuffer
	podID string
	first chan deleteResult
}

func newHeldDeleteFixture(t *testing.T, podID string) *heldDeleteFixture {
	t.Helper()
	f := &heldDeleteFixture{
		net:   &gatedNetwork{entered: make(chan struct{}), gate: make(chan struct{})},
		logs:  &lockedBuffer{},
		podID: podID,
		first: make(chan deleteResult, 1),
	}
	w := newBlockingWaiter()
	cfg := Config{Logger: slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
	f.rt = newTestRuntimeCfg(t, cfg, Deps{Network: f.net, Waiter: w})
	mustCreatePod(t, f.rt, hostBinBox(f.rt, podID))
	w.release(1001)

	ended := make(chan struct{})
	t.Cleanup(func() { f.net.openGate(); <-ended })
	go func() {
		defer close(ended)
		resp, err := f.delete(context.Background())
		f.first <- deleteResult{resp, err}
	}()
	// The go test timeout is the guard against a delete that does neither.
	select {
	case <-f.net.entered:
	case r := <-f.first:
		t.Fatalf("first DeletePod = (%v, %v) before its network teardown", r.resp, r.err)
	}
	return f
}

func (f *heldDeleteFixture) delete(ctx context.Context) (*runtimev1.DeletePodResponse, error) {
	return f.rt.DeletePod(ctx, &runtimev1.DeletePodRequest{PodId: f.podID})
}

// assertNoMarks checks that no teardown mark outlived its teardown.
func assertNoMarks(t *testing.T, rt *Runtime) {
	t.Helper()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.deleting) != 0 || len(rt.removingDir) != 0 {
		t.Errorf("deleting = %d marks, removingDir = %d, want none once the teardown has ended",
			len(rt.deleting), len(rt.removingDir))
	}
}

// TestSecondDeletePodWaitsForTheFirstTeardown pins that a DeletePod of a pod
// whose teardown is still running never reports success before that teardown
// has ended: a caller that retries after its deadline reads success as "torn
// down".
func TestSecondDeletePodWaitsForTheFirstTeardown(t *testing.T) {
	t.Run("it returns the first delete's result", func(t *testing.T) {
		f := newHeldDeleteFixture(t, "pod-twice")
		dir, err := f.rt.podDir(f.podID)
		if err != nil {
			t.Fatal(err)
		}

		ctx := &waitSignalCtx{Context: context.Background(), waiting: make(chan struct{})}
		second := make(chan deleteResult, 1)
		go func() {
			resp, err := f.delete(ctx)
			second <- deleteResult{resp, err}
		}()
		select {
		case <-ctx.waiting:
		case r := <-second:
			t.Fatalf("second DeletePod = (%v, %v) while the first teardown was still running", r.resp, r.err)
		}

		f.net.openGate()
		s := <-second
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("pod dir when the second DeletePod returned: stat err = %v, want not-exist", err)
		}
		assertNoMarks(t, f.rt)
		first := <-f.first
		if first.err != nil || first.resp == nil {
			t.Fatalf("first DeletePod = (%v, %v), want success", first.resp, first.err)
		}
		if s.err != nil || s.resp != first.resp {
			t.Errorf("second DeletePod = (%p, %v), want the first's own response %p", s.resp, s.err, first.resp)
		}

		// With nothing in flight, a delete is the idempotent success again.
		if resp, err := f.delete(context.Background()); err != nil || resp == nil {
			t.Errorf("later DeletePod = (%v, %v), want success", resp, err)
		}
		if got := f.net.teardownCalls(); len(got) != 1 {
			t.Errorf("network Teardown calls = %v, want exactly one", got)
		}
	})

	t.Run("it ends with its own ctx", func(t *testing.T) {
		f := newHeldDeleteFixture(t, "pod-impatient")
		expired, cancelExpired := context.WithDeadline(context.Background(), time.Unix(0, 0))
		defer cancelExpired()
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		for _, tc := range []struct {
			ctx  context.Context
			want codes.Code
		}{
			{expired, codes.DeadlineExceeded},
			{cancelled, codes.Canceled},
		} {
			resp, err := f.delete(tc.ctx)
			if resp != nil || status.Code(err) != tc.want {
				t.Errorf("second DeletePod = (%v, %v), want a %v status and no response", resp, err, tc.want)
			}
		}
		if logs := f.logs.String(); !strings.Contains(logs, "pod="+f.podID) || !strings.Contains(logs, "inflight_for=") {
			t.Errorf("daemon log does not record the abandoned wait:\n%s", logs)
		}

		f.net.openGate()
		if r := <-f.first; r.err != nil {
			t.Errorf("first DeletePod after an abandoned wait: %v", r.err)
		}
	})
}

// panickingNetwork panics in Teardown, so the DeletePod that called it does not
// return normally.
type panickingNetwork struct {
	recordingNetwork
	inTeardown func()
}

func (n *panickingNetwork) Teardown(string) error {
	n.inTeardown()
	panic("teardown failed")
}

// TestDeletePodPanicFailsItsWaiters pins that a teardown that panics hands its
// waiters an Internal error, never a success, retires its marks, and still
// propagates the panic.
func TestDeletePodPanicFailsItsWaiters(t *testing.T) {
	const podID = "pod-panicked"
	var td *podTeardown
	pn := &panickingNetwork{}
	w := newBlockingWaiter()
	rt := newTestRuntime(t, Deps{Network: pn, Waiter: w})
	pn.inTeardown = func() {
		rt.mu.Lock()
		td = rt.deleting[podID]
		rt.mu.Unlock()
	}
	mustCreatePod(t, rt, hostBinBox(rt, podID))
	w.release(1001)

	recovered := func() (v any) {
		defer func() { v = recover() }()
		_, _ = rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: podID})
		return nil
	}()
	if recovered == nil {
		t.Fatal("the teardown's panic did not propagate out of DeletePod")
	}
	if td == nil {
		t.Fatal("no teardown was recorded while DeletePod ran")
	}
	resp, err := td.wait(context.Background(), rt.log, podID)
	if resp != nil || status.Code(err) != codes.Internal {
		t.Errorf("waiter = (%v, %v), want an Internal status and no response", resp, err)
	}
	assertNoMarks(t, rt)
}

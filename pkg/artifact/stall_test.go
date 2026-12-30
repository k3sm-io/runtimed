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

package artifact

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	artifactv1 "k3sm.io/apis/artifact/v1"
	"k3sm.io/runtimed/pkg/image"
)

// fakeIdle is a stall timer the test fires by hand.
type fakeIdle struct {
	mu     sync.Mutex
	fire   func()
	armed  time.Duration
	resets int
}

func (f *fakeIdle) Reset(time.Duration) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resets++
	return true
}

func (f *fakeIdle) Stop() bool { return true }

func (f *fakeIdle) after(d time.Duration, fn func()) idleTimer {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.armed, f.fire = d, fn
	return f
}

// stallFetcher serves manifests from the fake, or never when silentManifest
// is set, and blob bodies from body.
type stallFetcher struct {
	*fakeFetcher
	body           func(ctx context.Context, data []byte) io.ReadCloser
	silentManifest chan<- struct{}
}

func (s *stallFetcher) Manifest(ctx context.Context, ref string, cred *image.RegistryCredential) ([]byte, string, error) {
	if s.silentManifest == nil {
		return s.fakeFetcher.Manifest(ctx, ref, cred)
	}
	s.silentManifest <- struct{}{}
	<-ctx.Done()
	return nil, "", ctx.Err()
}

func (s *stallFetcher) Blob(ctx context.Context, ref string, cred *image.RegistryCredential, digest string, _, offset int64) (io.ReadCloser, int64, error) {
	s.mu.Lock()
	data := s.blobs[digest][offset:]
	s.mu.Unlock()
	return s.body(ctx, data), offset, nil
}

// silentBody sends nothing: each read waits for its request to be cancelled.
type silentBody struct {
	ctx     context.Context
	reading chan<- struct{}
}

func (b *silentBody) Read([]byte) (int, error) {
	select {
	case b.reading <- struct{}{}:
	default:
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *silentBody) Close() error { return nil }

func stallPuller(t *testing.T, e *env, f Fetcher, idle *fakeIdle) *Puller {
	t.Helper()
	p, err := New(Config{
		RegistryHost: testHost,
		PartialDir:   e.partial,
		StorePath:    e.cache.Root(),
		FreeBytes:    func(string) (uint64, error) { return e.free.Load(), nil },
		TotalBytes:   testCapacity,
		FloorBytes:   100,
		afterFunc:    idle.after,
	}, Deps{Blobs: e.cache, Leases: e.cache, Reclaimer: e.reclaim, Index: e.index, Fetcher: f})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestPullArtifactFailsAStalledBlob pins the stall bound: a body that sends
// nothing fails its transfer when the stall timer fires, as a resumable
// transfer failure, and nothing is recorded.
func TestPullArtifactFailsAStalledBlob(t *testing.T) {
	e := newEnv(t)
	e.fetch.publishModel(testRef, modelLayer("w.safetensors", "weights"))
	reading := make(chan struct{}, 1)
	f := &stallFetcher{fakeFetcher: e.fetch, body: func(ctx context.Context, _ []byte) io.ReadCloser {
		return &silentBody{ctx: ctx, reading: reading}
	}}
	idle := &fakeIdle{}
	p := stallPuller(t, e, f, idle)
	done := make(chan error, 1)
	go func() {
		res, err := p.PullArtifact(context.Background(), testRef, nil, volume, nil)
		if res != nil {
			res.Lease.Release()
		}
		done <- err
	}()
	<-reading
	idle.mu.Lock()
	fire, armed := idle.fire, idle.armed
	idle.mu.Unlock()
	if armed != DefaultStallTimeout {
		t.Errorf("stall timer armed for %v, want the default %v", armed, DefaultStallTimeout)
	}
	fire()
	err := <-done
	if !errors.Is(err, ErrBlobStalled) || !errors.Is(err, ErrBlobTransfer) {
		t.Fatalf("PullArtifact = %v, want a stalled, resumable transfer failure", err)
	}
	if _, ok, _ := p.LookupRecord(context.Background(), testRef, artifactv1.ArtifactTypeModel); ok {
		t.Error("a stalled pull recorded the artifact")
	}
}

// TestPullArtifactSlowBlobIsNotCutOff pins that the bound is idle, not total: a
// body that delivers one byte per read re-arms the timer on every byte, so a
// transfer that keeps moving completes however long it takes.
func TestPullArtifactSlowBlobIsNotCutOff(t *testing.T) {
	e := newEnv(t)
	e.fetch.publishModel(testRef, modelLayer("w.safetensors", "weights"))
	f := &stallFetcher{fakeFetcher: e.fetch, body: func(_ context.Context, data []byte) io.ReadCloser {
		return io.NopCloser(iotest.OneByteReader(bytes.NewReader(data)))
	}}
	idle := &fakeIdle{}
	p := stallPuller(t, e, f, idle)
	res, err := p.PullArtifact(context.Background(), testRef, nil, volume, nil)
	if err != nil {
		t.Fatalf("PullArtifact: %v", err)
	}
	res.Lease.Release()
	idle.mu.Lock()
	defer idle.mu.Unlock()
	if idle.resets < len("weights") {
		t.Errorf("the stall timer was re-armed %d times, want at least one per byte", idle.resets)
	}
}

// TestPullArtifactFailsAStalledManifest pins the manifest's bound: a registry
// that never answers the manifest request fails the pull when the stall timer
// fires, as a resumable transfer failure. Without it nothing bounds the wait,
// since the registry transport carries no header timeout.
func TestPullArtifactFailsAStalledManifest(t *testing.T) {
	e := newEnv(t)
	e.fetch.publishModel(testRef, modelLayer("w.safetensors", "weights"))
	asked := make(chan struct{}, 1)
	f := &stallFetcher{fakeFetcher: e.fetch, silentManifest: asked}
	idle := &fakeIdle{}
	p := stallPuller(t, e, f, idle)
	done := make(chan error, 1)
	go func() {
		_, err := p.PullArtifact(context.Background(), testRef, nil, volume, nil)
		done <- err
	}()
	<-asked
	idle.mu.Lock()
	fire := idle.fire
	idle.mu.Unlock()
	fire()
	if err := <-done; !errors.Is(err, ErrManifestStalled) || !errors.Is(err, ErrBlobTransfer) {
		t.Fatalf("PullArtifact = %v, want a stalled, resumable manifest fetch", err)
	}
}

// slowBody delivers one byte per read, each after waiting gap. It is used only
// inside a synctest bubble, where the wait is virtual.
type slowBody struct {
	r   io.Reader
	gap time.Duration
}

func (b *slowBody) Read(p []byte) (int, error) {
	<-time.NewTimer(b.gap).C
	return iotest.OneByteReader(b.r).Read(p)
}

func (b *slowBody) Close() error { return nil }

// TestPullArtifactLeaseOutlivesSlowBlob pins lease renewal by progress: a blob
// whose bytes arrive across more than two lease TTLs keeps the pull's lease,
// so a reclaim pass between the last byte and the record finds the blob leased
// rather than unreferenced. The bubble makes the lease's clock virtual.
func TestPullArtifactLeaseOutlivesSlowBlob(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const gap = image.DefaultLeaseTTL / 3
		e := newEnv(t)
		weights := []byte("weights") // 7 bytes, one per gap: over two TTLs
		e.fetch.publishModel(testRef, modelLayer("w.safetensors", string(weights)))
		f := &stallFetcher{fakeFetcher: e.fetch, body: func(_ context.Context, data []byte) io.ReadCloser {
			return &slowBody{r: bytes.NewReader(data), gap: gap}
		}}
		p := stallPuller(t, e, f, &fakeIdle{})
		victim := digestOfBytes(weights)
		start := time.Now()
		checked := false
		p.afterPresence = func() {
			checked = true
			if took := time.Since(start); took <= 2*image.DefaultLeaseTTL {
				t.Errorf("the transfer took %v, want more than two lease TTLs", took)
			}
			// The blob's mtime is real while the bubble's clock starts in 2000,
			// so the planning clock is set far past both: the grace window
			// cannot be what keeps the blob.
			rep, err := e.cache.ReclaimUnderPressure(context.Background(), image.ReclaimConfig{
				Force: true, DryRun: true,
				Now:       func() time.Time { return time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC) },
				FreeBytes: func(string) (uint64, error) { return 1 << 40, nil },
			})
			if err != nil {
				t.Errorf("dry-run reclaim: %v", err)
				return
			}
			if slices.Contains(rep.Removed, victim) {
				t.Errorf("a reclaim pass would take %s: the lease lapsed while its bytes arrived", victim)
			}
			if !slices.ContainsFunc(rep.Kept, func(k image.KeptBlob) bool {
				return k.Digest == victim && k.Reason == image.ReasonKeptLeased
			}) {
				t.Errorf("%s is not kept as leased after the transfer; kept: %+v", victim, rep.Kept)
			}
		}
		res, err := p.PullArtifact(context.Background(), testRef, nil, volume, nil)
		if err != nil {
			t.Fatalf("PullArtifact: %v", err)
		}
		res.Lease.Release()
		if !checked {
			t.Fatal("the presence hook never ran")
		}
	})
}

// TestFetchWithoutProgressDoesNotRenew pins the other half: renewal follows
// bytes, not time. A transfer whose body sends nothing until the stall timer
// fires never calls renew.
func TestFetchWithoutProgressDoesNotRenew(t *testing.T) {
	e := newEnv(t)
	e.fetch.publishModel(testRef, modelLayer("w.safetensors", "weights"))
	reading := make(chan struct{}, 1)
	f := &stallFetcher{fakeFetcher: e.fetch, body: func(ctx context.Context, _ []byte) io.ReadCloser {
		return &silentBody{ctx: ctx, reading: reading}
	}}
	idle := &fakeIdle{}
	p := stallPuller(t, e, f, idle)
	missing := []blob{{digest: digestOfBytes([]byte("weights")), size: int64(len("weights"))}}
	var renews atomic.Int32
	done := make(chan error, 1)
	go func() {
		done <- p.fetchAll(context.Background(), testRef, nil, missing, nil, func() { renews.Add(1) })
	}()
	<-reading
	idle.mu.Lock()
	fire := idle.fire
	idle.mu.Unlock()
	fire()
	if err := <-done; !errors.Is(err, ErrBlobStalled) {
		t.Fatalf("fetchAll = %v, want a stalled transfer", err)
	}
	if n := renews.Load(); n != 0 {
		t.Errorf("a transfer that moved no byte renewed the lease %d times, want 0", n)
	}
}

// oneByteFetcher serves e's blobs one byte per read, so a transfer makes at
// least as many non-empty reads as its blob has bytes.
func oneByteFetcher(e *env) *stallFetcher {
	return &stallFetcher{fakeFetcher: e.fetch, body: func(_ context.Context, data []byte) io.ReadCloser {
		return io.NopCloser(iotest.OneByteReader(bytes.NewReader(data)))
	}}
}

// TestFetchRenewsPerRead pins that every transfer of one fetchAll renews on
// each read that returns bytes.
func TestFetchRenewsPerRead(t *testing.T) {
	e := newEnv(t)
	e.fetch.publishModel(testRef, modelLayer("a.safetensors", "alpha"), modelLayer("b.safetensors", "bravo-two"))
	p := stallPuller(t, e, oneByteFetcher(e), &fakeIdle{})
	missing := []blob{
		{digest: digestOfBytes([]byte("alpha")), size: int64(len("alpha"))},
		{digest: digestOfBytes([]byte("bravo-two")), size: int64(len("bravo-two"))},
	}
	var renews atomic.Int32
	if err := p.fetchAll(context.Background(), testRef, nil, missing, nil, func() { renews.Add(1) }); err != nil {
		t.Fatalf("fetchAll: %v", err)
	}
	if got, want := int(renews.Load()), len("alpha")+len("bravo-two"); got != want {
		t.Errorf("renew called %d times, want once per one-byte read (%d)", got, want)
	}
}

// TestRecheckRefetchRenews pins that recheck passes renew to its refetch: a
// blob absent at recheck is fetched again, and its bytes renew.
func TestRecheckRefetchRenews(t *testing.T) {
	e := newEnv(t)
	e.fetch.publishModel(testRef, modelLayer("w.safetensors", "weights"))
	p := stallPuller(t, e, oneByteFetcher(e), &fakeIdle{})
	need := []blob{{digest: digestOfBytes([]byte("weights")), size: int64(len("weights"))}}
	var res Result
	var renews atomic.Int32
	if err := p.recheck(context.Background(), testRef, nil, need, &res, func() { renews.Add(1) }); err != nil {
		t.Fatalf("recheck: %v", err)
	}
	if !res.Fetched {
		t.Fatal("recheck did not refetch the absent blob")
	}
	if got, want := int(renews.Load()), len("weights"); got != want {
		t.Errorf("renew called %d times, want once per one-byte read (%d)", got, want)
	}
}

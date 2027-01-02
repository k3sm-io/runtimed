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

package supervisor

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Footprinter reports a process's physical-memory footprint in bytes — the
// ri_phys_footprint field of proc_pid_rusage. PhysFootprinter is the production
// implementation (rusage_darwin.go); unit tests inject a fake.
//
// ri_phys_footprint is not RSS. It is the kernel's phys_footprint ledger for the
// task — resident + compressed (swapped-but-accounted) + wired + IOKit-mapped
// memory — the same figure jetsam/memorystatus compares against a task's memory
// limit. So the OOM threshold the MemorySampler enforces is in phys-footprint
// units, and so is the working-set value surfaced to kubectl top. CPU is not
// bounded here: k3sm CPU limits are best-effort QoS (taskpolicy/setpriority),
// never CFS millicores. See docs/resources.md.
//
// DO not "SIMPLIFY" this TO RSS. The choice is load-bearing and it is now measured
// rather than argued: a GPU inference process holding 24 GiB of Metal buffers
// reports ri_phys_footprint 24 593 MB and ri_resident_size 31 MB — RSS is BLIND to
// the unified-memory working set, moving not at all across the entire ramp. A
// sampler metering RSS would show a pod using 31 MB while it held 24 GiB, and every
// memory limit on the node would be unenforceable. Only file-backed (mmap'd) pages
// show up in both; anything the GPU allocates shows up in footprint alone.
type Footprinter interface {
	// Footprint returns pid's ri_phys_footprint in bytes.
	Footprint(pid int) (bytes uint64, err error)
}

// RUsage is one proc_pid_rusage(RUSAGE_INFO_V2) sample: the memory footprint and
// the cumulative CPU time, read out of the same kernel struct by the same call.
// Reading both from one sample is the point — a stats snapshot whose memory and
// CPU came from two calls would straddle two instants, and the extra call would
// double the per-container syscall cost of every scrape.
type RUsage struct {
	// PhysFootprintBytes is ri_phys_footprint — identical to Footprint's value
	// (not RSS; see the Footprinter doc).
	PhysFootprintBytes uint64
	// CPUTimeNanos is ri_user_time + ri_system_time converted to nanoseconds via
	// the host mach timebase (see MachTimebase — the raw fields are mach absolute
	// time units, not nanoseconds). It is the process's cumulative CPU time since
	// exec, i.e. a counter, and is the source of the kubelet Summary API's
	// CPUStats.usage_core_nano_seconds.
	//
	// It is USAGE accounting, never a millicore guarantee: k3sm enforces no CFS
	// quota (see docs/resources.md), so this number says what a pod consumed, not
	// what it was entitled to.
	CPUTimeNanos uint64
}

// RUsager is the richer proc_pid_rusage seam: a Footprinter that can also report
// cumulative CPU time. PhysFootprinter implements it; test fakes that only need
// the OOM/memory path may implement Footprinter alone.
//
// It is a separate (optional) interface rather than two methods on Footprinter so
// the memory sampler — which needs nothing else — keeps its 1-method consumer
// interface, and so a CPU-blind Footprinter stays a legal injection. A consumer
// type-asserts for it and reports no CPU when it is absent; the k3sm provider
// then withholds that pod from /metrics/resource entirely, because metrics-server
// has no memory-only path (see the provider's resource-metrics builder).
type RUsager interface {
	Footprinter
	// RUsage returns pid's combined memory + cumulative-CPU sample.
	RUsage(pid int) (RUsage, error)
}

// DefaultBreachSamples is how many consecutive over-limit samples a pod must
// produce before the sampler declares a breach.
//
// It is 3 rather than 1 because a single over-limit sample is not evidence of an
// over-limit pod. A GPU inference workload's footprint OSCILLATES: its allocator
// hands memory back and takes it again between samples, so measured transient
// peaks run ~60-130 MB above a ~2 GB steady state (~6%) while the pod is behaving
// exactly as intended. Killing on the first sample would OOMKill healthy pods on
// allocator churn — and an OOMKilled status is not a soft signal: upstream reads
// it as the pod's own fault, restarts it, and counts it against a Job's backoff.
//
// The cost is explicit and bounded: a pod that goes over its limit is killed up to
// N sample intervals later (~3 s at the default 1 Hz) than it would have been. That
// window is affordable here because nothing else is racing to act on it — on a
// 64 GiB host neither the Metal wired limit (which is a residency HINT, not a cap:
// allocation 8x past it succeeded with no eviction) nor jetsam engages anywhere in
// the range k3sm operates in. This sampler IS the killer, so it can afford to be
// sure before it fires.
const DefaultBreachSamples = 3

// RecentSamples is how many of a container's latest footprint samples the
// MemorySampler keeps for the account of a memory kill (MemoryBreach): about
// ten seconds of history at the default 1 Hz.
const RecentSamples = 10

// FootprintSample is one footprint reading of one process.
type FootprintSample struct {
	// At is when the sample was taken: the time of the tick that caused it.
	At time.Time
	// Bytes is the process's ri_phys_footprint (see the Footprinter doc).
	Bytes uint64
}

// ProcessSamples is the recent footprint history of one sampled process, a
// container's main process.
type ProcessSamples struct {
	PID int
	// Samples holds at most RecentSamples readings, oldest first.
	Samples []FootprintSample
}

// MemoryBreach is what a MemorySampler reports when a pod has stayed over its
// memory limit long enough to be killed. It is the callback's own copy.
type MemoryBreach struct {
	// FootprintBytes is the summed footprint that completed the breach.
	FootprintBytes uint64
	// LimitBytes is the limit that sum was compared against.
	LimitBytes uint64
	// Processes is the recent history of each process in the sum, in the order
	// the sampler's PID set lists them. A process never read successfully is
	// absent.
	Processes []ProcessSamples
}

// sampleRing is a fixed-size ring of one process's latest samples. The
// MemorySampler's mu guards it.
type sampleRing struct {
	buf [RecentSamples]FootprintSample
	// next is the slot the next sample goes to; n is how many slots are filled.
	next, n int
}

// add stores s, overwriting the oldest sample once the ring is full.
func (r *sampleRing) add(s FootprintSample) {
	r.buf[r.next] = s
	r.next = (r.next + 1) % len(r.buf)
	if r.n < len(r.buf) {
		r.n++
	}
}

// ordered returns a copy of the stored samples, oldest first.
func (r *sampleRing) ordered() []FootprintSample {
	out := make([]FootprintSample, 0, r.n)
	first := (r.next - r.n + len(r.buf)) % len(r.buf)
	for i := range r.n {
		out = append(out, r.buf[(first+i)%len(r.buf)])
	}
	return out
}

// MemorySampler polls a pod's physical-memory footprint at a fixed interval and,
// when the summed footprint of its sampled PIDs exceeds limitBytes for
// breachSamples consecutive samples, invokes onBreach exactly once (the runtime
// then SIGKILLs the pod and records OOMKilled). limitBytes == 0 disables the OOM
// check (meter-only — the kubectl top path).
//
// PID COVERAGE — leader-PID-only, and what that misses. The sampler sums the
// footprints handed to it by pids(), which is the pod's live container LEADERS. A
// leader's ri_phys_footprint is blind to FORKED CHILDREN: measured against a
// deliberately forking process, a leader holding 200 MB with two 300 MB children
// reported 207 MB against a true group working set of 817 MB — a 3.9x under-count
// that grows with the worker count. That would be a pod appearing to fit its limit
// while the node ran out of memory.
//
// For the inference engines that is exact by a workload constraint, not a
// measurement accident: the engines k3sm's inference image can select were each
// measured single-process/multi-threaded, and the shipped mlx-serve image PINS a
// single-process engine, so the leader's footprint IS the pod's.
//
// For anything else it is a gap, and pods do fork: a shell's children, a build's
// compilers, and every session run beside the container (kubectl exec, or one its
// resident shim keeps) are outside the sum, as is the shim itself. None of them
// counts toward the pod's memory limit, so a pod can pass its limit through them
// and not be killed. An exec session is outside the pod's process group too, so
// enumerating that group would close only part of the gap; the tracked process
// tree is what would have to be summed, and that is not built.
//
// Concurrency: mu guards last/breached/overRun/recent. The sampling loop is a single
// goroutine with a clear lifetime — Start launches it; it stops when ctx is
// cancelled (the runtime cancels it on pod teardown / pod termination) and closes
// Done, so there is no goroutine leak. onBreach is invoked outside mu (the
// re-entrancy rule).
type MemorySampler struct {
	fp       Footprinter
	pids     func() []int
	limit    uint64
	onBreach func(MemoryBreach)
	// breachSamples is how many consecutive over-limit samples fire onBreach.
	breachSamples int
	// onTick, when set, runs after every sample (WithTick), outside mu.
	onTick func()

	mu   sync.Mutex
	last uint64
	// overRun counts the consecutive over-limit samples seen so far; any sample at
	// or under the limit resets it to 0.
	overRun  int
	breached bool
	// recent holds each sampled process's latest readings, by pid. An entry
	// lives only while pids() lists its pid, so it goes with its container.
	recent map[int]*sampleRing

	done chan struct{}
}

// MemorySamplerOption adjusts a MemorySampler at construction.
type MemorySamplerOption func(*MemorySampler)

// WithBreachSamples sets how many consecutive over-limit samples declare a breach
// (see DefaultBreachSamples). n < 1 is clamped to 1 — "kill on the first sample" is
// a coherent, if aggressive, policy, while "kill on zero samples" is not.
//
// It exists for tests, which drive ticks deterministically and would otherwise have
// to encode the production constant into every expectation.
func WithBreachSamples(n int) MemorySamplerOption {
	return func(s *MemorySampler) {
		if n < 1 {
			n = 1
		}
		s.breachSamples = n
	}
}

// WithTick runs f after every sample, on the sampling goroutine and outside
// the sampler's lock. It lets other per-pod periodic work ride the one ~1 Hz
// loop a pod already has instead of starting a goroutine of its own; f must
// not block for long, because the next sample waits for it.
func WithTick(f func()) MemorySamplerOption {
	return func(s *MemorySampler) { s.onTick = f }
}

// NewMemorySampler builds a sampler. fp samples per-PID footprints; pids returns
// the pod's current PID set (re-evaluated each tick, so an exited container drops
// out); limitBytes is the OOM threshold (0 = meter only); onBreach fires once after
// DefaultBreachSamples consecutive over-limit samples (nil for meter-only).
func NewMemorySampler(fp Footprinter, pids func() []int, limitBytes uint64, onBreach func(MemoryBreach), opts ...MemorySamplerOption) *MemorySampler {
	s := &MemorySampler{
		fp:            fp,
		pids:          pids,
		limit:         limitBytes,
		onBreach:      onBreach,
		breachSamples: DefaultBreachSamples,
		recent:        make(map[int]*sampleRing),
		done:          make(chan struct{}),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// Start launches the sampling loop at interval, returning immediately. The loop
// runs until ctx is cancelled. Start must be called at most once.
func (s *MemorySampler) Start(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	go func() {
		defer t.Stop()
		s.loop(ctx, t.C)
	}()
}

// loop is the sampling loop, parameterized on the tick source so unit tests can
// drive ticks deterministically. It closes Done on return (the no-leak signal).
func (s *MemorySampler) loop(ctx context.Context, ticks <-chan time.Time) {
	defer close(s.done)
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
			s.sampleOnce(now)
		}
	}
}

// sampleOnce sums the footprints of the current PID set, records the latest value
// for the Summary API and each process's reading in its ring, and fires onBreach
// once the run of consecutive over-limit samples reaches breachSamples. now is the
// tick's own time, which stamps the readings.
func (s *MemorySampler) sampleOnce(now time.Time) {
	type reading struct {
		pid   int
		bytes uint64
	}
	var total uint64
	pids := s.pids()
	readings := make([]reading, 0, len(pids))
	for _, pid := range pids {
		fp, err := s.fp.Footprint(pid)
		if err != nil {
			// The pid may have exited between ticks (proc_pid_rusage → ESRCH), or
			// a sample failed; skip it rather than fail the whole pod.
			continue
		}
		total += fp
		readings = append(readings, reading{pid, fp})
	}
	s.mu.Lock()
	s.last = total
	for pid := range s.recent {
		if !slices.Contains(pids, pid) {
			delete(s.recent, pid)
		}
	}
	for _, rd := range readings {
		ring := s.recent[rd.pid]
		if ring == nil {
			ring = &sampleRing{}
			s.recent[rd.pid] = ring
		}
		ring.add(FootprintSample{At: now, Bytes: rd.bytes})
	}
	over := s.limit > 0 && total > s.limit
	if over {
		s.overRun++
	} else {
		// A single sample back at or under the limit ends the run: the breach
		// condition is sustained over-limit, so an oscillating footprint must start
		// counting again rather than accumulate its peaks.
		s.overRun = 0
	}
	breach := over && s.overRun >= s.breachSamples && !s.breached
	var report MemoryBreach
	if breach {
		s.breached = true
		report = MemoryBreach{FootprintBytes: total, LimitBytes: s.limit}
		for _, pid := range pids {
			if ring := s.recent[pid]; ring != nil {
				report.Processes = append(report.Processes, ProcessSamples{PID: pid, Samples: ring.ordered()})
			}
		}
	}
	s.mu.Unlock()
	if breach && s.onBreach != nil {
		s.onBreach(report)
	}
	if s.onTick != nil {
		s.onTick()
	}
}

// Last returns the most recent summed footprint in bytes (0 before the first
// sample) — the working-set value the Summary API / kubectl top surfaces.
func (s *MemorySampler) Last() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

// Done is closed when the sampling loop has stopped (ctx cancelled). It is the
// no-leak signal the runtime and unit tests assert on.
func (s *MemorySampler) Done() <-chan struct{} { return s.done }

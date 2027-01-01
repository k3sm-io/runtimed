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
	"errors"
	"reflect"
	"testing"
	"time"
)

// TestOOMKillLogsTheLimitAndRecentSamples pins what the sampler hands its breach
// callback, which the runtime logs: the limit, the sum that broke it, and each
// process's latest samples, oldest first and at most RecentSamples of them.
func TestOOMKillLogsTheLimitAndRecentSamples(t *testing.T) {
	const mib = 1 << 20
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(i int) time.Time { return base.Add(time.Duration(i) * time.Second) }

	// tick is one sample: the pids listed and the footprint of each.
	type tick []struct {
		pid   int
		bytes uint64
	}
	rising := func(n int) []tick {
		var out []tick
		for i := 1; i <= n; i++ {
			out = append(out, tick{{10, uint64(i) * mib}})
		}
		return out
	}
	// history is the samples of ticks from..to of a process that held
	// i MiB at tick i.
	history := func(from, to int) []FootprintSample {
		var out []FootprintSample
		for i := from; i <= to; i++ {
			out = append(out, FootprintSample{At: at(i), Bytes: uint64(i) * mib})
		}
		return out
	}

	cases := []struct {
		name  string
		limit uint64
		ticks []tick
		want  []MemoryBreach
	}{
		{
			name:  "a long rise reports only the newest samples",
			limit: 11 * mib,
			ticks: rising(RecentSamples + 4), // over the limit from tick 12 to 14
			want: []MemoryBreach{{
				FootprintBytes: 14 * mib, LimitBytes: 11 * mib,
				Processes: []ProcessSamples{{PID: 10, Samples: history(5, 14)}},
			}},
		},
		{
			name:  "a short rise reports every sample, once",
			limit: 1 * mib,
			ticks: rising(6), // over from tick 2, so the third breach sample is tick 4
			want: []MemoryBreach{{
				FootprintBytes: 4 * mib, LimitBytes: 1 * mib,
				Processes: []ProcessSamples{{PID: 10, Samples: history(1, 4)}},
			}},
		},
		{
			name:  "an exited process takes its samples with it",
			limit: 1 * mib,
			ticks: []tick{
				{{10, 1}, {11, 1}},
				{{11, 2 * mib}, {12, 1 * mib}},
				{{11, 3 * mib}, {12, 1 * mib}},
				{{11, 4 * mib}, {12, 1 * mib}},
			},
			want: []MemoryBreach{{
				FootprintBytes: 5 * mib, LimitBytes: 1 * mib,
				Processes: []ProcessSamples{
					{PID: 11, Samples: []FootprintSample{{at(1), 1}, {at(2), 2 * mib}, {at(3), 3 * mib}, {at(4), 4 * mib}}},
					{PID: 12, Samples: []FootprintSample{{at(2), mib}, {at(3), mib}, {at(4), mib}}},
				},
			}},
		},
		{
			name:  "a rise that stays at or under the limit never reports",
			limit: 20 * mib,
			ticks: rising(20),
		},
		{
			name:  "no limit never reports",
			limit: 0,
			ticks: rising(20),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff := newFakeFootprinter()
			var pids []int
			var got []MemoryBreach
			s := NewMemorySampler(ff, func() []int { return pids }, tc.limit, func(b MemoryBreach) { got = append(got, b) })
			for i, tk := range tc.ticks {
				pids = nil
				for _, p := range tk {
					pids = append(pids, p.pid)
					ff.set(p.pid, p.bytes)
				}
				s.sampleOnce(at(i + 1))
				if len(s.recent) != len(pids) {
					t.Fatalf("tick %d: %d rings are kept for %d live processes", i+1, len(s.recent), len(pids))
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("breach reports:\n got %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// footprintFunc adapts a function to Footprinter.
type footprintFunc func(pid int) (uint64, error)

func (f footprintFunc) Footprint(pid int) (uint64, error) { return f(pid) }

// TestMemorySamplerFailedReadLeavesAGap pins what one failed footprint read
// does: the sum skips that process, which here ends the over-limit run, and its
// history has no sample for that tick while its earlier samples are kept.
func TestMemorySamplerFailedReadLeavesAGap(t *testing.T) {
	const mib = 1 << 20
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(i int) time.Time { return base.Add(time.Duration(i) * time.Second) }

	tick := 0
	fp := footprintFunc(func(pid int) (uint64, error) {
		if pid == 11 {
			return 1 * mib, nil
		}
		if tick == 2 {
			return 0, errors.New("no such process")
		}
		return 2 * mib, nil
	})
	var got []MemoryBreach
	s := NewMemorySampler(fp, func() []int { return []int{10, 11} }, 2*mib, func(b MemoryBreach) { got = append(got, b) })

	// 3 MiB is over the limit at every tick but the second, so the run of three
	// starts again at tick 3.
	for tick = 1; tick <= 5; tick++ {
		s.sampleOnce(at(tick))
		want := uint64(3 * mib)
		if tick == 2 {
			want = 1 * mib
		}
		if s.Last() != want {
			t.Errorf("tick %d: sum = %d, want %d", tick, s.Last(), want)
		}
		if tick < 5 && len(got) != 0 {
			t.Fatalf("tick %d: reported %+v before three consecutive over-limit samples", tick, got)
		}
	}
	want := []MemoryBreach{{
		FootprintBytes: 3 * mib, LimitBytes: 2 * mib,
		Processes: []ProcessSamples{
			{PID: 10, Samples: []FootprintSample{{at(1), 2 * mib}, {at(3), 2 * mib}, {at(4), 2 * mib}, {at(5), 2 * mib}}},
			{PID: 11, Samples: []FootprintSample{{at(1), mib}, {at(2), mib}, {at(3), mib}, {at(4), mib}, {at(5), mib}}},
		},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("breach reports:\n got %+v\nwant %+v", got, want)
	}
}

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
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	runtimev1 "k3sm.io/apis/runtime/v1"
	"k3sm.io/runtimed/pkg/supervisor"
)

// jsonLogConfig is a Config that logs JSON lines into the returned buffer. The
// sampler's own tick never comes: a test hands oomKill its breach itself.
func jsonLogConfig() (Config, *lockedBuffer) {
	logs := &lockedBuffer{}
	return Config{
		Logger:         slog.New(slog.NewJSONHandler(logs, nil)),
		SampleInterval: time.Hour,
	}, logs
}

// logRecords returns the attributes of every captured line whose message is msg.
func logRecords(t *testing.T, logs *lockedBuffer, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if rec["msg"] != msg {
			continue
		}
		for _, k := range []string{"time", "level", "msg"} {
			delete(rec, k)
		}
		out = append(out, rec)
	}
	return out
}

// registeredPod returns the runtime's record of a created pod.
func registeredPod(t *testing.T, rt *Runtime, podID string) *pod {
	t.Helper()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	p := rt.pods[podID]
	if p == nil {
		t.Fatalf("pod %s is not registered", podID)
	}
	return p
}

// TestOOMKillLogNamesEachContainerAndItsSamples pins the node log's account of a
// memory kill: one line per killed container with the pod's identity, the limit,
// the main process's pid and that process's own samples, oldest first, all
// written after the kill signals.
func TestOOMKillLogNamesEachContainerAndItsSamples(t *testing.T) {
	cfg, logs := jsonLogConfig()
	w := newBlockingWaiter()
	w.code, w.sig = 137, 9
	rt := newTestRuntimeCfg(t, cfg, Deps{Waiter: w})
	const msg = "pod exceeded memory limit; OOMKilling"
	rec := &recordingSignalGroup{onKill: func(pid int) {
		if strings.Contains(logs.String(), msg) {
			t.Errorf("a kill line was written before pid %d was signalled", pid)
		}
		w.release(pid)
	}}
	rt.signalGroup = rec.signal

	box := hostBinBox(rt, "pod-oom-log")
	box.Containers = append(box.Containers, &runtimev1.Container{Name: "side", Image: "/bin/sleep"})
	mustCreatePod(t, rt, box) // the fake spawner hands out pids 1001 and 1002

	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rt.oomKill(registeredPod(t, rt, "pod-oom-log"), supervisor.MemoryBreach{
		FootprintBytes: 340,
		LimitBytes:     300,
		Processes: []supervisor.ProcessSamples{
			{PID: 1001, Samples: []supervisor.FootprintSample{{At: at, Bytes: 100}, {At: at.Add(time.Second), Bytes: 320}}},
			{PID: 1002, Samples: []supervisor.FootprintSample{{At: at.Add(time.Second), Bytes: 20}}},
		},
	})

	line := func(container string, pid float64, times, sizes []any) map[string]any {
		return map[string]any{
			"pod": "pod-oom-log", "namespace": "default", "name": "p",
			"footprint_bytes": 340.0, "limit_bytes": 300.0,
			"container": container, "pid": pid,
			"sample_times": times, "sample_bytes": sizes,
		}
	}
	want := []map[string]any{
		line("main", 1001, []any{"2026-01-02T03:04:05.000Z", "2026-01-02T03:04:06.000Z"}, []any{100.0, 320.0}),
		line("side", 1002, []any{"2026-01-02T03:04:06.000Z"}, []any{20.0}),
	}
	if got := logRecords(t, logs, msg); !reflect.DeepEqual(got, want) {
		t.Errorf("memory kill log lines:\n got %v\nwant %v", got, want)
	}
}

// TestOOMKillLogWithoutALiveContainer pins the kill line of a pod whose
// containers have all exited by the kill: one line with the pod's own figures,
// no container, pid or samples, and nothing signalled.
func TestOOMKillLogWithoutALiveContainer(t *testing.T) {
	cfg, logs := jsonLogConfig()
	rt := newTestRuntimeCfg(t, cfg, Deps{})
	rec := &recordingSignalGroup{}
	rt.signalGroup = rec.signal
	p := &pod{
		box:        hostBinBox(rt, "pod-oom-gone"),
		containers: []*containerProc{testCP("main", exited(0), false, false)},
	}

	rt.oomKill(p, supervisor.MemoryBreach{
		FootprintBytes: 340,
		LimitBytes:     300,
		Processes:      []supervisor.ProcessSamples{{PID: 1001, Samples: []supervisor.FootprintSample{{Bytes: 340}}}},
	})

	want := []map[string]any{{
		"pod": "pod-oom-gone", "namespace": "default", "name": "p",
		"footprint_bytes": 340.0, "limit_bytes": 300.0,
	}}
	if got := logRecords(t, logs, "pod exceeded memory limit; OOMKilling"); !reflect.DeepEqual(got, want) {
		t.Errorf("memory kill log lines:\n got %v\nwant %v", got, want)
	}
	if sent := rec.sentSignals(); len(sent) != 0 {
		t.Errorf("signalled %v with no live container", sent)
	}
}

// TestStragglerKillLogNamesThePod pins that the line about a container's killed
// stragglers says whose they were.
func TestStragglerKillLogNamesThePod(t *testing.T) {
	// The container's leader and one child it left, until each is killed. Start
	// time 1 is what testDeps' ProcStartTime reports for every pid.
	var mu sync.Mutex
	rows := map[int]supervisor.ProcEntry{
		1001: {Pid: 1001, Ppid: 1, Pgid: 1001, Sid: 1001, StartUnixNano: 1},
		1002: {Pid: 1002, Ppid: 1001, Pgid: 1001, Sid: 1001, StartUnixNano: 1},
	}
	cfg, logs := jsonLogConfig()
	w := newBlockingWaiter()
	rt := newTestRuntimeCfg(t, cfg, Deps{
		Waiter: w,
		ProcTable: func() ([]supervisor.ProcEntry, bool) {
			mu.Lock()
			defer mu.Unlock()
			out := make([]supervisor.ProcEntry, 0, len(rows))
			for _, e := range rows {
				out = append(out, e)
			}
			return out, true
		},
		KillProcess: func(pid int, _ syscall.Signal) error {
			mu.Lock()
			defer mu.Unlock()
			delete(rows, pid)
			return nil
		},
	})
	rt.signalGroup = (&recordingSignalGroup{}).signal
	mustCreatePod(t, rt, hostBinBox(rt, "pod-straggler"))
	defer w.release(1001)

	p := registeredPod(t, rt, "pod-straggler")
	p.mu.Lock()
	proc := p.containers[0].proc
	p.mu.Unlock()
	proc.KillTree()

	want := []map[string]any{{"pod": "pod-straggler", "container": "main", "pgid": 1001.0, "killed": 1.0}}
	if got := logRecords(t, logs, "killed the stragglers of a container's process tree after its leader exited"); !reflect.DeepEqual(got, want) {
		t.Errorf("straggler log lines:\n got %v\nwant %v", got, want)
	}
}

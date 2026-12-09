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
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/crilog"
	"k3sm.io/runtimed/pkg/supervisor"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// stderrInitSpawner writes payload to the FIRST spawn's stderr (the init
// container) asynchronously once supervisor.Process.Start starts its pipe
// pump goroutines (so payloads larger than XNU's pipe buffer never deadlock
// inside Spawn), and nothing to any later one.
type stderrInitSpawner struct {
	mu      sync.Mutex
	next    int
	payload string
	wrote   chan struct{}
}

func newStderrInitSpawner(payload string) *stderrInitSpawner {
	return &stderrInitSpawner{payload: payload, wrote: make(chan struct{})}
}

func (s *stderrInitSpawner) Spawn(_ context.Context, spec supervisor.SpawnSpec) (int, error) {
	if _, err := podEnvSpawn(spec); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	if s.next == 1 {
		if spec.StderrFD == 0 {
			close(s.wrote)
			return 4000 + s.next, nil
		}
		d, err := unix.Dup(int(spec.StderrFD))
		if err != nil {
			return 0, err
		}
		w := os.NewFile(uintptr(d), "stderr-dup")
		payload := s.payload
		wrote := s.wrote
		go func() {
			defer close(wrote)
			_, _ = w.WriteString(payload)
			_ = w.Close()
		}()
	}
	return 4000 + s.next, nil
}

// firstExitsWaiter reports code for the first pid it is asked about (the init
// container, once wrote closes if set) and blocks every later one until its
// context ends.
type firstExitsWaiter struct {
	mu    sync.Mutex
	first int
	code  int
	wrote <-chan struct{}
}

func (w *firstExitsWaiter) WaitExit(ctx context.Context, pid int) (int, int, error) {
	w.mu.Lock()
	if w.first == 0 {
		w.first = pid
	}
	isFirst := w.first == pid
	w.mu.Unlock()
	if isFirst {
		if w.wrote != nil {
			select {
			case <-w.wrote:
			case <-ctx.Done():
				return 0, 0, ctx.Err()
			}
		}
		return w.code, 0, nil
	}
	<-ctx.Done()
	return 0, 0, ctx.Err()
}

// TestFailedInitStderrSurvivesRejectedCreate: an init container that writes
// to stderr and exits non-zero rejects the pod, and the rejection's message
// carries the last of that output, bounded and sanitised, because a rejected
// pod has no log directory left to read it from. A clean init adds no tail.
func TestFailedInitStderrSurvivesRejectedCreate(t *testing.T) {
	const line = "yurei-agentd install-tree: refused io-error: /opt/yurei (No such file or directory)"
	var big strings.Builder
	for i := range 200 {
		big.WriteString("noise line ")
		big.WriteString(strings.Repeat("x", 40))
		big.WriteString(" ")
		big.WriteByte(byte('a' + i%26))
		big.WriteString("\n")
	}
	big.WriteString("final " + line + "\n")

	for _, tc := range []struct {
		name    string
		payload string
		code    int
		// want are substrings the rejection message must carry; deny are
		// substrings it must not.
		want []string
		deny []string
	}{
		{
			name:    "one stderr line",
			payload: line + "\n",
			code:    74,
			want:    []string{line},
		},
		{
			name:    "10 KB of output is bounded to the last lines",
			payload: big.String(),
			code:    74,
			want:    []string{"final " + line},
			deny:    []string{"noise line " + strings.Repeat("x", 40) + " a |"},
		},
		{
			name:    "control bytes and invalid UTF-8 are stripped",
			payload: "bad\x1b[31mred\x1b[0m\x00nul\x07bell\xff\xfe\u200b\ufeff\U000e0041\ue000end\r\n",
			code:    74,
			want:    []string{"bad", "red", "nul", "bell", "end"},
			deny:    []string{"\x1b", "\x00", "\x07", "\xff", "\r", "\u200b", "\ufeff", "\U000e0041", "\ue000"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
			sp := newStderrInitSpawner(tc.payload)
			rt := newTestRuntimeCfg(t, cfg, Deps{
				Spawner: sp,
				Waiter:  &firstExitsWaiter{code: tc.code, wrote: sp.wrote},
			})
			box := hostBinBox(rt, "pod-init-stderr")
			box.InitContainers = []*runtimev1.Container{{Name: "install-tools", Image: "/bin/true"}}

			resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
			if err != nil {
				t.Fatal(err)
			}
			if resp.GetError() == nil {
				t.Fatal("CreatePod succeeded; a failed init container rejects the pod")
			}
			if got := resp.GetFailureReason(); got != runtimev1.FailureReason_FAILURE_REASON_SPAWN {
				t.Errorf("failure_reason = %v, want SPAWN", got)
			}
			msg := resp.GetError().GetMessage()
			tail := rejectionTail(t, msg)
			for _, w := range tc.want {
				if !strings.Contains(tail, w) {
					t.Errorf("rejection %q does not carry %q", msg, w)
				}
			}
			for _, d := range tc.deny {
				if strings.Contains(tail, d) {
					t.Errorf("rejection %q carries %q", msg, d)
				}
			}
			if c := strings.Count(logs.String(), "init container failed"); c != 1 {
				t.Errorf("logged the tail %d times at Warn, want once:\n%s", c, logs.String())
			}
		})
	}

	t.Run("a clean init adds no tail", func(t *testing.T) {
		logs := &lockedBuffer{}
		cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
		sp := newStderrInitSpawner(line + "\n")
		rt := newTestRuntimeCfg(t, cfg, Deps{
			Spawner: sp,
			Waiter:  &firstExitsWaiter{code: 0, wrote: sp.wrote},
		})
		box := hostBinBox(rt, "pod-init-clean")
		box.InitContainers = []*runtimev1.Container{{Name: "install-tools", Image: "/bin/true"}}
		resp, err := rt.CreatePod(context.Background(), &runtimev1.CreatePodRequest{Pod: box})
		if err != nil {
			t.Fatal(err)
		}
		if resp.GetError() != nil {
			t.Fatalf("CreatePod: %v", resp.GetError())
		}
		if strings.Contains(logs.String(), "init container failed") {
			t.Errorf("a clean init logged a failure tail:\n%s", logs.String())
		}
	})
}

// TestFailedShimInitStderrSurvivesRejectedCreate drives finishInitStep, the
// step whose error becomes CreatePod's rejection, with an init container shaped
// as the resident-shim path leaves it: no daemon-held log writer and no
// in-daemon tail, because the shim held the container's stdio and wrote its
// CRI log file itself. The rejection must carry the last line of that file.
func TestFailedShimInitStderrSurvivesRejectedCreate(t *testing.T) {
	const line = "yurei-agentd install-tree: refused io-error: /opt/yurei (No such file or directory)"
	for _, tc := range []struct {
		name  string
		lines []string
		want  string
	}{
		{name: "one stderr line", lines: []string{line}, want: line},
		{name: "a large file is read from its end", lines: append(repeatLines("noise "+strings.Repeat("y", 60), 300), line), want: line},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
			rt := newTestRuntimeCfg(t, cfg, Deps{})
			logPath := filepath.Join(t.TempDir(), "install-tools", "0.log")
			w, err := crilog.Open(logPath)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range tc.lines {
				if err := w.Write(crilog.StreamStderr, []byte(l), false); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}

			proc := supervisor.NewProcess(&fakeSpawner{}, &firstExitsWaiter{code: 74}, supervisor.SpawnSpec{Path: "/bin/true"},
				func(crilog.Stream, []byte, bool) error { return nil })
			if err := proc.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			spec := &runtimev1.Container{Name: "install-tools"}
			cp := &containerProc{
				name: "install-tools", spec: spec, initDeclared: true, proc: proc,
				state:    &runtimev1.ContainerStatus{Name: "install-tools", LogPath: logPath},
				logIdent: identOfPath(t, logPath),
			}
			p := &pod{box: &runtimev1.PodBox{PodId: "pod-shim-init", InitContainers: []*runtimev1.Container{spec}},
				containers: []*containerProc{cp}}

			reason, err := rt.finishInitStep(context.Background(), p, cp)
			if err == nil {
				t.Fatal("finishInitStep succeeded for an init container that exited 74")
			}
			if reason != runtimev1.FailureReason_FAILURE_REASON_SPAWN {
				t.Errorf("reason = %v, want SPAWN", reason)
			}
			msg := createFailure(reason, err).GetError().GetMessage()
			tail := rejectionTail(t, msg)
			if !strings.Contains(tail, tc.want) {
				t.Errorf("rejection %q does not carry %q", msg, tc.want)
			}
			if strings.Contains(tail, "stderr F ") {
				t.Errorf("rejection %q carries CRI framing", msg)
			}
			if c := strings.Count(logs.String(), "init container failed"); c != 1 {
				t.Errorf("logged the tail %d times at Warn, want once:\n%s", c, logs.String())
			}
		})
	}
}

func repeatLines(l string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = l
	}
	return out
}

// rejectionTail checks that msg is "init container install-tools exited 74:
// output: <quoted>", with the quoted tail one line within the bounds, valid
// UTF-8 and free of control, format and private-use runes, and returns the
// unquoted tail.
func rejectionTail(t *testing.T, msg string) string {
	t.Helper()
	const prefix = "init container install-tools exited 74: output: "
	if !strings.HasPrefix(msg, prefix) {
		t.Fatalf("rejection %q does not start with %q", msg, prefix)
	}
	tail, err := strconv.Unquote(strings.TrimPrefix(msg, prefix))
	if err != nil {
		t.Fatalf("rejection %q: the output is not one quoted string: %v", msg, err)
	}
	if len(tail) > initTailMaxBytes {
		t.Errorf("tail is %d bytes, want at most %d", len(tail), initTailMaxBytes)
	}
	if n := strings.Count(tail, tailLineSep) + 1; n > initTailMaxLines {
		t.Errorf("tail has %d lines, want at most %d", n, initTailMaxLines)
	}
	assertTailRunes(t, tail)
	return tail
}

// assertTailRunes fails on invalid UTF-8 or any Cc, Cf or Co rune.
func assertTailRunes(t *testing.T, tail string) {
	t.Helper()
	if !utf8.ValidString(tail) {
		t.Fatalf("tail %q is not valid UTF-8", tail)
	}
	for _, r := range tail {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co) {
			t.Fatalf("tail %q carries rune %U", tail, r)
		}
	}
}

// identOfPath is the device and inode of the file at path, as spawnBesideShim
// records them from the descriptor it opened.
func identOfPath(t *testing.T, path string) logFileIdent {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	id, err := fileIdentOf(f)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

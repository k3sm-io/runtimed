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
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestExecFailureMessageHidesHostPaths pins that an exec failure reply names
// only what the tenant sent: the resolved host path, the pod rootfs and the
// cache root stay in the daemon's one Warn line.
func TestExecFailureMessageHidesHostPaths(t *testing.T) {
	cases := []struct {
		name   string
		tree   map[string]string // image files beside the container's own program
		argv0  string
		code   codes.Code
		want   string
		marker func(p *execArgvPod) string
		wants  func(p *execArgvPod) []string
		setup  func(p *execArgvPod)
	}{
		{
			name:   "image_program_escapes_the_rootfs",
			argv0:  "/../../etc/x",
			code:   codes.InvalidArgument,
			want:   `exec: "/../../etc/x" resolves outside the container image and was refused`,
			marker: func(p *execArgvPod) string { return ErrImageArgvEscapes.Error() },
			wants: func(p *execArgvPod) []string {
				return []string{p.rootfs, filepath.Join(p.rootfs, "../../etc/x"), p.podID, "container=main"}
			},
		},
		{
			name:   "wrap_command_names_a_staging_path",
			argv0:  "echo",
			code:   codes.Internal,
			want:   `exec: "echo" could not be sandboxed; the daemon log has the cause`,
			marker: func(p *execArgvPod) string { return "PLANTED-STAGING-MARKER" },
			wants: func(p *execArgvPod) []string {
				return []string{plantedStaging(p), p.podID, "container=main"}
			},
			setup: func(p *execArgvPod) {
				p.be.mu.Lock()
				defer p.be.mu.Unlock()
				p.be.wrapErr = fmt.Errorf("stage profile %s: PLANTED-STAGING-MARKER", plantedStaging(p))
			},
		},
		{
			// The command handed to the backend is the program's host path under the
			// rootfs; the reply names the path the client sent.
			name:   "wrap_command_of_an_image_program",
			tree:   map[string]string{"bin/tool": imageScript},
			argv0:  "/bin/tool",
			code:   codes.Internal,
			want:   `exec: "/bin/tool" could not be sandboxed; the daemon log has the cause`,
			marker: func(p *execArgvPod) string { return "PLANTED-STAGING-MARKER" },
			wants: func(p *execArgvPod) []string {
				return []string{plantedStaging(p), p.podID, "container=main"}
			},
			setup: func(p *execArgvPod) {
				p.be.mu.Lock()
				defer p.be.mu.Unlock()
				p.be.wrapErr = fmt.Errorf("stage profile %s: PLANTED-STAGING-MARKER", plantedStaging(p))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := &lockedBuffer{}
			cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
			p := newExecArgvPodCfg(t, cfg, tc.tree, nil, nil)
			if tc.setup != nil {
				tc.setup(p)
			}
			before := logs.String()
			_, _, err := p.exec(t, tc.argv0)
			if status.Code(err) != tc.code {
				t.Fatalf("Exec error = %v, want %v", err, tc.code)
			}
			msg := status.Convert(err).Message()
			if msg != tc.want {
				t.Errorf("reply = %q, want %q", msg, tc.want)
			}
			for _, leak := range []string{p.rt.cache.Root(), p.rootfs, plantedStaging(p), tc.marker(p)} {
				if strings.Contains(msg, leak) {
					t.Errorf("reply %q names %q", msg, leak)
				}
			}
			assertLoggedOnce(t, strings.TrimPrefix(logs.String(), before), tc.marker(p), tc.wants(p))
		})
	}
	// A 1 MiB argv[0] that escapes the rootfs: the reply and the one Warn
	// line are bounded, and the reply keeps the fixed sentence's prefix.
	t.Run("megabyte_argv0_is_bounded", func(t *testing.T) {
		logs := &lockedBuffer{}
		cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
		p := newExecArgvPodCfg(t, cfg, nil, nil, nil)
		before := logs.String()
		argv0 := "/../../" + strings.Repeat("a", 1<<20)
		_, _, err := p.exec(t, argv0)
		if status.Code(err) != codes.InvalidArgument {
			t.Fatalf("Exec error = %v, want %v", err, codes.InvalidArgument)
		}
		msg := status.Convert(err).Message()
		if len(msg) >= 1<<10 {
			t.Errorf("reply is %d bytes, want under 1 KiB", len(msg))
		}
		if prefix := `exec: "/../../aaa`; !strings.HasPrefix(msg, prefix) {
			t.Errorf("reply %.80q does not start with %q", msg, prefix)
		}
		got := strings.TrimPrefix(logs.String(), before)
		var warns []string
		for _, line := range strings.Split(got, "\n") {
			if strings.Contains(line, "exec failed") {
				warns = append(warns, line)
			}
		}
		if len(warns) != 1 {
			t.Fatalf("got %d exec failed lines, want 1", len(warns))
		}
		if len(warns[0]) >= 16<<10 {
			t.Errorf("Warn line is %d bytes, want under 16 KiB", len(warns[0]))
		}
	})
}

// TestFailureLogTextKeepsTheRootCause pins that the daemon's log line for a
// failure keeps the end of an error chain too long for it, where the root cause
// is, beside the start that names the step, and stays bounded.
func TestFailureLogTextKeepsTheRootCause(t *testing.T) {
	chain := func(middle int) error {
		return fmt.Errorf("start container main: resolve %s: %w", strings.Repeat("a", middle), errors.New("ROOT-CAUSE"))
	}
	if got, want := failureLogText(chain(10)), strconv.QuoteToASCII(chain(10).Error()); got != want {
		t.Errorf("a short error is logged as %s, want it whole: %s", got, want)
	}
	got := failureLogText(chain(1 << 20))
	if !strings.HasPrefix(got, `"start container main: resolve aaa`) || !strings.HasSuffix(got, `aaa: ROOT-CAUSE"`) {
		t.Errorf("a long error is logged as %.60s ... %s, want its start and its root cause", got, got[max(0, len(got)-60):])
	}
	if !strings.Contains(got, `a"..."a`) {
		t.Error("the cut is not marked")
	}
	if limit := failureLogCap + len(`""...""`); len(got) > limit {
		t.Errorf("the log text is %d bytes, want at most %d", len(got), limit)
	}
}

// plantedStaging is a sandbox staging path under p's cache root, the shape of
// the sbpl staging file a real WrapCommand failure names.
func plantedStaging(p *execArgvPod) string {
	return filepath.Join(p.rt.cache.Root(), "sbpl-staging", "pod.sb")
}

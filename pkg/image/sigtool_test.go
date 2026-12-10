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

package image

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// testToolTimeout is the shortened check deadline these tests run under, and
// testSignTimeout the shortened sign deadline the sign tests run under. The
// other deadline in each case is set to testLongTimeout, so a call bounded by the
// wrong one runs past the elapsed bound and fails. slack is how far past the
// deadline a call may return and still count as bounded.
//
// These tests run real processes, so their bounds are wall-clock and kept
// generous: slack is far above any plausible scheduling delay on a loaded host
// under -race, and still well under testLongTimeout and the stub tools' own
// sleeps (testStubSleep), so a call bounded by the wrong deadline, or not
// bounded at all, still fails.
const (
	testToolTimeout = 200 * time.Millisecond
	testSignTimeout = 400 * time.Millisecond
	testLongTimeout = 30 * time.Second
	slack           = 10 * time.Second
	// testStubSleep is how long a hung stub tool sleeps: past every deadline
	// above, so a stub that is not killed is never mistaken for one that
	// answered.
	testStubSleep = "60"
)

// toolStub replaces the command seam for one test. Every invocation is recorded
// by tool name and turned into the command stub returns, so no test here ever
// runs the real codesign or spctl.
type toolStub struct {
	mu    sync.Mutex
	calls []string
	cmds  []*exec.Cmd
}

func (s *toolStub) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// stubTools points commandContext at stub and shortens the check deadline to
// testToolTimeout (the sign deadline is testLongTimeout), restoring all of it
// when the test ends. When the test ends it also reaps every stub command that
// was started and never waited for: runTool always waits, so this only matters
// when a test fails part-way, and then it keeps a stub's process group from
// outliving the test.
func stubTools(t *testing.T, stub func(ctx context.Context) *exec.Cmd) *toolStub {
	t.Helper()
	rec := &toolStub{}
	oldCmd, oldCheck, oldSign, oldWait := commandContext, checkTimeout, signTimeout, toolWaitDelay
	commandContext = func(ctx context.Context, name string, _ ...string) *exec.Cmd {
		cmd := stub(ctx)
		rec.mu.Lock()
		rec.calls = append(rec.calls, name)
		rec.cmds = append(rec.cmds, cmd)
		rec.mu.Unlock()
		return cmd
	}
	checkTimeout, signTimeout, toolWaitDelay = testToolTimeout, testLongTimeout, 200*time.Millisecond
	t.Cleanup(func() {
		commandContext, checkTimeout, signTimeout, toolWaitDelay = oldCmd, oldCheck, oldSign, oldWait
		rec.reap()
	})
	return rec
}

// reap kills and waits for each recorded command that started and was not
// waited for. An unwaited process is unreaped, so its pid, and the group it
// leads, cannot have been reused.
func (s *toolStub) reap() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cmd := range s.cmds {
		if cmd.Process == nil || cmd.ProcessState != nil {
			continue
		}
		_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL) // best effort: the group may be gone
		_ = cmd.Process.Kill()                        // best effort: it may not lead a group
		_ = cmd.Wait()                                // reaps; its error is not the test's
	}
}

// sleeper is a stub tool that never answers within the test deadline.
func sleeper(ctx context.Context) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sleep", testStubSleep)
}

// pipeHolder is a stub whose own child holds the output pipe: the shell forks
// sleep (the trailing ":" stops it exec'ing sleep in place), so killing the
// shell alone would leave the pipe open. The child stays in the tool's process
// group, so the group kill ends it too.
func pipeHolder(ctx context.Context) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", "/bin/sleep "+testStubSleep+"; :")
}

// assertTimeout fails unless err is the timeout sentinel and the call returned
// within the deadline plus slack.
func assertTimeout(t *testing.T, err error, elapsed time.Duration) {
	t.Helper()
	if !errors.Is(err, ErrSignatureCheckTimeout) {
		t.Fatalf("err = %v, want ErrSignatureCheckTimeout", err)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		t.Errorf("timeout error exposes an *exec.ExitError (%v); a killed tool must not read as an exit verdict", ee)
	}
	if elapsed > testToolTimeout+slack {
		t.Errorf("returned after %s, want within %s", elapsed, testToolTimeout+slack)
	}
}

// TestSignatureToolTimeoutEveryMapper drives each verdict mapper through the
// real wrapper with a tool that sleeps past its deadline: every one returns the
// timeout sentinel, never a false verdict with a nil error.
func TestSignatureToolTimeoutEveryMapper(t *testing.T) {
	mappers := []struct {
		name string
		run  func(ctx context.Context) (bool, error)
	}{
		{"signed", func(ctx context.Context) (bool, error) { return CodesignTool{}.Signed(ctx, "/x") }},
		{"adhoc", func(ctx context.Context) (bool, error) { return CodesignTool{}.AdHoc(ctx, "/x") }},
		{"notarized", func(ctx context.Context) (bool, error) { return CodesignTool{}.Notarized(ctx, "/x") }},
		{"verify-arch", func(ctx context.Context) (bool, error) {
			return CodesignTreeSigner{}.VerifyArch(ctx, "/x", "arm64")
		}},
	}
	for _, m := range mappers {
		t.Run(m.name, func(t *testing.T) {
			stubTools(t, sleeper)
			start := time.Now()
			ok, err := m.run(context.Background())
			assertTimeout(t, err, time.Since(start))
			if ok {
				t.Errorf("verdict = true on a timeout")
			}
		})
	}
}

// TestSignatureToolTimeoutSign covers both signing entry points: each runs under
// the per-file sign deadline and reports the sentinel.
func TestSignatureToolTimeoutSign(t *testing.T) {
	signers := []struct {
		name string
		run  func(ctx context.Context) error
	}{
		{"adhoc-sign", func(ctx context.Context) error { return AdHocSign(ctx, "/x") }},
		{"codesign-as", func(ctx context.Context) error { return codesignAs(ctx, "/x", "x") }},
	}
	for _, s := range signers {
		t.Run(s.name, func(t *testing.T) {
			stubTools(t, sleeper)
			checkTimeout, signTimeout = testLongTimeout, testSignTimeout
			start := time.Now()
			err := s.run(context.Background())
			elapsed := time.Since(start)
			assertTimeout(t, err, elapsed)
			if elapsed >= checkTimeout {
				t.Errorf("returned after %s, at or past the %s check deadline; want the %s sign deadline",
					elapsed, checkTimeout, testSignTimeout)
			}
		})
	}
}

// TestSignatureToolWrapperKillsPipeHolder runs the real wrapper with output
// captured and a stub whose child keeps the pipe: the call is still bounded by
// the deadline. (TestSignatureToolWaitDelayBoundsDetachedPipeHolder covers a
// holder outside the group, which only cmd.WaitDelay can bound.)
func TestSignatureToolWrapperKillsPipeHolder(t *testing.T) {
	stubTools(t, pipeHolder)
	start := time.Now()
	_, err := CodesignTool{}.AdHoc(context.Background(), "/x") // AdHoc captures stderr
	assertTimeout(t, err, time.Since(start))
}

// TestSignatureToolParentCancelIsNotTimeout pins the order of the test: a
// cancelled caller context is reported as that cancellation, not as the
// timeout sentinel, and not as a verdict either.
func TestSignatureToolParentCancelIsNotTimeout(t *testing.T) {
	stubTools(t, sleeper)
	checkTimeout = testLongTimeout
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	ok, err := CodesignTool{}.Signed(ctx, "/x")
	if ok || !errors.Is(err, context.Canceled) {
		t.Fatalf("Signed = %v, %v; want false, context.Canceled", ok, err)
	}
	if errors.Is(err, ErrSignatureCheckTimeout) {
		t.Errorf("a parent cancel read as the timeout sentinel: %v", err)
	}
	if time.Since(start) > slack {
		t.Errorf("cancel took %s to stop the tool", time.Since(start))
	}
}

// TestSignatureToolExitStillMapsToUnsigned keeps the ordinary mapping: a tool
// that answers with a non-zero exit inside its deadline is "not signed", nil.
func TestSignatureToolExitStillMapsToUnsigned(t *testing.T) {
	stubTools(t, func(ctx context.Context) *exec.Cmd { return exec.CommandContext(ctx, "/usr/bin/false") })
	// A generous deadline: this test is about the exit mapping, and a short one
	// could expire on a loaded host before /usr/bin/false answers.
	checkTimeout = 30 * time.Second
	ok, err := CodesignTool{}.Signed(context.Background(), "/x")
	if ok || err != nil {
		t.Fatalf("Signed = %v, %v; want false, nil", ok, err)
	}
}

// TestAdHocSignTreeCheckTimeoutFailsWithoutSigning runs the tree path with the
// production signer over a one-Mach-O tree and a hung tool: the walk fails with
// the sentinel after ONE verify, and no codesign sign is ever started.
func TestAdHocSignTreeCheckTimeoutFailsWithoutSigning(t *testing.T) {
	rec := stubTools(t, sleeper)
	root := t.TempDir()
	thin := []byte{0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01} // thin 64-bit Mach-O, little-endian
	bin := filepath.Join(root, "bin")
	if err := os.WriteFile(bin, thin, 0o755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	stats, err := AdHocSignTree(context.Background(), CodesignTreeSigner{}, runtimev1.SignaturePolicy_SIGNATURE_POLICY_ADHOC_OK, root)
	assertTimeout(t, err, time.Since(start))
	if stats.Signed != 0 {
		t.Errorf("Signed = %d after a check timeout, want 0", stats.Signed)
	}
	if got := rec.names(); len(got) != 1 {
		t.Errorf("tool invocations = %v, want exactly one verify and no sign", got)
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != string(thin) {
		t.Errorf("tree file changed after a check timeout")
	}
}

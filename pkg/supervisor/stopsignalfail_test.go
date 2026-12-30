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
	"errors"
	"fmt"
	"os"
	"slices"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// failingSignaller records every signal attempted and fails those errs names.
// GracefulStop calls it on its own goroutine only, so it needs no lock.
type failingSignaller struct {
	errs map[os.Signal]error
	// onSend, when set, runs on each attempt.
	onSend func(os.Signal)
	tried  []os.Signal
}

func (f *failingSignaller) signal(pgid int, sig os.Signal) error {
	f.tried = append(f.tried, sig)
	if f.onSend != nil {
		f.onSend(sig)
	}
	if err := f.errs[sig]; err != nil {
		return fmt.Errorf("kill process group %d: %w", pgid, err)
	}
	return nil
}

// The tests below run in synctest bubbles: the elapsed time is virtual, so "no
// wait" is exactly zero and the long bounds cost nothing.
const (
	failStopGrace    = 10 * time.Second
	failStopExitWait = 5 * time.Second
)

// TestGracefulStopKillsWhenTheFirstSignalFails pins that a group the graceful
// signal could not reach is killed at once rather than left running.
func TestGracefulStopKillsWhenTheFirstSignalFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, kill := os.Interrupt, os.Kill
		exited := make(chan struct{})
		f := &failingSignaller{
			errs: map[os.Signal]error{term: syscall.EPERM},
			onSend: func(sig os.Signal) {
				if sig == kill {
					close(exited) // the reaper reports the killed process's exit
				}
			},
		}
		start := time.Now()
		esc, obs, err := GracefulStop(context.Background(), 4242, failStopGrace, exited, term, kill, f.signal, failStopExitWait)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("returned after %v, want the grace not spent", elapsed)
		}
		if want := []os.Signal{term, kill}; !slices.Equal(f.tried, want) {
			t.Errorf("signals = %v, want %v", f.tried, want)
		}
		if !esc || !obs {
			t.Errorf("escalated = %v, observed = %v, want both true", esc, obs)
		}
		if !errors.Is(err, syscall.EPERM) {
			t.Errorf("err = %v, want the graceful send's EPERM", err)
		}
	})
}

// TestGracefulStopSendsNothingMoreToAGoneGroup pins that a failed graceful send
// is not followed by a SIGKILL when the group is known to be gone, because its
// pgid may already name an unrelated group.
func TestGracefulStopSendsNothingMoreToAGoneGroup(t *testing.T) {
	for _, tc := range []struct {
		name    string
		termErr error
		wantErr error
	}{
		{"the send reports ESRCH", syscall.ESRCH, nil},
		{"the reaper has reported the exit", syscall.EPERM, syscall.EPERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				term, kill := os.Interrupt, os.Kill
				exited := make(chan struct{})
				close(exited)
				f := &failingSignaller{errs: map[os.Signal]error{term: tc.termErr}}
				esc, obs, err := GracefulStop(context.Background(), 4242, failStopGrace, exited, term, kill, f.signal, failStopExitWait)
				if want := []os.Signal{term}; !slices.Equal(f.tried, want) {
					t.Errorf("signals = %v, want %v only", f.tried, want)
				}
				if esc || !obs {
					t.Errorf("escalated = %v, observed = %v, want false, true", esc, obs)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %v, want %v", err, tc.wantErr)
				}
			})
		})
	}
}

// TestGracefulStopWhenBothSendsFail pins that when neither signal can be sent
// the stop reports no escalation, both errors, and does not wait for an exit
// nothing caused.
func TestGracefulStopWhenBothSendsFail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, kill := os.Interrupt, os.Kill
		errTerm, errKill := errors.New("refused: graceful send"), errors.New("refused: kill send")
		f := &failingSignaller{errs: map[os.Signal]error{term: errTerm, kill: errKill}}
		start := time.Now()
		esc, obs, err := GracefulStop(context.Background(), 4242, failStopGrace, make(chan struct{}), term, kill, f.signal, failStopExitWait)
		if elapsed := time.Since(start); elapsed != 0 {
			t.Errorf("returned after %v, want no wait", elapsed)
		}
		if want := []os.Signal{term, kill}; !slices.Equal(f.tried, want) {
			t.Errorf("signals = %v, want %v", f.tried, want)
		}
		if esc || obs {
			t.Errorf("escalated = %v, observed = %v, want both false", esc, obs)
		}
		if !errors.Is(err, errTerm) || !errors.Is(err, errKill) {
			t.Errorf("err = %v, want both send errors", err)
		}
	})
}

// TestGracefulStopKillSendFailureIsNotEscalated pins that on every other path
// that kills, a kill that could not be sent is not reported as sent and is not
// waited for.
func TestGracefulStopKillSendFailureIsNotEscalated(t *testing.T) {
	term, kill := os.Interrupt, os.Kill
	for _, tc := range []struct {
		name        string
		grace       time.Duration
		cancelled   bool
		want        []os.Signal
		wantElapsed time.Duration
	}{
		{"grace zero", 0, false, []os.Signal{kill}, 0},
		{"after the grace deadline", failStopGrace, false, []os.Signal{term, kill}, failStopGrace},
		{"cancelled ctx", failStopGrace, true, []os.Signal{term, kill}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if tc.cancelled {
					cancel()
				}
				f := &failingSignaller{errs: map[os.Signal]error{kill: syscall.EPERM}}
				start := time.Now()
				esc, obs, err := GracefulStop(ctx, 4242, tc.grace, make(chan struct{}), term, kill, f.signal, failStopExitWait)
				if elapsed := time.Since(start); elapsed != tc.wantElapsed {
					t.Errorf("returned after %v, want %v (no observation wait)", elapsed, tc.wantElapsed)
				}
				if !slices.Equal(f.tried, tc.want) {
					t.Errorf("signals = %v, want %v", f.tried, tc.want)
				}
				if esc || obs {
					t.Errorf("escalated = %v, observed = %v, want both false", esc, obs)
				}
				if !errors.Is(err, syscall.EPERM) {
					t.Errorf("err = %v, want the kill send's EPERM", err)
				}
			})
		})
	}
}

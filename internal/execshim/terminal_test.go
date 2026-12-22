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

package execshim

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"
	terminalv1alpha1 "k3sm.io/apis/terminal/v1alpha1"
)

// TestScrollbackKeepsTheTail compares the buffer with the whole output at every
// step of a random series of writes, some longer than the limit.
func TestScrollbackKeepsTheTail(t *testing.T) {
	t.Parallel()
	const limit = 64
	r := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		s := scrollback{limit: limit}
		var all []byte
		for range 20 {
			p := make([]byte, r.IntN(2*limit))
			for i := range p {
				p[i] = byte(r.IntN(256))
			}
			s.write(p)
			all = append(all, p...)
			first := max(0, len(all)-limit)
			if s.first != uint64(first) || s.next != uint64(len(all)) {
				t.Fatalf("range [%d, %d), want [%d, %d)", s.first, s.next, first, len(all))
			}
			from := first + r.IntN(len(all)-first+1)
			if got := s.read(uint64(from), limit); !bytes.Equal(got, all[from:]) {
				t.Fatalf("read(%d) = %x, want %x", from, got, all[from:])
			}
		}
	}
}

// fakePTY records what is typed. blocked makes it take nothing.
type fakePTY struct {
	t       *terminal
	mu      sync.Mutex
	typed   strings.Builder
	sizes   []string
	blocked bool
	signals []string
	stays   bool // ignores the hangup
}

func (p *fakePTY) Type(b []byte, deadline time.Time, keep func() bool) (int, error) {
	for {
		p.mu.Lock()
		if !p.blocked {
			p.typed.Write(b)
			p.mu.Unlock()
			return len(b), nil
		}
		p.mu.Unlock()
		if !time.Now().Before(deadline) || !keep() {
			return 0, nil
		}
		wait(10 * time.Millisecond)
	}
}

func (p *fakePTY) SetSize(s *runtimev1.TerminalSize) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sizes = append(p.sizes, s.String())
	return nil
}

func (p *fakePTY) Hangup() {
	p.signals = append(p.signals, "hangup")
	if !p.stays {
		p.t.exited(129, 1)
	}
}

func (p *fakePTY) Kill() {
	p.signals = append(p.signals, "kill")
	p.t.exited(137, 9)
}

func (p *fakePTY) block(on bool) {
	p.mu.Lock()
	p.blocked = on
	p.mu.Unlock()
}

// wait advances a synctest bubble's clock.
func wait(d time.Duration) { <-time.NewTimer(d).C }

// startFake opens a session over a fakePTY and calls expired when it is
// forgotten.
func startFake(t *testing.T, req *shimv1.OpenTerminalRequest, expired func(*terminal)) (*terminal, *fakePTY) {
	t.Helper()
	req.Name, req.Command = "shell", []string{"/bin/sh"}
	if expired == nil {
		expired = func(*terminal) {}
	}
	term, err := newTerminal(req, expired)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePTY{t: term}
	term.run(p, 42, 7)
	return term, p
}

// viewer is an attach stream driven by the test. While stalled its sends block,
// as on a client that stopped reading.
type viewer struct {
	t      *testing.T
	ctx    context.Context
	cancel context.CancelFunc
	in     chan *shimv1.AttachTerminalRequest
	done   chan error

	mu     sync.Mutex
	cond   *sync.Cond
	stall  bool
	frames []*shimv1.AttachTerminalResponse
}

func (v *viewer) Context() context.Context { return v.ctx }

func (v *viewer) Recv() (*shimv1.AttachTerminalRequest, error) {
	select {
	case r, ok := <-v.in:
		if !ok {
			return nil, io.EOF
		}
		return r, nil
	case <-v.ctx.Done():
		return nil, v.ctx.Err()
	}
}

func (v *viewer) Send(f *shimv1.AttachTerminalResponse) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for v.stall {
		v.cond.Wait()
	}
	v.frames = append(v.frames, f)
	return nil
}

func (v *viewer) setStall(on bool) {
	v.mu.Lock()
	v.stall = on
	v.cond.Broadcast()
	v.mu.Unlock()
}

// take returns the frames received since the last call.
func (v *viewer) take() []*shimv1.AttachTerminalResponse {
	synctest.Wait()
	v.mu.Lock()
	defer v.mu.Unlock()
	f := v.frames
	v.frames = nil
	return f
}

func (v *viewer) typeIn(seq uint64, age time.Duration, s string) {
	v.in <- &shimv1.AttachTerminalRequest{Frame: &shimv1.AttachTerminalRequest_Input{Input: &shimv1.TerminalInput{
		Sequence: seq, AgeMillis: uint32(age.Milliseconds()), Data: []byte(s)}}}
}

const (
	claimFree = shimv1.TerminalWriterClaim_TERMINAL_WRITER_CLAIM_IF_FREE
	claimTake = shimv1.TerminalWriterClaim_TERMINAL_WRITER_CLAIM_TAKE
)

// join attaches a viewer that may type.
func join(t *testing.T, term *terminal, start *shimv1.AttachTerminalStart) *viewer {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	v := &viewer{t: t, ctx: ctx, cancel: cancel, in: make(chan *shimv1.AttachTerminalRequest, 200), done: make(chan error, 1)}
	v.cond = sync.NewCond(&v.mu)
	start.AllowInput = true
	go func() { v.done <- term.serve(v, start) }()
	return v
}

// output joins the output frames and checks each starts where the last ended.
func output(t *testing.T, frames []*shimv1.AttachTerminalResponse) (string, []*shimv1.TerminalGap) {
	t.Helper()
	var b strings.Builder
	var gaps []*shimv1.TerminalGap
	at, known := uint64(0), false
	for _, f := range frames {
		if g := f.GetGap(); g != nil {
			gaps = append(gaps, g)
			if known && g.GetFrom() != at {
				t.Errorf("gap from %d, want %d", g.GetFrom(), at)
			}
			at, known = g.GetTo(), true
		}
		if o := f.GetOutput(); o != nil {
			if known && o.GetOffset() != at {
				t.Errorf("output at %d, want %d: a silent hole", o.GetOffset(), at)
			}
			b.Write(o.GetData())
			at, known = o.GetOffset()+uint64(len(o.GetData())), true
		}
	}
	return b.String(), gaps
}

// find returns the frames sel picks.
func find[T any](frames []*shimv1.AttachTerminalResponse, sel func(*shimv1.AttachTerminalResponse) *T) []*T {
	var out []*T
	for _, f := range frames {
		if v := sel(f); v != nil {
			out = append(out, v)
		}
	}
	return out
}

// TestSlowViewerGetsAGap stalls one viewer while the terminal writes many times
// what it keeps: the writes never wait, the other viewer loses nothing, and the
// stalled one is told exactly what it missed.
func TestSlowViewerGetsAGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, _ := startFake(t, &shimv1.OpenTerminalRequest{ScrollbackBytes: 1000}, nil)
		slow := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "slow"})
		fast := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "fast"})
		slow.take()
		fast.take()
		slow.setStall(true)
		var want, got strings.Builder
		began := time.Now()
		for i := range 100 {
			chunk := strings.Repeat(string(rune('a'+i%26)), 100)
			term.output([]byte(chunk))
			want.WriteString(chunk)
			s, gaps := output(t, fast.take())
			if len(gaps) > 0 {
				t.Fatalf("the fast viewer got a gap: %v", gaps)
			}
			got.WriteString(s)
		}
		if d := time.Since(began); d != 0 {
			t.Errorf("the output waited %v for the slow viewer", d)
		}
		if got.String() != want.String() {
			t.Error("the fast viewer's output differs from the terminal's")
		}
		slow.setStall(false)
		s, gaps := output(t, slow.take())
		if len(gaps) != 1 || gaps[0].GetTo() != 9000 {
			t.Fatalf("gaps = %v, want one up to 9000", gaps)
		}
		if missed := int(gaps[0].GetTo() - gaps[0].GetFrom()); len(s)+missed != want.Len() || !strings.HasSuffix(want.String(), s[len(s)-1000:]) {
			t.Errorf("%d bytes and a gap of %d, want %d in all", len(s), missed, want.Len())
		}
		if st := term.status(); st.GetFirstOffset() != 9000 || st.GetNextOffset() != 10000 {
			t.Errorf("status range [%d, %d)", st.GetFirstOffset(), st.GetNextOffset())
		}
		slow.cancel()
		fast.cancel()
	})
}

// TestReattach resumes without loss, states a loss, and refuses an offset or an
// instance that does not exist.
func TestReattach(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, _ := startFake(t, &shimv1.OpenTerminalRequest{ScrollbackBytes: 100}, nil)
		term.output([]byte("hello "))
		a := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a"})
		if s, _ := output(t, a.take()); s != "hello " {
			t.Fatalf("first attach got %q", s)
		}
		a.cancel()
		if err := <-a.done; status.Code(err) != codes.Unknown && err != context.Canceled {
			t.Fatalf("detach: %v", err)
		}
		term.output([]byte("world"))
		if st := term.status(); st.GetExit() != nil || st.GetViewers() != 0 {
			t.Fatalf("status with no viewer = %v", st)
		}
		b := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a", Uid: term.uid, ResumeOffset: proto.Uint64(6)})
		if s, gaps := output(t, b.take()); s != "world" || len(gaps) != 0 {
			t.Errorf("resume got %q and gaps %v", s, gaps)
		}
		b.cancel()
		<-b.done
		term.output(bytes.Repeat([]byte("x"), 200))
		c := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a", Uid: term.uid, ResumeOffset: proto.Uint64(11)})
		if s, gaps := output(t, c.take()); len(s) != 100 || len(gaps) != 1 || gaps[0].GetFrom() != 11 || gaps[0].GetTo() != 111 {
			t.Errorf("late resume got %d bytes and gaps %v", len(s), gaps)
		}
		c.cancel()
		for name, tc := range map[string]struct {
			start *shimv1.AttachTerminalStart
			want  codes.Code
		}{
			"past the end":     {&shimv1.AttachTerminalStart{AttachmentId: "z", Uid: term.uid, ResumeOffset: proto.Uint64(9999)}, codes.OutOfRange},
			"another instance": {&shimv1.AttachTerminalStart{AttachmentId: "z", Uid: "other"}, codes.FailedPrecondition},
			"no uid":           {&shimv1.AttachTerminalStart{AttachmentId: "z", ResumeOffset: proto.Uint64(0)}, codes.InvalidArgument},
			"no attachment id": {&shimv1.AttachTerminalStart{}, codes.InvalidArgument},
		} {
			if err := <-join(t, term, tc.start).done; status.Code(err) != tc.want {
				t.Errorf("%s: %v, want %v", name, err, tc.want)
			}
		}
	})
}

// TestWriterSeat hands the seat over: only its holder types and sizes the
// terminal, everyone hears of a change, and it is free again on detach.
func TestWriterSeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, pty := startFake(t, &shimv1.OpenTerminalRequest{}, nil)
		size := func(w uint32) *runtimev1.TerminalSize { return &runtimev1.TerminalSize{Width: w, Height: 24} }
		a := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a", Subject: "ann", Claim: claimFree, Size: size(100)})
		first := a.take()
		if w := first[0].GetAttached().GetStatus(); w.GetWriter().GetSubject() != "ann" || w.GetSize().GetWidth() != 100 {
			t.Fatalf("attached = %v", first[0])
		}
		b := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "b", Subject: "bob", Label: "desk", Claim: claimFree, Size: size(50)})
		if w := b.take()[0].GetAttached().GetStatus().GetWriter().GetAttachmentId(); w != "a" {
			t.Fatalf("an if-free claim took the seat from its holder: writer %q", w)
		}
		if vs := find(a.take(), (*shimv1.AttachTerminalResponse).GetViewers); len(vs) != 1 || len(vs[0].GetViewers()) != 2 || vs[0].GetViewers()[1].GetLabel() != "desk" {
			t.Errorf("viewers as a hears them = %v", vs)
		}
		b.typeIn(1, 0, "no")
		b.in <- &shimv1.AttachTerminalRequest{Frame: &shimv1.AttachTerminalRequest_Resize{Resize: size(60)}}
		if r := find(b.take(), (*shimv1.AttachTerminalResponse).GetInputRefused); len(r) != 1 || r[0].GetReason() != shimv1.TerminalRefusal_TERMINAL_REFUSAL_WRITER_HELD {
			t.Errorf("a watcher's input: %v", r)
		}
		if w := term.status().GetSize().GetWidth(); w != 100 {
			t.Errorf("a watcher's size reached the terminal: %d", w)
		}
		b.in <- &shimv1.AttachTerminalRequest{Frame: &shimv1.AttachTerminalRequest_TakeWriter{TakeWriter: &shimv1.TakeTerminalWriter{}}}
		b.typeIn(2, 0, "yes")
		for name, v := range map[string]*viewer{"a": a, "b": b} {
			fr := v.take()
			if w := find(fr, (*shimv1.AttachTerminalResponse).GetWriter); len(w) != 1 || w[0].GetSubject() != "bob" {
				t.Errorf("%s heard the writer is %v", name, w)
			}
			if s := find(fr, (*shimv1.AttachTerminalResponse).GetResized); len(s) != 1 || s[0].GetWidth() != 60 {
				t.Errorf("%s heard the size is %v", name, s)
			}
		}
		if pty.typed.String() != "yes" {
			t.Errorf("typed %q", pty.typed.String())
		}
		b.cancel()
		if w := find(a.take(), (*shimv1.AttachTerminalResponse).GetWriter); len(w) != 1 || w[0].GetAttachmentId() != "" {
			t.Errorf("after the writer left, a heard %v", w)
		}
		a.cancel()

		// A viewer attached without the right can neither type nor take the seat.
		v, _, err := term.attach(&shimv1.AttachTerminalStart{AttachmentId: "c"})
		if err != nil {
			t.Fatal(err)
		}
		_ = term.take(v)
		_ = term.input(v, &shimv1.TerminalInput{Sequence: 1, Data: []byte("x")}, time.Now())
		fr, _, _ := term.next(v)
		if r := find(fr, (*shimv1.AttachTerminalResponse).GetInputRefused); len(r) != 2 || r[0].GetReason() != shimv1.TerminalRefusal_TERMINAL_REFUSAL_NOT_PERMITTED || r[1].GetReason() != r[0].GetReason() {
			t.Errorf("a viewer without the right: %v", r)
		}
		if _, _, err := term.attach(&shimv1.AttachTerminalStart{AttachmentId: "d", Claim: claimTake}); status.Code(err) != codes.PermissionDenied {
			t.Errorf("a claim without the right: %v", err)
		}
	})
}

// TestInputIsTypedOnceAndNeverLate covers the four ways input is not typed: sent
// again on a new stream, too old on arrival, too old before the terminal had
// room, and cut off by a hand-over.
func TestInputIsTypedOnceAndNeverLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, pty := startFake(t, &shimv1.OpenTerminalRequest{}, nil)
		a := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a", Claim: claimTake})
		a.typeIn(1, 0, "1")
		a.typeIn(2, 0, "2")
		if acks := find(a.take(), (*shimv1.AttachTerminalResponse).GetInputAck); len(acks) == 0 || acks[len(acks)-1].GetSequence() != 2 {
			t.Fatalf("acks = %v", acks)
		}
		// The same client on a new stream, before the old one is known to be dead.
		b := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a"})
		if err := <-a.done; status.Code(err) != codes.Aborted {
			t.Errorf("the replaced stream ended with %v", err)
		}
		at := b.take()[0].GetAttached()
		if at.GetLastInputSequence() != 2 || at.GetStatus().GetWriter().GetAttachmentId() != "a" || at.GetStatus().GetViewers() != 1 {
			t.Fatalf("the new stream's attached = %v", at)
		}
		b.typeIn(2, time.Second, "2")
		b.typeIn(3, terminalv1alpha1.MaxInputAge, "old")
		b.typeIn(4, 0, "4")
		fr := b.take()
		if r := find(fr, (*shimv1.AttachTerminalResponse).GetInputRefused); len(r) != 1 || r[0].GetSequence() != 3 || r[0].GetReason() != shimv1.TerminalRefusal_TERMINAL_REFUSAL_STALE {
			t.Errorf("refusals = %v", r)
		}

		pty.block(true)
		b.typeIn(5, 4*time.Second, "5")
		b.typeIn(6, 0, "6") // waits behind 5, for longer than it may
		synctest.Wait()
		wait(terminalv1alpha1.MaxInputAge + time.Second)
		pty.block(false)
		if r := find(b.take(), (*shimv1.AttachTerminalResponse).GetInputRefused); len(r) != 2 || r[0].GetSequence() != 5 || r[1].GetSequence() != 6 {
			t.Errorf("refusals after a stall = %v", r)
		}

		pty.block(true)
		b.typeIn(7, 0, "7")
		synctest.Wait()
		c := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "c", Claim: claimTake})
		c.take()
		wait(100 * time.Millisecond)
		pty.block(false)
		c.typeIn(1, 0, "c")
		c.take()
		if r := find(b.take(), (*shimv1.AttachTerminalResponse).GetInputRefused); len(r) != 1 || r[0].GetReason() != shimv1.TerminalRefusal_TERMINAL_REFUSAL_WRITER_HELD {
			t.Errorf("refusals after a hand-over = %v", r)
		}
		if got := pty.typed.String(); got != "124c" {
			t.Errorf("typed %q, want 124c", got)
		}
		b.cancel()
		c.cancel()
	})
}

// TestInputPastTheQueue floods a terminal that takes nothing: the flood is
// refused at once instead of waiting unseen, and nothing of it is typed late.
func TestInputPastTheQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		term, pty := startFake(t, &shimv1.OpenTerminalRequest{}, nil)
		v := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a", Claim: claimTake})
		v.take()
		pty.block(true)
		n := inputQueue + 20
		for i := range n {
			v.typeIn(uint64(i+1), 0, "x")
			synctest.Wait()
		}
		if r := find(v.take(), (*shimv1.AttachTerminalResponse).GetInputRefused); len(r) != n-inputQueue-1 {
			t.Errorf("%d refused at once, want %d", len(r), n-inputQueue-1)
		}
		wait(terminalv1alpha1.MaxInputAge + time.Second)
		pty.block(false)
		v.take()
		if pty.typed.Len() != 0 {
			t.Errorf("typed %d bytes late", pty.typed.Len())
		}
		v.cancel()
	})
}

// TestEndOfASession checks the last frames, the kept status and the two limits.
func TestEndOfASession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ts terminals
		term, pty := startFake(t, &shimv1.OpenTerminalRequest{ExitTtl: durationpb.New(time.Minute)}, ts.remove)
		if err := ts.open(term, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := ts.open(term, func() error { return nil }); status.Code(err) != codes.AlreadyExists {
			t.Errorf("a second session of one name: %v", err)
		}
		v := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "a"})
		v.take()
		term.output(bytes.Repeat([]byte("z"), 3*maxTerminalOutput))
		term.exited(3, 0)
		term.output([]byte("after"))
		if err := <-v.done; err != nil {
			t.Errorf("the stream ended with %v", err)
		}
		fr := v.take()
		if s, _ := output(t, fr); len(s) != 3*maxTerminalOutput || fr[len(fr)-1].GetExit().GetExitCode() != 3 {
			t.Errorf("%d bytes, last frame %v", len(s), fr[len(fr)-1])
		}
		wait(59 * time.Second)
		if got, err := ts.get("shell", term.uid); err != nil || got.status().GetExit().GetExitCode() != 3 {
			t.Errorf("a late look at the ended session: %v", err)
		}
		late := join(t, term, &shimv1.AttachTerminalStart{AttachmentId: "b", Claim: claimTake})
		if err := <-late.done; err != nil {
			t.Error(err)
		}
		if s, _ := output(t, late.take()); len(s) != 3*maxTerminalOutput {
			t.Errorf("a late viewer got %d bytes", len(s))
		}
		wait(2 * time.Second)
		synctest.Wait()
		if _, err := ts.get("shell", ""); status.Code(err) != codes.NotFound {
			t.Errorf("past its limit: %v", err)
		}
		if len(pty.signals) != 0 {
			t.Errorf("signals = %v", pty.signals)
		}

		// The idle limit runs only while nobody is attached, and a command that
		// ignores the hangup is killed.
		idle, ipty := startFake(t, &shimv1.OpenTerminalRequest{IdleTtl: durationpb.New(time.Minute)}, nil)
		ipty.stays = true
		w := join(t, idle, &shimv1.AttachTerminalStart{AttachmentId: "a"})
		w.take()
		wait(time.Hour)
		if idle.status().GetExit() != nil {
			t.Fatal("ended with a viewer attached")
		}
		w.cancel()
		<-w.done
		wait(time.Minute + hangupGrace + time.Second)
		synctest.Wait()
		if !slices.Equal(ipty.signals, []string{"hangup", "kill"}) || idle.status().GetExit().GetSignal() != 9 {
			t.Errorf("signals = %v, exit = %v", ipty.signals, idle.status().GetExit())
		}
		wait(terminalv1alpha1.DefaultExitTTL) // the timer must not outlive the test

		ts.shutdown()
		if err := ts.open(term, func() error { return nil }); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("open after the container's exit: %v", err)
		}
	})
}

func TestOpenRefusals(t *testing.T) {
	t.Parallel()
	for name, req := range map[string]*shimv1.OpenTerminalRequest{
		"no name":         {Command: []string{"sh"}},
		"no command":      {Name: "a"},
		"scrollback":      {Name: "a", Command: []string{"sh"}, ScrollbackBytes: terminalv1alpha1.MaxScrollbackBytes + 1},
		"negative limit":  {Name: "a", Command: []string{"sh"}, IdleTtl: durationpb.New(-1)},
		"half a size":     {Name: "a", Command: []string{"sh"}, Size: &runtimev1.TerminalSize{Width: 5}},
		"impossible size": {Name: "a", Command: []string{"sh"}, Size: &runtimev1.TerminalSize{Width: 1 << 16, Height: 5}},
	} {
		if _, err := newTerminal(req, nil); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
}

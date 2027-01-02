//go:build k3sm_flag_pod_connect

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
	"fmt"
	"io"
	"math/rand/v2"
	"os"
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

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestReplayRingKeepsTheTail compares the ring with the whole output at every
// step of a random series of writes, some longer than the limit.
func TestReplayRingKeepsTheTail(t *testing.T) {
	t.Parallel()
	const limit = 64
	r := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		s := replayRing{limit: limit}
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

// fakePTY records what is typed. While blocked it takes nothing: a write waits
// until the test unblocks it, and only then looks at its deadline and keep. As
// with a real pty, a blocked write fails once the command is gone.
type fakePTY struct {
	s       *session
	mu      sync.Mutex
	typed   strings.Builder
	room    chan struct{} // non-nil while blocked, closed on unblock
	signals []string
	stays   bool // ignores the hangup
}

func (p *fakePTY) write(b []byte, deadline time.Time, keep func() bool) (int, error) {
	for {
		p.mu.Lock()
		room := p.room
		if room == nil {
			p.typed.Write(b)
			p.mu.Unlock()
			return len(b), nil
		}
		p.mu.Unlock()
		select {
		case <-room:
		case <-p.s.ended:
			return 0, os.ErrClosed
		}
		if !deadline.IsZero() && !time.Now().Before(deadline) || !keep() {
			return 0, nil
		}
	}
}

func (p *fakePTY) resize(uint16, uint16) error { return nil }

func (p *fakePTY) hangup() {
	p.signal("hangup")
	if !p.stays {
		p.s.exited(129, 1)
	}
}

func (p *fakePTY) kill() {
	p.signal("kill")
	p.s.exited(137, 9)
}

func (p *fakePTY) signal(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.signals = append(p.signals, name)
}

func (p *fakePTY) block(on bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case on && p.room == nil:
		p.room = make(chan struct{})
	case !on && p.room != nil:
		close(p.room)
		p.room = nil
	}
}

func (p *fakePTY) text() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.typed.String()
}

// wait advances a synctest bubble's clock.
func wait(d time.Duration) { <-time.NewTimer(d).C }

// openRequest is a valid request, changed by each of edits.
func openRequest(edits ...func(*runtimev1.OpenSessionRequest)) *runtimev1.OpenSessionRequest {
	req := &runtimev1.OpenSessionRequest{
		PodId: "p1", Container: "c", Name: "shell",
		OpenedBy: &runtimev1.SessionSubject{Username: "ann", Uid: "u-ann"},
		Options:  &runtimev1.OpenSessionRequest_Terminal{Terminal: &runtimev1.TerminalOptions{Command: []string{"/bin/sh"}}},
	}
	for _, e := range edits {
		e(req)
	}
	return req
}

func replay(n uint64) func(*runtimev1.OpenSessionRequest) {
	return func(r *runtimev1.OpenSessionRequest) { r.ReplayBytes = n }
}

// startFake runs a session over a fakePTY. It ends with the test, whose bubble
// waits for its goroutine.
func startFake(t *testing.T, req *runtimev1.OpenSessionRequest) (*session, *fakePTY) {
	t.Helper()
	s, err := newSession(req, func(*session) {})
	if err != nil {
		t.Fatal(err)
	}
	return s, runFake(t, s)
}

func runFake(t *testing.T, s *session) *fakePTY {
	p := &fakePTY{s: s}
	s.run(&terminal{terminalPTY: p, options: s.opened.GetTerminal(), size: s.opened.GetTerminal().GetSize()}, 42, 7)
	t.Cleanup(func() {
		s.exited(0, 0)
		s.forget()
	})
	return p
}

// client is an attach stream driven by the test. While stalled its sends block,
// as on a client that stopped reading, until the stream is over: its handler has
// returned.
type client struct {
	ctx    context.Context
	cancel context.CancelFunc
	in     chan *runtimev1.AttachSessionRequest
	done   chan error

	mu     sync.Mutex
	cond   *sync.Cond
	stall  bool
	over   bool
	frames []*runtimev1.AttachSessionResponse
}

func (c *client) Context() context.Context { return c.ctx }

func (c *client) Recv() (*runtimev1.AttachSessionRequest, error) {
	select {
	case r, ok := <-c.in:
		if !ok {
			return nil, io.EOF
		}
		return r, nil
	case <-c.ctx.Done():
		return nil, c.ctx.Err()
	}
}

func (c *client) Send(f *runtimev1.AttachSessionResponse) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.stall && !c.over {
		c.cond.Wait()
	}
	if c.over {
		return context.Canceled
	}
	c.frames = append(c.frames, f)
	return nil
}

func (c *client) setStall(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stall = on
	c.cond.Broadcast()
}

// take returns the frames received since the last call.
func (c *client) take() []*runtimev1.AttachSessionResponse {
	synctest.Wait()
	c.mu.Lock()
	defer c.mu.Unlock()
	f := c.frames
	c.frames = nil
	return f
}

func (c *client) typeIn(seq uint64, age time.Duration, s string) { c.in <- inputFrame(seq, age, s) }

func inputFrame(seq uint64, age time.Duration, s string) *runtimev1.AttachSessionRequest {
	return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Data{Data: &runtimev1.SessionInput{
		Sequence: seq, AgeMillis: uint32(age.Milliseconds()), Data: []byte(s)}}}
}

func takeFrame(name string) *runtimev1.AttachSessionRequest {
	return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_TakeSeat{TakeSeat: &runtimev1.TakeSessionSeat{Name: name}}}
}

func releaseFrame(name string) *runtimev1.AttachSessionRequest {
	return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_ReleaseSeat{ReleaseSeat: &runtimev1.ReleaseSessionSeat{Name: name}}}
}

func closeFrame() *runtimev1.AttachSessionRequest {
	return &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_CloseInput{CloseInput: &runtimev1.CloseSessionInput{}}}
}

func sizeFrame(w, h uint32) *runtimev1.AttachSessionRequest {
	return &runtimev1.AttachSessionRequest{KindFrame: &runtimev1.AttachSessionRequest_Terminal{Terminal: &runtimev1.TerminalFrame{
		Frame: &runtimev1.TerminalFrame_Resize{Resize: &runtimev1.TerminalSize{Width: w, Height: h}}}}}
}

func resizedFrame() *runtimev1.AttachSessionRequest {
	return &runtimev1.AttachSessionRequest{KindFrame: &runtimev1.AttachSessionRequest_Terminal{Terminal: &runtimev1.TerminalFrame{
		Frame: &runtimev1.TerminalFrame_Resized{Resized: &runtimev1.TerminalSize{Width: 1, Height: 1}}}}}
}

// startOption changes the start frame of a client that may send input.
type startOption func(*runtimev1.AttachSessionStart)

func claim(mode runtimev1.SessionSeatClaimMode) startOption {
	return func(s *runtimev1.AttachSessionStart) {
		s.SeatClaim = &runtimev1.SessionSeatClaim{Name: wire.SeatWriter, Mode: mode}
	}
}

var (
	ifFree  = claim(runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_IF_FREE)
	bySheer = claim(runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE)
)

func readOnly(s *runtimev1.AttachSessionStart) { s.AllowInput = false }

func resume(uid string, offset uint64) startOption {
	return func(s *runtimev1.AttachSessionStart) { s.Uid, s.ResumeOffset = uid, proto.Uint64(offset) }
}

func startOf(user, id string, opts ...startOption) *runtimev1.AttachSessionStart {
	start := &runtimev1.AttachSessionStart{Subject: &runtimev1.SessionSubject{Username: user}, AttachmentId: id, AllowInput: true}
	for _, o := range opts {
		o(start)
	}
	return start
}

// join attaches user's client under id.
func join(t *testing.T, s *session, user, id string, opts ...startOption) *client {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	c := &client{ctx: ctx, cancel: cancel, in: make(chan *runtimev1.AttachSessionRequest, 200), done: make(chan error, 1)}
	c.cond = sync.NewCond(&c.mu)
	go func() {
		err := s.serve(c, startOf(user, id, opts...))
		c.mu.Lock()
		c.over = true
		c.cond.Broadcast()
		c.mu.Unlock()
		c.done <- err
	}()
	return c
}

// output joins the output frames and checks each starts where the last ended.
func output(t *testing.T, frames []*runtimev1.AttachSessionResponse) (string, []*runtimev1.SessionGap) {
	t.Helper()
	var b strings.Builder
	var gaps []*runtimev1.SessionGap
	at, known := uint64(0), false
	for _, f := range frames {
		if g := f.GetGap(); g != nil {
			gaps = append(gaps, g)
			if known && g.GetFrom() != at {
				t.Errorf("gap from %d, want %d", g.GetFrom(), at)
			}
			at, known = g.GetTo(), true
		}
		if o := f.GetData(); o != nil {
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
func find[T any](frames []*runtimev1.AttachSessionResponse, sel func(*runtimev1.AttachSessionResponse) *T) []*T {
	var out []*T
	for _, f := range frames {
		if v := sel(f); v != nil {
			out = append(out, v)
		}
	}
	return out
}

func refusals(frames []*runtimev1.AttachSessionResponse) []*runtimev1.SessionRefused {
	return find(frames, (*runtimev1.AttachSessionResponse).GetRefused)
}

// lastAck returns the last acknowledged sequence, 0 when there is none.
func lastAck(frames []*runtimev1.AttachSessionResponse) uint64 {
	acks := find(frames, (*runtimev1.AttachSessionResponse).GetAck)
	if len(acks) == 0 {
		return 0
	}
	return acks[len(acks)-1].GetSequence()
}

func writer(st *runtimev1.SessionStatus) *runtimev1.SessionAttachment {
	return st.GetSeats()[0].GetHolder()
}

func TestNewSessionChecksTheRequest(t *testing.T) {
	t.Parallel()
	type edit = func(*runtimev1.OpenSessionRequest)
	command := func(args ...string) edit {
		return func(r *runtimev1.OpenSessionRequest) { r.GetTerminal().Command = args }
	}
	size := func(w, h uint32) edit {
		return func(r *runtimev1.OpenSessionRequest) {
			r.GetTerminal().Size = &runtimev1.TerminalSize{Width: w, Height: h}
		}
	}
	idle := func(d time.Duration) edit {
		return func(r *runtimev1.OpenSessionRequest) { r.IdleTtl = durationpb.New(d) }
	}
	exit := func(d time.Duration) edit {
		return func(r *runtimev1.OpenSessionRequest) { r.ExitTtl = durationpb.New(d) }
	}
	for _, tc := range []struct {
		name string
		edit edit
		want codes.Code
	}{
		{"as it is", func(*runtimev1.OpenSessionRequest) {}, codes.OK},
		{"no kind", func(r *runtimev1.OpenSessionRequest) { r.Options = nil }, codes.Unimplemented},
		{"no name", func(r *runtimev1.OpenSessionRequest) { r.Name = "" }, codes.InvalidArgument},
		{"a name that is no label", func(r *runtimev1.OpenSessionRequest) { r.Name = "a.b" }, codes.InvalidArgument},
		{"presence", func(r *runtimev1.OpenSessionRequest) { r.PresenceRequired = true }, codes.FailedPrecondition},
		{"a long subject", func(r *runtimev1.OpenSessionRequest) { r.OpenedBy.Username = strings.Repeat("a", maxSubjectBytes) }, codes.InvalidArgument},
		{"the most replay", replay(wire.MaxReplayBytes), codes.OK},
		{"too much replay", replay(wire.MaxReplayBytes + 1), codes.InvalidArgument},
		{"the longest idle limit", idle(wire.MaxIdleTTL), codes.OK},
		{"too long an idle limit", idle(wire.MaxIdleTTL + 1), codes.InvalidArgument},
		{"a negative idle limit", idle(-1), codes.InvalidArgument},
		{"the longest exit limit", exit(wire.MaxExitTTL), codes.OK},
		{"too long an exit limit", exit(wire.MaxExitTTL + 1), codes.InvalidArgument},
		{"no command", command(), codes.InvalidArgument},
		{"an empty program", command("", "x"), codes.InvalidArgument},
		{"the longest command", command("sh", strings.Repeat("a", wire.MaxCommandBytes-2)), codes.OK},
		{"too long a command", command("sh", strings.Repeat("a", wire.MaxCommandBytes)), codes.InvalidArgument},
		{"too many arguments", command(slices.Repeat([]string{"a"}, wire.MaxCommandArgs+1)...), codes.InvalidArgument},
		{"half a size", size(5, 0), codes.InvalidArgument},
		{"an impossible size", size(1<<16, 5), codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := newSession(openRequest(tc.edit), nil); status.Code(err) != tc.want {
				t.Errorf("%v, want %v", err, tc.want)
			}
		})
	}
}

// TestSessionStatusHoldsTheSpec checks that a server that keeps nothing can
// rebuild the object: the spec with its defaults, and opened_by as given.
func TestSessionStatusHoldsTheSpec(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest())
		st := s.status()
		term := st.GetTerminal()
		if st.GetName() != "shell" || st.GetPodId() != "p1" || st.GetContainer() != "c" || st.GetUid() == "" || st.GetKind() != wire.KindTerminal ||
			st.GetPid() != 42 || st.GetStartUnixNano() != 7 || !st.GetCreatedAt().AsTime().Equal(time.Now()) {
			t.Errorf("identity = %v", st)
		}
		if !proto.Equal(st.GetOpenedBy(), &runtimev1.SessionSubject{Username: "ann", Uid: "u-ann"}) {
			t.Errorf("opened_by = %v", st.GetOpenedBy())
		}
		if st.GetReplayBytes() != wire.DefaultReplayBytes || st.GetIdleTtl().AsDuration() != wire.DefaultIdleTTL ||
			term.GetSize().GetWidth() != wire.DefaultColumns || term.GetSize().GetHeight() != wire.DefaultRows ||
			!slices.Equal(term.GetOptions().GetCommand(), []string{"/bin/sh"}) {
			t.Errorf("spec = %v", st)
		}
		if st.GetPhase() != runtimev1.SessionPhase_SESSION_PHASE_RUNNING || st.GetEndReason() != notEnded || st.GetExit() != nil ||
			st.GetLastAttachedAt() != nil || len(st.GetSeats()) != 1 || st.GetSeats()[0].GetName() != wire.SeatWriter || writer(st) != nil {
			t.Errorf("state = %v", st)
		}
	})
}

// TestSlowClientGetsAGap stalls one client while the session writes many times
// what it keeps: the writes never wait, the other client loses nothing, and the
// stalled one is told exactly what it missed.
func TestSlowClientGetsAGap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest(replay(1000)))
		slow, fast := join(t, s, "ann", "slow"), join(t, s, "ann", "fast")
		slow.take()
		fast.take()
		slow.setStall(true)
		var want, got strings.Builder
		began := time.Now()
		for i := range 100 {
			chunk := strings.Repeat(string(rune('a'+i%26)), 100)
			s.output([]byte(chunk))
			want.WriteString(chunk)
			text, gaps := output(t, fast.take())
			if len(gaps) > 0 {
				t.Fatalf("the fast client got a gap: %v", gaps)
			}
			got.WriteString(text)
		}
		if d := time.Since(began); d != 0 {
			t.Errorf("the output waited %v for the slow client", d)
		}
		if got.String() != want.String() {
			t.Error("the fast client's output differs from the session's")
		}
		slow.setStall(false)
		text, gaps := output(t, slow.take())
		if len(gaps) != 1 || gaps[0].GetTo() != 9000 {
			t.Fatalf("gaps = %v, want one up to 9000", gaps)
		}
		if missed := int(gaps[0].GetTo() - gaps[0].GetFrom()); len(text)+missed != want.Len() || !strings.HasSuffix(want.String(), text[len(text)-1000:]) {
			t.Errorf("%d bytes and a gap of %d, want %d in all", len(text), missed, want.Len())
		}
		if st := s.status(); st.GetNextOffset() != 10000 || st.GetReplayBytesHeld() != 1000 || st.GetBytesDropped() != 9000 || st.GetGaps() != 1 {
			t.Errorf("counters = %v", st)
		}
	})
}

// TestResume continues without loss, and states a loss.
func TestResume(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest(replay(100)))
		s.output([]byte("hello "))
		a := join(t, s, "ann", "a")
		if text, _ := output(t, a.take()); text != "hello " {
			t.Fatalf("first attach got %q", text)
		}
		wait(time.Minute)
		a.cancel()
		<-a.done
		left := time.Now()
		wait(time.Minute)
		s.output([]byte("world"))
		if st := s.status(); st.GetPhase() != runtimev1.SessionPhase_SESSION_PHASE_RUNNING || st.GetAttachments() != 0 || !st.GetLastAttachedAt().AsTime().Equal(left) {
			t.Fatalf("status with nobody attached = %v", st)
		}
		b := join(t, s, "ann", "a", resume(s.uid, 6))
		if text, gaps := output(t, b.take()); text != "world" || len(gaps) != 0 {
			t.Errorf("resume got %q and gaps %v", text, gaps)
		}
		b.cancel()
		<-b.done
		s.output(bytes.Repeat([]byte("x"), 200))
		c := join(t, s, "ann", "a", resume(s.uid, 11))
		if text, gaps := output(t, c.take()); len(text) != 100 || len(gaps) != 1 || gaps[0].GetFrom() != 11 || gaps[0].GetTo() != 111 {
			t.Errorf("late resume got %d bytes and gaps %v", len(text), gaps)
		}
	})
}

func TestAttachRefusals(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest())
		for name, tc := range map[string]struct {
			start *runtimev1.AttachSessionStart
			want  codes.Code
		}{
			"past the end":                {startOf("ann", "a", resume(s.uid, 9999)), codes.OutOfRange},
			"resume, no uid":              {startOf("ann", "a", resume("", 0)), codes.InvalidArgument},
			"no username":                 {startOf("", "a"), codes.InvalidArgument},
			"no attachment id":            {startOf("ann", ""), codes.InvalidArgument},
			"a long id":                   {startOf("ann", strings.Repeat("a", wire.MaxAttachmentIDBytes+1)), codes.InvalidArgument},
			"an id with a control byte":   {startOf("ann", "a\x1b"), codes.InvalidArgument},
			"a label with a control byte": {startOf("ann", "a", func(s *runtimev1.AttachSessionStart) { s.Label = "\n" }), codes.InvalidArgument},
			"a long subject":              {startOf(strings.Repeat("a", maxSubjectBytes+1), "a"), codes.InvalidArgument},
			"a claim without the right":   {startOf("ann", "a", bySheer, readOnly), codes.PermissionDenied},
			"a claim of no such seat":     {startOf("ann", "a", bySheer, func(s *runtimev1.AttachSessionStart) { s.SeatClaim.Name = "x" }), codes.InvalidArgument},
			"a claim of no known mode":    {startOf("ann", "a", claim(99)), codes.InvalidArgument},
		} {
			if _, _, err := s.attach(tc.start); status.Code(err) != tc.want {
				t.Errorf("%s: %v, want %v", name, err, tc.want)
			}
		}
		for i := range wire.MaxAttachmentsPerSession {
			if _, _, err := s.attach(startOf("ann", fmt.Sprint(i))); err != nil {
				t.Fatalf("attachment %d: %v", i, err)
			}
		}
		if _, _, err := s.attach(startOf("ann", "more")); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("one attachment too many: %v", err)
		}
		if _, _, err := s.attach(startOf("ann", "0")); err != nil {
			t.Errorf("a reconnect to a full session: %v", err)
		}
	})
}

// TestAttachmentIsItsSubjectAndID attaches under one id as three subjects: none
// replaces another, takes its seat or shares its input sequence. An empty uid is a
// subject of its own.
func TestAttachmentIsItsSubjectAndID(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest())
		uid := func(u string) startOption {
			return func(s *runtimev1.AttachSessionStart) { s.Subject.Uid = u }
		}
		a := join(t, s, "ann", "x", ifFree)
		a.typeIn(5, 0, "a")
		if got := lastAck(a.take()); got != 5 {
			t.Fatalf("ack = %d, want 5", got)
		}
		for i, other := range []*client{join(t, s, "bob", "x"), join(t, s, "ann", "x", uid("u-1"))} {
			at := other.take()[0].GetAttached()
			if at.GetLastInputSequence() != 0 || writer(at.GetStatus()).GetSubject().GetUsername() != "ann" || writer(at.GetStatus()).GetSubject().GetUid() != "" {
				t.Errorf("other subject %d: attached = %v", i, at)
			}
		}
		if n := s.status().GetAttachments(); n != 3 {
			t.Errorf("%d attachments, want 3", n)
		}
	})
}

// TestSeat hands the writer seat over: only its holder types and sizes the
// terminal, everyone hears of a change, and it is free again on detach.
func TestSeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, pty := startFake(t, openRequest())
		a := join(t, s, "ann", "a", ifFree)
		a.in <- sizeFrame(100, 24)
		a.take()
		b := join(t, s, "bob", "b", ifFree, func(s *runtimev1.AttachSessionStart) { s.Label = "desk" })
		if st := b.take()[0].GetAttached().GetStatus(); writer(st).GetAttachmentId() != "a" || st.GetTerminal().GetSize().GetWidth() != 100 {
			t.Fatalf("attached = %v; an if-free claim must leave the holder", st)
		}
		if l := find(a.take(), (*runtimev1.AttachSessionResponse).GetAttachments); len(l) != 1 || len(l[0].GetAttachments()) != 2 || l[0].GetAttachments()[1].GetLabel() != "desk" {
			t.Errorf("attachments as a hears them = %v", l)
		}
		b.typeIn(1, 0, "no")
		b.in <- sizeFrame(60, 24)
		if r := refusals(b.take()); len(r) != 1 || r[0].GetReason() != refusedSeatHeld || r[0].GetSequence() != 1 {
			t.Errorf("a watcher's input: %v", r)
		}
		if w := s.status().GetTerminal().GetSize().GetWidth(); w != 100 {
			t.Errorf("a watcher's size reached the terminal: %d", w)
		}
		b.in <- takeFrame(wire.SeatWriter)
		b.typeIn(2, 0, "yes")
		for name, c := range map[string]*client{"a": a, "b": b} {
			fr := c.take()
			if h := find(fr, (*runtimev1.AttachSessionResponse).GetSeat); len(h) != 1 || h[0].GetHolder().GetSubject().GetUsername() != "bob" {
				t.Errorf("%s heard the seat is %v", name, h)
			}
			if z := find(fr, (*runtimev1.AttachSessionResponse).GetTerminal); len(z) != 1 || z[0].GetResized().GetWidth() != 60 {
				t.Errorf("%s heard the size is %v", name, z)
			}
		}
		if pty.text() != "yes" {
			t.Errorf("typed %q", pty.text())
		}

		// Input sent before a release is typed, though the terminal was busy.
		pty.block(true)
		b.typeIn(3, 0, "!")
		b.in <- releaseFrame(wire.SeatWriter)
		if h := find(a.take(), (*runtimev1.AttachSessionResponse).GetSeat); len(h) != 0 {
			t.Errorf("the seat was released before the input ahead of it: %v", h)
		}
		pty.block(false)
		wait(time.Second)
		if h := find(a.take(), (*runtimev1.AttachSessionResponse).GetSeat); len(h) != 1 || h[0].GetHolder() != nil || pty.text() != "yes!" {
			t.Errorf("after the release a heard %v, typed %q", h, pty.text())
		}

		b.in <- takeFrame(wire.SeatWriter)
		b.take()
		a.take()
		b.cancel()
		if h := find(a.take(), (*runtimev1.AttachSessionResponse).GetSeat); len(h) != 1 || h[0].GetHolder() != nil {
			t.Errorf("after the writer left, a heard %v", h)
		}
	})
}

// TestFrameRules sends one frame on a stream of its own and checks how it is
// answered, how the stream fares and what is counted.
func TestFrameRules(t *testing.T) {
	both := takeFrame(wire.SeatWriter)
	both.KindFrame = sizeFrame(1, 1).KindFrame
	start := &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{Start: startOf("ann", "a")}}
	unknownKind := &runtimev1.AttachSessionRequest{KindFrame: &runtimev1.AttachSessionRequest_Terminal{Terminal: &runtimev1.TerminalFrame{}}}
	for _, tc := range []struct {
		name    string
		frame   *runtimev1.AttachSessionRequest
		opts    []startOption
		refused runtimev1.SessionRefusal
		ends    codes.Code
		unknown uint64
		counted uint64 // as refused input
	}{
		{name: "input without the right", frame: inputFrame(1, 0, "x"), opts: []startOption{readOnly}, refused: refusedNotPermitted, counted: 1},
		{name: "a seat without the right", frame: takeFrame(wire.SeatWriter), opts: []startOption{readOnly}, refused: refusedNotPermitted},
		{name: "input without the seat", frame: inputFrame(1, 0, "x"), refused: refusedSeatHeld, counted: 1},
		{name: "input past its age", frame: inputFrame(1, wire.TerminalInputExpiry, "x"), opts: []startOption{ifFree}, refused: refusedStale, counted: 1},
		{name: "a seat the kind has not", frame: takeFrame("other"), refused: refusedUnsupported},
		{name: "close input", frame: closeFrame(), refused: refusedUnsupported},
		{name: "input 0", frame: inputFrame(0, 0, "x"), opts: []startOption{ifFree}, ends: codes.InvalidArgument},
		{name: "input over a frame", frame: inputFrame(1, 0, strings.Repeat("x", wire.MaxInputBytes+1)), opts: []startOption{ifFree}, ends: codes.InvalidArgument},
		{name: "a seat name over its limit", frame: takeFrame(strings.Repeat("x", wire.MaxLabelBytes+1)), ends: codes.InvalidArgument},
		{name: "a size no terminal has", frame: sizeFrame(5, 0), ends: codes.InvalidArgument},
		{name: "a frame only the shim sends", frame: resizedFrame(), ends: codes.InvalidArgument},
		{name: "a second start", frame: start, ends: codes.InvalidArgument},
		{name: "both frames", frame: both, ends: codes.InvalidArgument},
		{name: "an unknown frame", frame: &runtimev1.AttachSessionRequest{}, unknown: 1},
		{name: "an unknown frame of the kind", frame: unknownKind, unknown: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, pty := startFake(t, openRequest())
				c := join(t, s, "ann", "a", tc.opts...)
				c.take()
				c.in <- tc.frame
				r := refusals(c.take())
				switch {
				case tc.refused == 0 && len(r) != 0, tc.refused != 0 && (len(r) != 1 || r[0].GetReason() != tc.refused):
					t.Errorf("refusals = %v, want %v", r, tc.refused)
				}
				select {
				case err := <-c.done:
					if status.Code(err) != tc.ends || tc.ends == codes.OK {
						t.Errorf("the stream ended with %v, want %v", err, tc.ends)
					}
				default:
					if tc.ends != codes.OK {
						t.Errorf("the stream lives on, want %v", tc.ends)
					}
				}
				if st := s.status(); st.GetFramesUnknown() != tc.unknown || st.GetFramesRefused() != tc.counted {
					t.Errorf("counted %d unknown and %d refused, want %d and %d", st.GetFramesUnknown(), st.GetFramesRefused(), tc.unknown, tc.counted)
				}
				if pty.text() != "" {
					t.Errorf("typed %q", pty.text())
				}
			})
		})
	}
}

// TestTooManyUnknownFrames ends the stream on the one past the limit.
func TestTooManyUnknownFrames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest())
		c := join(t, s, "ann", "a")
		for range wire.MaxUnknownFrames {
			c.in <- &runtimev1.AttachSessionRequest{}
		}
		c.take()
		select {
		case err := <-c.done:
			t.Fatalf("ended within the limit: %v", err)
		default:
		}
		c.in <- &runtimev1.AttachSessionRequest{}
		if err := <-c.done; status.Code(err) != codes.ResourceExhausted {
			t.Errorf("past the limit: %v", err)
		}
		if n := s.status().GetFramesUnknown(); n != wire.MaxUnknownFrames {
			t.Errorf("%d unknown frames dropped, want %d", n, wire.MaxUnknownFrames)
		}
	})
}

// TestInputIsWrittenOnceAndNeverLate covers the ways input is not written: sent
// again on a new stream, too old on arrival, too old before the terminal had room,
// and cut off by a hand-over.
func TestInputIsWrittenOnceAndNeverLate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, pty := startFake(t, openRequest())
		a := join(t, s, "ann", "a", bySheer)
		a.typeIn(1, 0, "1")
		a.typeIn(2, 0, "2")
		if got := lastAck(a.take()); got != 2 {
			t.Fatalf("ack = %d, want 2", got)
		}
		// The same client on a new stream, before the old one is known to be dead.
		b := join(t, s, "ann", "a")
		if err := <-a.done; status.Code(err) != codes.Aborted {
			t.Errorf("the replaced stream ended with %v", err)
		}
		at := b.take()[0].GetAttached()
		if at.GetLastInputSequence() != 2 || writer(at.GetStatus()).GetAttachmentId() != "a" || at.GetStatus().GetAttachments() != 1 {
			t.Fatalf("the new stream's attached = %v", at)
		}
		b.typeIn(2, time.Second, "2")
		b.typeIn(3, wire.TerminalInputExpiry, "old")
		b.typeIn(4, 0, "4")
		if r := refusals(b.take()); len(r) != 1 || r[0].GetSequence() != 3 || r[0].GetReason() != refusedStale {
			t.Errorf("refusals = %v", r)
		}

		pty.block(true)
		b.typeIn(5, 4*time.Second, "5")
		b.typeIn(6, 0, "6")
		synctest.Wait()
		wait(wire.TerminalInputExpiry + time.Second)
		pty.block(false)
		if r := refusals(b.take()); len(r) != 2 || r[0].GetSequence() != 5 || r[1].GetSequence() != 6 || r[1].GetReason() != refusedStale {
			t.Errorf("refusals after a stall = %v", r)
		}

		pty.block(true)
		b.typeIn(7, 0, "7")
		b.typeIn(8, 0, "8") // waits in the queue across the hand-over
		synctest.Wait()
		c := join(t, s, "bob", "c", bySheer)
		c.take()
		wait(100 * time.Millisecond)
		pty.block(false)
		c.typeIn(1, 0, "c")
		c.take()
		if r := refusals(b.take()); len(r) != 2 || r[0].GetReason() != refusedSeatHeld || r[1].GetReason() != refusedSeatHeld {
			t.Errorf("refusals after a hand-over = %v", r)
		}
		if got := pty.text(); got != "124c" {
			t.Errorf("typed %q, want 124c", got)
		}

		// The last input used outlives a detach.
		b.cancel()
		<-b.done
		again := join(t, s, "ann", "a")
		if got := again.take()[0].GetAttached().GetLastInputSequence(); got != 7 {
			t.Errorf("last input after a detach = %d, want 7, the last one begun", got)
		}
	})
}

// TestInputLimits fills what a session holds of unwritten input, and the
// attachments whose input it remembers.
func TestInputLimits(t *testing.T) {
	t.Run("bytes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, pty := startFake(t, openRequest())
			c := join(t, s, "ann", "a", ifFree)
			pty.block(true)
			const frame, fits = 32 << 10, wire.MaxPendingInputBytes / (32 << 10)
			for i := range uint64(fits + 2) {
				c.typeIn(i+1, 0, strings.Repeat("x", frame))
			}
			if r := refusals(c.take()); len(r) != 2 || r[0].GetSequence() != fits+1 || r[0].GetReason() != refusedLimit {
				t.Errorf("refused at once: %v, want the two past %d frames", r, fits)
			}
			wait(wire.TerminalInputExpiry + time.Second)
			pty.block(false)
			if r := refusals(c.take()); len(r) != fits || pty.text() != "" {
				t.Errorf("%d refused after the expiry, want %d; typed %d bytes late", len(r), fits, len(pty.text()))
			}
			c.typeIn(fits+3, 0, "y")
			if got := lastAck(c.take()); got != fits+3 || pty.text() != "y" {
				t.Errorf("after the stall: ack %d, typed %q", got, pty.text())
			}
		})
	})
	t.Run("frames", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, pty := startFake(t, openRequest())
			pty.block(true)
			a, _, err := s.attach(startOf("ann", "a", ifFree))
			if err != nil {
				t.Fatal(err)
			}
			for i := range uint64(maxQueuedFrames + 2) {
				s.input(a, &runtimev1.SessionInput{Sequence: i + 1}, time.Now())
				synctest.Wait()
			}
			if len(a.refused) != 1 || a.refused[0].GetReason() != refusedLimit {
				t.Errorf("refusals = %v, want one past the frame being written and the queue", a.refused)
			}
		})
	})
	t.Run("attachments remembered", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s, pty := startFake(t, openRequest())
			for i := range wire.MaxAttachmentKeysPerSession + 1 {
				c := join(t, s, "ann", fmt.Sprint(i), bySheer)
				c.typeIn(1, 0, ".")
				r := refusals(c.take())
				if i < wire.MaxAttachmentKeysPerSession && len(r) != 0 || i == wire.MaxAttachmentKeysPerSession && (len(r) != 1 || r[0].GetReason() != refusedLimit) {
					t.Fatalf("attachment %d: refusals %v", i, r)
				}
				c.cancel()
				<-c.done
			}
			if n := len(pty.text()); n != wire.MaxAttachmentKeysPerSession {
				t.Errorf("typed %d", n)
			}
			if got := join(t, s, "ann", "0").take()[0].GetAttached().GetLastInputSequence(); got != 1 {
				t.Errorf("the first attachment was forgotten: last input %d", got)
			}
		})
	})
}

// openFake opens a session over a fakePTY in st.
func openFake(t *testing.T, st *sessionStore, req *runtimev1.OpenSessionRequest) (*session, *fakePTY, error) {
	t.Helper()
	s, err := newSession(req, st.remove)
	if err != nil {
		t.Fatal(err)
	}
	var p *fakePTY
	err = st.open(s, func() error { p = runFake(t, s); return nil })
	return s, p, err
}

func named(name string) func(*runtimev1.OpenSessionRequest) {
	return func(r *runtimev1.OpenSessionRequest) { r.Name = name }
}

func TestStoreLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var st sessionStore
		for i := range wire.MaxSessionsPerContainer {
			if _, _, err := openFake(t, &st, openRequest(named(fmt.Sprintf("s%d", i)))); err != nil {
				t.Fatal(err)
			}
		}
		first, err := st.get("s0", "")
		if err != nil {
			t.Fatal(err)
		}
		first.exited(0, 0) // an ended session still counts and keeps its name
		if _, _, err := openFake(t, &st, openRequest(named("s0"))); status.Code(err) != codes.AlreadyExists {
			t.Errorf("a taken name: %v", err)
		}
		if _, _, err := openFake(t, &st, openRequest(named("more"))); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("one session too many: %v", err)
		}
		if _, err := st.get("s0", "other"); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("another instance: %v", err)
		}
		if _, err := st.get("none", ""); status.Code(err) != codes.NotFound {
			t.Errorf("no such session: %v", err)
		}
		st.remove(first)
		if _, _, err := openFake(t, &st, openRequest(named("a"))); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("one was forgotten and still holds its terminal: %v", err)
		}
		first.release()
		if _, _, err := openFake(t, &st, openRequest(named("a"))); err != nil {
			t.Errorf("after one was forgotten and released: %v", err)
		}
		if l := st.statuses(); len(l) != wire.MaxSessionsPerContainer || l[0].GetName() != "a" || l[1].GetName() != "s1" {
			t.Errorf("listed %v, want them by name", l)
		}
	})
}

// TestEndReasons ends a session each way and checks the reason, the signals and
// the last frame.
func TestEndReasons(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stays   bool // the command ignores the hangup
		end     func(*sessionStore, *session)
		want    runtimev1.SessionEndReason
		signals []string
		signal  int32
	}{
		{"its command", false, func(_ *sessionStore, s *session) { s.exited(3, 0) }, endedByCommand, nil, 0},
		{"a delete", false, func(_ *sessionStore, s *session) { s.end(endedByDelete) }, endedByDelete, []string{"hangup"}, 1},
		{"a delete it resists", true, func(_ *sessionStore, s *session) { s.end(endedByDelete) }, endedByDelete, []string{"hangup", "kill"}, 9},
		{"its container", false, func(st *sessionStore, _ *session) { st.shutdown() }, endedWithContainer, []string{"hangup"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var st sessionStore
				s, pty, err := openFake(t, &st, openRequest())
				if err != nil {
					t.Fatal(err)
				}
				pty.stays = tc.stays
				c := join(t, s, "ann", "a")
				c.take()
				tc.end(&st, s)
				if err := <-c.done; err != nil {
					t.Errorf("the stream ended with %v", err)
				}
				fr := c.take()
				last := fr[len(fr)-1].GetExit()
				if last.GetEndReason() != tc.want || last.GetExit().GetSignal() != tc.signal {
					t.Errorf("last frame = %v, want %v", fr[len(fr)-1], tc.want)
				}
				if got := s.status(); got.GetPhase() != runtimev1.SessionPhase_SESSION_PHASE_ENDED || got.GetEndReason() != tc.want || got.GetExit().GetFinishedAt() == nil {
					t.Errorf("status = %v", got)
				}
				if !slices.Equal(pty.signals, tc.signals) {
					t.Errorf("signals = %v, want %v", pty.signals, tc.signals)
				}
			})
		})
	}
}

// TestReattachWithoutReading re-attaches one client many times, none of whose
// streams is read: each new stream ends the one before, whose send is blocked,
// and one attachment is left.
func TestReattachWithoutReading(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest())
		join(t, s, "bob", "other").take()
		var last *client
		for i := range 3 * wire.MaxAttachmentsPerSession {
			c := join(t, s, "ann", "a")
			c.take()
			c.setStall(true)
			s.output([]byte("x"))
			synctest.Wait() // c's send is blocked
			if last != nil {
				select {
				case err := <-last.done:
					if status.Code(err) != codes.Aborted {
						t.Fatalf("stream %d ended with %v, want it replaced", i-1, err)
					}
				default:
					t.Fatalf("stream %d is still served after stream %d took its place", i-1, i)
				}
			}
			if n := s.status().GetAttachments(); n != 2 {
				t.Fatalf("%d attachments after stream %d, want 2", n, i)
			}
			last = c
		}
	})
}

// TestUnreadRefusalsEndTheStream drops a client that sends and does not read,
// though its stream's send is blocked.
func TestUnreadRefusalsEndTheStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := startFake(t, openRequest())
		c := join(t, s, "ann", "a", readOnly)
		c.take()
		c.setStall(true)
		for i := range uint64(2*maxPendingRefusals + 2) {
			select {
			case c.in <- inputFrame(i+1, 0, "x"):
			case <-c.ctx.Done():
			}
			synctest.Wait()
			if len(c.done) > 0 {
				break
			}
		}
		select {
		case err := <-c.done:
			if status.Code(err) != codes.ResourceExhausted {
				t.Errorf("the stream ended with %v", err)
			}
		default:
			t.Error("the stream lives on")
		}
	})
}

// fakeTerminal is a started terminal whose command, group and holders are the
// test's.
type fakeTerminal struct {
	mu    sync.Mutex
	calls []string
	exit  chan struct{} // closed when the command exits
	stop  chan struct{} // closed by stopRead
}

func (f *fakeTerminal) note(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeTerminal) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// TestFinishReleasesTheTerminal ends a session whose command has exited: the rest
// of its group is killed before the command is reaped, and a process outside the
// group that holds the terminal open keeps neither the reader nor the master, nor
// the session's place under the limit, past the wait for the last output.
func TestFinishReleasesTheTerminal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		held  bool // a process outside the group keeps the terminal open
		known bool // the exit status is known without a reap
		ran   time.Duration
		ends  time.Duration // from the command's exit to the session's
		frees time.Duration // from the command's exit to the release
		calls []string
	}{
		{"nothing left", false, true, time.Minute, 0, 0, []string{"exited", "kill group", "stop read", "close master", "reap"}},
		{"the terminal held open", true, true, time.Minute, drainWait, drainWait, []string{"exited", "kill group", "stop read", "close master", "reap"}},
		{"a short command stays named", false, true, 0, 0, identifyWait, []string{"exited", "kill group", "stop read", "close master", "reap"}},
		{"a status only a reap tells", false, false, 0, 0, 0, []string{"exited", "kill group", "reap", "stop read", "close master"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var st sessionStore
				s, err := newSession(openRequest(), st.remove)
				if err != nil {
					t.Fatal(err)
				}
				f := &fakeTerminal{exit: make(chan struct{}), stop: make(chan struct{})}
				drained := make(chan struct{})
				if err := st.open(s, func() error {
					s.run(&terminal{terminalPTY: &fakePTY{s: s}, options: s.opened.GetTerminal(), size: s.opened.GetTerminal().GetSize()}, 42, 7)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				go func() { // the reader
					defer close(drained)
					<-f.exit
					if tc.held {
						<-f.stop
					}
				}()
				go s.finish(startedTerminal{
					started:   time.Now(),
					exited:    func() (int, int, bool) { <-f.exit; f.note("exited"); return 3, 0, tc.known },
					killGroup: func() { f.note("kill group") },
					reap:      func() (int, int) { f.note("reap"); return 3, 0 },
					drained:   drained,
					stopRead:  func() { f.note("stop read"); close(f.stop) },
					closeMaster: func() {
						select {
						case <-drained:
						default:
							t.Error("the master was closed under its reader")
						}
						f.note("close master")
					},
				})
				wait(tc.ran)
				if got := f.seen(); len(got) != 0 {
					t.Errorf("while the command runs: %q", got)
				}
				exited := time.Now()
				close(f.exit)
				<-s.ended
				if d := time.Since(exited); d != tc.ends {
					t.Errorf("the exit was recorded after %v, want %v", d, tc.ends)
				}
				st.remove(s) // forgotten, as by EndSession
				<-s.released
				if d := time.Since(exited); d != tc.frees {
					t.Errorf("released after %v, want %v", d, tc.frees)
				}
				if got := f.seen(); !slices.Equal(got, tc.calls) {
					t.Errorf("calls = %q, want %q", got, tc.calls)
				}
				if got := s.status(); got.GetEndReason() != endedByCommand || got.GetExit().GetExitCode() != 3 {
					t.Errorf("status = %v", got)
				}
			})
		})
	}
}

// TestOpenAfterTheContainerExited is refused: nothing would end the session.
func TestOpenAfterTheContainerExited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var st sessionStore
		st.shutdown()
		if _, _, err := openFake(t, &st, openRequest()); status.Code(err) != codes.FailedPrecondition {
			t.Errorf("open: %v", err)
		}
	})
}

// TestIdleLimit runs only while nobody is attached.
func TestIdleLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, pty := startFake(t, openRequest(func(r *runtimev1.OpenSessionRequest) { r.IdleTtl = durationpb.New(time.Minute) }))
		c := join(t, s, "ann", "a")
		c.take()
		wait(time.Hour)
		if s.status().GetEndReason() != notEnded {
			t.Fatal("ended with a client attached")
		}
		c.cancel()
		<-c.done
		wait(59 * time.Second)
		if s.status().GetEndReason() != notEnded {
			t.Fatal("ended before its limit")
		}
		wait(2 * time.Second)
		synctest.Wait()
		if got := s.status().GetEndReason(); got != endedIdle || !slices.Equal(pty.signals, []string{"hangup"}) {
			t.Errorf("reason %v, signals %v", got, pty.signals)
		}
	})
}

// TestExitLimit keeps an ended session readable, its last output included, and
// forgets it when the limit passes.
func TestExitLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var st sessionStore
		s, _, err := openFake(t, &st, openRequest(func(r *runtimev1.OpenSessionRequest) { r.ExitTtl = durationpb.New(time.Minute) }))
		if err != nil {
			t.Fatal(err)
		}
		c := join(t, s, "ann", "a")
		c.take()
		s.output(bytes.Repeat([]byte("z"), 3*maxOutputFrame))
		s.exited(3, 0)
		s.output([]byte("after"))
		if err := <-c.done; err != nil {
			t.Errorf("the stream ended with %v", err)
		}
		fr := c.take()
		if text, _ := output(t, fr); len(text) != 3*maxOutputFrame || fr[len(fr)-1].GetExit().GetExit().GetExitCode() != 3 {
			t.Errorf("%d bytes, last frame %v", len(text), fr[len(fr)-1])
		}
		wait(59 * time.Second)
		if _, err := st.get("shell", s.uid); err != nil {
			t.Fatalf("a late look: %v", err)
		}
		late := join(t, s, "bob", "b", bySheer)
		if err := <-late.done; err != nil {
			t.Error(err)
		}
		if text, _ := output(t, late.take()); len(text) != 3*maxOutputFrame {
			t.Errorf("a late client got %d bytes", len(text))
		}
		wait(2 * time.Second)
		synctest.Wait()
		if _, err := st.get("shell", ""); status.Code(err) != codes.NotFound {
			t.Errorf("past its limit: %v", err)
		}
	})
}

func TestTerminalEnv(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		env, want []string
	}{
		{"none set", []string{"A=1"}, []string{"A=1", "TERM=xterm-256color"}},
		{"the container's own", []string{"TERM=vt100"}, []string{"TERM=vt100"}},
	} {
		if got := terminalEnv(tc.env); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

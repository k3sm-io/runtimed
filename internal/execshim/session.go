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
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// A kept session belongs to the resident shim, not to a stream: the shim holds
// the recent output, the attachments, the seats and the exit status, so a session
// runs on with no client attached and across a restart of the daemon. It ends
// with its command, its container, its idle limit or EndSession.
//
// This file is what every kind of session shares, over the sessionKind seam. The
// limits are the public API's (k3sm.io/apis/connect/wire), and the shim
// enforces them whatever a caller checked: it also holds the container's log and
// exit record, so no request may size its memory.

const (
	// maxOutputFrame is the most output one frame carries.
	maxOutputFrame = 32 << 10
	// maxPendingRefusals bounds the refusals a client may leave unread.
	maxPendingRefusals = 256
	// maxQueuedFrames bounds the frames that wait behind the input being written,
	// beside the bound on their bytes: a frame may be empty.
	maxQueuedFrames = 1024
	// maxSubjectBytes bounds a subject's username and uid together. A session
	// remembers the subject of each attachment whose input it used.
	maxSubjectBytes = 4 << 10
	// hangupGrace is how long a session has between SIGHUP and SIGKILL.
	hangupGrace = 2 * time.Second
	// unknownChannel stands for a frame this build does not know. The protocol
	// never assigns it.
	unknownChannel wire.Channel = 255
)

// The proto's enum names, shortened.
const (
	refusedSeatHeld     = runtimev1.SessionRefusal_SESSION_REFUSAL_SEAT_HELD
	refusedNotPermitted = runtimev1.SessionRefusal_SESSION_REFUSAL_NOT_PERMITTED
	refusedStale        = runtimev1.SessionRefusal_SESSION_REFUSAL_STALE
	refusedEnded        = runtimev1.SessionRefusal_SESSION_REFUSAL_ENDED
	refusedLimit        = runtimev1.SessionRefusal_SESSION_REFUSAL_LIMIT
	refusedUnsupported  = runtimev1.SessionRefusal_SESSION_REFUSAL_UNSUPPORTED

	notEnded           = runtimev1.SessionEndReason_SESSION_END_REASON_UNSPECIFIED
	endedByCommand     = runtimev1.SessionEndReason_SESSION_END_REASON_COMMAND_EXITED
	endedWithContainer = runtimev1.SessionEndReason_SESSION_END_REASON_CONTAINER_EXITED
	endedByDelete      = runtimev1.SessionEndReason_SESSION_END_REASON_DELETED
	endedIdle          = runtimev1.SessionEndReason_SESSION_END_REASON_IDLE_TIMEOUT
)

// sessionKind is what one kind of session does behind what all of them share.
type sessionKind interface {
	// write sends p toward the pod until deadline (zero is none), and stops early
	// once keep reports false. It returns how much it wrote; an error is a session
	// that takes no more input. It is called without session.mu, one call at a
	// time.
	write(p []byte, deadline time.Time, keep func() bool) (int, error)
	// hangup asks what the session runs to end; kill makes it.
	hangup()
	kill()

	// The rest is called with session.mu held and must not block.

	// describe fills in the kind's part of a status.
	describe(*runtimev1.SessionStatus)
	// frame acts on a frame of this kind from a. effective is false when the
	// session has ended or another attachment holds the seat; the kind then only
	// remembers it. It reports whether the kind's state changed.
	frame(a *attachment, req *runtimev1.AttachSessionRequest, effective bool) (changed bool, err error)
	// seated tells the kind that a took the seat, and reports as frame does.
	seated(a *attachment) (changed bool)
	// state is the frame that tells a client the kind's state after a change.
	state() *runtimev1.AttachSessionResponse
}

// session is one kept session.
//
// Concurrency: mu guards every field below it and is never held across a write
// toward the pod or a send to a client, so neither can hold up the output. The
// fields above it do not change after newSession.
type session struct {
	opened   *runtimev1.OpenSessionRequest // with the defaults filled in
	row      wire.Kind
	uid      string
	created  time.Time
	onExpire func()        // forgets the session; called without mu
	work     chan struct{} // holds one token when queue has something new
	ended    chan struct{} // closed when reason is set
	released chan struct{} // closed by release, once

	mu           sync.Mutex
	kind         sessionKind
	pid          int
	start        int64
	out          replayRing
	attachments  []*attachment // in the order they joined
	seats        []*seat       // the slice and the names never change
	lastAttached time.Time
	ending       runtimev1.SessionEndReason // why end was called, until it has ended
	reason       runtimev1.SessionEndReason // set iff the session has ended
	exit         *runtimev1.SessionExit
	timer        *time.Timer              // the idle limit while running, the exit limit after
	used         map[attachmentKey]uint64 // the last input used; never forgotten
	queue        []queued
	pending      int // bytes of input admitted and not yet answered

	gaps, refusals, unknown uint64
}

// attachmentKey names an attachment: the same id under another subject is
// another attachment.
type attachmentKey struct{ username, uid, id string }

// attachment is one client's stream. session.mu guards the fields from offset on;
// those above do not change.
type attachment struct {
	key        attachmentKey
	who        *runtimev1.SessionAttachment // as the others see it
	allowInput bool
	wake       chan struct{} // holds one token when there is something to send

	offset   uint64 // the next output byte to send
	ack      bool   // the last input used is to be acknowledged
	refused  []*runtimev1.SessionRefused
	err      error         // ends the stream when set (fail)
	failed   chan struct{} // closed when err is set
	queued   int           // its frames in session.queue, the one being written included
	kindData any           // the kind's own
	// These changed since they were last sent. Only the latest state is sent.
	newSeats                   map[*seat]bool
	newKindState, newNeighbors bool
}

func (a *attachment) notify() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// fail ends a's stream with err, also when it is blocked in a send to a client
// that does not read. The first error stands. session.mu is held.
func (a *attachment) fail(err error) {
	if a.err == nil {
		a.err = err
		close(a.failed)
	}
}

// seat is one of the kind's seats. session.mu guards holder.
type seat struct {
	name   string
	holder *attachment
}

func (st *seat) message() *runtimev1.SessionSeat {
	m := &runtimev1.SessionSeat{Name: st.name}
	if st.holder != nil {
		m.Holder = st.holder.who
	}
	return m
}

// queued is a frame of a that waits its turn: input, or a change of seat that
// follows a's own input.
type queued struct {
	a       *attachment
	in      *runtimev1.SessionInput // nil for a change of seat
	arrived time.Time
	change  func() // called with mu held
}

// newSession returns the session req asks for, not yet running (run), or the
// status error that refuses it.
func newSession(req *runtimev1.OpenSessionRequest, onExpire func(*session)) (*session, error) {
	name, err := req.SessionKind()
	if err != nil {
		return nil, err
	}
	row, ok := wire.FindKind(name)
	if !ok || name != wire.KindTerminal {
		return nil, status.Errorf(codes.Unimplemented, "session: kind %q is not supported", name)
	}
	// The shim does not know the pod's name; the daemon checks the whole one.
	if _, err := wire.SessionName("pod", req.GetContainer(), req.GetName()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	if req.GetPresenceRequired() {
		return nil, status.Error(codes.FailedPrecondition, "session: this node cannot check a proof of user presence")
	}
	if err := checkSubject(req.GetOpenedBy()); err != nil {
		return nil, err
	}
	limit := req.GetReplayBytes()
	if limit == 0 {
		limit = wire.DefaultReplayBytes
	}
	if limit > wire.MaxReplayBytes {
		return nil, status.Errorf(codes.InvalidArgument, "session: %d bytes of replay, the most is %d", limit, wire.MaxReplayBytes)
	}
	idle, err := sessionTTL("idle", req.GetIdleTtl(), wire.DefaultIdleTTL, wire.MaxIdleTTL)
	if err != nil {
		return nil, err
	}
	keep, err := sessionTTL("exit", req.GetExitTtl(), wire.DefaultExitTTL, wire.MaxExitTTL)
	if err != nil {
		return nil, err
	}
	opts, err := terminalOptions(req.GetTerminal())
	if err != nil {
		return nil, err
	}
	opened := proto.Clone(req).(*runtimev1.OpenSessionRequest)
	opened.ReplayBytes, opened.IdleTtl, opened.ExitTtl = limit, idle, keep
	opened.Options = &runtimev1.OpenSessionRequest_Terminal{Terminal: opts}

	uid := make([]byte, 16)
	_, _ = rand.Read(uid) // never fails (crypto/rand)
	s := &session{
		opened: opened, row: row, uid: hex.EncodeToString(uid), created: time.Now(),
		work: make(chan struct{}, 1), ended: make(chan struct{}), released: make(chan struct{}),
		out: replayRing{limit: limit}, used: map[attachmentKey]uint64{},
	}
	for _, st := range row.Seats {
		s.seats = append(s.seats, &seat{name: st.Name})
	}
	s.onExpire = func() { onExpire(s) }
	return s, nil
}

// sessionTTL returns the time limit d names, def when it names none.
func sessionTTL(what string, d *durationpb.Duration, def, most time.Duration) (*durationpb.Duration, error) {
	if d == nil {
		return durationpb.New(def), nil
	}
	if err := d.CheckValid(); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "session: %s limit: %v", what, err)
	}
	switch v := d.AsDuration(); {
	case v < 0 || v > most:
		return nil, status.Errorf(codes.InvalidArgument, "session: %s limit of %v, the most is %v", what, v, most)
	case v == 0:
		return durationpb.New(def), nil
	default:
		return durationpb.New(v), nil
	}
}

// checkSubject refuses a subject too long to remember.
func checkSubject(who *runtimev1.SessionSubject) error {
	if n := len(who.GetUsername()) + len(who.GetUid()); n > maxSubjectBytes {
		return status.Errorf(codes.InvalidArgument, "session: subject of %d bytes, the most is %d", n, maxSubjectBytes)
	}
	return nil
}

// run attaches what the session runs, and starts the idle limit and the
// goroutine that writes the input. That goroutine ends with the session.
func (s *session) run(kind sessionKind, pid int, start int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kind, s.pid, s.start = kind, pid, start
	s.armIdleLocked()
	go s.writeInput()
}

// armIdleLocked starts the idle limit when nobody is attached.
func (s *session) armIdleLocked() {
	if s.reason != notEnded || len(s.attachments) > 0 {
		return
	}
	var tm *time.Timer
	tm = time.AfterFunc(s.opened.GetIdleTtl().AsDuration(), func() {
		s.mu.Lock()
		idle := s.timer == tm && s.reason == notEnded && len(s.attachments) == 0
		s.mu.Unlock()
		if idle {
			s.end(endedIdle)
		}
	})
	s.timer = tm
}

// output records output. It never waits for a client.
func (s *session) output(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason != notEnded {
		return // output of a process that outlived the command
	}
	s.out.write(p)
	for _, a := range s.attachments {
		a.notify()
	}
}

// exited records the end of what the session runs, and starts the exit limit.
// Output recorded before it reaches every client before the end does. code and
// signal follow the reaper's convention: a signal death reports 128 plus the
// signal as well.
func (s *session) exited(code, signal int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reason != notEnded {
		return
	}
	s.reason = s.ending
	if s.reason == notEnded {
		s.reason = endedByCommand
	}
	if s.row.ExitStatus {
		s.exit = &runtimev1.SessionExit{ExitCode: int32(code), Signal: int32(signal), FinishedAt: timestamppb.Now()}
	}
	close(s.ended)
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(s.opened.GetExitTtl().AsDuration(), s.onExpire)
	for _, a := range s.attachments {
		a.notify()
	}
}

// release records that nothing of the session is held any more: no terminal and
// no goroutine that reads it. Until then the session counts against the
// container's limit (sessionStore). It is called once, after exited.
func (s *session) release() { close(s.released) }

// isReleased reports whether release was called.
func (s *session) isReleased() bool {
	select {
	case <-s.released:
		return true
	default:
		return false
	}
}

// end hangs the session up for reason and kills it if it still runs after
// hangupGrace. It returns when the end is recorded, or after a second grace. The
// first reason given stands.
func (s *session) end(reason runtimev1.SessionEndReason) {
	s.mu.Lock()
	if s.ending == notEnded {
		s.ending = reason
	}
	kind := s.kind
	s.mu.Unlock()
	for _, stop := range []func(){kind.hangup, kind.kill} {
		select {
		case <-s.ended:
			return
		default:
		}
		stop()
		grace := time.NewTimer(hangupGrace)
		select {
		case <-s.ended:
			grace.Stop()
			return
		case <-grace.C:
		}
	}
}

// forget stops the exit limit, whose timer would keep the output in memory.
func (s *session) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
	}
}

// status reports the session.
func (s *session) status() *runtimev1.SessionStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *session) statusLocked() *runtimev1.SessionStatus {
	st := &runtimev1.SessionStatus{
		Name: s.opened.GetName(), Uid: s.uid, PodId: s.opened.GetPodId(), Container: s.opened.GetContainer(),
		CreatedAt: timestamppb.New(s.created), OpenedBy: s.opened.GetOpenedBy(),
		ReplayBytes: s.opened.GetReplayBytes(), IdleTtl: s.opened.GetIdleTtl(), PresenceRequired: s.opened.GetPresenceRequired(),
		Phase: runtimev1.SessionPhase_SESSION_PHASE_RUNNING, EndReason: s.reason, Exit: s.exit,
		Attachments: uint32(len(s.attachments)),
		NextOffset:  s.out.next, ReplayBytesHeld: s.out.next - s.out.first, BytesDropped: s.out.first,
		Gaps: s.gaps, FramesRefused: s.refusals, FramesUnknown: s.unknown,
		Pid: int32(s.pid), StartUnixNano: s.start, Kind: s.row.Name,
	}
	if s.reason != notEnded {
		st.Phase = runtimev1.SessionPhase_SESSION_PHASE_ENDED
	}
	if !s.lastAttached.IsZero() {
		st.LastAttachedAt = timestamppb.New(s.lastAttached)
	}
	for _, t := range s.seats {
		st.Seats = append(st.Seats, t.message())
	}
	s.kind.describe(st)
	return st
}

// seat returns the kind's seat of that name, or nil.
func (s *session) seat(name string) *seat {
	for _, t := range s.seats {
		if t.name == name {
			return t
		}
	}
	return nil
}

// attach adds an attachment and returns it with the frame that opens its stream.
func (s *session) attach(start *runtimev1.AttachSessionStart) (*attachment, *runtimev1.AttachSessionResponse, error) {
	who, claim := start.GetSubject(), start.GetSeatClaim()
	if err := checkSubject(who); err != nil {
		return nil, nil, err
	}
	if err := wire.CheckAttachment(start.GetAttachmentId(), start.GetLabel()); err != nil {
		return nil, nil, status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	switch {
	case who.GetUsername() == "":
		return nil, nil, status.Error(codes.InvalidArgument, "session: a subject with a username is required")
	case start.GetAttachmentId() == "":
		return nil, nil, status.Error(codes.InvalidArgument, "session: an attachment id is required")
	case start.GetUid() == "" && start.ResumeOffset != nil:
		return nil, nil, status.Error(codes.InvalidArgument, "session: a resume offset needs the session's uid")
	}
	var wants *seat
	switch claim.GetMode() {
	case runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_UNSPECIFIED:
	case runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_IF_FREE, runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE:
		if !start.GetAllowInput() {
			return nil, nil, status.Error(codes.PermissionDenied, "session: the client may not take a seat")
		}
		if wants = s.seat(claim.GetName()); wants == nil {
			return nil, nil, status.Errorf(codes.InvalidArgument, "session: a %s has no such seat", s.row.Name)
		}
	default:
		return nil, nil, status.Errorf(codes.InvalidArgument, "session: unknown seat claim mode %d", claim.GetMode())
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	from := s.out.first
	if start.ResumeOffset != nil {
		from = start.GetResumeOffset()
	}
	if from > s.out.next {
		return nil, nil, status.Errorf(codes.OutOfRange, "session: offset %d is past the output's end, %d", from, s.out.next)
	}
	a := &attachment{
		key:        attachmentKey{who.GetUsername(), who.GetUid(), start.GetAttachmentId()},
		who:        &runtimev1.SessionAttachment{AttachmentId: start.GetAttachmentId(), Subject: who, Label: start.GetLabel()},
		allowInput: start.GetAllowInput(), wake: make(chan struct{}, 1), failed: make(chan struct{}),
		offset: from, newSeats: map[*seat]bool{},
	}
	held := map[*seat]bool{}
	if old := s.currentLocked(a.key); old != nil {
		// The same client on a new connection: the old stream is dead or about to
		// be. Its seats go to the new one, if that may hold them.
		for _, t := range s.seats {
			held[t] = t.holder == old && a.allowInput
		}
		a.kindData = old.kindData
		old.fail(status.Error(codes.Aborted, "session: the attachment moved to another stream"))
		s.removeLocked(old)
	}
	if len(s.attachments) >= wire.MaxAttachmentsPerSession {
		return nil, nil, status.Errorf(codes.ResourceExhausted, "session: %d clients are attached", len(s.attachments))
	}
	s.attachments = append(s.attachments, a)
	s.lastAttached = time.Now()
	if s.reason == notEnded {
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		for _, t := range s.seats {
			taken := t == wants && (t.holder == nil || claim.GetMode() == runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE)
			if held[t] || taken {
				s.seatLocked(t, a)
			}
		}
	}
	clear(a.newSeats) // attached states these
	a.newKindState = false
	s.neighborsLocked()
	return a, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Attached{Attached: &runtimev1.SessionAttached{
		Status: s.statusLocked(), Offset: max(from, s.out.first), LastInputSequence: s.used[a.key],
	}}}, nil
}

// detach removes a; the session runs on.
func (s *session) detach(a *attachment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removeLocked(a) {
		s.armIdleLocked()
	}
}

// removeLocked takes a off the session and frees its seats. It reports whether a
// was attached.
func (s *session) removeLocked(a *attachment) bool {
	i := slices.Index(s.attachments, a)
	if i < 0 {
		return false
	}
	s.attachments = slices.Delete(s.attachments, i, i+1)
	s.lastAttached = time.Now()
	for _, t := range s.seats {
		if t.holder == a {
			s.seatLocked(t, nil)
		}
	}
	s.neighborsLocked()
	return true
}

// currentLocked returns the attachment under key, or nil.
func (s *session) currentLocked(key attachmentKey) *attachment {
	for _, a := range s.attachments {
		if a.key == key {
			return a
		}
	}
	return nil
}

// neighborsLocked tells every client that the attachments changed.
func (s *session) neighborsLocked() {
	for _, a := range s.attachments {
		a.newNeighbors = true
		a.notify()
	}
}

// seatLocked gives t to a, or frees it when a is nil, and tells every client.
func (s *session) seatLocked(t *seat, a *attachment) {
	if t.holder == a {
		return
	}
	t.holder = a
	for _, o := range s.attachments {
		o.newSeats[t] = true
		o.notify()
	}
	if a != nil && s.reason == notEnded && s.kind.seated(a) {
		s.kindChangedLocked()
	}
}

// kindChangedLocked tells every client that the kind's state changed.
func (s *session) kindChangedLocked() {
	for _, a := range s.attachments {
		a.newKindState = true
		a.notify()
	}
}

// seatedLocked reports whether the attachment under key may send input: it holds a
// seat, or the kind has none.
func (s *session) seatedLocked(key attachmentKey) bool {
	return len(s.seats) == 0 || slices.ContainsFunc(s.seats, func(t *seat) bool {
		return t.holder != nil && t.holder.key == key
	})
}

// refuseLocked queues a refusal. A client that does not read them is dropped.
func (s *session) refuseLocked(a *attachment, r *runtimev1.SessionRefused) {
	if len(a.refused) >= maxPendingRefusals {
		a.fail(status.Error(codes.ResourceExhausted, "session: the client does not read its refusals"))
		return
	}
	if r.GetSequence() > 0 {
		s.refusals++
	}
	a.refused = append(a.refused, r)
	a.notify()
}

// enqueueLocked puts a frame behind the input being written.
func (s *session) enqueueLocked(q queued) {
	s.queue = append(s.queue, q)
	q.a.queued++
	s.pending += len(q.in.GetData())
	select {
	case s.work <- struct{}{}:
	default:
	}
}

// input admits in, which arrived at arrived, or refuses it. It never waits: a
// frame left unread in the transport would be stamped with a later arrival than
// its own.
func (s *session) input(a *attachment, in *runtimev1.SessionInput, arrived time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	refuse := func(why runtimev1.SessionRefusal) {
		s.refuseLocked(a, &runtimev1.SessionRefused{Sequence: in.GetSequence(), Reason: why})
	}
	switch {
	case !slices.Contains(s.attachments, a): // replaced meanwhile
	case !a.allowInput:
		refuse(refusedNotPermitted)
	case in.GetSequence() <= s.used[a.key]:
		a.ack = true
		a.notify()
	case s.reason != notEnded:
		refuse(refusedEnded)
	case a.queued == 0 && !s.seatedLocked(a.key):
		// Refused here, so a client without the seat cannot fill the queue.
		refuse(refusedSeatHeld)
	case s.pending+len(in.GetData()) > wire.MaxPendingInputBytes || len(s.queue) >= maxQueuedFrames:
		refuse(refusedLimit)
	default:
		s.enqueueLocked(queued{a: a, in: in, arrived: arrived})
	}
}

// writeInput writes the admitted input, one frame at a time, until the session
// has ended; what is left then is refused.
func (s *session) writeInput() {
	for last := false; !last; {
		select {
		case <-s.work:
		case <-s.ended:
			last = true
		}
		for s.writeNext() {
		}
	}
}

// writeNext takes one frame off the queue and answers it. It reports false when
// there is none.
//
// A sequence counts as used before its first byte is written, so input cut off by
// a lost connection is never written twice. One refused with nothing written does
// not count: the client may send it again on another stream.
func (s *session) writeNext() bool {
	s.mu.Lock()
	if len(s.queue) == 0 {
		s.mu.Unlock()
		return false
	}
	q := s.queue[0]
	s.queue[0] = queued{} // the array may live on
	s.queue = s.queue[1:]
	a, data, seq := q.a, q.in.GetData(), q.in.GetSequence()
	attached := slices.Contains(s.attachments, a)
	if q.in == nil {
		if attached {
			q.change()
		}
		a.queued--
		s.mu.Unlock()
		return true
	}
	defer func() {
		a.queued--
		s.pending -= len(data)
		s.mu.Unlock()
	}()

	var deadline time.Time
	if e := s.row.InputExpiry; e != 0 {
		// arrived is fixed, so the wait in the queue adds to the stated age.
		deadline = q.arrived.Add(e - time.Duration(q.in.GetAgeMillis())*time.Millisecond)
	}
	last, known := s.used[a.key]
	why := runtimev1.SessionRefusal_SESSION_REFUSAL_UNSPECIFIED
	switch {
	case !attached:
		return true // it was not used, and a new stream of this client learns so
	case seq <= last:
		a.ack = true
		a.notify()
		return true
	case s.reason != notEnded:
		why = refusedEnded
	case !s.seatedLocked(a.key):
		why = refusedSeatHeld
	case !deadline.IsZero() && !time.Now().Before(deadline):
		why = refusedStale
	case !known && len(s.used) >= wire.MaxAttachmentKeysPerSession:
		why = refusedLimit
	}
	if why != runtimev1.SessionRefusal_SESSION_REFUSAL_UNSPECIFIED {
		s.refuseLocked(a, &runtimev1.SessionRefused{Sequence: seq, Reason: why})
		return true
	}
	s.used[a.key] = seq

	kind := s.kind
	s.mu.Unlock()
	n, err := kind.write(data, deadline, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.seatedLocked(a.key)
	})
	s.mu.Lock()

	// The client may have moved to another stream; the answer goes there.
	to := s.currentLocked(a.key)
	if to == nil {
		return true
	}
	if n == len(data) {
		to.ack = true
		to.notify()
		return true
	}
	switch {
	case err != nil:
		why = refusedEnded
	case !s.seatedLocked(a.key):
		why = refusedSeatHeld
	default:
		why = refusedStale
	}
	s.refuseLocked(to, &runtimev1.SessionRefused{Sequence: seq, Reason: why, Written: uint32(n)})
	return true
}

// changeSeatLocked makes a change of seat now, or after a's own input that is
// still to be written: a client that types and then leaves its seat has the input
// typed.
func (s *session) changeSeatLocked(a *attachment, change func()) {
	if a.queued > 0 && len(s.queue) < maxQueuedFrames {
		s.enqueueLocked(queued{a: a, change: change})
		return
	}
	change()
}

// take gives a the seat called name.
func (s *session) take(a *attachment, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.attachments, a) {
		return
	}
	refuse := func(why runtimev1.SessionRefusal) {
		s.refuseLocked(a, &runtimev1.SessionRefused{Reason: why, Seat: name})
	}
	t := s.seat(name)
	switch {
	case !a.allowInput:
		refuse(refusedNotPermitted)
	case t == nil:
		refuse(refusedUnsupported)
	default:
		s.changeSeatLocked(a, func() {
			if s.reason != notEnded {
				refuse(refusedEnded)
				return
			}
			s.seatLocked(t, a)
		})
	}
}

// releaseSeat frees the seat called name if a holds it.
func (s *session) releaseSeat(a *attachment, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.seat(name)
	if t == nil || !slices.Contains(s.attachments, a) {
		return
	}
	s.changeSeatLocked(a, func() {
		if t.holder == a {
			s.seatLocked(t, nil)
		}
	})
}

// closeInput refuses to close a's input. No kind of this build can.
func (s *session) closeInput(a *attachment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuseLocked(a, &runtimev1.SessionRefused{Reason: refusedUnsupported})
}

// kindFrame passes a frame of the session's kind on.
func (s *session) kindFrame(a *attachment, req *runtimev1.AttachSessionRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.attachments, a) {
		return nil
	}
	changed, err := s.kind.frame(a, req, s.reason == notEnded && s.seatedLocked(a.key))
	if changed {
		s.kindChangedLocked()
	}
	return err
}

// next returns the frames a should send now. done reports that nothing follows
// them: the end has been sent, or err ends the stream.
func (s *session) next(a *attachment) (frames []*runtimev1.AttachSessionResponse, done bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a.err != nil {
		return nil, true, a.err
	}
	if a.newNeighbors {
		a.newNeighbors = false
		all := make([]*runtimev1.SessionAttachment, 0, len(s.attachments))
		for _, o := range s.attachments {
			all = append(all, o.who)
		}
		frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Attachments{Attachments: &runtimev1.SessionAttachments{Attachments: all}}})
	}
	for _, t := range s.seats {
		if a.newSeats[t] {
			frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Seat{Seat: t.message()}})
		}
	}
	clear(a.newSeats)
	if a.newKindState {
		a.newKindState = false
		frames = append(frames, s.kind.state())
	}
	for _, r := range a.refused {
		frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Refused{Refused: r}})
	}
	a.refused = nil
	if a.ack {
		a.ack = false
		frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Ack{Ack: &runtimev1.SessionAck{Sequence: s.used[a.key]}}})
	}
	if a.offset < s.out.first {
		s.gaps++
		frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Gap{Gap: &runtimev1.SessionGap{From: a.offset, To: s.out.first}}})
		a.offset = s.out.first
	}
	if a.offset < s.out.next {
		data := s.out.read(a.offset, maxOutputFrame)
		frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Data{Data: &runtimev1.SessionOutput{Offset: a.offset, Data: data}}})
		a.offset += uint64(len(data))
		if a.offset < s.out.next {
			a.notify()
			return frames, false, nil
		}
	}
	if s.reason != notEnded {
		frames = append(frames, &runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Exit{Exit: &runtimev1.SessionEnded{Exit: s.exit, EndReason: s.reason}}})
		return frames, true, nil
	}
	return frames, false, nil
}

// sessionStream is an attach stream as the shim serves it
// (shimv1.ContainerShim_AttachSessionServer).
type sessionStream interface {
	Context() context.Context
	Send(*runtimev1.AttachSessionResponse) error
	Recv() (*runtimev1.AttachSessionRequest, error)
}

// serve runs one client's stream until it ends, the session does, or another
// stream takes the attachment over. A client that half-closes keeps receiving.
//
// The sends run beside it, because one to a client that does not read blocks
// until the stream is over: serve returns all the same, which ends the stream and
// with it the send. So however often a client re-attaches without reading, one
// stream of its attachment is live.
func (s *session) serve(stream sessionStream, start *runtimev1.AttachSessionStart) error {
	a, first, err := s.attach(start)
	if err != nil {
		return err
	}
	defer s.detach(a)
	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)
	sent := make(chan error, 1)
	go func() { sent <- s.send(ctx, stream, a, first) }() // ends with the stream, whose end fails Send
	go func() {                                           // ends with the stream, whose end fails Recv
		receiver := wire.NewReceiver(s.row.Name, wire.ToServer)
		for {
			req, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				return
			}
			if err == nil {
				err = s.handle(a, receiver, req, time.Now())
			}
			if err != nil {
				cancel(err)
				return
			}
		}
	}()
	select {
	case err := <-sent:
		return err
	case <-a.failed:
		return a.err // set before failed is closed, and never again
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// send sends first and then what a is due, until the session has ended, a send
// fails or ctx is done.
func (s *session) send(ctx context.Context, stream sessionStream, a *attachment, first *runtimev1.AttachSessionResponse) error {
	if err := stream.Send(first); err != nil {
		return err
	}
	for {
		select {
		case <-a.wake:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		frames, done, err := s.next(a)
		for _, f := range frames {
			if err := stream.Send(f); err != nil {
				return err
			}
		}
		if done {
			return err
		}
	}
}

// handle acts on one frame after the first, which arrived at arrived. An error
// ends the stream.
func (s *session) handle(a *attachment, receiver *wire.Receiver, req *runtimev1.AttachSessionRequest, arrived time.Time) error {
	msg, err := streamMessage(req)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	_, _, known, err := receiver.Receive(msg)
	switch {
	case errors.Is(err, wire.ErrTooManyUnknownFrames):
		return status.Errorf(codes.ResourceExhausted, "session: %v", err)
	case err != nil:
		return status.Errorf(codes.InvalidArgument, "session: %v", err)
	case !known:
		s.mu.Lock()
		s.unknown++
		s.mu.Unlock()
		return nil
	}
	switch f := req.GetFrame().(type) {
	case *runtimev1.AttachSessionRequest_Data:
		s.input(a, f.Data, arrived)
	case *runtimev1.AttachSessionRequest_TakeSeat:
		s.take(a, f.TakeSeat.GetName())
	case *runtimev1.AttachSessionRequest_ReleaseSeat:
		s.releaseSeat(a, f.ReleaseSeat.GetName())
	case *runtimev1.AttachSessionRequest_CloseInput:
		s.closeInput(a)
	default:
		return s.kindFrame(a, req)
	}
	return nil
}

var (
	errBothFrames   = errors.New("a message holds a common frame and one of a kind")
	errStartTwice   = errors.New("start is only the first frame")
	errLongSeatName = errors.New("a seat's name is too long")
)

// streamMessage returns the message of the public attach stream that says what
// req says, so that one set of rules (wire.Receiver) decides what a
// client may send on either hop: the limits, the direction and what is unknown. A
// frame this build does not know becomes a message on a channel nobody owns.
func streamMessage(req *runtimev1.AttachSessionRequest) ([]byte, error) {
	if req.GetFrame() != nil && req.GetKindFrame() != nil {
		return nil, errBothFrames
	}
	control := func(typ wire.ControlType, name string) ([]byte, error) {
		if len(name) > wire.MaxLabelBytes {
			return nil, errLongSeatName // a refusal would repeat it
		}
		b, err := json.Marshal(wire.Control{Type: typ, Name: name})
		return wire.Frame(wire.ChannelControl, b), err
	}
	switch f := req.GetFrame().(type) {
	case *runtimev1.AttachSessionRequest_Start:
		return nil, errStartTwice
	case *runtimev1.AttachSessionRequest_Data:
		b, err := wire.InputFrame{
			Sequence: f.Data.GetSequence(),
			Age:      time.Duration(f.Data.GetAgeMillis()) * time.Millisecond,
			Data:     f.Data.GetData(),
		}.MarshalBinary()
		return wire.Frame(wire.ChannelInput, b), err
	case *runtimev1.AttachSessionRequest_TakeSeat:
		return control(wire.ControlTakeSeat, f.TakeSeat.GetName())
	case *runtimev1.AttachSessionRequest_ReleaseSeat:
		return control(wire.ControlReleaseSeat, f.ReleaseSeat.GetName())
	case *runtimev1.AttachSessionRequest_CloseInput:
		return control(wire.ControlCloseInput, "")
	}
	switch req.GetTerminal().GetFrame().(type) {
	case *runtimev1.TerminalFrame_Resize:
		return wire.Frame(wire.ChannelResize, nil), nil // the kind checks the size
	case *runtimev1.TerminalFrame_Resized:
		return control(wire.ControlSize, "")
	}
	return wire.Frame(unknownChannel, nil), nil
}

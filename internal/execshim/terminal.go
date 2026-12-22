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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"
	terminalv1alpha1 "k3sm.io/apis/terminal/v1alpha1"
)

// A terminal session belongs to the resident shim, not to a stream: the shim
// holds the pty's master, the recent output, the viewers and the exit status, so
// a session runs on with no viewer attached and across a restart of the daemon.
// It ends with its command, its container, its idle limit or EndTerminal.
//
// This file is the session itself, over the terminalPTY seam; terminal_darwin.go
// serves it.

const (
	// maxTerminals bounds the sessions one shim holds, ended ones included.
	maxTerminals = 16
	// maxTerminalBytes bounds the scrollback all of them may keep.
	maxTerminalBytes = 64 << 20
	// maxTerminalViewers bounds one session's viewers.
	maxTerminalViewers = 64
	// maxTerminalOutput is the most output one frame carries.
	maxTerminalOutput = 32 << 10
	// maxInputHistory bounds the attachment ids whose last input number a session
	// remembers.
	maxInputHistory = 256
	// maxPendingRefusals bounds the refusals a viewer may leave unread.
	maxPendingRefusals = 256
	// inputQueue is how many frames may wait behind one being typed. Input past it
	// is refused at once.
	inputQueue = 64
	// hangupGrace is how long a session has between SIGHUP and SIGKILL.
	hangupGrace = 2 * time.Second
)

// terminalPTY is the terminal and the process on it.
type terminalPTY interface {
	// Type writes p to the terminal's input until deadline, and stops early once
	// keep reports false. It returns how much it wrote; an error is a terminal
	// that takes no more input.
	Type(p []byte, deadline time.Time, keep func() bool) (int, error)
	// SetSize sets the terminal's size.
	SetSize(size *runtimev1.TerminalSize) error
	// Hangup asks the session's process group to end; Kill makes it.
	Hangup()
	Kill()
}

// terminal is one session.
//
// Concurrency: mu guards every field below it and is never held across a write
// to the pty or a send to a viewer, so neither can hold up the output. typing is
// held while input is written, and taken before mu.
type terminal struct {
	name, uid        string
	command          []string
	created          time.Time
	idleTTL, exitTTL time.Duration
	presence         bool
	onExpire         func() // forgets the session; called without mu

	typing sync.Mutex

	mu      sync.Mutex
	pty     terminalPTY
	pid     int
	start   int64
	size    *runtimev1.TerminalSize
	out     scrollback
	viewers []*terminalViewer
	writer  *terminalViewer
	exit    *shimv1.ExitStatus
	ended   chan struct{} // closed when exit is set
	timer   *time.Timer   // the idle limit while running, the exit limit after
	typed   map[string]uint64
	typedBy []string // typed's keys, oldest first
}

// terminalViewer is one attachment. terminal.mu guards every field but id, who,
// allowInput and wake.
type terminalViewer struct {
	id         string
	who        *shimv1.TerminalViewer // id with the names shown to the others
	allowInput bool
	size       *runtimev1.TerminalSize
	wake       chan struct{} // holds one token when there is something to send

	offset   uint64 // the next output byte to send
	acked    uint64 // the last input handled, sent when ack is set
	ack      bool
	refused  []*shimv1.TerminalInputRefused
	replaced bool // another stream took over this attachment id
	// These changed since they were last sent. Only the latest state is sent.
	newWriter, newSize, newViewers bool
}

func (v *terminalViewer) notify() {
	select {
	case v.wake <- struct{}{}:
	default:
	}
}

// newTerminal returns the session req asks for, not yet running (run).
func newTerminal(req *shimv1.OpenTerminalRequest, onExpire func(*terminal)) (*terminal, error) {
	if req.GetName() == "" || len(req.GetCommand()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "terminal: a name and a command are required")
	}
	limit := req.GetScrollbackBytes()
	if limit == 0 {
		limit = terminalv1alpha1.DefaultScrollbackBytes
	}
	if limit > terminalv1alpha1.MaxScrollbackBytes {
		return nil, status.Errorf(codes.InvalidArgument, "terminal: %d bytes of scrollback, the most is %d", limit, terminalv1alpha1.MaxScrollbackBytes)
	}
	idle, keep := req.GetIdleTtl().AsDuration(), req.GetExitTtl().AsDuration()
	if idle < 0 || keep < 0 {
		return nil, status.Error(codes.InvalidArgument, "terminal: a time limit is negative")
	}
	if keep == 0 {
		keep = terminalv1alpha1.DefaultExitTTL
	}
	size, err := checkSize(req.GetSize())
	if err != nil {
		return nil, err
	}
	if size == nil {
		size = &runtimev1.TerminalSize{Width: terminalv1alpha1.DefaultColumns, Height: terminalv1alpha1.DefaultRows}
	}
	uid := make([]byte, 16)
	_, _ = rand.Read(uid) // never fails (crypto/rand)
	t := &terminal{
		name: req.GetName(), uid: hex.EncodeToString(uid), command: slices.Clone(req.GetCommand()),
		created: time.Now(), idleTTL: idle, exitTTL: keep, presence: req.GetPresenceRequired(),
		size: size, out: scrollback{limit: limit}, ended: make(chan struct{}), typed: map[string]uint64{},
	}
	t.onExpire = func() { onExpire(t) }
	return t, nil
}

// checkSize returns s, nil for an unset or zero one, or an error for a size a
// terminal cannot have.
func checkSize(s *runtimev1.TerminalSize) (*runtimev1.TerminalSize, error) {
	w, h := s.GetWidth(), s.GetHeight()
	switch {
	case w == 0 && h == 0:
		return nil, nil
	case w == 0 || h == 0 || w > 1<<16-1 || h > 1<<16-1:
		return nil, status.Errorf(codes.InvalidArgument, "terminal: size %d by %d", w, h)
	}
	return &runtimev1.TerminalSize{Width: w, Height: h}, nil
}

// run attaches the started process and arms the idle limit.
func (t *terminal) run(pty terminalPTY, pid int, start int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pty, t.pid, t.start = pty, pid, start
	t.armIdleLocked()
}

// armIdleLocked starts the idle limit when no viewer is attached.
func (t *terminal) armIdleLocked() {
	if t.idleTTL == 0 || t.exit != nil || len(t.viewers) > 0 {
		return
	}
	var tm *time.Timer
	tm = time.AfterFunc(t.idleTTL, func() {
		t.mu.Lock()
		idle := t.timer == tm && t.exit == nil && len(t.viewers) == 0
		t.mu.Unlock()
		if idle {
			t.end()
		}
	})
	t.timer = tm
}

// output records output. It never waits for a viewer.
func (t *terminal) output(p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.exit != nil {
		return // output of a process that outlived the command
	}
	t.out.write(p)
	for _, v := range t.viewers {
		v.notify()
	}
}

// exited records the command's exit and starts the exit limit. Output recorded
// before it reaches every viewer before the exit does.
func (t *terminal) exited(code, signal int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.exit != nil {
		return
	}
	t.exit = &shimv1.ExitStatus{ExitCode: int32(code), Signal: int32(signal), FinishedAt: timestamppb.Now()}
	close(t.ended)
	if t.timer != nil {
		t.timer.Stop()
	}
	t.timer = time.AfterFunc(t.exitTTL, t.onExpire)
	for _, v := range t.viewers {
		v.notify()
	}
}

// end hangs the session up and kills it if it is still running after
// hangupGrace. It returns when the exit is recorded, or after a second grace.
func (t *terminal) end() {
	t.mu.Lock()
	pty := t.pty
	t.mu.Unlock()
	if pty == nil {
		return
	}
	for _, stop := range []func(){pty.Hangup, pty.Kill} {
		select {
		case <-t.ended:
			return
		default:
		}
		stop()
		grace := time.NewTimer(hangupGrace)
		select {
		case <-t.ended:
			grace.Stop()
			return
		case <-grace.C:
		}
	}
}

// status reports the session.
func (t *terminal) status() *shimv1.TerminalStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusLocked()
}

func (t *terminal) statusLocked() *shimv1.TerminalStatus {
	st := &shimv1.TerminalStatus{
		Name: t.name, Uid: t.uid, Pid: int32(t.pid), StartUnixNano: t.start,
		CreatedAt: timestamppb.New(t.created), Command: t.command, Size: t.size,
		ScrollbackBytes: t.out.limit, FirstOffset: t.out.first, NextOffset: t.out.next,
		Viewers: uint32(len(t.viewers)), PresenceRequired: t.presence, Exit: t.exit,
	}
	if t.idleTTL > 0 {
		st.IdleTtl = durationpb.New(t.idleTTL)
	}
	if t.writer != nil {
		st.Writer = t.writer.who
	}
	return st
}

// attach adds a viewer and returns it with the frames that open its stream.
func (t *terminal) attach(start *shimv1.AttachTerminalStart) (*terminalViewer, []*shimv1.AttachTerminalResponse, error) {
	size, err := checkSize(start.GetSize())
	switch {
	case err != nil:
		return nil, nil, err
	case start.GetAttachmentId() == "":
		return nil, nil, status.Error(codes.InvalidArgument, "terminal: an attachment id is required")
	case start.GetUid() == "" && start.ResumeOffset != nil:
		return nil, nil, status.Error(codes.InvalidArgument, "terminal: a resume offset needs the session's uid")
	case start.GetClaim() != shimv1.TerminalWriterClaim_TERMINAL_WRITER_CLAIM_UNSPECIFIED && !start.GetAllowInput():
		return nil, nil, status.Error(codes.PermissionDenied, "terminal: the viewer may not type")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if start.GetUid() != "" && start.GetUid() != t.uid {
		return nil, nil, status.Errorf(codes.FailedPrecondition, "terminal: session %q is another instance", t.name)
	}
	from := t.out.first
	if start.ResumeOffset != nil {
		from = start.GetResumeOffset()
	}
	if from > t.out.next {
		return nil, nil, status.Errorf(codes.OutOfRange, "terminal: offset %d is past the output's end, %d", from, t.out.next)
	}
	v := &terminalViewer{
		id:         start.GetAttachmentId(),
		who:        &shimv1.TerminalViewer{AttachmentId: start.GetAttachmentId(), Subject: start.GetSubject(), Label: start.GetLabel()},
		allowInput: start.GetAllowInput(), size: size, wake: make(chan struct{}, 1), offset: from,
	}
	hadSeat := false
	for _, old := range t.viewers {
		if old.id == v.id {
			// The same client on a new connection: the old stream is dead or about
			// to be. The seat goes with the id, if the new stream may hold it.
			hadSeat = t.writer == old
			old.replaced = true
			old.notify()
			t.removeLocked(old)
			break
		}
	}
	if len(t.viewers) >= maxTerminalViewers {
		return nil, nil, status.Errorf(codes.ResourceExhausted, "terminal: %d viewers are attached", len(t.viewers))
	}
	t.viewers = append(t.viewers, v)
	if t.exit == nil && t.timer != nil {
		t.timer.Stop()
		t.timer = nil
	}
	claim := hadSeat && v.allowInput
	switch start.GetClaim() {
	case shimv1.TerminalWriterClaim_TERMINAL_WRITER_CLAIM_IF_FREE:
		claim = claim || t.writer == nil
	case shimv1.TerminalWriterClaim_TERMINAL_WRITER_CLAIM_TAKE:
		claim = true
	}
	if claim && t.exit == nil {
		t.seatLocked(v)
	}
	v.newWriter, v.newSize = false, false // attached states both
	t.viewersLocked()
	return v, []*shimv1.AttachTerminalResponse{{Frame: &shimv1.AttachTerminalResponse_Attached{Attached: &shimv1.TerminalAttached{
		Status: t.statusLocked(), Offset: max(from, t.out.first), LastInputSequence: t.typed[v.id],
	}}}}, nil
}

// detach removes v; the session runs on.
func (t *terminal) detach(v *terminalViewer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.removeLocked(v)
	t.armIdleLocked()
}

func (t *terminal) removeLocked(v *terminalViewer) {
	i := slices.Index(t.viewers, v)
	if i < 0 {
		return
	}
	t.viewers = slices.Delete(t.viewers, i, i+1)
	if t.writer == v {
		t.seatLocked(nil)
	}
	t.viewersLocked()
}

// viewersLocked tells every viewer the list of them changed.
func (t *terminal) viewersLocked() {
	for _, o := range t.viewers {
		o.newViewers = true
		o.notify()
	}
}

// seatLocked gives the writer seat to v, or frees it, tells every viewer, and
// gives the terminal the new writer's size.
func (t *terminal) seatLocked(v *terminalViewer) {
	if t.writer == v {
		return
	}
	t.writer = v
	for _, o := range t.viewers {
		o.newWriter = true
		o.notify()
	}
	if v != nil {
		t.resizeLocked(v.size)
	}
}

// resizeLocked sets the terminal's size. The ioctl never blocks.
func (t *terminal) resizeLocked(size *runtimev1.TerminalSize) {
	if size == nil || t.exit != nil || t.pty == nil ||
		(size.GetWidth() == t.size.GetWidth() && size.GetHeight() == t.size.GetHeight()) {
		return
	}
	if t.pty.SetSize(size) != nil {
		return // the terminal keeps the size it reports
	}
	t.size = size
	for _, o := range t.viewers {
		o.newSize = true
		o.notify()
	}
}

// resize records v's size and applies it when v is the writer.
func (t *terminal) resize(v *terminalViewer, s *runtimev1.TerminalSize) error {
	size, err := checkSize(s)
	if err != nil || size == nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	v.size = size
	if t.writer == v {
		t.resizeLocked(size)
	}
	return nil
}

// take gives v the seat.
func (t *terminal) take(v *terminalViewer) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	switch {
	case !slices.Contains(t.viewers, v): // detached or replaced meanwhile
	case !v.allowInput:
		return t.refuseLocked(v, 0, shimv1.TerminalRefusal_TERMINAL_REFUSAL_NOT_PERMITTED, 0)
	case t.exit != nil:
		return t.refuseLocked(v, 0, shimv1.TerminalRefusal_TERMINAL_REFUSAL_ENDED, 0)
	default:
		t.seatLocked(v)
	}
	return nil
}

// release frees the seat if v holds it.
func (t *terminal) release(v *terminalViewer) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.writer == v {
		t.seatLocked(nil)
	}
}

// refuse tells v its input seq had no effect.
func (t *terminal) refuse(v *terminalViewer, seq uint64, why shimv1.TerminalRefusal) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.refuseLocked(v, seq, why, 0)
}

// refuseLocked queues a refusal, or reports a viewer that does not read them.
func (t *terminal) refuseLocked(v *terminalViewer, seq uint64, why shimv1.TerminalRefusal, written int) error {
	if len(v.refused) >= maxPendingRefusals {
		return status.Error(codes.ResourceExhausted, "terminal: the viewer does not read its refusals")
	}
	v.refused = append(v.refused, &shimv1.TerminalInputRefused{Sequence: seq, Reason: why, Written: uint32(written)})
	v.notify()
	return nil
}

// holds reports whether v holds the seat.
func (t *terminal) holds(v *terminalViewer) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.writer == v
}

// input types in, which arrived at arrived, and answers it with an
// acknowledgement or a refusal. The number counts as handled before the first
// byte is written: a frame cut off by a lost connection is never typed twice.
func (t *terminal) input(v *terminalViewer, in *shimv1.TerminalInput, arrived time.Time) error {
	seq := in.GetSequence()
	if seq == 0 || len(in.GetData()) > terminalv1alpha1.MaxInputBytes {
		return status.Errorf(codes.InvalidArgument, "terminal: input number %d of %d bytes", seq, len(in.GetData()))
	}
	// The deadline covers the wait for an earlier writer's input as well.
	deadline := arrived.Add(terminalv1alpha1.MaxInputAge - time.Duration(in.GetAgeMillis())*time.Millisecond)
	t.typing.Lock()
	defer t.typing.Unlock()

	t.mu.Lock()
	why := shimv1.TerminalRefusal_TERMINAL_REFUSAL_UNSPECIFIED
	switch {
	case !v.allowInput:
		why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_NOT_PERMITTED
	case seq <= t.typed[v.id]:
		v.acked, v.ack = t.typed[v.id], true
		v.notify()
		t.mu.Unlock()
		return nil
	case t.exit != nil:
		why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_ENDED
	case t.writer != v:
		why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_WRITER_HELD
	case !time.Now().Before(deadline):
		why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_STALE
	}
	if v.allowInput {
		t.handledLocked(v.id, seq)
	}
	if why != shimv1.TerminalRefusal_TERMINAL_REFUSAL_UNSPECIFIED {
		defer t.mu.Unlock()
		return t.refuseLocked(v, seq, why, 0)
	}
	pty := t.pty
	t.mu.Unlock()

	n, err := pty.Type(in.GetData(), deadline, func() bool { return t.holds(v) })

	t.mu.Lock()
	defer t.mu.Unlock()
	why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_STALE
	switch {
	case n == len(in.GetData()):
		v.acked, v.ack = seq, true
		v.notify()
		return nil
	case err != nil:
		why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_ENDED
	case t.writer != v:
		why = shimv1.TerminalRefusal_TERMINAL_REFUSAL_WRITER_HELD
	}
	return t.refuseLocked(v, seq, why, n)
}

// handledLocked remembers seq as id's last handled input.
func (t *terminal) handledLocked(id string, seq uint64) {
	if _, ok := t.typed[id]; !ok {
		if len(t.typedBy) >= maxInputHistory {
			delete(t.typed, t.typedBy[0])
			t.typedBy = t.typedBy[1:]
		}
		t.typedBy = append(t.typedBy, id)
	}
	t.typed[id] = seq
}

// next returns the frames v should send now. done reports that nothing follows
// them: the exit has been sent, or another stream took the attachment over.
func (t *terminal) next(v *terminalViewer) (frames []*shimv1.AttachTerminalResponse, done bool, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if v.replaced {
		return nil, true, status.Error(codes.Aborted, "terminal: the attachment moved to another stream")
	}
	if v.newViewers {
		v.newViewers = false
		all := make([]*shimv1.TerminalViewer, 0, len(t.viewers))
		for _, o := range t.viewers {
			all = append(all, o.who)
		}
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_Viewers{Viewers: &shimv1.TerminalViewers{Viewers: all}}})
	}
	if v.newWriter {
		v.newWriter = false
		w := &shimv1.TerminalViewer{}
		if t.writer != nil {
			w = t.writer.who
		}
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_Writer{Writer: w}})
	}
	if v.newSize {
		v.newSize = false
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_Resized{Resized: t.size}})
	}
	for _, r := range v.refused {
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_InputRefused{InputRefused: r}})
	}
	v.refused = nil
	if v.ack {
		v.ack = false
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_InputAck{InputAck: &shimv1.TerminalInputAck{Sequence: v.acked}}})
	}
	if v.offset < t.out.first {
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_Gap{Gap: &shimv1.TerminalGap{From: v.offset, To: t.out.first}}})
		v.offset = t.out.first
	}
	if v.offset < t.out.next {
		data := t.out.read(v.offset, maxTerminalOutput)
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_Output{Output: &shimv1.TerminalOutput{Offset: v.offset, Data: data}}})
		v.offset += uint64(len(data))
		if v.offset < t.out.next {
			v.notify()
			return frames, false, nil
		}
	}
	if t.exit != nil {
		frames = append(frames, &shimv1.AttachTerminalResponse{Frame: &shimv1.AttachTerminalResponse_Exit{Exit: t.exit}})
		return frames, true, nil
	}
	return frames, false, nil
}

// terminalStream is an attach stream as the shim serves it
// (shimv1.ContainerShim_AttachTerminalServer).
type terminalStream interface {
	Context() context.Context
	Send(*shimv1.AttachTerminalResponse) error
	Recv() (*shimv1.AttachTerminalRequest, error)
}

// serve runs one viewer's stream until it ends, the session does, or another
// stream takes the attachment over. A viewer that half-closes keeps watching.
func (t *terminal) serve(stream terminalStream, start *shimv1.AttachTerminalStart) error {
	v, frames, err := t.attach(start)
	if err != nil {
		return err
	}
	defer t.detach(v)
	ctx, cancel := context.WithCancelCause(stream.Context())
	defer cancel(nil)
	type arrival struct {
		req *shimv1.AttachTerminalRequest
		at  time.Time
	}
	queue := make(chan arrival, inputQueue)
	go func() {
		defer close(queue)
		// It never waits for the queue: a frame left unread in the transport would
		// be stamped with a later arrival than its own.
		for {
			req, err := stream.Recv()
			if err != nil {
				if !errors.Is(err, io.EOF) {
					cancel(err)
				}
				return
			}
			select {
			case queue <- arrival{req: req, at: time.Now()}:
				continue
			default:
			}
			if in := req.GetInput(); in != nil {
				err = t.refuse(v, in.GetSequence(), shimv1.TerminalRefusal_TERMINAL_REFUSAL_STALE)
			} else {
				err = t.handle(v, req, time.Now())
			}
			if err != nil {
				cancel(err)
				return
			}
		}
	}()
	go func() {
		for a := range queue {
			if ctx.Err() != nil {
				return
			}
			if err := t.handle(v, a.req, a.at); err != nil {
				cancel(err)
				return
			}
		}
	}()
	for {
		for _, f := range frames {
			if err := stream.Send(f); err != nil {
				return err
			}
		}
		select {
		case <-v.wake:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		var done bool
		if frames, done, err = t.next(v); done {
			for _, f := range frames {
				if err := stream.Send(f); err != nil {
					return err
				}
			}
			return err
		}
	}
}

// handle acts on one frame after the first. A frame kind this build does not
// know is skipped.
func (t *terminal) handle(v *terminalViewer, req *shimv1.AttachTerminalRequest, at time.Time) error {
	switch f := req.GetFrame().(type) {
	case *shimv1.AttachTerminalRequest_Start:
		return status.Error(codes.InvalidArgument, "terminal: start is only the first frame")
	case *shimv1.AttachTerminalRequest_Input:
		return t.input(v, f.Input, at)
	case *shimv1.AttachTerminalRequest_Resize:
		return t.resize(v, f.Resize)
	case *shimv1.AttachTerminalRequest_TakeWriter:
		return t.take(v)
	case *shimv1.AttachTerminalRequest_ReleaseWriter:
		t.release(v)
	}
	return nil
}

// terminals is the shim's sessions by name.
type terminals struct {
	mu     sync.Mutex
	m      map[string]*terminal
	closed bool
}

// open starts t and registers it, or refuses a taken name or a full shim. It
// holds the lock across start, so a registered session is always a started one
// and shutdown misses none.
func (ts *terminals) open(t *terminal, start func() error) error {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.closed {
		return status.Error(codes.FailedPrecondition, "terminal: the container has exited")
	}
	if _, ok := ts.m[t.name]; ok {
		return status.Errorf(codes.AlreadyExists, "terminal: session %q exists", t.name)
	}
	kept := t.out.limit
	for _, o := range ts.m {
		kept += o.out.limit // never changes
	}
	if len(ts.m) >= maxTerminals || kept > maxTerminalBytes {
		return status.Errorf(codes.ResourceExhausted, "terminal: the container holds %d sessions", len(ts.m))
	}
	if err := start(); err != nil {
		return err
	}
	if ts.m == nil {
		ts.m = map[string]*terminal{}
	}
	ts.m[t.name] = t
	return nil
}

// remove forgets t.
func (ts *terminals) remove(t *terminal) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.m[t.name] == t {
		delete(ts.m, t.name)
	}
}

// get returns the session called name, and refuses another instance than uid
// when that is set.
func (ts *terminals) get(name, uid string) (*terminal, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t := ts.m[name]
	if t == nil {
		return nil, status.Errorf(codes.NotFound, "terminal: no session %q", name)
	}
	if uid != "" && uid != t.uid {
		return nil, status.Errorf(codes.FailedPrecondition, "terminal: session %q is another instance", name)
	}
	return t, nil
}

// all returns the sessions ordered by name.
func (ts *terminals) all() []*terminal {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]*terminal, 0, len(ts.m))
	for _, t := range ts.m {
		out = append(out, t)
	}
	slices.SortFunc(out, func(a, b *terminal) int { return cmp.Compare(a.name, b.name) })
	return out
}

// statuses reports every session, running and ended.
func (ts *terminals) statuses() []*shimv1.TerminalStatus {
	var out []*shimv1.TerminalStatus
	for _, t := range ts.all() {
		out = append(out, t.status())
	}
	return out
}

// shutdown refuses new sessions and ends every one held: the container is gone.
func (ts *terminals) shutdown() {
	ts.mu.Lock()
	ts.closed = true
	ts.mu.Unlock()
	var wg sync.WaitGroup
	for _, t := range ts.all() {
		wg.Go(t.end)
	}
	wg.Wait()
}

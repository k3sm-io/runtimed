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

package runtime

import (
	"cmp"
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// Kept sessions: a command in a container's context that runs on with no client
// attached. The session is the resident shim's (internal/execshim, session.go).
// This daemon resolves the pod and the command, opens the pty, hands both ends
// over and bridges the streams. It keeps no session: a restarted daemon of the
// same build that re-attaches the pod serves the same ones from the shims. A
// daemon of another build re-attaches no pod, so its sessions end with it.
//
// What a session leaves running when it ends is this daemon's to kill: the shim is
// confined and may signal its own children only (trackSession). So is the record
// of the end, since the shim has no log (sessionEnded).
//
// The caller has authorized the user. The subject of an attachment and opened_by
// are the caller's word, passed on as given.

func init() {
	noteShimSessions = noteKeptSessions
	adoptShimSessions = adoptKeptSessions
	endShimSessions = endKeptSessions
}

// OpenSession starts a kept session. The command is resolved as an Exec's is.
func (r *Runtime) OpenSession(ctx context.Context, req *runtimev1.OpenSessionRequest) (*runtimev1.OpenSessionResponse, error) {
	kind, err := req.SessionKind()
	if err != nil {
		return nil, err
	}
	if kind != wire.KindTerminal {
		return nil, status.Errorf(codes.Unimplemented, "session: kind %q is not supported", kind)
	}
	p, cp, conn, err := r.sessionShim(req.GetPodId(), req.GetContainer())
	if err != nil {
		return nil, err
	}
	// The shim checks the rest of the request. These are checked here because it
	// does not know the pod's name, and before the command is resolved.
	if _, err := wire.SessionName(p.box.GetName(), req.GetContainer(), req.GetName()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	command := req.GetTerminal().GetCommand()
	if len(command) == 0 {
		return nil, status.Error(codes.InvalidArgument, "session: a terminal needs a command")
	}
	if err := wire.CheckCommand(command); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	resolved, err := r.resolveExecCommand(ctx, p, cp.spec, command)
	if err != nil {
		return nil, err
	}
	r.ensurePodUserDirLinks(p.box)
	master, slave, err := execsession.OpenPTY()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "session: allocate a terminal: %v", err)
	}
	defer func() {
		_, _ = master.Close(), slave.Close() // the shim holds its own copies
	}()
	st, err := conn.OpenTerminalSession(ctx, master, slave, resolved[0], req)
	if err != nil {
		return nil, sessionError(err)
	}
	k := r.trackSession(p, conn, st)
	if !p.keepSession(k) {
		// The pod began to stop meanwhile, after it listed its sessions.
		_, _ = conn.EndSession(context.WithoutCancel(ctx), &runtimev1.EndSessionRequest{
			PodId: req.GetPodId(), Container: cp.name, Name: st.GetName(), Uid: st.GetUid()})
		return nil, status.Errorf(codes.FailedPrecondition, "session: pod %s is being deleted", req.GetPodId())
	}
	// Never the command: it may hold a secret.
	r.log.Info("session opened", "pod", st.GetPodId(), "container", st.GetContainer(),
		"session", st.GetName(), "uid", st.GetUid(), "kind", st.GetKind())
	go r.awaitSessionEnd(p, cp.proc, conn, k)
	return &runtimev1.OpenSessionResponse{Status: st}, nil
}

// AttachSession bridges a client's stream to the shim, frame for frame. The shim
// enforces what a client may send.
//
// One stream of an attachment is bridged. The one that takes an attachment over
// ends the stream before it here too, because that one may be blocked in a send to
// a client that does not read, and would not learn that the shim let go of it.
func (r *Runtime) AttachSession(stream runtimev1.Runtime_AttachSessionServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "session: the first frame must be start")
	}
	p, _, conn, err := r.sessionShim(start.GetPodId(), start.GetContainer())
	if err != nil {
		return err
	}
	ctx, end := context.WithCancelCause(stream.Context())
	defer end(nil) // detaches the client at the shim, however this returns
	b := &bridge{end: end}
	key := bridgeKey{container: start.GetContainer(), session: start.GetName(),
		username: start.GetSubject().GetUsername(), uid: start.GetSubject().GetUid(), id: start.GetAttachmentId()}
	if !p.openBridge(key, b) {
		return status.Error(codes.Unavailable, "session: the attachment is being opened on another stream")
	}
	defer p.closeBridge(key, b)
	// failed is err as the client learns it: why the stream was ended here, if it was.
	failed := func(err error) error {
		if cause := context.Cause(ctx); cause != nil {
			return cause
		}
		return err
	}
	opening := time.AfterFunc(supervisor.ShimSessionTimeout, func() {
		end(status.Error(codes.DeadlineExceeded, "session: the container's shim did not answer"))
	})
	defer opening.Stop()
	sc, err := conn.AttachSession(ctx)
	if err != nil {
		return failed(sessionError(err))
	}
	if err := sc.Send(first); err != nil && !errors.Is(err, io.EOF) {
		return failed(sessionError(err))
	}
	// The shim answers once it has accepted the attachment, or refuses it; only
	// then may this stream end the one before it.
	attached, err := sc.Recv()
	if err != nil {
		return failed(sessionError(err))
	}
	opening.Stop()
	p.settleBridge(key, b)

	go func() { // ends with stream, whose end fails Recv
		for {
			req, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				_ = sc.CloseSend() // the client may go on receiving
				return
			}
			if err != nil {
				end(err)
				return
			}
			if sc.Send(req) != nil {
				return // the sends below learn why
			}
		}
	}()
	sent := make(chan error, 1)
	go func() { // ends with stream, whose end fails Send, or with ctx
		for resp := attached; ; {
			if err := stream.Send(resp); err != nil {
				sent <- err
				return
			}
			var err error
			if resp, err = sc.Recv(); errors.Is(err, io.EOF) {
				sent <- nil
				return
			} else if err != nil {
				sent <- sessionError(err)
				return
			}
		}
	}()
	select {
	case err := <-sent:
		if err == nil {
			return nil
		}
		return failed(err)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// EndSession ends a session and forgets it.
func (r *Runtime) EndSession(ctx context.Context, req *runtimev1.EndSessionRequest) (*runtimev1.EndSessionResponse, error) {
	p, _, conn, err := r.sessionShim(req.GetPodId(), req.GetContainer())
	if err != nil {
		return nil, err
	}
	st, err := conn.EndSession(ctx, req)
	if err != nil {
		return nil, sessionError(err)
	}
	r.sessionEnded(p, st.GetUid(), st.GetEndReason(), false)
	return &runtimev1.EndSessionResponse{Status: st}, nil
}

// ListSessions asks the shims, all at once. When the request names a pod, a shim
// that does not answer fails the call, because its sessions may be running; over
// the whole node its sessions are left out with a warning, so one shim cannot
// hide every other pod's.
func (r *Runtime) ListSessions(ctx context.Context, req *runtimev1.ListSessionsRequest) (*runtimev1.ListSessionsResponse, error) {
	podID, container := req.GetPodId(), req.GetContainer()
	var pods []*pod
	switch {
	case podID == "" && container != "":
		return nil, status.Error(codes.InvalidArgument, "session: a container needs its pod")
	case podID != "":
		p, ok := r.lookupPod(podID)
		if !ok {
			return nil, status.Errorf(codes.NotFound, "pod %s not found", podID)
		}
		if container != "" && !p.isVM() && r.findContainer(p, container) == nil {
			return nil, status.Errorf(codes.NotFound, "container %s not found in pod %s", container, podID)
		}
		pods = append(pods, p)
	default:
		r.mu.Lock()
		for _, p := range r.pods {
			pods = append(pods, p)
		}
		r.mu.Unlock()
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var sessions []*runtimev1.SessionStatus
	var failed error
	for _, p := range pods {
		for _, c := range p.sessionShims(container) {
			wg.Go(func() {
				st, err := c.conn.Status(ctx)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					failed = err
					r.log.Warn("a container's resident shim did not list its sessions",
						"pod", p.box.GetPodId(), "container", c.name, "err", err)
					return
				}
				sessions = append(sessions, st.GetSessions()...)
			})
		}
	}
	wg.Wait()
	if failed != nil && podID != "" {
		return nil, status.Errorf(codes.Unavailable, "session: a container's shim did not answer: %v", failed)
	}
	slices.SortFunc(sessions, func(a, b *runtimev1.SessionStatus) int {
		return cmp.Or(cmp.Compare(a.GetPodId(), b.GetPodId()), cmp.Compare(a.GetContainer(), b.GetContainer()), cmp.Compare(a.GetName(), b.GetName()))
	})
	return &runtimev1.ListSessionsResponse{Sessions: sessions}, nil
}

// sessionShim returns the shim that holds a container's sessions. UNIMPLEMENTED is
// kept for an unknown kind, so no refusal here uses it.
func (r *Runtime) sessionShim(podID, container string) (*pod, *containerProc, *supervisor.ShimConn, error) {
	if container == "" {
		return nil, nil, nil, status.Error(codes.InvalidArgument, "session: a container is required")
	}
	if p, ok := r.lookupPod(podID); ok && p.isVM() {
		return nil, nil, nil, status.Error(codes.FailedPrecondition, "session: a vm pod holds no sessions")
	}
	p, cp, err := r.lookupContainer(podID, container)
	if err != nil {
		return nil, nil, nil, err
	}
	if cp.execRefusal != nil {
		return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "session: %v", cp.execRefusal)
	}
	if cp.proc != nil && !procDone(cp.proc) {
		if conn := cp.proc.Shim(); conn != nil {
			return p, cp, conn, nil
		}
	}
	return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "session: container %s is not running", container)
}

// sessionError passes a shim's status error on, and reports any other failure as
// a shim that could not be reached.
func sessionError(err error) error {
	if _, ok := status.FromError(err); ok {
		return err
	}
	return status.Errorf(codes.Unavailable, "session: reach the container's shim: %v", err)
}

// namedShim is a live container's shim.
type namedShim struct {
	name string
	conn *supervisor.ShimConn
}

// sessionShims returns the shims of p's live containers, or of the one called
// container when that is set.
func (p *pod) sessionShims(container string) []namedShim {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []namedShim
	for _, cp := range p.containers {
		if cp.proc == nil || procDone(cp.proc) || (container != "" && cp.name != container) {
			continue
		}
		if conn := cp.proc.Shim(); conn != nil {
			out = append(out, namedShim{cp.name, conn})
		}
	}
	return out
}

const (
	// sessionReasonWait bounds how long the shim is asked why a session whose
	// command has exited ended. It records that once the last output is in.
	sessionReasonWait = 5 * time.Second
	// sessionReasonPoll is the pause between two such questions.
	sessionReasonPoll = 100 * time.Millisecond
)

// podSessionState is the pod's session state in a build that keeps sessions;
// nosession.go declares it for one that does not. pod.mu guards every field.
type podSessionState struct {
	// execSessions are the live session processes of the pod's containers, by
	// exact instance: the shim-hosted exec sessions (endSessionWithStream
	// registers and retires each) and the leaders of the kept ones
	// (noteSessionLocked). DeletePod ends every one still listed.
	execSessions map[execSession]struct{}
	// keptSessions is nil until sessionsLocked first makes it.
	keptSessions *podSessions
}

// podSessions is what this daemon knows of a pod's kept sessions
// (podSessionState.keptSessions). pod.mu guards it.
type podSessions struct {
	live    map[string]*keptSession // by uid, until the end is logged
	bridges map[bridgeKey]*bridgeSlot
}

// sessionsLocked returns p's podSessions. Caller holds p.mu.
func (p *pod) sessionsLocked() *podSessions {
	if p.keptSessions == nil {
		p.keptSessions = &podSessions{live: map[string]*keptSession{}, bridges: map[bridgeKey]*bridgeSlot{}}
	}
	return p.keptSessions
}

// bridgeKey names an attachment of a pod's session, as the shim does.
type bridgeKey struct{ container, session, username, uid, id string }

// bridge is one client's stream through this daemon. end ends it, also when it is
// blocked in a send.
type bridge struct{ end context.CancelCauseFunc }

// bridgeSlot holds an attachment's stream and the one that is taking it over. There
// is at most one of each, so a client that re-attaches and never reads costs no
// more than that.
type bridgeSlot struct{ live, opening *bridge }

// openBridge claims the attachment for b, or reports that another stream is
// just being opened for it.
func (p *pod) openBridge(key bridgeKey, b *bridge) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	bridges := p.sessionsLocked().bridges
	slot := bridges[key]
	if slot == nil {
		slot = &bridgeSlot{}
		bridges[key] = slot
	}
	if slot.opening != nil {
		return false
	}
	slot.opening = b
	return true
}

// settleBridge makes b, which openBridge admitted, the attachment's stream and
// ends the one it replaces.
func (p *pod) settleBridge(key bridgeKey, b *bridge) {
	p.mu.Lock()
	slot := p.sessionsLocked().bridges[key]
	old := slot.live
	slot.live, slot.opening = b, nil
	p.mu.Unlock()
	if old != nil {
		old.end(status.Error(codes.Aborted, "session: the attachment moved to another stream"))
	}
}

// closeBridge lets go of b. The slot may be gone: a stream that took b's place may
// have closed first.
func (p *pod) closeBridge(key bridgeKey, b *bridge) {
	p.mu.Lock()
	defer p.mu.Unlock()
	bridges := p.sessionsLocked().bridges
	slot := bridges[key]
	if slot == nil {
		return
	}
	if slot.live == b {
		slot.live = nil
	}
	if slot.opening == b {
		slot.opening = nil
	}
	if *slot == (bridgeSlot{}) {
		delete(bridges, key)
	}
}

// keptSession is a session whose end this daemon has yet to log. It does not
// change after trackSession.
type keptSession struct {
	name, uid, container, kind string
	leader                     execSession         // zero when it could not be identified
	proc                       *supervisor.Process // the leader, its tree tracked; nil with a zero leader
}

// trackSession returns the session st reports. Its leader is adopted as a pod's
// process is, so the leader's exit is observed and what descends from it is killed
// by the sweep that ends a container's process tree (supervisor.TrackTree): a
// background job in a group of its own, or a process that called setsid. A process
// that left the group and lost its parent between two reads of the process table is
// in no such tree; the pod's descendant sweep finds it by its policy.
func (r *Runtime) trackSession(p *pod, conn *supervisor.ShimConn, st *runtimev1.SessionStatus) *keptSession {
	k := &keptSession{name: st.GetName(), uid: st.GetUid(), container: st.GetContainer(), kind: st.GetKind()}
	start, ok := r.sessionStart(conn, st)
	if !ok {
		return k
	}
	proc, err := supervisor.AdoptProcess(p.supCtx, r.adoptWaiter, int(st.GetPid()))
	if err != nil {
		r.log.Warn("cannot watch a session's process", "pod", st.GetPodId(), "container", k.container,
			"session", k.name, "uid", k.uid, "err", err)
		return k
	}
	r.trackTree(p.supCtx, proc)
	k.leader, k.proc = execSession{pid: int(st.GetPid()), start: start}, proc
	return k
}

// sessionStart returns the start time of the session's leader, and false when its
// pid cannot be shown to name it still. A confined shim may be unable to read the
// time and report 0; the leader is then known as the shim's own child, which it is
// until the shim reaps it.
func (r *Runtime) sessionStart(conn *supervisor.ShimConn, st *runtimev1.SessionStatus) (int64, bool) {
	pid := int(st.GetPid())
	if pid <= 1 {
		return 0, false
	}
	if want := st.GetStartUnixNano(); want != 0 {
		start, ok := r.procStart(pid)
		return want, ok && start == want
	}
	if r.procTable == nil {
		return 0, false
	}
	entries, _ := r.procTable()
	for _, e := range entries {
		if e.Pid == pid {
			return e.StartUnixNano, e.Ppid == conn.Identity().Pid
		}
	}
	return 0, false
}

// keepSession lists k as live, and its process with p's exec sessions, for
// endExecSessions. It reports false, and lists nothing, when p is stopping.
func (p *pod) keepSession(k *keptSession) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopping {
		return false
	}
	p.sessionsLocked().live[k.uid] = k
	p.noteSessionLocked(k.leader)
	return true
}

func (p *pod) noteSessionLocked(leader execSession) {
	if leader.pid <= 1 {
		return
	}
	if p.execSessions == nil {
		p.execSessions = map[execSession]struct{}{}
	}
	p.execSessions[leader] = struct{}{}
}

// awaitSessionEnd waits for k to end, kills what it left running and logs the
// end. container is the container's process, whose shim holds k's terminal: when
// it is gone, k is ended here. It returns at once when supervision stops, since the
// session then runs on, or ends with the pod (endKeptSessions).
func (r *Runtime) awaitSessionEnd(p *pod, container *supervisor.Process, conn *supervisor.ShimConn, k *keptSession) {
	if k.proc != nil {
		select {
		case <-k.proc.Done():
		case <-container.Done():
			if p.supCtx.Err() != nil {
				return
			}
			supervisor.EndExecSession(k.leader.pid, k.leader.start, r.procStart, r.signalGroup, execSessionGrace)
			<-k.proc.Done() // or the end of p.supCtx
		}
		if _, _, err := k.proc.Wait(context.WithoutCancel(p.supCtx)); err != nil && !errors.Is(err, supervisor.ErrExitUnknown) {
			return // not seen to exit
		}
		// The exit swept the tree already, unless it came before the tracking.
		k.proc.KillTree()
	}
	reason, gone := r.sessionEndReason(p.supCtx, container, conn, k.uid)
	r.sessionEnded(p, k.uid, reason, gone)
}

// sessionEndReason asks the shim why a session whose command has exited ended.
// gone reports that the container's process is gone and the shim with it.
func (r *Runtime) sessionEndReason(ctx context.Context, container *supervisor.Process, conn *supervisor.ShimConn, uid string) (reason runtimev1.SessionEndReason, gone bool) {
	limit := time.NewTimer(sessionReasonWait)
	defer limit.Stop()
	tick := time.NewTicker(sessionReasonPoll)
	defer tick.Stop()
	for {
		if st, err := conn.Status(ctx); err == nil {
			i := slices.IndexFunc(st.GetSessions(), func(s *runtimev1.SessionStatus) bool { return s.GetUid() == uid })
			if i < 0 { // EndSession made the shim forget it
				return runtimev1.SessionEndReason_SESSION_END_REASON_DELETED, false
			}
			if s := st.GetSessions()[i]; s.GetPhase() == runtimev1.SessionPhase_SESSION_PHASE_ENDED {
				return s.GetEndReason(), false
			}
		}
		select {
		case <-container.Done():
			return runtimev1.SessionEndReason_SESSION_END_REASON_UNSPECIFIED, ctx.Err() == nil
		case <-ctx.Done():
			return runtimev1.SessionEndReason_SESSION_END_REASON_UNSPECIFIED, false
		case <-limit.C:
			return runtimev1.SessionEndReason_SESSION_END_REASON_UNSPECIFIED, false
		case <-tick.C:
		}
	}
}

// sessionEnded logs the end of the live session uid, once: whoever learns of it
// first takes it off the list. reason is the shim's, which knows neither of the
// pod's delete nor of its OOM kill; gone is sessionEndReason's.
func (r *Runtime) sessionEnded(p *pod, uid string, reason runtimev1.SessionEndReason, gone bool) {
	p.mu.Lock()
	s := p.sessionsLocked()
	k, ok := s.live[uid]
	if !ok {
		p.mu.Unlock()
		return
	}
	delete(s.live, uid)
	delete(p.execSessions, k.leader)
	if gone {
		reason = runtimev1.SessionEndReason_SESSION_END_REASON_CONTAINER_EXITED
	}
	switch reason {
	case runtimev1.SessionEndReason_SESSION_END_REASON_UNSPECIFIED, runtimev1.SessionEndReason_SESSION_END_REASON_CONTAINER_EXITED:
		if p.stopping {
			reason = runtimev1.SessionEndReason_SESSION_END_REASON_DELETED
		} else if p.oomKilled && reason == runtimev1.SessionEndReason_SESSION_END_REASON_CONTAINER_EXITED {
			reason = runtimev1.SessionEndReason_SESSION_END_REASON_OOM_KILLED
		}
	}
	p.mu.Unlock()
	r.log.Info("session ended", "pod", p.box.GetPodId(), "container", k.container,
		"session", k.name, "uid", k.uid, "kind", k.kind, "reason", reason.String())
}

// adoptKeptSessions is adoptShimSessions: it tracks the sessions that a daemon
// before this one opened. One that has ended already is not logged here, since that
// daemon may have done so.
func adoptKeptSessions(r *Runtime, p *pod, cp *containerProc, st *shimv1.StatusResponse) {
	conn := cp.proc.Shim()
	if conn == nil {
		return
	}
	for _, s := range st.GetSessions() {
		if s.GetPhase() != runtimev1.SessionPhase_SESSION_PHASE_RUNNING {
			continue
		}
		if k := r.trackSession(p, conn, s); p.keepSession(k) {
			go r.awaitSessionEnd(p, cp.proc, conn, k)
		}
	}
}

// noteKeptSessions is noteShimSessions. It asks the shims, because a session may
// have ended, or its process may not have been identified, since it was listed.
func noteKeptSessions(ctx context.Context, r *Runtime, p *pod) {
	ctx = context.WithoutCancel(ctx) // a pod's stop outlives its caller
	var wg sync.WaitGroup
	for _, c := range p.sessionShims("") {
		wg.Go(func() {
			st, err := c.conn.Status(ctx)
			if err != nil {
				// The pod's descendant sweep is left to find them.
				r.log.Warn("could not list a container's kept sessions before the pod's stop",
					"pod", p.box.GetPodId(), "container", c.name, "err", err)
				return
			}
			for _, s := range st.GetSessions() {
				if s.GetPhase() == runtimev1.SessionPhase_SESSION_PHASE_ENDED {
					r.sessionEnded(p, s.GetUid(), s.GetEndReason(), false)
					continue
				}
				if start, ok := r.sessionStart(c.conn, s); ok {
					p.mu.Lock()
					p.noteSessionLocked(execSession{pid: int(s.GetPid()), start: start})
					p.mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
}

// endKeptSessions is endShimSessions: it kills what the pod's sessions left
// running and logs the end of each.
func endKeptSessions(r *Runtime, p *pod) {
	p.mu.Lock()
	var live []*keptSession
	for _, k := range p.sessionsLocked().live {
		live = append(live, k)
	}
	p.mu.Unlock()
	var wg sync.WaitGroup
	for _, k := range live {
		wg.Go(func() {
			if k.proc != nil {
				k.proc.KillTree()
			}
			r.sessionEnded(p, k.uid, runtimev1.SessionEndReason_SESSION_END_REASON_DELETED, false)
		})
	}
	wg.Wait()
}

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

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"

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
// The caller has authorized the user. The subject of an attachment and opened_by
// are the caller's word, passed on as given.

func init() { noteShimSessions = noteKeptSessions }

// OpenSession starts a kept session. The command is resolved as an Exec's is.
func (r *Runtime) OpenSession(ctx context.Context, req *runtimev1.OpenSessionRequest) (*runtimev1.OpenSessionResponse, error) {
	kind, err := req.SessionKind()
	if err != nil {
		return nil, err
	}
	if kind != connectv1alpha1.KindTerminal {
		return nil, status.Errorf(codes.Unimplemented, "session: kind %q is not supported", kind)
	}
	p, cp, conn, err := r.sessionShim(req.GetPodId(), req.GetContainer())
	if err != nil {
		return nil, err
	}
	// The shim checks the rest of the request. These are checked here because it
	// does not know the pod's name, and before the command is resolved.
	if _, err := connectv1alpha1.SessionName(p.box.GetName(), req.GetContainer(), req.GetName()); err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "session: %v", err)
	}
	command := req.GetTerminal().GetCommand()
	if len(command) == 0 {
		return nil, status.Error(codes.InvalidArgument, "session: a terminal needs a command")
	}
	if err := connectv1alpha1.CheckCommand(command); err != nil {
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
	if !p.keepSession(st) {
		// The pod began to stop meanwhile, after it listed its sessions.
		_, _ = conn.EndSession(context.WithoutCancel(ctx), &runtimev1.EndSessionRequest{
			PodId: req.GetPodId(), Container: cp.name, Name: st.GetName(), Uid: st.GetUid()})
		return nil, status.Errorf(codes.FailedPrecondition, "session: pod %s is being deleted", req.GetPodId())
	}
	// Never the command: it may hold a secret.
	r.log.Info("session opened", "pod", st.GetPodId(), "container", st.GetContainer(),
		"session", st.GetName(), "uid", st.GetUid(), "kind", st.GetKind())
	return &runtimev1.OpenSessionResponse{Status: st}, nil
}

// AttachSession bridges a client's stream to the shim, frame for frame. The shim
// enforces what a client may send.
func (r *Runtime) AttachSession(stream runtimev1.Runtime_AttachSessionServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil {
		return status.Error(codes.InvalidArgument, "session: the first frame must be start")
	}
	_, _, conn, err := r.sessionShim(start.GetPodId(), start.GetContainer())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel() // detaches the client at the shim, however this returns
	sc, err := conn.AttachSession(ctx)
	if err != nil {
		return sessionError(err)
	}
	if err := sc.Send(first); err != nil && !errors.Is(err, io.EOF) {
		return sessionError(err)
	}
	go func() { // ends with stream, whose end fails Recv
		for {
			req, err := stream.Recv()
			if errors.Is(err, io.EOF) {
				_ = sc.CloseSend() // the client may go on receiving
				return
			}
			if err != nil {
				cancel()
				return
			}
			if sc.Send(req) != nil {
				return // the loop below learns why
			}
		}
	}()
	for {
		resp, err := sc.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return sessionError(err)
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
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
	p.mu.Lock()
	delete(p.execSessions, execSession{pid: int(st.GetPid()), start: st.GetStartUnixNano()})
	p.mu.Unlock()
	r.log.Info("session ended", "pod", st.GetPodId(), "container", st.GetContainer(),
		"session", st.GetName(), "uid", st.GetUid(), "kind", st.GetKind(), "reason", st.GetEndReason().String())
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

// keepSession lists a running session's process with p's exec sessions, for
// endExecSessions. It reports false, and lists nothing, when p is stopping.
func (p *pod) keepSession(st *runtimev1.SessionStatus) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopping {
		return false
	}
	p.noteSessionLocked(st)
	return true
}

func (p *pod) noteSessionLocked(st *runtimev1.SessionStatus) {
	if st.GetPhase() != runtimev1.SessionPhase_SESSION_PHASE_RUNNING || st.GetPid() <= 1 {
		return
	}
	if p.execSessions == nil {
		p.execSessions = map[execSession]struct{}{}
	}
	p.execSessions[execSession{pid: int(st.GetPid()), start: st.GetStartUnixNano()}] = struct{}{}
}

// noteKeptSessions is noteShimSessions. It asks the shims, because a daemon that
// re-attached the pod did not open its sessions.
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
			p.mu.Lock()
			defer p.mu.Unlock()
			for _, s := range st.GetSessions() {
				p.noteSessionLocked(s)
			}
		})
	}
	wg.Wait()
}

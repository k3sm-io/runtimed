//go:build k3sm_flag_pod_connect && darwin && cgo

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
	"os"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/supervisor"
)

// lastFramesGrace bounds how long the shim's exit waits for clients to read the
// end of a session that ended with the container.
const lastFramesGrace = time.Second

func init() { newShimExtension = func() shimExtension { return &sessionStore{} } }

func (st *sessionStore) addStatus(resp *shimv1.StatusResponse) { resp.Sessions = st.statuses() }

// containerExited ends every session and gives the clients lastFramesGrace to
// read the end.
func (st *sessionStore) containerExited() {
	st.shutdown()
	for deadline := time.Now().Add(lastFramesGrace); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if !slices.ContainsFunc(st.statuses(), func(s *runtimev1.SessionStatus) bool { return s.GetAttachments() > 0 }) {
			return
		}
	}
}

// keptSessions returns the shim's session store once container has been checked
// to be its own.
func (s *shimServer) keptSessions(container string) (*sessionStore, error) {
	if err := s.assert(container); err != nil {
		return nil, err
	}
	st, ok := s.ext.(*sessionStore)
	if !ok {
		return nil, status.Error(codes.Internal, "session: the shim holds no session store")
	}
	return st, nil
}

// OpenSession starts a session on the pty the daemon handed over: both ends, so
// nothing about the session needs the daemon again. The command starts as an exec
// session's does (sessionCommand).
func (s *shimServer) OpenSession(ctx context.Context, req *runtimev1.OpenSessionRequest) (*runtimev1.OpenSessionResponse, error) {
	st, err := s.keptSessions(req.GetContainer())
	if err != nil {
		return nil, err
	}
	md, _ := metadata.FromIncomingContext(ctx)
	take := func(kind byte, key string) *os.File {
		if v := md.Get(key); len(v) == 1 {
			return s.handoffs.take(kind, v[0])
		}
		return nil
	}
	master := take(supervisor.HandoffPtyMaster, supervisor.ShimPtyMasterTokenKey)
	slave := take(supervisor.HandoffPty, supervisor.ShimPtyTokenKey)
	defer func() {
		if slave != nil {
			_ = slave.Close() // the command holds its own copy
		}
		if master != nil {
			_ = master.Close()
		}
	}()
	sess, err := newSession(req, st.remove)
	if err != nil {
		return nil, err
	}
	if master == nil || slave == nil {
		return nil, status.Error(codes.FailedPrecondition, "session: no handed-off terminal for this call")
	}
	argv := slices.Clone(sess.opened.GetTerminal().GetCommand())
	if v := md.Get(supervisor.ShimProgramKey); len(v) == 1 && v[0] != "" {
		argv[0] = v[0]
	}
	err = st.open(sess, func() error {
		if s.reaped.Load() {
			return errContainerExited
		}
		// The session outlives this call, so its command does not run under ctx.
		cmd, release, err := s.sessionCommandEnv(context.Background(), argv, terminalEnv(s.spec.Env))
		if err != nil {
			return status.Errorf(codes.Internal, "session: %v", err)
		}
		defer release()
		if err := startTerminal(sess, cmd, master, slave, s.trackSession, s.untrackSession); err != nil {
			return status.Errorf(codes.Internal, "session: start the terminal: %v", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	master = nil // the session's
	return &runtimev1.OpenSessionResponse{Status: sess.status()}, nil
}

// trackSession lists a session's pid with the exec sessions', which the shim
// kills when it exits; untrackSession takes it off.
func (s *shimServer) trackSession(pid int) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	s.sessions[pid] = struct{}{}
}

func (s *shimServer) untrackSession(pid int) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	delete(s.sessions, pid)
}

// AttachSession serves one client (session.serve).
func (s *shimServer) AttachSession(stream shimv1.ContainerShim_AttachSessionServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	start := first.GetStart()
	if start == nil || first.GetKindFrame() != nil {
		return status.Error(codes.InvalidArgument, "session: the first frame must be start, alone")
	}
	st, err := s.keptSessions(start.GetContainer())
	if err != nil {
		return err
	}
	sess, err := st.get(start.GetName(), start.GetUid())
	if err != nil {
		return err
	}
	return sess.serve(stream, start)
}

// EndSession ends a session and forgets it.
func (s *shimServer) EndSession(_ context.Context, req *runtimev1.EndSessionRequest) (*runtimev1.EndSessionResponse, error) {
	st, err := s.keptSessions(req.GetContainer())
	if err != nil {
		return nil, err
	}
	sess, err := st.get(req.GetName(), req.GetUid())
	if err != nil {
		return nil, err
	}
	sess.end(endedByDelete)
	report := sess.status()
	if report.GetPhase() != runtimev1.SessionPhase_SESSION_PHASE_ENDED {
		return nil, status.Errorf(codes.DeadlineExceeded, "session: %q did not end", req.GetName())
	}
	st.remove(sess)
	return &runtimev1.EndSessionResponse{Status: report}, nil
}

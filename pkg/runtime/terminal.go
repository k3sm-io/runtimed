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
	"context"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

// Terminal sessions: a command on a terminal in a container's context that runs
// on with no viewer attached. The session is the resident shim's (internal/
// execshim, terminal.go). This daemon opens the pty, hands both ends over and
// keeps nothing, so a restarted daemon that re-attaches the pod serves the same
// sessions (TestTerminalSurvivesTheDaemon). A daemon of another build re-attaches
// no pod: the pod is created afresh and its sessions end with it.
//
// Like AttachPod these are methods of the concrete Runtime and not RPCs of the
// Runtime service: only the in-process node calls them, after it has authorized
// the user. They are off unless Config.TerminalSessions is set.

// OpenTerminal starts a session in a container and returns its status. The
// command is resolved as an Exec's is.
func (r *Runtime) OpenTerminal(ctx context.Context, podID, container string, req *shimv1.OpenTerminalRequest) (*shimv1.TerminalStatus, error) {
	p, cp, conn, err := r.terminalShim(podID, container)
	if err != nil {
		return nil, err
	}
	if len(req.GetCommand()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "terminal: a command is required")
	}
	cmdv, err := r.resolveExecCommand(ctx, p, cp.spec, req.GetCommand())
	if err != nil {
		return nil, err
	}
	r.ensurePodUserDirLinks(p.box)
	master, slave, err := execsession.OpenPTY()
	if err != nil {
		return nil, status.Errorf(codes.Internal, "terminal: %v", err)
	}
	defer func() {
		_, _ = master.Close(), slave.Close() // the shim holds its own copies
	}()
	return conn.OpenTerminal(ctx, master, slave, &shimv1.OpenTerminalRequest{
		Name: req.GetName(), Command: cmdv, Size: req.GetSize(), ScrollbackBytes: req.GetScrollbackBytes(),
		IdleTtl: req.GetIdleTtl(), ExitTtl: req.GetExitTtl(), PresenceRequired: req.GetPresenceRequired(),
	})
}

// AttachTerminal opens a viewer's stream to a container's sessions. The caller
// sends the start frame, whose container it fills in as well, and ends the stream
// by ending ctx.
func (r *Runtime) AttachTerminal(ctx context.Context, podID, container string) (shimv1.ContainerShim_AttachTerminalClient, error) {
	_, _, conn, err := r.terminalShim(podID, container)
	if err != nil {
		return nil, err
	}
	return conn.AttachTerminal(ctx)
}

// ListTerminals returns a container's sessions, running and ended.
func (r *Runtime) ListTerminals(ctx context.Context, podID, container string) ([]*shimv1.TerminalStatus, error) {
	_, _, conn, err := r.terminalShim(podID, container)
	if err != nil {
		return nil, err
	}
	st, err := conn.Status(ctx)
	return st.GetTerminals(), err
}

// EndTerminal ends a session, and only the instance uid when that is set.
func (r *Runtime) EndTerminal(ctx context.Context, podID, container, name, uid string) (*shimv1.TerminalStatus, error) {
	_, _, conn, err := r.terminalShim(podID, container)
	if err != nil {
		return nil, err
	}
	return conn.EndTerminal(ctx, name, uid)
}

// terminalShim returns the shim that serves a container's sessions.
func (r *Runtime) terminalShim(podID, container string) (*pod, *containerProc, *supervisor.ShimConn, error) {
	if !r.cfg.TerminalSessions {
		return nil, nil, nil, status.Error(codes.Unimplemented, "terminal sessions are off on this node")
	}
	if p, ok := r.lookupPod(podID); ok && p.isVM() {
		return nil, nil, nil, status.Error(codes.Unimplemented, "terminal sessions run in native pods only")
	}
	p, cp, err := r.lookupContainer(podID, container)
	if err != nil {
		return nil, nil, nil, err
	}
	if cp.execRefusal != nil {
		return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "terminal: %v", cp.execRefusal)
	}
	if cp.proc != nil {
		if conn := cp.proc.Shim(); conn != nil {
			return p, cp, conn, nil
		}
	}
	return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "terminal: container %s is not running", container)
}

// noteTerminals lists p's running terminal sessions with its exec sessions, for
// endExecSessions. Each leads its own group outside the pod's, and a killed shim
// takes only the terminal away from it.
func (r *Runtime) noteTerminals(ctx context.Context, p *pod) {
	if !r.cfg.TerminalSessions {
		return
	}
	p.mu.Lock()
	var conns []*supervisor.ShimConn
	for _, cp := range p.containers {
		if cp.proc != nil && !procDone(cp.proc) && cp.proc.Shim() != nil {
			conns = append(conns, cp.proc.Shim())
		}
	}
	p.mu.Unlock()
	for _, conn := range conns {
		st, err := conn.Status(ctx)
		if err != nil {
			continue // the pod's descendant sweep is left to find them
		}
		p.mu.Lock()
		for _, t := range st.GetTerminals() {
			if t.GetExit() != nil || t.GetPid() <= 1 {
				continue
			}
			if p.execSessions == nil {
				p.execSessions = map[execSession]struct{}{}
			}
			p.execSessions[execSession{pid: int(t.GetPid()), start: t.GetStartUnixNano()}] = struct{}{}
		}
		p.mu.Unlock()
	}
}

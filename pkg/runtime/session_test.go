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
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	connectv1alpha1 "k3sm.io/apis/connect/v1alpha1"
	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/supervisor"
)

// fakeSessionShim is a fakeShim that also plays the session RPCs. The state that
// a real shim holds is what the test puts in sessions.
type fakeSessionShim struct {
	*fakeShim
	down atomic.Bool // Status fails

	smu      sync.Mutex // guards the fields below
	sessions []*runtimev1.SessionStatus
	opened   *runtimev1.OpenSessionRequest
	program  string
	pty      bool // both ends of a pty were handed over
	started  *runtimev1.AttachSessionStart
	ended    []*runtimev1.EndSessionRequest
}

func (f *fakeSessionShim) Status(ctx context.Context, req *shimv1.StatusRequest) (*shimv1.StatusResponse, error) {
	if f.down.Load() {
		return nil, status.Error(codes.Unavailable, "down")
	}
	st, err := f.fakeShim.Status(ctx, req)
	if err != nil {
		return nil, err
	}
	f.smu.Lock()
	defer f.smu.Unlock()
	st.Sessions = f.sessions
	return st, nil
}

func (f *fakeSessionShim) OpenSession(ctx context.Context, req *runtimev1.OpenSessionRequest) (*runtimev1.OpenSessionResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	one := func(key string) string {
		if v := md.Get(key); len(v) == 1 {
			return v[0]
		}
		return ""
	}
	f.mu.Lock()
	master := f.handed[string(supervisor.HandoffPtyMaster)+one(supervisor.ShimPtyMasterTokenKey)]
	slave := f.handed[string(supervisor.HandoffPty)+one(supervisor.ShimPtyTokenKey)]
	f.mu.Unlock()
	f.smu.Lock()
	defer f.smu.Unlock()
	f.opened, f.program, f.pty = req, one(supervisor.ShimProgramKey), master != nil && slave != nil
	return &runtimev1.OpenSessionResponse{Status: keptStatus(req.GetName(), runtimev1.SessionPhase_SESSION_PHASE_RUNNING, 4321)}, nil
}

// AttachSession answers start, sends each input back as output, and ends with
// a status of its own when the client is done sending.
func (f *fakeSessionShim) AttachSession(stream shimv1.ContainerShim_AttachSessionServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	f.smu.Lock()
	f.started = first.GetStart()
	f.smu.Unlock()
	if err := stream.Send(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Attached{Attached: &runtimev1.SessionAttached{Offset: 9}}}); err != nil {
		return err
	}
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return status.Error(codes.Aborted, "moved")
		}
		if err != nil {
			return err
		}
		if err := stream.Send(&runtimev1.AttachSessionResponse{Frame: &runtimev1.AttachSessionResponse_Data{Data: &runtimev1.SessionOutput{Data: req.GetData().GetData()}}}); err != nil {
			return err
		}
	}
}

func (f *fakeSessionShim) EndSession(_ context.Context, req *runtimev1.EndSessionRequest) (*runtimev1.EndSessionResponse, error) {
	f.smu.Lock()
	defer f.smu.Unlock()
	f.ended = append(f.ended, req)
	return &runtimev1.EndSessionResponse{Status: keptStatus(req.GetName(), runtimev1.SessionPhase_SESSION_PHASE_ENDED, 4321)}, nil
}

func keptStatus(name string, phase runtimev1.SessionPhase, pid int32) *runtimev1.SessionStatus {
	return &runtimev1.SessionStatus{Name: name, Uid: "uid-" + name, PodId: "p1", Container: "main",
		Kind: connectv1alpha1.KindTerminal, Phase: phase, Pid: pid, StartUnixNano: 99}
}

// sessionWorld is a runtime that holds pod p1, whose container main runs beside
// shim.
func sessionWorld(t *testing.T) (*Runtime, *pod, *fakeSessionShim) {
	t.Helper()
	const pgid, start, child, cstart = 100, int64(5000), 101, int64(5500)
	shim := &fakeSessionShim{fakeShim: &fakeShim{pid: pgid, start: start, child: child, cstart: cstart}}
	starts := map[int]int64{pgid: start, child: cstart}
	rt := newTestRuntime(t, Deps{
		ProcGroup: fakeGroups{members: map[int][]supervisor.ProcMember{pgid: {mem(pgid, start), mem(child, cstart)}}}.inspect,
		ProcStartTime: func(pid int) (int64, bool) {
			v, ok := starts[pid]
			return v, ok
		},
		AdoptedWaiter: unknownExitWaiter{newBlockingWaiter()},
		ShimDialer:    &claimDialer{pid: pgid},
		SignalGroup:   func(int, os.Signal) error { return nil },
	})
	seedRecord(t, rt, attachableRecord(t, rt, podProcRecord{PodID: "p1", Container: "main", Pgid: pgid, StartUnixNano: start,
		ShimDir: serveShim(t, shim), ChildPid: child, ChildStartUnixNano: cstart}))
	if _, err := rt.AttachPod(context.Background(), hostBinBox(rt, "p1")); err != nil {
		t.Fatalf("AttachPod: %v", err)
	}
	t.Cleanup(func() { _, _ = rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: "p1"}) })
	p, ok := rt.lookupPod("p1")
	if !ok {
		t.Fatal("the pod is not registered")
	}
	return rt, p, shim
}

func sessionRequest() *runtimev1.OpenSessionRequest {
	return &runtimev1.OpenSessionRequest{PodId: "p1", Container: "main", Name: "shell",
		OpenedBy: &runtimev1.SessionSubject{Username: "ann"},
		Options:  &runtimev1.OpenSessionRequest_Terminal{Terminal: &runtimev1.TerminalOptions{Command: []string{"/bin/sh", "-l"}}}}
}

// listed returns the session processes the pod's stop would end.
func listed(p *pod) []execSession {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []execSession
	for s := range p.execSessions {
		out = append(out, s)
	}
	return out
}

func TestOpenSession(t *testing.T) {
	rt, p, shim := sessionWorld(t)
	req := sessionRequest()
	resp, err := rt.OpenSession(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if st := resp.GetStatus(); st.GetName() != "shell" || st.GetUid() != "uid-shell" {
		t.Errorf("status = %v, want the shim's", st)
	}
	shim.smu.Lock()
	opened, program, pty := shim.opened, shim.program, shim.pty
	shim.smu.Unlock()
	if !proto.Equal(opened, req) {
		t.Errorf("the shim was asked for %v, want the request as given: %v", opened, req)
	}
	if program != "/bin/sh" || !pty {
		t.Errorf("program %q, both pty ends handed over %v", program, pty)
	}
	if got := listed(p); !slices.Equal(got, []execSession{{pid: 4321, start: 99}}) {
		t.Errorf("sessions the pod's stop ends = %v", got)
	}
	if _, err := rt.EndSession(context.Background(), &runtimev1.EndSessionRequest{PodId: "p1", Container: "main", Name: "shell"}); err != nil {
		t.Fatal(err)
	}
	if got := listed(p); len(got) != 0 {
		t.Errorf("after the end the pod still lists %v", got)
	}
}

func TestOpenSessionRefusals(t *testing.T) {
	rt, _, shim := sessionWorld(t)
	for _, tc := range []struct {
		name string
		edit func(*runtimev1.OpenSessionRequest)
		want codes.Code
	}{
		{"no kind", func(r *runtimev1.OpenSessionRequest) { r.Options = nil }, codes.Unimplemented},
		{"no such pod", func(r *runtimev1.OpenSessionRequest) { r.PodId = "p2" }, codes.NotFound},
		{"no container", func(r *runtimev1.OpenSessionRequest) { r.Container = "" }, codes.InvalidArgument},
		{"no such container", func(r *runtimev1.OpenSessionRequest) { r.Container = "side" }, codes.NotFound},
		{"a name that is no label", func(r *runtimev1.OpenSessionRequest) { r.Name = "A" }, codes.InvalidArgument},
		{"no command", func(r *runtimev1.OpenSessionRequest) { r.GetTerminal().Command = nil }, codes.InvalidArgument},
		{"too long a command", func(r *runtimev1.OpenSessionRequest) {
			r.GetTerminal().Command = []string{strings.Repeat("a", connectv1alpha1.MaxCommandBytes+1)}
		}, codes.InvalidArgument},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := sessionRequest()
			tc.edit(req)
			if _, err := rt.OpenSession(context.Background(), req); status.Code(err) != tc.want {
				t.Errorf("%v, want %v", err, tc.want)
			}
		})
	}
	shim.smu.Lock()
	defer shim.smu.Unlock()
	if shim.opened != nil {
		t.Errorf("a refused request reached the shim: %v", shim.opened)
	}
}

// TestOpenSessionInAStoppingPod ends a session that started after the pod listed
// its sessions: nothing else would.
func TestOpenSessionInAStoppingPod(t *testing.T) {
	rt, p, shim := sessionWorld(t)
	p.mu.Lock()
	p.stopping = true
	p.mu.Unlock()
	if _, err := rt.OpenSession(context.Background(), sessionRequest()); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("OpenSession: %v", err)
	}
	shim.smu.Lock()
	defer shim.smu.Unlock()
	if len(shim.ended) != 1 || shim.ended[0].GetUid() != "uid-shell" {
		t.Errorf("ended %v, want the session that was opened", shim.ended)
	}
}

// TestNoteKeptSessions lists the running sessions of a pod whose sessions
// another daemon opened, and no ended one, whose pid may name another process.
func TestNoteKeptSessions(t *testing.T) {
	rt, p, shim := sessionWorld(t)
	shim.smu.Lock()
	shim.sessions = []*runtimev1.SessionStatus{
		keptStatus("a", runtimev1.SessionPhase_SESSION_PHASE_RUNNING, 700),
		keptStatus("b", runtimev1.SessionPhase_SESSION_PHASE_ENDED, 701),
	}
	shim.smu.Unlock()
	noteShimSessions(context.Background(), rt, p)
	if got := listed(p); !slices.Equal(got, []execSession{{pid: 700, start: 99}}) {
		t.Errorf("listed %v, want the running session alone", got)
	}
}

func TestListSessions(t *testing.T) {
	rt, _, shim := sessionWorld(t)
	shim.smu.Lock()
	shim.sessions = []*runtimev1.SessionStatus{
		keptStatus("b", runtimev1.SessionPhase_SESSION_PHASE_ENDED, 1),
		keptStatus("a", runtimev1.SessionPhase_SESSION_PHASE_RUNNING, 2),
	}
	shim.smu.Unlock()
	for _, tc := range []struct {
		name string
		req  *runtimev1.ListSessionsRequest
		down bool
		code codes.Code
		want []string
	}{
		{"the node", &runtimev1.ListSessionsRequest{}, false, codes.OK, []string{"a", "b"}},
		{"a pod", &runtimev1.ListSessionsRequest{PodId: "p1"}, false, codes.OK, []string{"a", "b"}},
		{"a container", &runtimev1.ListSessionsRequest{PodId: "p1", Container: "main"}, false, codes.OK, []string{"a", "b"}},
		{"no such pod", &runtimev1.ListSessionsRequest{PodId: "p2"}, false, codes.NotFound, nil},
		{"no such container", &runtimev1.ListSessionsRequest{PodId: "p1", Container: "side"}, false, codes.NotFound, nil},
		{"a container of no pod", &runtimev1.ListSessionsRequest{Container: "main"}, false, codes.InvalidArgument, nil},
		{"the node, a shim down", &runtimev1.ListSessionsRequest{}, true, codes.OK, nil},
		{"a pod, its shim down", &runtimev1.ListSessionsRequest{PodId: "p1"}, true, codes.Unavailable, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shim.down.Store(tc.down)
			defer shim.down.Store(false)
			resp, err := rt.ListSessions(context.Background(), tc.req)
			if status.Code(err) != tc.code {
				t.Fatalf("%v, want %v", err, tc.code)
			}
			var got []string
			for _, s := range resp.GetSessions() {
				got = append(got, s.GetName())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("listed %v, want %v", got, tc.want)
			}
		})
	}
}

// fakeSessionStream is a client's attach stream at the daemon.
type fakeSessionStream struct {
	grpc.ServerStream // nil: the bridge uses none of it
	ctx               context.Context
	in                chan *runtimev1.AttachSessionRequest
	out               chan *runtimev1.AttachSessionResponse
}

func (s *fakeSessionStream) Context() context.Context { return s.ctx }

func (s *fakeSessionStream) Send(f *runtimev1.AttachSessionResponse) error {
	s.out <- f
	return nil
}

func (s *fakeSessionStream) Recv() (*runtimev1.AttachSessionRequest, error) {
	select {
	case f, ok := <-s.in:
		if !ok {
			return nil, io.EOF
		}
		return f, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}

// TestAttachSessionBridges passes the start frame, frames both ways and the
// shim's own status through the daemon unchanged.
func TestAttachSessionBridges(t *testing.T) {
	rt, _, shim := sessionWorld(t)
	stream := &fakeSessionStream{ctx: t.Context(), in: make(chan *runtimev1.AttachSessionRequest, 4), out: make(chan *runtimev1.AttachSessionResponse, 4)}
	start := &runtimev1.AttachSessionStart{PodId: "p1", Container: "main", Name: "shell", AttachmentId: "a", AllowInput: true,
		Subject: &runtimev1.SessionSubject{Username: "ann", Uid: "u-1"}}
	stream.in <- &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{Start: start}}
	stream.in <- &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Data{Data: &runtimev1.SessionInput{Sequence: 1, Data: []byte("hi")}}}
	close(stream.in)
	if err := rt.AttachSession(stream); status.Code(err) != codes.Aborted {
		t.Errorf("the stream ended with %v, want the shim's status", err)
	}
	if first, second := <-stream.out, <-stream.out; first.GetAttached().GetOffset() != 9 || string(second.GetData().GetData()) != "hi" {
		t.Errorf("frames = %v, %v", first, second)
	}
	shim.smu.Lock()
	defer shim.smu.Unlock()
	if !proto.Equal(shim.started, start) {
		t.Errorf("the shim got the start %v, want %v", shim.started, start)
	}
}

func TestAttachSessionNeedsAStart(t *testing.T) {
	rt, _, _ := sessionWorld(t)
	stream := &fakeSessionStream{ctx: t.Context(), in: make(chan *runtimev1.AttachSessionRequest, 1)}
	stream.in <- &runtimev1.AttachSessionRequest{}
	if err := rt.AttachSession(stream); status.Code(err) != codes.InvalidArgument {
		t.Errorf("a first frame that is no start: %v", err)
	}
}

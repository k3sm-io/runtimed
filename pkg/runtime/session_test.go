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
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"k3sm.io/apis/connect/wire"
	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/supervisor"
)

// fakeSessionShim is a fakeShim that also plays the session RPCs. The state that
// a real shim holds is what the test puts in sessions.
type fakeSessionShim struct {
	*fakeShim
	dir  string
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
	st := keptStatus(req.GetName(), runtimev1.SessionPhase_SESSION_PHASE_RUNNING, leaderPid)
	f.sessions = append(f.sessions, st)
	return &runtimev1.OpenSessionResponse{Status: st}, nil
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
	f.sessions = nil
	st := keptStatus(req.GetName(), runtimev1.SessionPhase_SESSION_PHASE_ENDED, leaderPid)
	st.EndReason = runtimev1.SessionEndReason_SESSION_END_REASON_DELETED
	return &runtimev1.EndSessionResponse{Status: st}, nil
}

// end makes the shim report its one session as ended for reason.
func (f *fakeSessionShim) end(reason runtimev1.SessionEndReason) {
	f.smu.Lock()
	defer f.smu.Unlock()
	st := keptStatus("shell", runtimev1.SessionPhase_SESSION_PHASE_ENDED, leaderPid)
	st.EndReason = reason
	f.sessions = []*runtimev1.SessionStatus{st}
}

func keptStatus(name string, phase runtimev1.SessionPhase, pid int32) *runtimev1.SessionStatus {
	return &runtimev1.SessionStatus{Name: name, Uid: "uid-" + name, PodId: "p1", Container: "main",
		Kind: wire.KindTerminal, Phase: phase, Pid: pid, StartUnixNano: 99}
}

// The processes of a sessionWorld.
const (
	shimPid      = 100
	containerPid = 101
	leaderPid    = 4321 // the session's
	escapedPid   = 4322 // the leader's child, in a session of its own
	strangerPid  = 4400 // no process of the pod's
)

// fakeProcs is the host's process table. A signal to a process or a group kills
// it, and what it leaves is launchd's.
type fakeProcs struct {
	waiter *blockingWaiter

	mu     sync.Mutex
	table  map[int]supervisor.ProcEntry
	killed []int // by killProcess
}

func newFakeProcs() *fakeProcs {
	f := &fakeProcs{waiter: newBlockingWaiter(), table: map[int]supervisor.ProcEntry{}}
	for _, e := range []supervisor.ProcEntry{
		{Pid: shimPid, Ppid: 1, Pgid: shimPid, Sid: shimPid, StartUnixNano: 5000},
		{Pid: containerPid, Ppid: shimPid, Pgid: shimPid, Sid: shimPid, StartUnixNano: 5500},
		{Pid: 700, Ppid: shimPid, Pgid: 700, Sid: 700, StartUnixNano: 99},
		{Pid: leaderPid, Ppid: shimPid, Pgid: leaderPid, Sid: leaderPid, StartUnixNano: 99},
		{Pid: escapedPid, Ppid: leaderPid, Pgid: escapedPid, Sid: escapedPid, StartUnixNano: 101},
		{Pid: strangerPid, Ppid: 1, Pgid: strangerPid, Sid: strangerPid, StartUnixNano: 102},
	} {
		f.table[e.Pid] = e
	}
	return f
}

func (f *fakeProcs) read() ([]supervisor.ProcEntry, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]supervisor.ProcEntry, 0, len(f.table))
	for _, e := range f.table {
		out = append(out, e)
	}
	return out, true
}

func (f *fakeProcs) start(pid int) (int64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.table[pid]
	return e.StartUnixNano, ok
}

// exit ends pid, which need not run.
func (f *fakeProcs) exit(pid int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.table[pid]; !ok {
		return
	}
	delete(f.table, pid)
	for c, e := range f.table {
		if e.Ppid == pid {
			e.Ppid = 1
			f.table[c] = e
		}
	}
	f.waiter.release(pid)
}

func (f *fakeProcs) signalGroup(pgid int, _ os.Signal) error {
	entries, _ := f.read()
	for _, e := range entries {
		if e.Pgid == pgid {
			f.exit(e.Pid)
		}
	}
	return nil
}

func (f *fakeProcs) killProcess(pid int, _ syscall.Signal) error {
	f.mu.Lock()
	f.killed = append(f.killed, pid)
	f.mu.Unlock()
	f.exit(pid)
	return nil
}

// endLog is a slog.Handler that passes on the end of each session as logged.
type endLog struct{ ends chan map[string]string }

func (endLog) Enabled(context.Context, slog.Level) bool { return true }
func (h endLog) WithAttrs([]slog.Attr) slog.Handler     { return h }
func (h endLog) WithGroup(string) slog.Handler          { return h }
func (h endLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "session ended" {
		return nil
	}
	m := map[string]string{}
	r.Attrs(func(a slog.Attr) bool { m[a.Key] = a.Value.String(); return true })
	h.ends <- m
	return nil
}

// sessionWorld is a runtime that holds pod p1, whose container main runs beside
// shim.
func sessionWorld(t *testing.T) (*Runtime, *pod, *fakeSessionShim) {
	t.Helper()
	rt, p, shim, _, _ := sessionWorldWith(t)
	return rt, p, shim
}

// sessionWorldWith is sessionWorld with its processes and its log. The shim holds
// sessions when the daemon re-attaches the pod.
func sessionWorldWith(t *testing.T, sessions ...*runtimev1.SessionStatus) (*Runtime, *pod, *fakeSessionShim, *fakeProcs, chan map[string]string) {
	t.Helper()
	const pgid, start, child, cstart = shimPid, int64(5000), containerPid, int64(5500)
	shim := &fakeSessionShim{fakeShim: &fakeShim{pid: pgid, start: start, child: child, cstart: cstart}, sessions: sessions}
	procs := newFakeProcs()
	log := endLog{ends: make(chan map[string]string, 16)}
	rt := newTestRuntimeCfg(t, Config{Logger: slog.New(log)}, Deps{
		ProcGroup:     fakeGroups{members: map[int][]supervisor.ProcMember{pgid: {mem(pgid, start), mem(child, cstart)}}}.inspect,
		ProcStartTime: procs.start,
		ProcTable:     procs.read,
		KillProcess:   procs.killProcess,
		AdoptedWaiter: unknownExitWaiter{procs.waiter},
		ShimDialer:    &claimDialer{pid: pgid},
		SignalGroup:   procs.signalGroup,
	})
	shim.dir = serveShim(t, shim)
	seedRecord(t, rt, attachableRecord(t, rt, podProcRecord{PodID: "p1", Container: "main", Pgid: pgid, StartUnixNano: start,
		ShimDir: shim.dir, ChildPid: child, ChildStartUnixNano: cstart}))
	if _, err := rt.AttachPod(context.Background(), hostBinBox(rt, "p1")); err != nil {
		t.Fatalf("AttachPod: %v", err)
	}
	t.Cleanup(func() { _, _ = rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: "p1"}) })
	p, ok := rt.lookupPod("p1")
	if !ok {
		t.Fatal("the pod is not registered")
	}
	return rt, p, shim, procs, log.ends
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
			r.GetTerminal().Command = []string{strings.Repeat("a", wire.MaxCommandBytes+1)}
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
	out               chan *runtimev1.AttachSessionResponse // a send blocks while it is full
}

func (s *fakeSessionStream) Context() context.Context { return s.ctx }

func (s *fakeSessionStream) Send(f *runtimev1.AttachSessionResponse) error {
	select {
	case s.out <- f:
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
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

// TestSessionEndIsLoggedOnce ends a session each way and expects one record, with
// the reason, and what the session left in a session of its own killed. A stranger
// lives.
func TestSessionEndIsLoggedOnce(t *testing.T) {
	const (
		command   = runtimev1.SessionEndReason_SESSION_END_REASON_COMMAND_EXITED
		idle      = runtimev1.SessionEndReason_SESSION_END_REASON_IDLE_TIMEOUT
		container = runtimev1.SessionEndReason_SESSION_END_REASON_CONTAINER_EXITED
		deleted   = runtimev1.SessionEndReason_SESSION_END_REASON_DELETED
		oom       = runtimev1.SessionEndReason_SESSION_END_REASON_OOM_KILLED
	)
	type world struct {
		rt    *Runtime
		p     *pod
		shim  *fakeSessionShim
		procs *fakeProcs
	}
	exitContainer := func(t *testing.T, w world) {
		if err := supervisor.WriteExitRecord(w.shim.dir, supervisor.ExitRecord{ExitCode: 1}); err != nil {
			t.Fatal(err)
		}
		w.shim.down.Store(true)
		w.procs.exit(containerPid)
		w.procs.exit(shimPid)
	}
	for _, tc := range []struct {
		name string
		end  func(*testing.T, world)
		want runtimev1.SessionEndReason
	}{
		{"the command exits", func(_ *testing.T, w world) { w.shim.end(command); w.procs.exit(leaderPid) }, command},
		{"nobody is attached for too long", func(_ *testing.T, w world) { w.shim.end(idle); w.procs.exit(leaderPid) }, idle},
		{"the container exits", exitContainer, container},
		{"the pod runs out of memory", func(t *testing.T, w world) {
			w.p.mu.Lock()
			w.p.oomKilled = true
			w.p.mu.Unlock()
			exitContainer(t, w)
		}, oom},
		{"EndSession", func(t *testing.T, w world) {
			if _, err := w.rt.EndSession(context.Background(), &runtimev1.EndSessionRequest{PodId: "p1", Container: "main", Name: "shell"}); err != nil {
				t.Fatal(err)
			}
			w.procs.exit(leaderPid)
		}, deleted},
		{"the pod is deleted", func(*testing.T, world) {}, deleted}, // as every case ends
	} {
		for _, opened := range []struct {
			name string
			here bool
		}{{"opened here", true}, {"opened by the daemon before", false}} {
			t.Run(tc.name+", "+opened.name, func(t *testing.T) {
				var kept []*runtimev1.SessionStatus
				if !opened.here {
					st := keptStatus("shell", runtimev1.SessionPhase_SESSION_PHASE_RUNNING, leaderPid)
					st.StartUnixNano = 0 // as from a shim that may not read it
					kept = append(kept, st)
				}
				rt, p, shim, procs, ends := sessionWorldWith(t, kept...)
				if opened.here {
					if _, err := rt.OpenSession(context.Background(), sessionRequest()); err != nil {
						t.Fatal(err)
					}
				}
				p.mu.Lock()
				k := p.sessionsLocked().live["uid-shell"]
				p.mu.Unlock()
				if k == nil || k.proc == nil {
					t.Fatalf("the session is not tracked: %+v", k)
				}
				tc.end(t, world{rt, p, shim, procs})
				var got map[string]string
				if tc.name != "the pod is deleted" {
					got = <-ends
					<-k.proc.Done() // the sweep comes before it
				}
				if _, err := rt.DeletePod(context.Background(), &runtimev1.DeletePodRequest{PodId: "p1"}); err != nil {
					t.Fatal(err)
				}
				if got == nil {
					got = <-ends
				}
				if got["reason"] != tc.want.String() || got["uid"] != "uid-shell" || got["session"] != "shell" || got["pod"] != "p1" || got["container"] != "main" {
					t.Errorf("logged %v, want the reason %v", got, tc.want)
				}
				select {
				case more := <-ends:
					t.Errorf("logged a second end: %v", more)
				default:
				}
				if _, runs := procs.start(leaderPid); runs {
					t.Error("the session's command outlived it")
				}
				if _, runs := procs.start(escapedPid); runs {
					t.Error("a process that left the session's group outlived it")
				}
				if _, runs := procs.start(strangerPid); !runs {
					t.Error("a process that was never the session's was killed")
				}
			})
		}
	}
}

// TestSessionEndSweepsBeforeThePodStops checks the sweep that ends with the
// session itself, not with the pod.
func TestSessionEndSweepsBeforeThePodStops(t *testing.T) {
	rt, _, shim, procs, ends := sessionWorldWith(t)
	if _, err := rt.OpenSession(context.Background(), sessionRequest()); err != nil {
		t.Fatal(err)
	}
	shim.end(runtimev1.SessionEndReason_SESSION_END_REASON_COMMAND_EXITED)
	procs.exit(leaderPid)
	<-ends // logged after the sweep
	procs.mu.Lock()
	defer procs.mu.Unlock()
	if !slices.Equal(procs.killed, []int{escapedPid}) {
		t.Errorf("killed %v, want the process that left the session's group alone", procs.killed)
	}
	if _, runs := procs.table[containerPid]; !runs {
		t.Error("the container was killed with the session")
	}
}

// TestReattachWithoutReadingAtTheDaemon re-attaches one client many times, none of
// whose streams is read: each new stream ends the one before, whose send is
// blocked, and one is left.
func TestReattachWithoutReadingAtTheDaemon(t *testing.T) {
	rt, p, _ := sessionWorld(t)
	bridges := func() (n int) {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, slot := range p.sessionsLocked().bridges {
			for _, b := range []*bridge{slot.live, slot.opening} {
				if b != nil {
					n++
				}
			}
		}
		return n
	}
	var last chan error
	for i := range 20 {
		ctx, over := context.WithCancel(t.Context())
		stream := &fakeSessionStream{ctx: ctx, in: make(chan *runtimev1.AttachSessionRequest, 2), out: make(chan *runtimev1.AttachSessionResponse)}
		stream.in <- &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{Start: &runtimev1.AttachSessionStart{
			PodId: "p1", Container: "main", Name: "shell", AttachmentId: "a", Subject: &runtimev1.SessionSubject{Username: "ann"}}}}
		stream.in <- &runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Data{Data: &runtimev1.SessionInput{Sequence: 1, Data: []byte("x")}}}
		done := make(chan error, 1)
		go func() {
			err := rt.AttachSession(stream)
			over() // as gRPC does when a handler returns
			done <- err
		}()
		if last != nil {
			if err := <-last; status.Code(err) != codes.Aborted {
				t.Fatalf("stream %d ended with %v, want it replaced", i-1, err)
			}
		} else {
			<-stream.out // it is attached; the frame after this is never read
		}
		if n := bridges(); n != 1 {
			t.Fatalf("%d streams of one attachment after stream %d", n, i)
		}
		last = done
	}
}

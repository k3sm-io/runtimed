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
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	guestv1 "k3sm.io/apis/guest/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// failingGuestAgent answers RestartContainer and Stats with err.
type failingGuestAgent struct {
	guestv1.UnimplementedGuestAgentServer
	err error
}

func (a *failingGuestAgent) RestartContainer(context.Context, *guestv1.RestartContainerRequest) (*guestv1.RestartContainerResponse, error) {
	return nil, a.err
}

func (a *failingGuestAgent) Stats(context.Context, *guestv1.StatsRequest) (*guestv1.StatsResponse, error) {
	return nil, a.err
}

// absolutePath matches a slash-path at the start of a word, and so also a
// "scheme:///path" target. The "pod/container" of a restart reply is not one.
var absolutePath = regexp.MustCompile(`(^|[\s"'(:=])/`)

// assertNoNodeText fails when got, a text a client reads, carries a slash-path,
// the agent socket, the planted uid, errno text or anything outside printable
// ASCII, or outgrows the bound on relayed guest text.
func assertNoNodeText(t *testing.T, rt *Runtime, got string) {
	t.Helper()
	if m := absolutePath.FindString(got); m != "" {
		t.Errorf("client text %q carries a slash-path", got)
	}
	for _, node := range []string{
		rt.cfg.Root, guestAgentSocketName, plantedNodePath, plantedNodeUID, "48151",
		syscall.ECONNREFUSED.Error(), syscall.EPERM.Error(),
	} {
		if strings.Contains(got, node) {
			t.Errorf("client text %q carries node text %q", got, node)
		}
	}
	for _, c := range got {
		if c < 0x20 || c > 0x7e {
			t.Errorf("client text %q carries %U, outside printable ASCII", got, c)
			break
		}
	}
	if limit := maxGuestMessageBytes + 256; len(got) > limit {
		t.Errorf("client text is %d bytes, want at most %d", len(got), limit)
	}
}

// TestVMStreamErrorsCarryNoNodeText pins what a caller reads when a call to a vm
// pod's guest agent fails: for exec, attach, a restart and the guest-stats
// condition, a fixed sentence with the failure's own code, or a refusal only
// the guest can have written, quoted. The agent socket's host path, a uid and
// errno text stay in the daemon log, which holds the whole cause.
func TestVMStreamErrorsCarryNoNodeText(t *testing.T) {
	const (
		podID   = "pod-vm-stream"
		inLog   = "; the daemon log has the cause"
		planted = "stop the container: kill " + plantedNodePath + " owned by " + plantedNodeUID + ": operation not permitted"
		// remedy is a guest's refusal with control bytes, a forged line and a
		// bidi override in it.
		remedy = "no stdin endpoint\x1b[2J\nset \"stdin: true\"\u202e"
	)
	newRuntime := func(t *testing.T, dial GuestDialer) (*Runtime, *lockedBuffer) {
		t.Helper()
		logs := &lockedBuffer{}
		cfg := Config{Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn}))}
		return newTestRuntimeCfg(t, cfg, Deps{VMBackend: &fakeVMBackend{available: true}, GuestDialer: dial}), logs
	}
	// refuseDial fails as the production dialer does: it names the socket.
	refuseDial := func(_ context.Context, addr string) (net.Conn, error) {
		return nil, fmt.Errorf("dial unix %s: owned by %s: connect: %w", addr, plantedNodeUID, syscall.ECONNREFUSED)
	}
	// assertLogged checks that one record holds every part of the cause.
	assertLogged := func(t *testing.T, logs *lockedBuffer, parts ...string) {
		t.Helper()
		for _, line := range strings.Split(logs.String(), "\n") {
			all := true
			for _, part := range parts {
				all = all && strings.Contains(line, part)
			}
			if all {
				return
			}
		}
		t.Errorf("no daemon log record carries all of %q:\n%s", parts, logs.String())
	}
	socketOf := func(t *testing.T, rt *Runtime) string {
		t.Helper()
		sock, err := guestAgentSocket(rt.cfg.Root, podID)
		if err != nil {
			t.Fatal(err)
		}
		return sock
	}

	// The two stream verbs fail at the same sites.
	verbs := []struct {
		name string
		run  func(rt *Runtime, podID string) error
	}{
		{"exec", func(rt *Runtime, podID string) error {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := newFakeExecStream(ctx)
			st.feed(&runtimev1.ExecRequest{PodId: podID, Command: []string{"true"}})
			st.closeSend()
			return rt.Exec(st)
		}},
		{"attach", func(rt *Runtime, podID string) error {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st := newFakeAttachStream(ctx)
			st.feed(&runtimev1.AttachRequest{PodId: podID, Stdout: true})
			st.closeSend()
			return rt.Attach(st)
		}},
	}
	streamCases := []struct {
		name string
		// podID and container default to podID and "app".
		podID, container string
		// refuseDial fails the dial; otherwise the agent answers with guestErr,
		// or with one frame over the bound when that is nil.
		refuseDial bool
		guestErr   error
		code       codes.Code
		want       string
		// logged is in the log record beside the daemon's own prefix, the pod and
		// the code; the socket path is too when the dial fails. It never quotes a
		// library's wording.
		logged []string
	}{
		{
			name:       "the socket refuses the connection",
			refuseDial: true,
			code:       codes.Unavailable,
			want:       "the pod's guest agent is unavailable or its connection was lost" + inLog,
			logged:     []string{plantedNodeUID, syscall.ECONNREFUSED.Error()},
		},
		{
			name:       "no socket can be derived for the pod",
			podID:      "Bad_ID",
			refuseDial: true,
			code:       codes.InvalidArgument,
			want:       "the daemon could not address the pod's guest agent" + inLog,
			logged:     []string{"must match"},
		},
		{
			name:      "the first frame cannot be sent",
			container: "app\xff",
			// The guest's answer has another code, so reaching it fails the row.
			guestErr: status.Error(codes.Aborted, "not reached"),
			code:     codes.Internal,
			want:     "the request failed in the pod's guest agent or on the way to it" + inLog,
		},
		{
			name:     "the stream breaks",
			guestErr: status.Error(codes.Unavailable, planted),
			code:     codes.Unavailable,
			want:     "the pod's guest agent is unavailable or its connection was lost" + inLog,
			logged:   []string{planted},
		},
		{
			name:     "an internal failure",
			guestErr: status.Error(codes.Internal, planted),
			code:     codes.Internal,
			want:     "the request failed in the pod's guest agent or on the way to it" + inLog,
			logged:   []string{planted},
		},
		{
			name:     "a deadline",
			guestErr: status.Error(codes.DeadlineExceeded, planted),
			code:     codes.DeadlineExceeded,
			want:     "the pod's guest agent did not finish the request in time" + inLog,
			logged:   []string{planted},
		},
		{
			name:     "a cancellation the client did not ask for",
			guestErr: status.Error(codes.Canceled, planted),
			code:     codes.Canceled,
			want:     "the request was canceled before the pod's guest agent finished it" + inLog,
			logged:   []string{planted},
		},
		{
			name:     "a verb the guest does not serve",
			guestErr: status.Error(codes.Unimplemented, planted),
			code:     codes.Unimplemented,
			want:     "the pod's guest agent does not serve this request" + inLog,
			logged:   []string{planted},
		},
		{
			name:   "a frame over the bound",
			code:   codes.ResourceExhausted,
			want:   "the guest agent hit a limit of its own or sent a frame over the 1048576-byte bound" + inLog,
			logged: []string{"sent a frame over the 1048576-byte bound"},
		},
		{
			name:     "a refusal the guest wrote",
			guestErr: status.Error(codes.FailedPrecondition, remedy),
			code:     codes.FailedPrecondition,
			want:     `the guest refused the request: "no stdin endpoint\x1b[2J\nset \"stdin: true\"\u202e"`,
			logged:   []string{"no stdin endpoint"},
		},
		{
			name:     "a refusal over the text bound",
			guestErr: status.Error(codes.NotFound, strings.Repeat("a", 4*maxGuestMessageBytes)),
			code:     codes.NotFound,
			want:     `the guest refused the request: "` + strings.Repeat("a", maxGuestMessageBytes-len(`""...`)) + `"...`,
			logged:   []string{"aaaa"},
		},
	}
	for _, verb := range verbs {
		for _, tc := range streamCases {
			t.Run(verb.name+"/"+tc.name, func(t *testing.T) {
				id, container := podID, "app"
				if tc.podID != "" {
					id = tc.podID
				}
				if tc.container != "" {
					container = tc.container
				}
				dial := GuestDialer(refuseDial)
				if !tc.refuseDial {
					big := make([]byte, maxGuestFrameBytes+1)
					dial, _ = startFakeGuestAgent(t, &fakeGuestAgent{
						bootedPod: id,
						exec: func(gs guestv1.GuestAgent_ExecServer) error {
							if tc.guestErr != nil {
								return tc.guestErr
							}
							return gs.Send(&runtimev1.ExecResponse{Stdout: big})
						},
						attach: func(gs guestv1.GuestAgent_AttachServer) error {
							if tc.guestErr != nil {
								return tc.guestErr
							}
							return gs.Send(&runtimev1.AttachResponse{Stdout: big})
						},
					})
				}
				rt, logs := newRuntime(t, dial)
				addVMPod(t, rt, id, container)

				err := verb.run(rt, id)
				st, ok := status.FromError(err)
				if err == nil || !ok || st.Code() != tc.code {
					t.Fatalf("%s = %v (code %v), want code %v", verb.name, err, status.Code(err), tc.code)
				}
				if want := verb.name + ": guest agent for pod " + id + ": " + tc.want; st.Message() != want {
					t.Errorf("client text = %q, want %q", st.Message(), want)
				}
				assertNoNodeText(t, rt, st.Message())
				logged := append([]string{"verb=" + verb.name, "pod=" + id, "code=" + tc.code.String(),
					verb.name + ": guest agent for pod " + id}, tc.logged...)
				if tc.refuseDial && tc.podID == "" {
					logged = append(logged, socketOf(t, rt))
				}
				assertLogged(t, logs, logged...)
			})
		}
	}

	for _, tc := range []struct {
		name   string
		err    error
		code   codes.Code
		reason runtimev1.FailureReason
		want   string
		logged string
	}{
		{
			name:   "restart/the stop failed",
			err:    status.Error(codes.Internal, planted),
			code:   codes.Internal,
			reason: runtimev1.FailureReason_FAILURE_REASON_INTERNAL,
			want:   "the restart did not complete: the stop, the start or the request itself failed" + inLog,
			logged: planted,
		},
		{
			name:   "restart/the guest refused",
			err:    status.Error(codes.FailedPrecondition, remedy),
			code:   codes.FailedPrecondition,
			reason: runtimev1.FailureReason_FAILURE_REASON_NOT_UPDATABLE,
			want:   `the guest refused the request: "no stdin endpoint\x1b[2J\nset \"stdin: true\"\u202e"`,
			logged: "no stdin endpoint",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial, _ := startFakeGuestAgent(t, &failingGuestAgent{err: tc.err})
			rt, logs := newRuntime(t, dial)
			p := addVMPod(t, rt, podID, "app")
			p.mu.Lock()
			p.guestContainerLocked("app", "").State = &runtimev1.ContainerState{
				Running: &runtimev1.ContainerStateRunning{StartedAt: nowProto()}}
			p.mu.Unlock()

			resp, err := rt.RestartContainer(context.Background(),
				&runtimev1.RestartContainerRequest{PodId: podID, Container: "app"})
			if err != nil {
				t.Fatalf("RestartContainer: %v", err)
			}
			if got := codes.Code(resp.GetError().GetCode()); got != tc.code || resp.GetFailureReason() != tc.reason {
				t.Errorf("restart = %v/%v, want %v/%v", got, resp.GetFailureReason(), tc.code, tc.reason)
			}
			got := resp.GetError().GetMessage()
			if want := "restart " + podID + "/app: " + tc.want; got != want {
				t.Errorf("client text = %q, want %q", got, want)
			}
			assertNoNodeText(t, rt, got)
			assertLogged(t, logs, "code="+tc.code.String(), tc.logged)
		})
	}

	for _, tc := range []struct {
		name string
		// guestErr is the agent's answer; nil refuses the dial instead.
		guestErr error
	}{
		{"stats/the socket refuses the connection", nil},
		{"stats/the guest answers with an error", status.Error(codes.Internal, planted)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial := GuestDialer(refuseDial)
			if tc.guestErr != nil {
				dial, _ = startFakeGuestAgent(t, &failingGuestAgent{err: tc.guestErr})
			}
			rt, logs := newRuntime(t, dial)
			p := addVMPod(t, rt, podID, "app")
			// The second scrape repeats the outcome, so it adds no Warn record.
			for range 2 {
				if ps := rt.vmPodStats(context.Background(), p); ps != nil {
					t.Fatalf("vmPodStats = %v, want none", ps)
				}
			}
			cond := podCondition(rt.podStatus(p), GuestStatsConditionType)
			if cond.GetReason() != guestStatsReasonUnreachable || cond.GetMessage() != guestStatsUnreachableMessage {
				t.Errorf("condition = %q/%q, want %q/%q", cond.GetReason(), cond.GetMessage(),
					guestStatsReasonUnreachable, guestStatsUnreachableMessage)
			}
			assertNoNodeText(t, rt, cond.GetMessage())
			logged := planted
			if tc.guestErr == nil {
				logged = socketOf(t, rt)
			}
			const record = "vm pod stats unavailable"
			assertLogged(t, logs, record, logged)
			if n := strings.Count(logs.String(), record); n != 1 {
				t.Errorf("%d Warn records for one repeated outcome, want 1", n)
			}
		})
	}
}

// TestGuestFailureSentenceRelaysAClosedCodeSet pins which failures may publish
// guest text: exactly the seven codes the gRPC client never makes by itself.
// Every other code can carry transport text, so its sentence is fixed: it does
// not change with the error's text.
func TestGuestFailureSentenceRelaysAClosedCodeSet(t *testing.T) {
	relayed := map[codes.Code]bool{
		codes.OK:                 false,
		codes.Canceled:           false,
		codes.Unknown:            false,
		codes.InvalidArgument:    true,
		codes.DeadlineExceeded:   false,
		codes.NotFound:           true,
		codes.AlreadyExists:      true,
		codes.PermissionDenied:   false,
		codes.ResourceExhausted:  false,
		codes.FailedPrecondition: true,
		codes.Aborted:            true,
		codes.OutOfRange:         true,
		codes.Unimplemented:      false,
		codes.Internal:           false,
		codes.Unavailable:        false,
		codes.DataLoss:           true,
		codes.Unauthenticated:    false,
	}
	// One past the last code gRPC defines: a guest can send any number.
	const undefined = codes.Unauthenticated + 1
	for code := codes.OK; code <= undefined; code++ {
		want, listed := relayed[code]
		if !listed && code != undefined {
			t.Errorf("code %v has no row", code)
		}
		if got := guestWroteStatus(code); got != want {
			t.Errorf("guestWroteStatus(%v) = %v, want %v", code, got, want)
		}
		if code == codes.OK {
			continue // not an error
		}
		for _, verb := range []string{"exec", "attach", "restart"} {
			first := guestFailureSentence(verb, status.Error(code, "planted-one"))
			second := guestFailureSentence(verb, status.Error(code, "planted-two"))
			if want {
				if wantText := `the guest refused the request: "planted-one"`; first != wantText {
					t.Errorf("%s with %v = %q, want %q", verb, code, first, wantText)
				}
				continue
			}
			if first != second || strings.Contains(first, "planted") {
				t.Errorf("%s with %v = %q then %q, want one fixed sentence", verb, code, first, second)
			}
		}
	}
}

// TestQuoteGuestTextBoundsTheEscapedText pins that the bound on relayed guest
// text holds for what the client reads, not for what the guest sent, and that a
// cut never leaves part of an escape.
func TestQuoteGuestTextBoundsTheEscapedText(t *testing.T) {
	const (
		whole = maxGuestMessageBytes - len(`""`)    // content that fits uncut
		cut   = maxGuestMessageBytes - len(`""...`) // content kept by a cut
	)
	for _, tc := range []struct {
		name, in, want string
	}{
		{"empty", "", `""`},
		{"exactly the bound", strings.Repeat("a", whole), `"` + strings.Repeat("a", whole) + `"`},
		{"one byte over", strings.Repeat("a", whole+1), `"` + strings.Repeat("a", cut) + `"...`},
		{"control bytes", strings.Repeat("\x00", 4096), `"` + strings.Repeat(`\x00`, cut/4) + `"...`},
		{"quotes", strings.Repeat(`"`, 4096), `"` + strings.Repeat(`\"`, cut/2) + `"...`},
		{"bidi overrides", strings.Repeat("\u202e", 4096), `"` + strings.Repeat(`\u202e`, cut/6) + `"...`},
		{"runes outside the BMP", strings.Repeat("\U0001f600", 4096), `"` + strings.Repeat(`\U0001f600`, cut/10) + `"...`},
		{"invalid UTF-8", strings.Repeat("\xff", 4096), `"` + strings.Repeat(`\xff`, cut/4) + `"...`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := quoteGuestText(tc.in)
			if got != tc.want {
				t.Errorf("quoteGuestText = %q, want %q", got, tc.want)
			}
			if len(got) > maxGuestMessageBytes {
				t.Errorf("quoteGuestText is %d bytes, want at most %d", len(got), maxGuestMessageBytes)
			}
		})
	}
}

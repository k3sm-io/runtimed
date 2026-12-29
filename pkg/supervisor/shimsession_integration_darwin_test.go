//go:build integration && darwin && cgo && k3sm_flag_pod_connect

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

package supervisor_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	runtimev1 "k3sm.io/apis/runtime/v1"
	shimv1 "k3sm.io/apis/shim/v1"

	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/supervisor"
)

func init() { shimBuildFlags = append(shimBuildFlags, "-tags", "k3sm_flag_pod_connect") }

// readSession reads st until its output holds want or it ends, and returns the
// output and the end.
func readSession(t *testing.T, st shimv1.ContainerShim_AttachSessionClient, want string) (string, *runtimev1.SessionEnded) {
	t.Helper()
	var out strings.Builder
	for want == "" || !strings.Contains(out.String(), want) {
		f, err := st.Recv()
		if err != nil {
			t.Fatalf("after %q, waiting for %q: %v", out.String(), want, err)
		}
		if end := f.GetExit(); end != nil {
			return out.String(), end
		}
		out.Write(f.GetData().GetData())
	}
	return out.String(), nil
}

// TestKeptSessionUnderThePodProfile runs a kept session in the real shim, confined
// by the real pod profile and shim grant. The connection that opened it is closed,
// as when the daemon dies; the next one finds the same process, replays the output
// from the start and types into it. A directory the profile does not let the pod
// read is denied to the session too.
func TestKeptSessionUnderThePodProfile(t *testing.T) {
	rs := startResidentShim(t)
	shimPid := rs.proc.PID()
	outside, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	master, slave, err := execsession.OpenPTY()
	if err != nil {
		t.Fatal(err)
	}
	opened, err := rs.proc.Shim().OpenTerminalSession(context.Background(), master, slave, "/bin/bash", &runtimev1.OpenSessionRequest{
		PodId: "pod-resident", Container: "c", Name: "shell",
		Options: &runtimev1.OpenSessionRequest_Terminal{Terminal: &runtimev1.TerminalOptions{
			Command: []string{"bash", "-c", `/bin/stty size; /bin/ls "$1" >/dev/null 2>&1 && echo ESCAPED || echo confined; read l; echo "got:$l"; exit 7`, "-", outside},
			Size:    &runtimev1.TerminalSize{Width: 90, Height: 30}}},
	})
	_, _ = master.Close(), slave.Close()
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	table := func(pid int) supervisor.ProcEntry {
		entries, _ := supervisor.ReadProcTable()
		for _, e := range entries {
			if e.Pid == pid {
				return e
			}
		}
		return supervisor.ProcEntry{}
	}
	before := table(int(opened.GetPid()))
	if before.Ppid != shimPid || before.Sid != before.Pid || before.Zombie {
		t.Fatalf("the session's process is %+v, want a child of the shim %d that leads its own session", before, shimPid)
	}
	t.Logf("the confined shim reports the start time %d, the kernel %d", opened.GetStartUnixNano(), before.StartUnixNano)

	// The daemon dies: nothing of the first Process is used again.
	_ = rs.proc.Shim().Close()
	rs.cancel()

	start, ok := supervisor.ProcStartTimeNano(shimPid)
	if !ok {
		t.Fatal("the shim did not survive its daemon")
	}
	conn, st, err := supervisor.ConnectShim(context.Background(), supervisor.UnixShimDialer{},
		supervisor.ShimIdentity{Container: "c", Dir: rs.dir, Pid: shimPid, StartUnixNano: start}, supervisor.ProcStartTimeNano)
	if err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	defer conn.Close()
	if s := st.GetSessions(); len(s) != 1 || s[0].GetUid() != opened.GetUid() || s[0].GetPid() != opened.GetPid() {
		t.Fatalf("sessions after the reconnect = %v, want %v", s, opened)
	}
	if after := table(before.Pid); after.StartUnixNano != before.StartUnixNano || after.Zombie {
		t.Fatalf("the session's process is %+v, was %+v", after, before)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stream, err := conn.AttachSession(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Start{Start: &runtimev1.AttachSessionStart{
		PodId: "pod-resident", Container: "c", Name: "shell", Uid: opened.GetUid(), ResumeOffset: proto.Uint64(0),
		Subject: &runtimev1.SessionSubject{Username: "ann"}, AttachmentId: "a", AllowInput: true,
		SeatClaim: &runtimev1.SessionSeatClaim{Name: "writer", Mode: runtimev1.SessionSeatClaimMode_SESSION_SEAT_CLAIM_MODE_TAKE},
	}}}); err != nil {
		t.Fatal(err)
	}
	out, end := readSession(t, stream, "confined")
	if end != nil || !strings.Contains(out, "30 90") || strings.Contains(out, "ESCAPED") {
		t.Fatalf("replayed %q (end %v), want the size 30 90 and a denied read of %s", out, end, outside)
	}
	if err := stream.Send(&runtimev1.AttachSessionRequest{Frame: &runtimev1.AttachSessionRequest_Data{Data: &runtimev1.SessionInput{Sequence: 1, Data: []byte("hi\r")}}}); err != nil {
		t.Fatal(err)
	}
	out, end = readSession(t, stream, "")
	if !strings.Contains(out, "got:hi") || end.GetExit().GetExitCode() != 7 {
		t.Fatalf("after the input: %q, end %v; want got:hi and exit 7", out, end)
	}
}

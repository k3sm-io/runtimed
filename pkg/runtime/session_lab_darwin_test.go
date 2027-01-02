//go:build integration && darwin && k3sm_flag_pod_connect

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
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/pkg/supervisor"
)

// TestLabSessionSurvivesADaemonRestart opens a session in a pod of an installed
// node, restarts the node's daemon through launchd and expects the same process in
// the same session; then it ends the session and expects none of its processes to
// be left. It needs root (sudo -n) and restarts a real daemon, so it runs only when
// K3SM_LAB_POD names a pod id. hack/acceptance/kept-terminal-session.sh --lab
// runs it and documents its environment.
func TestLabSessionSurvivesADaemonRestart(t *testing.T) {
	podID := os.Getenv("K3SM_LAB_POD")
	if podID == "" {
		t.Skip("K3SM_LAB_POD names no pod")
	}
	container := os.Getenv("K3SM_LAB_CONTAINER")
	socket := cmp.Or(os.Getenv("K3SM_LAB_SOCKET"), DefaultSocketPath)
	label := cmp.Or(os.Getenv("K3SM_LAB_LABEL"), "io.k3sm.server")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// until polls ok, and fails t with what when ctx ends first.
	until := func(what string, ok func() bool) {
		t.Helper()
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for !ok() {
			select {
			case <-tick.C:
			case <-ctx.Done():
				t.Fatalf("gave up waiting for %s", what)
			}
		}
	}
	dial := func() runtimev1.RuntimeClient {
		cc, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cc.Close() })
		return runtimev1.NewRuntimeClient(cc)
	}
	// members are the live processes of the session that leader leads, each with
	// its start time. A pid alone could name a later process.
	members := func(leader int) map[int]int64 {
		entries, ok := supervisor.ReadProcTable()
		if !ok {
			t.Fatal("cannot read the process table")
		}
		out := map[int]int64{}
		for _, e := range entries {
			if e.Sid == leader && !e.Zombie {
				out[e.Pid] = e.StartUnixNano
			}
		}
		return out
	}

	name := fmt.Sprintf("lab-%d", os.Getpid())
	first := dial()
	resp, err := first.OpenSession(ctx, &runtimev1.OpenSessionRequest{PodId: podID, Container: container, Name: name,
		OpenedBy: &runtimev1.SessionSubject{Username: "lab"},
		Options: &runtimev1.OpenSessionRequest_Terminal{Terminal: &runtimev1.TerminalOptions{
			Command: []string{"/bin/sh", "-c", "/bin/sleep 600 & read l"}}}})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	opened := resp.GetStatus()
	leader := int(opened.GetPid())
	until("the session's two processes", func() bool { return len(members(leader)) == 2 })
	before := members(leader)

	if out, err := exec.CommandContext(ctx, "sudo", "-n", "launchctl", "kickstart", "-k", "system/"+label).CombinedOutput(); err != nil {
		t.Fatalf("restart %s: %v\n%s", label, err, out)
	}
	next := dial()
	until("the restarted daemon to list the session", func() bool {
		l, err := next.ListSessions(ctx, &runtimev1.ListSessionsRequest{PodId: podID, Container: container})
		if err != nil {
			return false
		}
		for _, s := range l.GetSessions() {
			if s.GetUid() == opened.GetUid() {
				return s.GetPhase() == runtimev1.SessionPhase_SESSION_PHASE_RUNNING && int(s.GetPid()) == leader
			}
		}
		return false
	})
	after := members(leader)
	for pid, start := range before {
		if after[pid] != start {
			t.Errorf("process %d did not survive the restart", pid)
		}
	}

	if _, err := next.EndSession(ctx, &runtimev1.EndSessionRequest{PodId: podID, Container: container, Name: name, Uid: opened.GetUid()}); err != nil {
		t.Fatalf("end: %v", err)
	}
	until("the session's processes to be gone", func() bool { return len(members(leader)) == 0 })
}

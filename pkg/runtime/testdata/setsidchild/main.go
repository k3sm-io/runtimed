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

// Command setsidchild is the setsid fixture. Run as a pod's container with
// arguments <pidfile> <stay|exit|swap:<dir>:<target>|nested:<dir>>, it re-executes itself as an intermediate in
// a NEW session (setsid, so a new process group too); the intermediate starts
// /bin/sleep, records the sleeper's pid in <pidfile> and exits at once, so the
// sleeper is reparented to launchd outside the container's group and tree (the
// shape of a supervising agent's worker). The container then stays, or exits. In
// swap mode it first removes <dir> (its own rootfs) and puts a symlink to
// <target> in its place: the hostile pod that tries to pass another pod's
// processes off as its own. In nested mode the intermediate first asks for a
// second sandbox that denies a stat of <dir> (the pod's own dir), and records
// what macOS answered in <pidfile>.nested: when it is refused the plain sleeper
// is started as in the other modes, and when it is applied the sleeper runs
// under it and is the pid recorded.
package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// fail reports why the fixture stopped (the container log carries stderr).
func fail(code int, what string, err error) {
	fmt.Fprintf(os.Stderr, "setsidchild: %s: %v\n", what, err)
	os.Exit(code)
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "mid" {
		mid(os.Args[2], os.Args[3])
		return
	}
	if len(os.Args) < 3 {
		fail(2, "usage: setsidchild <pidfile> <mode>", nil)
	}
	self, err := os.Executable()
	if err != nil {
		fail(3, "executable", err)
	}
	denied, _ := strings.CutPrefix(os.Args[2], "nested:")
	if denied == os.Args[2] {
		denied = ""
	}
	pid, err := syscall.ForkExec(self, []string{"setsidchild", "mid", os.Args[1], denied}, &syscall.ProcAttr{
		Sys: &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		fail(4, "start the intermediate", err)
	}
	var ws syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &ws, 0, nil); err != nil || ws.ExitStatus() != 0 {
		fail(5, "intermediate status "+strconv.Itoa(ws.ExitStatus()), err)
	}
	if os.Args[2] == "exit" {
		return
	}
	if parts := strings.SplitN(os.Args[2], ":", 3); len(parts) == 3 && parts[0] == "swap" {
		// Wait for the test to have read the pid file, which the swap removes.
		for {
			if _, err := os.Stat(parts[1] + "/go"); err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		// Empty the dir, then rmdir it by name: os.RemoveAll on the dir itself
		// opens its parent, which the pod may not read.
		ents, err := os.ReadDir(parts[1])
		if err != nil {
			fail(9, "list the rootfs", err)
		}
		for _, e := range ents {
			if err := os.RemoveAll(parts[1] + "/" + e.Name()); err != nil {
				fail(9, "empty the rootfs", err)
			}
		}
		if err := syscall.Rmdir(parts[1]); err != nil {
			fail(9, "rmdir the rootfs", err)
		}
		if err := os.Symlink(parts[2], parts[1]); err != nil {
			fail(10, "link the rootfs", err)
		}
	}
	time.Sleep(time.Hour)
}

// mid starts the sleeper, records its pid and returns, orphaning it. A
// non-empty denied is the dir a second sandbox is asked to hide.
func mid(pidFile, denied string) {
	pid := 0
	if denied != "" {
		pid = nested(pidFile+".nested", denied)
	}
	if pid == 0 {
		var err error
		if pid, err = syscall.ForkExec("/bin/sleep", []string{"sleep", "300"}, &syscall.ProcAttr{}); err != nil {
			fail(6, "start the sleeper", err)
		}
	}
	tmp := pidFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(pid)), 0o644); err != nil {
		fail(7, "write the pid file", err)
	}
	if err := os.Rename(tmp, pidFile); err != nil {
		fail(8, "rename the pid file", err)
	}
}

// nested starts a sleeper under a second sandbox that denies a stat of denied,
// with its output in report. It returns the sleeper's pid once the sandbox is
// applied (report then reads "applied"), or 0 once sandbox-exec has exited.
func nested(report, denied string) int {
	out, err := os.Create(report)
	if err != nil {
		fail(11, "create the nested report", err)
	}
	defer out.Close()
	profile := `(version 1)(allow default)(deny file-read-metadata (literal "` + denied + `"))`
	pid, err := syscall.ForkExec("/usr/bin/sandbox-exec",
		[]string{"sandbox-exec", "-p", profile, "/bin/sh", "-c", "echo applied; exec /bin/sleep 300"},
		&syscall.ProcAttr{Files: []uintptr{0, out.Fd(), out.Fd()}})
	if err != nil {
		fail(12, "start sandbox-exec", err)
	}
	for {
		var ws syscall.WaitStatus
		if got, err := syscall.Wait4(pid, &ws, syscall.WNOHANG, nil); err != nil {
			fail(13, "wait for sandbox-exec", err)
		} else if got == pid {
			return 0
		}
		if b, err := os.ReadFile(report); err == nil && strings.HasPrefix(string(b), "applied") {
			return pid
		}
		time.Sleep(20 * time.Millisecond)
	}
}

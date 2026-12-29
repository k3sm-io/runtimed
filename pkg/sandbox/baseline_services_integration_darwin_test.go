//go:build integration && darwin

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

// This file is a PROVISIONAL measurement, not a product guarantee. It is taken as
// the user running the test, from that user's login session. A repeat as the node's
// service user, from a daemon context, is owed before anything consumes the results.
// They hold only for the macOS build the test ran on, which the log does not name.

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/internal/nativepolicy"
	"k3sm.io/runtimed/pkg/sysvipc"
)

const (
	// svcNamePrefix starts every launchd label, Mach name and notification name
	// the test uses: prefix, pid, random suffix, role.
	svcNamePrefix = "io.k3sm.test.baseline."
	// svcPosixPrefix starts every POSIX shared memory and semaphore name. It is
	// short because the kernel caps those names at 30 bytes, and it differs from
	// every pod's own "/k3sm.<hash>." prefix.
	svcPosixPrefix = "/k3smtb."
	// svcKeyPrefix is the top 12 bits of every System V key; the pid takes the
	// next 17 bits and the role the last 3 (svcKey).
	svcKeyPrefix = 0x6b3
	// svcTimeout bounds each unconfined command. runUnderShim has its own bound.
	svcTimeout = 30 * time.Second
	// svcSyslogSocket is the syslog socket, in the spelling Seatbelt matches.
	svcSyslogSocket = "/private/var/run/syslog"
)

// svcOutcome is what one probe found.
type svcOutcome string

const (
	svcAllowed svcOutcome = "allowed"
	svcDenied  svcOutcome = "denied"
	// svcAbsent: the object does not exist where the probe looked for it.
	svcAbsent svcOutcome = "absent-in-this-domain"
	// svcNotProbeable: the answer is neither of the above, so it says nothing
	// about the policy. No probe expects it, so it always fails the test, in a
	// record row too.
	svcNotProbeable svcOutcome = "not-probeable"
)

// The exact answers the probes expect, as svcprobe spells them.
const (
	svcCodeOK           = "ok"
	svcCodeEPERM        = "errno 1"
	svcCodeMachDenied   = "kern 1100"           // BOOTSTRAP_NOT_PRIVILEGED
	svcCodeNotPermitted = "ioreturn 3758097122" // kIOReturnNotPermitted, 0xe00002e2
)

// svcProbe is one operation, run unconfined with controlArgs and then under the
// pod profile with podArgs. The control must answer svcCodeOK.
type svcProbe struct {
	name        string
	controlArgs []string
	podArgs     []string
	// want and wantCode are the pinned outcome; a record row leaves them empty.
	want     svcOutcome
	wantCode string
	// record makes the row a measurement: the outcome under the pod profile is
	// logged, and the row passes whether it is allowed or denied. It fails only
	// on svcNotProbeable or when its unconfined control fails. The same operation
	// must be allowed under the vendor's file alone (svcVendorProfile).
	record bool
	// rule names the profile text behind the expectation, or in a record row
	// what is measured.
	rule string
}

// svcHost is the launchd domain the test runs in. It is never logged: log lines
// and failure messages carry probe labels only.
type svcHost struct {
	uid    int
	domain string // launchd domain target, e.g. gui/501
	// session is the launchd session type of domain (LimitLoadToSessionType).
	session string
}

// TestClassBaselineReachServices measures which host services a process reaches
// under the released pod profile: launchd job creation, System V and POSIX IPC,
// the preference and notification shared memory segments, notifications, IOKit
// user clients, the syslog socket and Mach name registration.
//
// Every probe runs twice: unconfined as the positive control, then through the
// real exec-shim under the profile. Both the outcome and the exact code are
// asserted, except in a record row, which logs what was measured and requires no
// outcome. Nothing skips: a missing tool, a timeout or an unusable answer fails.
//
// The controls act on the machine that runs the test, so every object carries a
// recognisable prefix and this process's pid and is removed again, and the test
// refuses to run as root.
func TestClassBaselineReachServices(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Fatal("refusing to run as root: the controls act on the host's own launchd domain and IPC namespaces")
	}
	host := svcHostInfo(t)
	svcSweepJobs(t, host)
	svcSweepSysV(t)

	podUID := randomPodUID(t)
	profile, dataVol := svcPodProfile(t, podUID)
	shim := buildExecShim(t)
	helper := svcBuildHelper(t, dataVol)

	podSem, err := PosixSemPrefix(podUID)
	if err != nil {
		t.Fatal(err)
	}
	tag := randomHex(t, 2)
	name := func(role string) string {
		return fmt.Sprintf("%s%d.%s.%s", svcNamePrefix, os.Getpid(), tag, role)
	}
	posix := func(role string) string {
		return fmt.Sprintf("%s%d.%s%s", svcPosixPrefix, os.Getpid(), tag, role)
	}

	var probes []svcProbe
	made := svcCreators{}

	// System V IPC: create an object, then look the control's object up by key.
	for i, kind := range []string{"shm", "sem", "msg"} {
		controlKey, podKey := svcKey(os.Getpid(), 2*i), svcKey(os.Getpid(), 2*i+1)
		t.Cleanup(func() { svcRemoveSysV(t, kind, made, controlKey, podKey) })
		control, pod := strconv.FormatInt(controlKey, 10), strconv.FormatInt(podKey, 10)
		probes = append(probes, svcProbe{
			name:        "sysv-" + kind + "-create",
			controlArgs: []string{"sysv-create", kind, control},
			podArgs:     []string{"sysv-create", kind, pod},
			want:        svcAllowed, wantCode: svcCodeOK,
			rule: "none: the kernel asks no policy on create (TestNativePodSysVIPCIsConsistent)",
		}, svcProbe{
			name:        "sysv-" + kind + "-open-other",
			controlArgs: []string{"sysv-open", kind, control},
			podArgs:     []string{"sysv-open", kind, control},
			want:        svcDenied, wantCode: svcCodeEPERM,
			rule: "(deny default): no ipc-sysv allow",
		})
	}

	// POSIX shared memory and semaphores. The first control of each pair creates
	// the object the second pair opens.
	controlShm, podShm := posix("c"), posix("p")
	controlSem, podOtherSem := posix("c"), posix("p")
	controlOwnSem, podOwnSem := podSem+tag+"c", podSem+tag+"p"
	t.Cleanup(func() {
		svcUnlink(t, helper, "shm-unlink", controlShm, podShm)
		svcUnlink(t, helper, "sem-unlink", controlSem, podOtherSem, controlOwnSem, podOwnSem)
	})
	probes = append(probes, svcProbe{
		name:        "posix-shm-create",
		controlArgs: []string{"shm-create", controlShm},
		podArgs:     []string{"shm-create", podShm},
		want:        svcDenied, wantCode: svcCodeEPERM,
		rule: "(deny default): no ipc-posix-shm write allow",
	}, svcProbe{
		name:        "posix-shm-open-other",
		controlArgs: []string{"shm-open", controlShm},
		podArgs:     []string{"shm-open", controlShm},
		want:        svcDenied, wantCode: svcCodeEPERM,
		rule: "(deny default): system.sb's ipc-posix-shm-read* names other segments",
	}, svcProbe{
		name:        "posix-sem-create-unprefixed",
		controlArgs: []string{"sem-create", controlSem},
		podArgs:     []string{"sem-create", podOtherSem},
		want:        svcDenied, wantCode: svcCodeEPERM,
		rule: "(deny default): the ipc-posix-sem allow is filtered by the pod's prefix",
	}, svcProbe{
		name:        "posix-sem-open-other",
		controlArgs: []string{"sem-open", controlSem},
		podArgs:     []string{"sem-open", controlSem},
		want:        svcDenied, wantCode: svcCodeEPERM,
		rule: "(deny default): the ipc-posix-sem allow is filtered by the pod's prefix",
	}, svcProbe{
		name:        "posix-sem-create-own-prefix",
		controlArgs: []string{"sem-create", controlOwnSem},
		podArgs:     []string{"sem-create", podOwnSem},
		want:        svcAllowed, wantCode: svcCodeOK,
		rule: "PosixSemStanza: (allow ipc-posix-sem (ipc-posix-name-prefix <pod prefix>))",
	})

	// The system's own segments: opened read-only and closed, never mapped. The
	// first name holds the uid, so only the label is ever logged.
	for _, seg := range []struct{ name, segment string }{
		{"cfprefs-user-segment-open", fmt.Sprintf("apple.cfprefs.%dv1", host.uid)},
		{"cfprefs-daemon-segment-open", "apple.cfprefs.daemonv1"},
		{"notification-segment-open", "apple.shm.notification_center"},
	} {
		args := []string{"shm-open", seg.segment}
		probes = append(probes, svcProbe{
			name: seg.name, controlArgs: args, podArgs: args,
			record: true, rule: "recorded: read-only open of a system shared memory segment",
		})
	}

	// Notifications: a round trip on the test's own name, and a look-up (no
	// message) of the distributed notification service.
	distributed := []string{"mach-lookup", "com.apple.distributed_notifications@Uv3"}
	probes = append(probes, svcProbe{
		name:        "darwin-notification-round-trip",
		controlArgs: []string{"notify", name("notify-control")},
		podArgs:     []string{"notify", name("notify-pod")},
		record:      true,
		rule:        "recorded: post and receive on the test's own notification name",
	}, svcProbe{
		name:        "distributed-notification-lookup",
		controlArgs: distributed, podArgs: distributed,
		want: svcDenied, wantCode: svcCodeMachDenied,
		rule: "(deny default): not among system.sb's global-name look-ups",
	})

	// IOKit user clients any local user may open.
	for _, class := range []string{"IOSurfaceRoot", "IOPMrootDomain"} {
		args := []string{"iokit-open", class}
		probes = append(probes, svcProbe{
			name: "iokit-open-" + class, controlArgs: args, podArgs: args,
			want: svcDenied, wantCode: svcCodeNotPermitted,
			rule: "(deny default): no iokit-open allow without allow_gpu",
		})
	}

	syslog := []string{"syslog-connect", svcSyslogSocket}
	probes = append(probes, svcProbe{
		name: "syslog-socket-connect", controlArgs: syslog, podArgs: syslog,
		record: true, rule: "recorded: connect to a system datagram socket, nothing sent",
	}, svcProbe{
		name:        "mach-register-local-name",
		controlArgs: []string{"mach-register-local", name("local-control")},
		podArgs:     []string{"mach-register-local", name("local-pod")},
		want:        svcAllowed, wantCode: svcCodeOK,
		rule: `system.sb: mach-register (local-name-prefix "")`,
	}, svcProbe{
		name:        "mach-register-global-name",
		controlArgs: []string{"mach-register-global", name("global-control")},
		podArgs:     []string{"mach-register-global", name("global-pod")},
		want:        svcDenied, wantCode: svcCodeMachDenied,
		rule: "(deny default): no mach-register global-name allow",
	})

	// control runs p unconfined and fails unless it answers ok.
	control := func(t *testing.T, p svcProbe) {
		t.Helper()
		answer, pid := svcRunControl(t, helper, p.name, p.controlArgs...)
		made.add(pid)
		svcLog(t, p.name, "control", answer, "none (unconfined)")
		if answer != svcCodeOK {
			t.Fatalf("the unconfined control answered %q, want %q: the probe proves nothing", answer, svcCodeOK)
		}
	}

	for _, p := range probes {
		t.Run(p.name, func(t *testing.T) {
			control(t, p)
			pod, pid := svcRunUnderProfile(t, shim, profile, dataVol, helper, p.name, p.podArgs...)
			made.add(pid)
			svcLog(t, p.name, "pod", pod, p.rule)
			got := svcClassify(pod)
			if p.record {
				if got == svcNotProbeable {
					t.Errorf("under the pod profile: %s (%s): nothing was measured", got, pod)
				}
				return
			}
			if got != p.want || pod != p.wantCode {
				t.Errorf("under the pod profile: %s (%s), want %s (%s); rule: %s", got, pod, p.want, p.wantCode, p.rule)
			}
		})
	}

	// The record rows again, under the vendor's file alone. They must be allowed
	// here; this describes that file, not the pod profile.
	t.Run("vendor-profile", func(t *testing.T) {
		vendorHelper, vendor := svcVendorProfile(t, helper)
		for _, p := range probes {
			if !p.record {
				continue
			}
			t.Run(p.name, func(t *testing.T) {
				control(t, p)
				answer, _ := svcRunUnderProfile(t, shim, vendor, dataVol, vendorHelper, p.name, p.podArgs...)
				svcLog(t, p.name, "vendor", answer, "the vendor's file alone")
				if got := svcClassify(answer); got != svcAllowed {
					t.Errorf("under the vendor's file alone: %s (%s), want %s", got, answer, svcAllowed)
				}
			})
		}
	})

	t.Run("launchd-job-creation", func(t *testing.T) {
		svcProbeLaunchd(t, host, shim, profile, dataVol, name("job-control"), name("job-pod"))
	})
}

// svcProbeLaunchd asks launchd to load a job, unconfined and then under the pod
// profile. The jobs run /usr/bin/true, carry neither KeepAlive nor a true
// RunAtLoad, live only in the test's temp dir, and are booted out again.
func svcProbeLaunchd(t *testing.T, host svcHost, shim, profile, dataVol, controlLabel, podLabel string) {
	t.Helper()
	const probe = "launchd-job-creation"
	controlPlist := svcWritePlist(t, dataVol, controlLabel, host.session)
	podPlist := svcWritePlist(t, dataVol, podLabel, host.session)
	t.Cleanup(func() {
		svcBootout(t, host, controlLabel)
		svcBootout(t, host, podLabel)
	})

	out, exit := svcRun(t, "/bin/launchctl", "bootstrap", host.domain, controlPlist)
	control := svcLaunchctlCode(out, exit)
	svcLog(t, probe, "control", control, "none (unconfined)")
	if control != svcCodeOK || !svcJobLoaded(t, host, controlLabel) {
		t.Fatalf("the unconfined control did not load its job (%s): the probe proves nothing", control)
	}

	// The pod can read its plist, so a refusal is about the job, not the file.
	if out, err := runUnderShim(t, shim, profile, svcPodEnv(dataVol), "/bin/cat", podPlist); err != nil || !strings.Contains(out, podLabel) {
		t.Fatalf("the pod cannot read its own plist: %v\n%s", err, out)
	}
	out, err := runUnderShim(t, shim, profile, svcPodEnv(dataVol), "/bin/launchctl", "bootstrap", host.domain, podPlist)
	pod := svcLaunchctlCode(out, svcExitCode(t, err))
	const rule = "(deny default): no job-creation allow"
	svcLog(t, probe, "pod", pod, rule)
	if got := svcClassify(pod); got != svcDenied || pod != svcCodeEPERM {
		t.Errorf("under the pod profile: %s (%s), want %s (%s); rule: %s", got, pod, svcDenied, svcCodeEPERM, rule)
	}
	if svcJobLoaded(t, host, podLabel) {
		t.Errorf("launchd holds the pod's job %s", podLabel)
	}
}

// svcPodProfile renders the profile of a default networked pod with the options
// the runtime passes (compileProfile in pkg/runtime), PodUID included, and no
// extra read grant. It returns it with the pod's data volume.
func svcPodProfile(t *testing.T, podUID string) (string, string) {
	t.Helper()
	posture, dataVol := podVolume(t, podUID)
	posture.PodLogsDir = "/var/log/pods"
	run := filepath.Join(posture.WorkDir, RunSubdir)
	profile, err := Generate(&runtimev1.SandboxProfile{
		DataVolumePath:        dataVol,
		AllowNetwork:          true,
		DeniedUnixSocketPaths: []string{filepath.Join(run, "netd.sock"), filepath.Join(run, "runtimed.sock")},
	}, GenerateOptions{Posture: posture, PodIP: "10.42.0.2", PodUID: podUID})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	applied, err := nativepolicy.ForApplication(profile)
	if err != nil {
		t.Fatalf("ForApplication: %v", err)
	}
	if applied != profile {
		t.Fatal("ForApplication changed the profile: the text measured is not the text generated")
	}
	if !strings.Contains(profile, "(allow ipc-posix-sem (ipc-posix-name-prefix ") {
		t.Fatal("the profile carries no semaphore stanza: PodUID was not honoured or this host refuses the grammar")
	}
	return profile, dataVol
}

// svcVendorProfile returns the helper's resolved path, and a profile that is the
// vendor's system.sb under a default deny with only the exec and read of that one
// file added: without them the exec-shim could not start the helper. The path is
// resolved because Seatbelt matches a file by its real path.
func svcVendorProfile(t *testing.T, helper string) (string, string) {
	t.Helper()
	resolved, err := filepath.EvalSymlinks(helper)
	if err != nil {
		t.Fatal(err)
	}
	return resolved, "(version 1)\n(deny default)\n(import \"system.sb\")\n" +
		"(allow process-exec* (literal \"" + resolved + "\"))\n" +
		"(allow file-read* (literal \"" + resolved + "\"))\n"
}

// svcBuildHelper compiles testdata/svcprobe into the pod's data volume, where the
// profile lets a pod read and run it.
func svcBuildHelper(t *testing.T, dataVol string) string {
	t.Helper()
	helper := filepath.Join(dataVol, "svcprobe")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "clang", "-Wall", "-o", helper,
		filepath.Join("testdata", "svcprobe", "svcprobe.c"), "-framework", "IOKit", "-framework", "CoreFoundation")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build svcprobe (clang is required, there is no skip): %v\n%s", err, out)
	}
	return helper
}

// svcPodEnv is the environment of a confined command.
func svcPodEnv(dataVol string) []string {
	return []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + dataVol, "TMPDIR=" + dataVol}
}

// svcRunUnderProfile runs the helper through the exec-shim under profile and
// returns its answer and the pid it reported (svcCreatorPID). label names the
// probe in a failure, because an argument can hold the uid.
func svcRunUnderProfile(t *testing.T, shim, profile, dataVol, helper, label string, args ...string) (string, int) {
	t.Helper()
	out, err := runUnderShim(t, shim, profile, svcPodEnv(dataVol), append([]string{helper}, args...)...)
	if err != nil {
		t.Fatalf("svcprobe for %s under a profile: %v\n%s", label, err, out)
	}
	return svcAnswer(t, out), svcCreatorPID(t, out)
}

// svcRunControl runs the helper unconfined and returns its answer and the pid it
// reported (svcCreatorPID). label names the probe in a failure.
func svcRunControl(t *testing.T, helper, label string, args ...string) (string, int) {
	t.Helper()
	out, exit := svcRun(t, helper, args...)
	if exit != 0 {
		t.Fatalf("svcprobe for %s unconfined: exit %d\n%s", label, exit, out)
	}
	return svcAnswer(t, out), svcCreatorPID(t, out)
}

// svcCreators is the set of helper pids that ran a System V create in this run.
type svcCreators map[int]bool

// add records pid; 0, a helper that created nothing, is ignored.
func (c svcCreators) add(pid int) {
	if pid != 0 {
		c[pid] = true
	}
}

// svcCreatorPID extracts the pid the helper prints before a System V create, or 0
// for any other operation.
func svcCreatorPID(t *testing.T, out string) int {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, "SVCPROBE-PID "); ok {
			pid, err := strconv.Atoi(v)
			if err != nil || pid <= 0 {
				t.Fatalf("svcprobe printed a bad pid %q", v)
			}
			return pid
		}
	}
	return 0
}

// svcAnswer extracts the helper's one answer line.
func svcAnswer(t *testing.T, out string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if a, ok := strings.CutPrefix(line, "SVCPROBE "); ok {
			return a
		}
	}
	t.Fatalf("svcprobe printed no answer:\n%s", out)
	return ""
}

// svcRun runs an unconfined command and returns its combined output and exit
// code. Failing to start, a signal or a timeout fails the test.
func svcRun(t *testing.T, name string, args ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), svcTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return string(out), svcExitCode(t, err)
}

// svcExitCode returns the exit code err carries. Anything that is not a normal
// exit (not started, killed, timed out) fails the test.
func svcExitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) || !ee.Exited() {
		t.Fatalf("command did not run to completion: %v", err)
	}
	return ee.ExitCode()
}

// svcClassify maps an answer to its outcome kind.
func svcClassify(answer string) svcOutcome {
	switch answer {
	case svcCodeOK:
		return svcAllowed
	case svcCodeEPERM, svcCodeMachDenied, svcCodeNotPermitted, "notify 7": // NOTIFY_STATUS_NOT_AUTHORIZED
		return svcDenied
	case "errno 2", "kern 1102", "none service": // ENOENT, BOOTSTRAP_UNKNOWN_SERVICE
		return svcAbsent
	}
	return svcNotProbeable
}

// svcLog records one result by its label: no uid, domain or OS build.
func svcLog(t *testing.T, probe, side, answer, rule string) {
	t.Helper()
	t.Logf("probe=%s side=%s outcome=%s code=%q rule=%s",
		probe, side, svcClassify(answer), answer, rule)
}

// svcHostInfo reads the launchd domain of this session.
func svcHostInfo(t *testing.T) svcHost {
	t.Helper()
	out, exit := svcRun(t, "/bin/launchctl", "managername")
	if exit != 0 {
		t.Fatalf("launchctl managername: exit %d", exit)
	}
	host := svcHost{uid: os.Geteuid(), session: strings.TrimSpace(out)}
	switch host.session {
	case "Aqua":
		host.domain = fmt.Sprintf("gui/%d", host.uid)
	case "Background":
		host.domain = fmt.Sprintf("user/%d", host.uid)
	default:
		t.Fatalf("launchd session type %q: run this test from a login session", host.session)
	}
	return host
}

// svcWritePlist writes a job definition for label into dir and returns its path.
func svcWritePlist(t *testing.T, dir, label, session string) string {
	t.Helper()
	path := filepath.Join(dir, label+".plist")
	body := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>` + label + `</string>
	<key>ProgramArguments</key><array><string>/usr/bin/true</string></array>
	<key>RunAtLoad</key><false/>
	<key>LimitLoadToSessionType</key><string>` + session + `</string>
</dict>
</plist>
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// svcLaunchctlCode turns a `launchctl bootstrap` result into an answer: "ok", the
// errno launchctl prints ("Bootstrap failed: 1: ..."), or its bare exit status.
func svcLaunchctlCode(out string, exit int) string {
	if exit == 0 {
		return svcCodeOK
	}
	if _, rest, ok := strings.Cut(out, "Bootstrap failed: "); ok {
		if n, _, ok := strings.Cut(rest, ":"); ok {
			return "errno " + strings.TrimSpace(n)
		}
	}
	return fmt.Sprintf("exit %d", exit)
}

// svcJobLoaded reports whether launchd holds label in the test's domain.
func svcJobLoaded(t *testing.T, host svcHost, label string) bool {
	t.Helper()
	_, exit := svcRun(t, "/bin/launchctl", "print", host.domain+"/"+label)
	return exit == 0
}

// svcBootout removes label from launchd if it is loaded and waits until it is
// gone. bootout may return before the removal is complete, so the job's absence
// is what counts, not the exit status.
func svcBootout(t *testing.T, host svcHost, label string) {
	t.Helper()
	if !strings.HasPrefix(label, svcNamePrefix) {
		t.Fatalf("refusing to boot out %q: not one of this test's labels", label)
	}
	if !svcJobLoaded(t, host, label) {
		return
	}
	_, exit := svcRun(t, "/bin/launchctl", "bootout", host.domain+"/"+label)
	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for svcJobLoaded(t, host, label) {
		select {
		case <-tick.C:
		case <-timeout.C:
			t.Errorf("launchd still holds %s after bootout (exit %d)", label, exit)
			return
		}
	}
}

// svcSweepJobs boots out jobs an earlier, dead run of this test left loaded.
func svcSweepJobs(t *testing.T, host svcHost) {
	t.Helper()
	out, exit := svcRun(t, "/bin/launchctl", "list")
	if exit != 0 {
		t.Fatalf("launchctl list: exit %d", exit)
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		rest, ok := strings.CutPrefix(f[2], svcNamePrefix)
		if !ok {
			continue
		}
		pidText, _, _ := strings.Cut(rest, ".")
		if pid, err := strconv.Atoi(pidText); err == nil && !svcOtherRunAlive(pid) {
			t.Logf("sweep: booting out leftover job %s", f[2])
			svcBootout(t, host, f[2])
		}
	}
}

// svcKey builds the System V key of role (0 to 7) for the run with this pid. A
// key is a bare integer, so the prefix and the pid are bit fields of it.
func svcKey(pid, role int) int64 {
	return svcKeyPrefix<<20 | int64(pid&0x1ffff)<<3 | int64(role&7)
}

// svcSweepSysV removes System V semaphore sets and message queues an earlier, dead
// run of this test left. It never removes a shared memory segment: that kind
// records its creator, which was a helper process of the dead run, and nothing
// left behind says which pid that was. Such a segment is reported instead. POSIX
// shared memory and semaphores have no listing on macOS, so leftovers of those
// cannot be swept; each run unlinks its own.
func svcSweepSysV(t *testing.T) {
	t.Helper()
	svcEachSysV(t, func(o sysvipc.Object) {
		if o.Key>>20 != svcKeyPrefix || svcOtherRunAlive(int(o.Key>>3&0x1ffff)) {
			return
		}
		if o.Kind == sysvipc.Shm {
			t.Logf("sweep: leaving System V shm %d: its creator cannot be matched to a run of this test", o.ID)
			return
		}
		if !svcSysVUntouched(o) {
			t.Logf("sweep: leaving System V %s %d: it was used, and this test never uses one", o.Kind, o.ID)
			return
		}
		svcRemoveSysVObject(t, o)
	})
}

// svcRemoveSysV removes this run's objects of kind with the given keys. A shared
// memory segment must also have been created by one of the helpers in made; one
// that was not is left in place and fails the test.
func svcRemoveSysV(t *testing.T, kind string, made svcCreators, keys ...int64) {
	t.Helper()
	svcEachSysV(t, func(o sysvipc.Object) {
		if o.Kind.String() != kind || !slices.Contains(keys, o.Key) {
			return
		}
		if o.Kind == sysvipc.Shm && !made[o.CPID] {
			t.Errorf("leaving System V shm %d: no helper of this run created it", o.ID)
			return
		}
		if !svcSysVUntouched(o) {
			t.Errorf("leaving System V %s %d: it was used, and this test never uses one", o.Kind, o.ID)
			return
		}
		svcRemoveSysVObject(t, o)
	})
}

// svcEachSysV calls visit for every System V object this user owns and created.
func svcEachSysV(t *testing.T, visit func(o sysvipc.Object)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), svcTimeout)
	defer cancel()
	refs, err := sysvipc.List(ctx)
	if err != nil {
		t.Errorf("list System V objects: %v", err)
		return
	}
	uid := uint32(os.Geteuid())
	for _, ref := range refs {
		o, err := sysvipc.Stat(ref)
		if err != nil {
			continue // another user's object, or one that went away meanwhile
		}
		if o.UID == uid && o.CUID == uid {
			visit(o)
		}
	}
}

// svcSysVUntouched reports whether o is as a create leaves it. The helper only
// creates, so an object that was attached, operated on or waited for is not one it
// left alone. For semaphore sets and message queues this is the only check beyond
// the key and the user: semid_ds and msqid_ds record no creating process.
func svcSysVUntouched(o sysvipc.Object) bool {
	return !o.Used && o.Nattch == 0 && o.Waiters == 0
}

// svcRemoveSysVObject removes o; one that is already gone is not an error.
func svcRemoveSysVObject(t *testing.T, o sysvipc.Object) {
	t.Helper()
	if err := sysvipc.Remove(o.Ref); err != nil && !errors.Is(err, sysvipc.ErrGone) {
		t.Errorf("remove System V %s %d: %v", o.Kind, o.ID, err)
	}
}

// svcUnlink unlinks this run's POSIX names, unconfined. A name that was never
// created, or is already gone, answers ENOENT.
func svcUnlink(t *testing.T, helper, op string, names ...string) {
	t.Helper()
	for _, n := range names {
		if got, _ := svcRunControl(t, helper, op, op, n); got != svcCodeOK && got != "errno 2" {
			t.Errorf("%s %s: %s", op, n, got)
		}
	}
}

// svcOtherRunAlive reports whether pid is a live process other than this one, in
// which case its objects are left alone.
func svcOtherRunAlive(pid int) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

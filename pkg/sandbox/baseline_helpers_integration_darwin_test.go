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

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	runtimev1 "k3sm.io/apis/runtime/v1"

	"k3sm.io/runtimed/internal/nativepolicy"
)

// baselineOutcome is what one probe of a baseline measurement records.
type baselineOutcome string

const (
	// baselineAllowed: the target answered under the profile and in the control.
	baselineAllowed baselineOutcome = "allowed"
	// baselineDenied: the control reached the target and the profile refused it
	// with the probe's refusal code.
	baselineDenied baselineOutcome = "denied"
	// baselineAbsent: the unconfined control cannot reach the target either, so
	// the run says nothing about the profile.
	baselineAbsent baselineOutcome = "absent-in-this-domain"
	// baselineNotProbeable: the probe's call cannot address the target's
	// namespace, so neither run says anything about it.
	baselineNotProbeable baselineOutcome = "not-probeable"
)

// baselineRun is one probe run: the call that failed and its code, or
// ("done", 0). The code is an errno, or a bootstrap code for a Mach look-up.
type baselineRun struct {
	stage string
	code  int
}

func (r baselineRun) String() string { return fmt.Sprintf("%s=%d", r.stage, r.code) }

// classifyBaseline turns a control run and a confined run into an outcome.
// deniedCode is the one code that counts as a refusal, and deniedStage the one
// call it counts at (empty: any). Any other failure under the profile is an
// error: it is not evidence of a denial.
func classifyBaseline(control, confined baselineRun, deniedStage string, deniedCode int) (baselineOutcome, error) {
	switch {
	case control.code != 0:
		return baselineAbsent, nil
	case confined.code == 0:
		return baselineAllowed, nil
	case confined.code == deniedCode && (deniedStage == "" || confined.stage == deniedStage):
		return baselineDenied, nil
	}
	want := baselineRun{stage: deniedStage, code: deniedCode}
	if deniedStage == "" {
		want.stage = "any stage"
	}
	return "", fmt.Errorf("the control reached the target and the confined run failed with %s, which is not the refusal %s", confined, want)
}

// baselineEnv is one measurement's host facts, pod layout and exec-shim.
type baselineEnv struct {
	// uid, domain and build say where the measurement was taken: the user, the
	// launchd session type and the macOS version with its build.
	uid           int
	domain, build string
	// shim is the k3sm-execshim binary.
	shim string
	// workDir is a runtime work-dir short enough for unix socket paths; dataVol
	// is the pod's data volume under it and podLogs the container-log root.
	workDir, dataVol, podLogs string
	podUID                    string
	// writePaths are the pod's read-write volumes outside its data volume.
	writePaths []string
	// informational names the rows run so far that assert their control but not
	// their confined answer. logInformational reports them.
	informational []string
}

// logInformational logs, in one line, every row whose confined answer was not
// asserted, so a passing run says what it does not prove.
func (e *baselineEnv) logInformational(t *testing.T) {
	t.Helper()
	t.Logf("informational rows (control asserted, confined answer not asserted): %d [%s]",
		len(e.informational), strings.Join(e.informational, ", "))
}

// macOSBuild returns the macOS version and build (sw_vers' ProductVersion and
// BuildVersion). It reads them by sysctl in the test process, which no profile
// confines, and starts no other program.
func macOSBuild(t *testing.T) string {
	t.Helper()
	version, err := unix.Sysctl("kern.osproductversion")
	if err != nil {
		t.Fatalf("read the macOS version: %v", err)
	}
	build, err := unix.Sysctl("kern.osversion")
	if err != nil {
		t.Fatalf("read the macOS build: %v", err)
	}
	return version + " " + build
}

// newBaselineEnv builds the exec-shim and lays out one pod. It fails, never
// skips, when something it needs is missing.
//
// It fails under uid 0: every control must run as an ordinary user, because
// root reaches targets a pod's user cannot and would hide an absent one. A
// skip helper does not fit, since a skipped measurement reads as a pass.
func newBaselineEnv(t *testing.T) *baselineEnv {
	t.Helper()
	uid := os.Geteuid()
	if uid == 0 {
		t.Fatal("this measurement must not run as root: its unconfined controls stand for the pod's user")
	}
	build := macOSBuild(t)
	domain, err := exec.Command("/bin/launchctl", "managername").Output()
	if err != nil {
		t.Fatalf("read the launchd session type: %v", err)
	}
	// Not t.TempDir: the unix socket paths under it would not fit sun_path.
	workDir, err := os.MkdirTemp("/private/tmp", "k3b")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(workDir) })
	podUID := randomPodUID(t)
	e := &baselineEnv{
		uid:     uid,
		domain:  strings.TrimSpace(string(domain)),
		build:   build,
		shim:    buildExecShim(t),
		workDir: workDir,
		dataVol: filepath.Join(workDir, "pods", podUID, "rootfs"),
		podLogs: filepath.Join(workDir, "podlogs"),
		podUID:  podUID,
	}
	for _, dir := range []string{e.dataVol, e.podLogs} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

// where is the host half of every probe's log line.
func (e *baselineEnv) where() string {
	return fmt.Sprintf("uid %d, launchd domain %s, macOS %s", e.uid, e.domain, e.build)
}

// profile generates the pod profile with the options the runtime passes for a
// pod that has no volumes, shares or toolchain (pkg/runtime compileProfile),
// and no extra read or write path. network is the pod's allow_network. It
// checks that the exec-shim applies the text unchanged.
func (e *baselineEnv) profile(t *testing.T, network bool) string {
	t.Helper()
	temp, cache, err := DarwinUserDirs()
	if err != nil {
		t.Fatal(err)
	}
	if temp, err = filepath.EvalSymlinks(temp); err != nil {
		t.Fatal(err)
	}
	if cache, err = filepath.EvalSymlinks(cache); err != nil {
		t.Fatal(err)
	}
	p, err := Generate(&runtimev1.SandboxProfile{
		DataVolumePath: e.dataVol,
		AllowNetwork:   network,
		DeniedUnixSocketPaths: []string{
			filepath.Join(e.workDir, RunSubdir, "runtimed.sock"),
			filepath.Join(e.workDir, RunSubdir, "netd.sock"),
		},
	}, GenerateOptions{
		Posture: Posture{
			WorkDir:      e.workDir,
			ResolverVIP:  "10.43.0.10",
			APIServerVIP: "10.43.0.1",
			PodLogsDir:   e.podLogs,
		},
		PodIP:      "127.0.0.1",
		PodUID:     e.podUID,
		UserDirs:   UserDirs{Temp: temp, Cache: cache},
		WritePaths: e.writePaths,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	requireAppliedUnchanged(t, p)
	return p
}

// requireAppliedUnchanged fails unless the exec-shim applies profile as it is,
// so the text a test measures is the text libsandbox gets.
func requireAppliedUnchanged(t *testing.T, profile string) {
	t.Helper()
	applied, err := nativepolicy.ForApplication(profile)
	if err != nil {
		t.Fatal(err)
	}
	if applied != profile {
		t.Fatalf("the exec-shim would not apply this profile unchanged:\n%s", profile)
	}
}

// buildBaselineProbe builds the probe program in pkg (a directory relative to
// this package) into the data volume, where the pod profile lets it run with no
// extra grant, and returns its path.
func (e *baselineEnv) buildBaselineProbe(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(e.dataVol, filepath.Base(pkg))
	cmd := exec.Command("go", "build", "-o", bin, pkg)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build the probe %s: %v\n%s", pkg, err, out)
	}
	if out, err := exec.Command("codesign", "-s", "-", "-f", bin).CombinedOutput(); err != nil {
		t.Fatalf("codesign the probe %s: %v\n%s", pkg, err, out)
	}
	return bin
}

// baselineProbeEnv is the environment of both runs of a probe.
func baselineProbeEnv() []string { return []string{"PATH=/usr/bin:/bin"} }

// confined runs a probe under profile through the real exec-shim. label names the
// probe in a failure.
func (e *baselineEnv) confined(t *testing.T, profile, label string, argv ...string) baselineRun {
	t.Helper()
	out, err := runUnderShim(t, e.shim, profile, baselineProbeEnv(), argv...)
	return parseBaselineRun(t, "confined", label, out, err)
}

// control runs a probe unconfined, as the same user in the same session. label
// names the probe in a failure.
func (e *baselineEnv) control(t *testing.T, label string, argv ...string) baselineRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = baselineProbeEnv()
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	return parseBaselineRun(t, "control", label, buf.String(), err)
}

// baselineResultLine is the one line a probe program prints.
var baselineResultLine = regexp.MustCompile(`(?m)^RESULT (\S+) (-?\d+)\r?$`)

// parseBaselineRun reads a probe's result line. A probe that failed, timed out
// or printed no single result is fatal: there is no measurement to classify.
// A failure names the probe by label, because its arguments can be host addresses.
func parseBaselineRun(t *testing.T, which, label, out string, err error) baselineRun {
	t.Helper()
	m := baselineResultLine.FindAllStringSubmatch(out, -1)
	if err != nil || len(m) != 1 {
		t.Fatalf("%s run of %s gave no result: %v\n%s", which, label, err, out)
	}
	code, err := strconv.Atoi(m[0][2])
	if err != nil {
		t.Fatalf("%s run of %s: %v", which, label, err)
	}
	return baselineRun{stage: m[0][1], code: code}
}

// baselineProbe is one row of an expectations table.
type baselineProbe struct {
	// name is the subtest's name: the target.
	name string
	// args are the probe program's arguments.
	args []string
	// deniedCode is the code a refusal by the profile returns.
	deniedCode int
	// deniedStage is the call that must return deniedCode; empty is any call.
	deniedStage string
	// want is the pinned outcome.
	want baselineOutcome
	// absentCode is the code the control must fail with when want is
	// baselineAbsent, so a broken probe does not pass as an absent target.
	absentCode int
}

// measure runs p unconfined and under profile, logs the evidence, and fails
// the test when the outcome is not the pinned one. A row pinned to
// baselineAbsent asserts its control's code only, so it is informational.
func (e *baselineEnv) measure(t *testing.T, probe, profile string, p baselineProbe) {
	t.Helper()
	argv := append([]string{probe}, p.args...)
	control := e.control(t, p.name, argv...)
	confined := e.confined(t, profile, p.name, argv...)
	got, err := classifyBaseline(control, confined, p.deniedStage, p.deniedCode)
	if err != nil {
		t.Fatalf("%s: %v (control %s; %s)", p.name, err, control, e.where())
	}
	t.Logf("%s: %s (control %s, confined %s; %s)", p.name, got, control, confined, e.where())
	if got != p.want {
		t.Errorf("%s: outcome %s, want %s", p.name, got, p.want)
	}
	if got == baselineAbsent && control.code != p.absentCode {
		t.Errorf("%s: the control failed with %s, want code %d", p.name, control, p.absentCode)
	}
	if p.want == baselineAbsent {
		e.informational = append(e.informational, p.name)
	}
}

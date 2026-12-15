//go:build darwin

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
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"k3sm.io/runtimed/pkg/supervisor"
)

// CreateVM boots the pod's Linux guest and returns once its guest agent has
// answered a Health RPC.
//
// the DAEMON never TOUCHES Virtualization.framework. What happens here is: write
// the machine description into the pod dir, spawn one k3sm-vmhost helper — the
// only k3sm binary carrying com.apple.security.virtualization — and wait for the
// guest it builds to answer. Every framework call is on the other side of that
// process boundary.
//
// The helper is spawned UNCONFINED, and that is a measured choice, not an
// oversight. See spawnVMHost for the two denials that decided it.
//
// It is ATOMIC IN EFFECT: every failure path after the spawn kills the helper
// before returning, so a CreateVM that reports an error leaves no machine
// running and no handle registered. The caller may retry, and the pod's next
// create is not competing with the last one's guest.
//
// A guest whose agent never answered is booted once more before CreateVM
// fails (vmBootAttempts). The console of every failed attempt is kept under
// <stateRoot>/vmboot-failures, and the error names the last attempt's copy
// together with its last lines (retainBootConsole), because the pod dir that
// holds the live console goes away with the failed pod.
func (b *VMBackend) CreateVM(ctx context.Context, spec VMSpec) error {
	if err := validateVMSpec(spec); err != nil {
		return err
	}
	// Never a second guest beside a live one: a helper recorded for this pod
	// that is still the recorded instance, and that this runtime neither
	// adopted nor stopped, is running the pod's guest already (UnadoptedHelper).
	// A reap store or record that cannot be read may be that helper's, so it
	// refuses too: an unreadable store is abnormal, and a refused create is the
	// cheap side of booting a second guest beside a live one.
	pid, ok, err := b.ProbeUnadoptedHelper(spec.PodID)
	if err != nil {
		return fmt.Errorf("create vm for pod %s: refusing to boot while the vm reap store %s cannot be read, since a helper still running this pod's guest cannot be ruled out; fix the store's permissions so this runtime can read it: %w",
			spec.PodID, b.vmReapRoot(), err)
	}
	if ok {
		b.logger().Warn("refusing to boot a vm pod while a helper this runtime does not own still runs its guest",
			"pod", spec.PodID, "pid", pid)
		return fmt.Errorf("create vm for pod %s: helper pid %d: %w", spec.PodID, pid, ErrVMHelperHeld)
	}
	consolePath := filepath.Join(spec.PodDir, VMConsoleLogName)
	fail := func(cause VMBootCause, detail string, err error) error {
		e := &VMBootError{PodID: spec.PodID, Cause: cause, ConsolePath: consolePath, Detail: detail, Err: err}
		// one log line, at the boundary that handles the failure. The error is
		// returned as well, and the standards forbid log-and-return of the same
		// error — but this is the boundary: the caller turns it into a pod
		// FailureReason and a status message, and neither carries the helper's
		// stderr tail, which is the only evidence there is for a helper death.
		b.logger().Error("vm pod boot failed",
			"pod", spec.PodID, "cause", string(cause), "console", consolePath, "err", err, "helper_output", detail)
		return e
	}

	locate := b.guestArtifactLocator()
	if locate == nil {
		return fail(VMBootArtifactsMissing, "",
			fmt.Errorf("%w: no guest-artifact locator is wired on this node, so no vm pod can boot", ErrGuestArtifactsUnavailable))
	}
	art, err := locate()
	if err != nil {
		return fail(VMBootArtifactsMissing, "", fmt.Errorf("%w: %w", ErrGuestArtifactsUnavailable, err))
	}
	if art.KernelPath == "" || art.InitramfsPath == "" {
		return fail(VMBootArtifactsMissing, "",
			fmt.Errorf("%w: the locator returned kernel=%q initramfs=%q; both are required",
				ErrGuestArtifactsUnavailable, art.KernelPath, art.InitramfsPath))
	}

	if err := ensurePodShareRoots(spec); err != nil {
		return fail(VMBootSpecWriteFailed, "", err)
	}
	specPath, err := writeVMHostSpec(spec.PodDir, buildVMHostSpec(spec, art))
	if err != nil {
		return fail(VMBootSpecWriteFailed, "", err)
	}
	// The BOOT contract, written into the k3sm.spec share root the line above
	// created, and written before the spawn below: no guest exists while it is
	// being composed, and the guest that does exist holds that share read-only
	// at the VZ device. See writeGuestSpec for why those two facts — not the
	// file mode — are what make it tamper-evident.
	gs, err := buildGuestSpec(spec)
	if err != nil {
		return fail(VMBootSpecWriteFailed, "", err)
	}
	if _, err := writeGuestSpec(spec.PodDir, gs); err != nil {
		return fail(VMBootSpecWriteFailed, "", err)
	}
	// Beside the boot contract, in the same read-only share and under the same
	// before-the-spawn ordering: the image's true ownership, which the guest
	// applies to each container's overlay before it starts.
	if err := stageOwnershipSidecars(spec.PodDir, spec.Containers); err != nil {
		return fail(VMBootSpecWriteFailed, "", err)
	}

	helper, err := b.vmHostFn()
	if err != nil {
		return fail(VMBootHelperNotFound, "", err)
	}

	// Boot, and boot once more when (only when) the guest agent never
	// answered. Each attempt that fails after the spawn is torn down whole
	// (hardStop) before the next one starts or the failure returns, so a retry
	// never runs beside the attempt it replaces; and each attempt's console is
	// copied out of the pod dir first, because the next attempt's helper
	// truncates it and the pod's cleanup removes it.
	var vp *vmProc
	for attempt := 1; ; attempt++ {
		var bootErr *VMBootError
		vp, bootErr = b.bootOnce(ctx, spec, helper, specPath, consolePath)
		if bootErr == nil {
			break
		}
		bootErr.ConsolePath = consolePath
		bootErr.Attempts = attempt
		// A spawn failure ran no helper, so there is no console to keep.
		if bootErr.Cause != VMBootSpawnFailed {
			retained, data, rerr := retainBootConsole(b.stateRoot, spec.PodID, consolePath, attempt, time.Now())
			if rerr != nil {
				b.logger().Warn("could not keep the console of a failed vm boot",
					"pod", spec.PodID, "console", consolePath, "err", rerr)
			}
			bootErr.RetainedConsole = retained
			bootErr.ConsoleTail = consoleExcerpt(data)
		}
		b.logger().Error("vm pod boot failed",
			"pod", spec.PodID, "cause", string(bootErr.Cause), "attempt", attempt,
			"console", consolePath, "console_kept", bootErr.RetainedConsole,
			"err", bootErr.Err, "console_tail", bootErr.ConsoleTail, "helper_output", bootErr.Detail)
		if bootErr.Cause != VMBootAgentNeverReady || attempt >= vmBootAttempts || ctx.Err() != nil {
			return bootErr
		}
		b.logger().Warn("retrying the boot of a vm pod whose guest agent never answered",
			"pod", spec.PodID, "next_attempt", attempt+1, "of", vmBootAttempts)
	}

	b.mu.Lock()
	if b.live == nil {
		b.live = make(map[string]*vmProc)
	}
	b.live[spec.PodID] = vp
	b.mu.Unlock()

	b.logger().Info("vm pod guest is ready",
		"pod", spec.PodID, "helper_pid", vp.pgid, "agent_socket", vp.agentSocket, "console", consolePath)
	return nil
}

// spawnVMHost starts one helper child and records it durably before returning.
//
// CONFINEMENT: the HELPER RUNS UNCONFINED, decided by measurement on an entitled
// test Mac (a named, deliberate choice). Spawning it under the pod's own
// Generate() profile was built and run; two independent denials killed it, both
// captured verbatim:
//
//	ls: /<work-dir>/run/vm/<pod>: Operation not permitted
//	mkdir: /tmp: Operation not permitted
//
// — the profile DENIES <work-dir>/run, which is where the agent socket must be
// bound, and that deny is not incidental: pkg/runtime's guestAgentSocket sites
// the socket there precisely so "no pod SBPL allows any agent.sock" is a property
// of the LAYOUT. Widening the profile to admit it would undo that. And, with the
// socket moved into the re-allowed pod dir to isolate the second leg:
//
//	Error Domain=VZErrorDomain Code=1 Description="Internal Virtualization error.
//	Failed to issue Fuse sandbox extension."
//
// — a confined process cannot issue the virtiofs sandbox extension VZ needs for
// a shared directory, which is exactly the device surface the earlier spike
// disclaimed when it showed SBPL and VZ coexisting for a share-less guest.
//
// residual, recorded rather than papered over: the helper is the one k3sm binary
// carrying com.apple.security.virtualization and it runs with no Seatbelt profile.
// Its exposure is bounded by what it is: it reads one host-written spec file,
// binds one owner-only socket, and relays bytes without parsing them
// (vmhost.Proxy). Narrowing it needs a profile written for the hypervisor's
// device surface rather than the pod's, which is its own deliverable.
//
// PUBLISHER IDENTITY, also residual: the helper is located by
// FindVMHost (beside the daemon, then PATH) and gated by Available()'s
// SecStaticCodeCheckValidity + entitlement read — a "was this mangled after
// signing" check under the code's own designated requirement, not a publisher or
// CDHash pin. On a notarized install the anchor could be pinned; k3sm helpers are
// ad-hoc signed in a dev tree, so pinning one here today would make the vm
// backend permanently unavailable outside an installed build. Not done.
func (b *VMBackend) spawnVMHost(ctx context.Context, spec VMSpec, helper, specPath, consolePath string) (*vmProc, error) {
	grace := clampStopGrace(spec.StopGrace)
	runDir := filepath.Dir(spec.AgentSocketPath)
	logPath := filepath.Join(runDir, VMHostLogName)
	// Stamp the run dir BEFORE anything is written into it or recorded about
	// it: it is where the helper's output file is opened below, and "a record
	// exists" must imply "its run dir carries our marker" at every instant — the
	// implication the startup sweep's refusal to RemoveAll an unproven dir
	// rests on (clearOrphanRunDir). A stamp failure fails the boot before any
	// helper exists.
	if err := writeVMOwnerMarker(b.stateRoot, runDir, spec.PodID); err != nil {
		return nil, err
	}
	// The helper's stdout and stderr are a FILE in its run dir, not a pipe this
	// daemon reads. A pipe would tie the helper's life to the daemon's: once
	// the daemon exits, the helper's next write gets EPIPE (and SIGPIPE) or
	// blocks on a full pipe nobody drains, and a vm pod must outlive its daemon.
	// The helper inherits the descriptor and bounds the file itself
	// (-log-file, VMHostLogMaxBytes); the daemon reads its tail.
	logf, err := openVMHostLog(logPath)
	if err != nil {
		_ = os.RemoveAll(runDir)
		return nil, err
	}
	argv := []string{
		helper,
		"-spec", specPath,
		"-agent-socket", spec.AgentSocketPath,
		"-console-log", consolePath,
		"-stop-grace", grace.String(),
		"-log-file", logPath,
	}
	// pkg/supervisor's primitives, not a hand-rolled spawn: posix_spawn with
	// SETSID (so the helper leads its own group and a signal reaches whatever it
	// forked), SETSIGMASK/SETSIGDEF (so the helper does not inherit the Go
	// runtime's blocked SIGTERM and silently ignore graceful stop), the output
	// descriptors, and the sole kqueue reaper. Re-deriving any of that here
	// would be a second, worse answer to problems this package already solved
	// once.
	proc := supervisor.NewProcess(b.spawner, b.waiter, supervisor.SpawnSpec{
		Path: helper,
		Argv: argv,
		// The helper's environment is the daemon's, deliberately: it carries no
		// pod-supplied value, and the helper reads none.
		Env:      os.Environ(),
		StdoutFD: logf.Fd(),
		StderrFD: logf.Fd(),
	}, nil)
	// The supervision context is DETACHED from ctx: the reaper must outlive the
	// CreatePod RPC that started it — the helper runs for the pod's whole life,
	// not the request's.
	startErr := proc.Start(context.WithoutCancel(ctx))
	// The child holds its own dups of the descriptor; the daemon's copy goes.
	_ = logf.Close()
	if startErr != nil {
		_ = os.RemoveAll(runDir)
		return nil, startErr
	}

	pgid := proc.PID()
	start, ok := b.procStart(pgid)
	if !ok {
		// The helper died between spawn and probe. Record zero identity: the
		// orphan sweep can then never match it to a live leader, so it can never
		// authorize a kill (see vmReapDecision). The readiness wait below
		// observes the death and reports it properly.
		start = 0
	}
	vp := &vmProc{
		podID:         spec.PodID,
		exit:          proc,
		pgid:          pgid,
		startUnixNano: start,
		helperGrace:   grace,
		agentSocket:   spec.AgentSocketPath,
		runDir:        runDir,
		consolePath:   consolePath,
		logPath:       logPath,
	}
	// Record before readiness. A daemon SIGKILLed during a boot leaves a helper
	// holding a live VM, and the startup sweep can only kill what a record names
	// — so the window between spawn and record must be as close to zero as the
	// spawn's own return allows (the record carries the helper's code-directory
	// hash, one more syscall of it, and what adoption checks).
	recPath, err := b.recordVMProc(vp)
	if err != nil {
		b.hardStop(vp)
		return nil, err
	}
	// Hold the record's lock for as long as this daemon owns the helper, so a
	// second runtime over the same store can neither adopt it nor sweep it.
	if recPath != "" {
		lock, lerr := lockVMRecord(recPath)
		if lerr != nil {
			b.hardStop(vp)
			return nil, fmt.Errorf("lock the vm reap record for pod %s: %w", spec.PodID, lerr)
		}
		vp.lock = lock
	}
	b.logger().Info("spawned the vm host helper",
		"pod", spec.PodID, "helper", helper, "pid", pgid, "stop_grace", grace.String())
	return vp, nil
}

// bootOnce spawns one helper and waits for its guest agent. On failure the
// helper has already been killed and its run dir and record removed, and the
// returned error carries the cause and the helper's output tail.
func (b *VMBackend) bootOnce(ctx context.Context, spec VMSpec, helper, specPath, consolePath string) (*vmProc, *VMBootError) {
	vp, err := b.spawnVMHost(ctx, spec, helper, specPath, consolePath)
	if err != nil {
		return nil, &VMBootError{PodID: spec.PodID, Cause: VMBootSpawnFailed, Err: err}
	}
	if err := b.awaitGuestReady(ctx, vp); err != nil {
		// Every non-ready outcome kills the helper before reporting: a helper
		// left running would hold a VM for a pod the caller is about to be told
		// does not exist. The helper's output is read first: the stop removes
		// the run dir the output file lives in.
		output := vp.helperOutput()
		b.hardStop(vp)
		var bootErr *VMBootError
		if errors.As(err, &bootErr) {
			return nil, bootErr
		}
		return nil, &VMBootError{PodID: spec.PodID, Cause: VMBootAgentNeverReady, Detail: output, Err: err}
	}
	return vp, nil
}

// consoleProgress reports the console's size and modification time, the
// observable trace of a guest that is still working: the guest kernel and
// guest-init print to it as they go. A missing file reads as no output yet.
func consoleProgress(path string) (int64, time.Time) {
	st, err := os.Stat(path)
	if err != nil {
		return -1, time.Time{}
	}
	return st.Size(), st.ModTime()
}

// awaitGuestReady polls the guest agent's Health RPC until it answers, the
// helper dies, the caller cancels, the guest console stays silent for the idle
// window, or the ceiling passes (see vmBootIdleDeadline).
//
// the exit race is the point. A helper that fails after spawn — an unentitled
// binary, a spec the contract rejects, a kernel VZ will not boot — exits in
// milliseconds. Polling alone would spend the whole idle window before
// reporting it, and would then report the wrong cause: "the agent never became
// ready" instead of the helper's own one-line explanation. Racing Process.Done()
// (closed by the sole kqueue reaper) turns that into an immediate failure
// carrying the stderr the helper actually printed.
//
// PROGRESS is the console's size or modification time changing between polls.
// Neither is trusted for anything but extending the wait, and the extension is
// itself bounded by the ceiling, so a guest that prints forever cannot hold
// the boot open.
func (b *VMBackend) awaitGuestReady(ctx context.Context, vp *vmProc) error {
	idle, ceiling := b.bootTiming.bounds()
	start := time.Now()
	lastProgress := start
	lastSize, lastMod := consoleProgress(vp.consolePath)
	poll := time.NewTicker(vmHealthPollInterval)
	defer poll.Stop()

	died := func() error {
		return &VMBootError{PodID: vp.podID, Cause: VMBootHelperDied, Detail: vp.helperOutput(),
			Err: errors.New("the vm host helper exited before its guest agent answered")}
	}
	for {
		// The exit and cancellation arms are checked before each attempt as well
		// as during the wait: a helper that died while the previous attempt was
		// in flight must not buy another attempt's timeout.
		select {
		case <-vp.exit.Done():
			return died()
		case <-ctx.Done():
			return &VMBootError{PodID: vp.podID, Cause: VMBootCanceled, Err: ctx.Err()}
		default:
		}

		attemptCtx, cancel := context.WithTimeout(ctx, vmHealthAttemptTimeout)
		err := b.health(attemptCtx, vp.agentSocket)
		cancel()
		if err == nil {
			return nil
		}

		now := time.Now()
		if size, mod := consoleProgress(vp.consolePath); size != lastSize || !mod.Equal(lastMod) {
			lastSize, lastMod, lastProgress = size, mod, now
		}
		switch {
		case now.Sub(start) >= ceiling:
			return &VMBootError{PodID: vp.podID, Cause: VMBootAgentNeverReady, Detail: vp.helperOutput(),
				Err: fmt.Errorf("no Health response within the %s ceiling, though the guest console was active %s ago; last attempt: %w",
					ceiling, now.Sub(lastProgress).Round(time.Millisecond), err)}
		case now.Sub(lastProgress) >= idle:
			return &VMBootError{PodID: vp.podID, Cause: VMBootAgentNeverReady, Detail: vp.helperOutput(),
				Err: fmt.Errorf("no Health response after %s, and no guest console output for the last %s; last attempt: %w",
					now.Sub(start).Round(time.Millisecond), idle, err)}
		}

		select {
		case <-vp.exit.Done():
			return died()
		case <-ctx.Done():
			return &VMBootError{PodID: vp.podID, Cause: VMBootCanceled, Err: ctx.Err()}
		case <-poll.C:
		}
	}
}

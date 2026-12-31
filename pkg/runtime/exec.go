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
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"syscall"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"k3sm.io/runtimed/internal/shadowexec"
	"k3sm.io/runtimed/pkg/crilog"
	"k3sm.io/runtimed/pkg/execsession"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/pathsafe"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// pumpChunkSize is the read buffer for streaming a process's output / a forwarded
// connection. Output is streamed as raw byte chunks (not lines) so interactive
// and binary exec output passes through unmangled.
const pumpChunkSize = 32 * 1024

// Exec runs a command inside a pod's existing confinement domain (`kubectl
// exec`). It does not open a privileged shell: it re-enters the same Seatbelt
// profile, the same securityContext uid/gid drop, and the same pod launch spec
// (rlimits + qos) and data-volume cwd as the pod's containers by spawning the
// requested argv through the exec-shim backend — sandbox.Backend.WrapCommand
// produces the k3sm-execshim invocation that runs supervisor.RunLaunchSequence
// (the single source of truth for the launch order) with the user's argv in
// place of the pod entrypoint. An exec is therefore a fresh, equally-confined
// process and cannot escape the pod's sandbox.
//
// An absolute argv[0] on a pulled-image container names a file in the image, as
// the container's own argv[0] does; see resolveExecCommand.
//
// The first ExecRequest carries the parameters (pod_id, container, command, tty,
// stdin); subsequent frames carry stdin bytes and tty resize events. stdout and
// stderr stream back as ExecResponse frames and the command's exit code is
// delivered as the terminal ExecResult before the stream closes (a signal-killed
// command maps to 128+signo, matching the supervisor's reaper convention).
func (r *Runtime) Exec(stream runtimev1.Runtime_ExecServer) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if err != nil {
		return err // includes io.EOF if the client gave up before sending params
	}
	// Route dispatch. A vm pod's containers are guest processes with
	// no host containerProc and no host confinement to re-enter, so the whole
	// host-process body below is meaningless for one: it proxies to the pod's
	// guest agent instead. A pod that is not a vm pod — or an id no pod has —
	// falls through to the byte-unchanged host-process path.
	if p, ok := r.lookupPod(first.GetPodId()); ok && p.isVM() {
		return r.execGuest(stream, p, first)
	}

	p, cp, err := r.lookupContainer(first.GetPodId(), first.GetContainer())
	if err != nil {
		return err
	}
	// Per container, keyed on how the running instance was started: a
	// shim-backed instance is served by its shim (the only holder of its
	// launch environment, and the one that survives a daemon restart); an
	// instance with a refusal recorded cannot be entered faithfully.
	if cp.execRefusal != nil {
		return status.Errorf(codes.FailedPrecondition, "exec: %v", cp.execRefusal)
	}
	cmdv := first.GetCommand()
	if len(cmdv) == 0 {
		return status.Error(codes.InvalidArgument, "exec: command is required")
	}
	// A failure reply names argv[0] as the client sent it: the resolved one is a
	// host path under the pod rootfs.
	sentArgv0 := cmdv[0]
	// Before the route split: a shim-backed session is forked by the shim, which
	// runs the command it is sent.
	cmdv, err = r.resolveExecCommand(ctx, p, cp.spec, cmdv)
	if err != nil {
		return err
	}
	first.Command = cmdv
	// An exec session carries the container's env, suffix included, so the
	// links it names must exist before it runs (the OS empties T at boot).
	r.ensurePodUserDirLinks(p.box)
	if cp.proc != nil {
		if conn := cp.proc.Shim(); conn != nil {
			return r.execViaShim(stream, p, conn, cp, first, sentArgv0)
		}
	}

	c := cp.spec
	if c == nil {
		c = &runtimev1.Container{}
	}
	cred := resolveCredential(p.box, c)
	if err := r.checkPodUID(cred); err != nil {
		sentence := fmt.Sprintf("exec: %s; the daemon log has the cause", podIdentityRule(err))
		return r.execFailure(p, c.GetName(), codes.PermissionDenied, sentence, err)
	}

	// Reuse the pod's confinement: WrapCommand returns the exec-shim invocation
	// that re-applies the container's profile + drop + rlimit plan + qos band (the full
	// supervisor.LaunchSpec — an exec session gets the POD's limits, one code
	// path). This is the same seam the container spawn (startContainer) and the
	// launch-order tests exercise, so a future profile change
	// automatically covers exec too.
	profile, err := r.containerProfile(p.box, p.profile, c)
	if err != nil {
		// The error can name the pod rootfs and its credential mounts.
		return r.execFailure(p, c.GetName(), codes.Internal, execSandboxSentence(sentArgv0), err)
	}
	shimPath, shimArgv, cleanup, err := r.backend.WrapCommand(ctx, profile, cmdv, resolveLaunchSpec(p.box, cred))
	if err != nil {
		return r.execFailure(p, c.GetName(), codes.Internal, execSandboxSentence(sentArgv0), err)
	}
	defer func() { _ = cleanup() }()

	rootfs, err := r.rootfsPath(p.box)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "exec: %v", err)
	}
	// The container's own working directory and environment, as
	// startContainer resolved them — which for a pulled image includes the
	// image config's WorkingDir and Env (image.MergeRunSpec). An exec session
	// that re-derived them from the container spec alone would run with a
	// different $PATH than the container it is exec'ing into, which is exactly
	// the surprise `kubectl exec` must not produce. The fallback keeps a
	// container spawned before this field existed (and every host-binary route,
	// where the two are identical) working unchanged.
	dir := cp.workingDir
	if dir == "" {
		dir = c.GetWorkingDir()
	}
	if dir == "" {
		dir = rootfs
	}

	cmd := exec.CommandContext(ctx, shimPath)
	cmd.Args = shimArgv
	cmdEnv := cp.env
	if cmdEnv == nil {
		cmdEnv, err = r.containerEnv(p.box, c, nil)
		if err != nil {
			return r.execFailure(p, c.GetName(), codes.InvalidArgument, execPrepareSentence(sentArgv0), err)
		}
	} else if _, ok := r.podUserDirLinksReady(p.box); !ok {
		// The stored env carries the suffix from the container's start. If
		// the links could not be re-made above, a process carrying it would
		// make dirhelper create an undeletable directory at the pod's link
		// path, so the session runs without it (the platform answer).
		cmdEnv = withoutEnvName(cmdEnv, userDirSuffixEnv)
	}
	cmd.Dir = dir
	// The exec-shim starts with an EMPTY environment: the container's
	// environment reaches it as the launch payload, never its own environ.
	release, err := supervisor.AttachLaunchPayload(cmd, supervisor.LaunchPayload{Env: cmdEnv})
	if err != nil {
		return r.execFailure(p, c.GetName(), codes.Internal, execPrepareSentence(sentArgv0), err)
	}
	defer release()
	return execsession.Run(stream, cmd, first.GetTty(), first.GetStdin(), func(int) { release() })
}

// resolveExecCommand applies the start path's argv[0] rule to an exec session's
// command, so exec and start agree on what a path names in a pulled image.
//
// # Precedence
//
// On a pulled-image container an absolute argv[0] resolves in the pod rootfs
// first (resolveImageArgv0), and the image's copy wins over a host file of the
// same name. Start has no second step: its program comes from the image, and a
// missing file fails the container. Exec does, only when the image has no entry
// at that path: the command is left as sent and runs the host's file, which is
// how a session of a host shell or tool works in an image that ships neither.
// An image entry that cannot run is refused and does not fall back, so a link
// that leaves the root never becomes a run of the host's file.
//
// The pod decides which side of that rule a name lands on, because it can write
// its rootfs. Removing the entry forces the host fallback, and writing one makes
// the image's copy win, so an operator's /bin/sh may be the host's or the image's,
// and in the second case it holds whatever the pod put there. Neither answer
// changes the confinement described below, and neither tells the operator which
// file ran.
//
// # What is left as sent
//
//   - Every command on a host-binary container (hostBinaryRoute): its paths are
//     host paths, whatever its rootfs holds.
//   - A bare name, searched on the session's PATH (supervisor.ResolveExecPath),
//     and a relative path, which means the session's working directory. Start
//     reads a relative argv[0] against the rootfs, which is the same directory
//     unless a working directory is set; a session keeps cwd's ordinary meaning.
//   - A path under one of the container's volume mounts, apart from cleaning its
//     name, which is the form this check tested and the one the session's path
//     interposer then reads. A volume is not the image and the gate below does not
//     answer for it; the interposer rebases such a path into the rootfs as it
//     always has.
//
// # What bounds the session
//
// The pod's profile does. The session keeps the pod's profile, credential and
// limits, whatever path it names, and that is the boundary against a running pod.
//
// The signature gate is not that boundary. The image file passes gateSignature,
// the gate the container's own argv[0] passed, which catches a bad image or an
// operator error: a file the policy refuses, while it is still that file. It reads
// the file once, and a running pod can swap the file straight after the check, so
// passing it says nothing about what the session then runs. A host file is not
// gated, as it never was for exec. Overlapping sessions share one run of the gate
// (execGateFlights).
func (r *Runtime) resolveExecCommand(ctx context.Context, p *pod, c *runtimev1.Container, cmdv []string) ([]string, error) {
	argv0 := cmdv[0]
	if hostBinaryRoute(c) || !filepath.IsAbs(argv0) {
		return cmdv, nil
	}
	rootfs, err := r.rootfsPath(p.box)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "exec: %v", err)
	}
	if rebase := shadowexec.MountRebaser(rootfs, containerMountPaths(p.box, c)); rebase != nil {
		if clean := filepath.Clean(argv0); rebase(clean) != clean {
			return append([]string{clean}, cmdv[1:]...), nil
		}
	}
	bin, inImage, err := resolveImageExecPath(rootfs, argv0)
	if err != nil {
		// The error names the resolved host path and the pod rootfs; the
		// reply names only the argv[0] the tenant sent.
		sentence := fmt.Sprintf("exec: %s could not be resolved in the container image; the daemon log has the cause", quoteArgv0(argv0))
		if errors.Is(err, ErrImageArgvEscapes) {
			sentence = fmt.Sprintf("exec: %s resolves outside the container image and was refused", quoteArgv0(argv0))
		}
		return nil, r.execFailure(p, c.GetName(), codes.InvalidArgument, sentence, err)
	}
	if !inImage {
		return cmdv, nil
	}
	policy := p.box.GetSignaturePolicy()
	var rootfsDir os.FileInfo
	if fi := p.rootfsDir.Load(); fi != nil {
		rootfsDir = *fi
	}
	err = p.execGates.do(ctx, bin, func(ctx context.Context) error {
		err := r.gateSignature(ctx, policy, rootfs, rootfsDir, bin, false)
		switch classifyExecGate(ctx, err) {
		case execGatePassed, execGateCancelled:
		case execGateTimedOut:
			// The gate's errors name the host rootfs, which is the daemon's to know.
			r.log.Warn("exec: signature check of an image file timed out",
				"pod", p.box.GetPodId(), "argv0", argv0, "path", bin, "err", err)
		case execGateRefused:
			r.log.Warn("exec: signature gate refused an image file",
				"pod", p.box.GetPodId(), "argv0", argv0, "path", bin, "err", err)
		}
		return err
	})
	switch classifyExecGate(ctx, err) {
	case execGatePassed:
	case execGateCancelled:
		// A killed codesign reads as "not signed", so the session's own context
		// says whether this was a refusal at all.
		return nil, status.FromContextError(ctx.Err()).Err()
	case execGateTimedOut:
		// A check that ran out of time gave no verdict: the policy daemon may be
		// down, so it is reported as retryable rather than as a refusal.
		return nil, status.Errorf(codes.Unavailable,
			"exec: signature check of %q timed out under %s; it gave no verdict and may be retried", argv0, policy)
	default:
		return nil, status.Errorf(codes.FailedPrecondition,
			"exec: %q refused by the signature gate under %s; the daemon log has the cause", argv0, policy)
	}
	return append([]string{bin}, cmdv[1:]...), nil
}

// execGateOutcome is how one exec signature gate ended, as classifyExecGate
// decides it for both the gate's log line and the session's gRPC status.
type execGateOutcome int

const (
	execGatePassed    execGateOutcome = iota // the gate let the file run
	execGateCancelled                        // ctx ended, so the error is no verdict
	execGateTimedOut                         // the signature tool ran out of time: no verdict
	execGateRefused                          // every other error is a refusal
)

// classifyExecGate classifies the gate's err under ctx. The order is fixed: a
// nil err passes, then an ended ctx is a cancellation whatever err says, then
// the timeout sentinel, then everything else is a refusal.
func classifyExecGate(ctx context.Context, err error) execGateOutcome {
	switch {
	case err == nil:
		return execGatePassed
	case ctx.Err() != nil:
		return execGateCancelled
	case errors.Is(err, image.ErrSignatureCheckTimeout):
		return execGateTimedOut
	default:
		return execGateRefused
	}
}

// execGateFlights lets a pod's overlapping exec sessions share one run of the
// signature gate per resolved path. Exec is not serialized per pod, and under
// ADHOC_OK a run copies a pod-written file, signs it and flushes it in the daemon.
// The copy has no size bound here or on the start path.
//
// It shares only what overlaps: a session that arrives after a run ended starts
// another, because the pod can have changed the file. The golang.org/x/sync
// version is not used because a run belongs to its first session's context, and a
// waiter must not inherit that session's cancellation as a refusal.
//
// The zero value is ready to use. mu guards calls and is never held across a run.
type execGateFlights struct {
	mu    sync.Mutex
	calls map[string]*execGateCall
}

// execGateCall is one run of the gate. err and abandoned are written before done
// closes and read only after.
type execGateCall struct {
	done chan struct{}
	err  error
	// abandoned means the run ended with no answer about the file: its session's
	// context ended, or the gate panicked. A waiter runs the gate itself.
	abandoned bool
}

// do runs gate for path, or waits for the run already in flight and returns its
// answer. It returns ctx.Err() if ctx ends during the wait.
func (f *execGateFlights) do(ctx context.Context, path string, gate func(context.Context) error) error {
	for {
		f.mu.Lock()
		call, inFlight := f.calls[path]
		if !inFlight {
			call = &execGateCall{done: make(chan struct{}), abandoned: true}
			if f.calls == nil {
				f.calls = make(map[string]*execGateCall)
			}
			f.calls[path] = call
			f.mu.Unlock()
			return f.run(ctx, path, call, gate)
		}
		f.mu.Unlock()
		select {
		case <-call.done:
		case <-ctx.Done():
			return ctx.Err()
		}
		if !call.abandoned {
			return call.err
		}
	}
}

// run is one run of the gate; its deferred release also frees the waiters if gate
// panics.
func (f *execGateFlights) run(ctx context.Context, path string, call *execGateCall, gate func(context.Context) error) error {
	defer func() {
		f.mu.Lock()
		delete(f.calls, path)
		f.mu.Unlock()
		close(call.done)
	}()
	call.err = gate(ctx)
	call.abandoned = ctx.Err() != nil
	return call.err
}

// execFailure logs err, whose text can name host paths (the pod rootfs, the
// cache root, a sandbox staging file), once at Warn with the pod and container,
// and returns a status carrying only sentence, which names what the client
// sent and nothing of the host. err embeds the tenant's argv[0] and the path it
// resolved to, so failureLogText bounds and quotes it: one megabyte-long
// argv[0] is one bounded Warn line, not megabytes of daemon log.
func (r *Runtime) execFailure(p *pod, container string, code codes.Code, sentence string, err error) error {
	r.log.Warn("exec failed", "pod", p.box.GetPodId(), "container", container,
		"err", failureLogText(err))
	return status.Error(code, sentence)
}

// quoteArgv0 quotes the tenant's argv[0] for an exec failure reply, cut to
// maxWaitingMessageBytes (the cap the start path's boundedFailureMessage puts on
// a reply-bound string) by image.QuoteBounded, so a megabyte-long argv[0] cannot
// make a megabyte-long reply.
func quoteArgv0(argv0 string) string {
	return image.QuoteBounded(argv0, maxWaitingMessageBytes)
}

// execSandboxSentence is the reply for an exec whose command could not be
// confined: its container's profile or the backend's wrap failed. argv0 is
// argv[0] as the client sent it, never the resolved host path.
func execSandboxSentence(argv0 string) string {
	return fmt.Sprintf("exec: %s could not be sandboxed; the daemon log has the cause", quoteArgv0(argv0))
}

// execPrepareSentence is the reply for an exec whose session could not be set
// up after its command was sandboxed: its environment or its launch payload.
func execPrepareSentence(argv0 string) string {
	return fmt.Sprintf("exec of %s could not be prepared; the daemon log has the cause", quoteArgv0(argv0))
}

// execLostSentence is the reply for an exec whose session started and whose
// resident shim then stopped answering for it before it reported an exit.
// argv0 is the client's own.
func execLostSentence(argv0 string) string {
	return fmt.Sprintf("exec of %s ended before its exit status was reported; the daemon log has the cause", quoteArgv0(argv0))
}

// resolveImageExecPath resolves an exec session's absolute argv[0] in the pod
// rootfs, reporting the path to exec and whether the image has an entry there.
// With none, the caller keeps the name it was sent.
//
// resolveImageArgv0 bounds the name, and this bounds the place, which start
// leaves to the profile: a link in the rootfs is walked with chroot semantics
// (pathsafe.WalkInRoot) and one that leaves the root is refused, so the daemon
// never names a host file on the pod's say-so. The rootfs's own name is opened
// without following a link, for the same reason. The walk describes the tree at
// this moment, and the pod can write the tree. A link swapped in afterwards runs
// under the pod's profile with the pod's identity, which is what the pod could
// already do by exec'ing that file itself.
//
// A path whose links all stay inside the root is returned as named, because the
// kernel reads it the same way and the program sees the argv[0] start gives it: a
// multi-call binary and a venv's interpreter both depend on that name. A
// root-absolute link is returned as the file it means in the image, because the
// kernel would follow it to the host.
func resolveImageExecPath(rootfs, argv0 string) (string, bool, error) {
	bin, err := resolveImageArgv0(rootfs, argv0)
	if err != nil {
		return "", false, err
	}
	root, err := pathsafe.OpenRootNoFollow(rootfs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("open the pod rootfs: %w", err)
	}
	defer func() { _ = root.Close() }() // read-only handle
	rel, err := filepath.Rel(rootfs, bin)
	if err != nil {
		return "", false, fmt.Errorf("%w: %q: %w", ErrImageArgvEscapes, argv0, err)
	}
	rel = filepath.ToSlash(rel)
	present, err := imageHasEntry(root, rel)
	if err != nil {
		return "", false, fmt.Errorf("%w: %q: %w", ErrImageArgvEscapes, argv0, err)
	}
	if !present {
		return "", false, nil
	}
	resolved, hops, exists, err := pathsafe.WalkInRoot(root, rel)
	if err != nil {
		return "", false, fmt.Errorf("%w: %q: %w", ErrImageArgvEscapes, argv0, err)
	}
	if !exists || resolved == "" {
		return "", false, fmt.Errorf("%w: %q is a link to nothing in the image", ErrImageArgvEscapes, argv0)
	}
	if hops == 0 {
		return bin, true, nil
	}
	inRoot := filepath.Join(rootfs, filepath.FromSlash(resolved))
	named, nerr := filepath.EvalSymlinks(bin)
	target, terr := filepath.EvalSymlinks(inRoot)
	if nerr == nil && terr == nil && named == target {
		return bin, true, nil
	}
	return inRoot, true, nil
}

// imageHasEntry reports whether the rootfs has anything at rel, without following
// a link in its last component: a dangling link is an entry, and a missing file
// under a directory link is not. Only a link that leaves the root is an error.
func imageHasEntry(root *os.Root, rel string) (bool, error) {
	dir, _, exists, err := pathsafe.WalkInRoot(root, path.Dir(rel))
	if errors.Is(err, syscall.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	_, err = root.Lstat(path.Join(dir, path.Base(rel)))
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// Attach attaches to an already-running container's streams (`kubectl attach`).
//
// Route dispatch, as Exec does it. A vm pod's containers are GUEST processes
// whose retained stdio lives in the guest's attach hub, so the whole
// host-process body below is meaningless for one and it proxies to the pod's
// guest agent instead (attachGuest, guest.go). The pod is resolved BEFORE
// lookupContainer for that reason: a vm pod has no host containerProc, so the
// host-process lookup cannot answer for one at all.
//
// NATIVE PODS ONLY: a native container is spawned (posix_spawn) with its
// stdout and stderr wired to the log pipes and its stdin not retained — so
// there is no fd to feed new input to a running native process. Interactive
// attach (stdin, or a tty) is therefore reported Unimplemented rather than
// silently dropping the operator's keystrokes; `kubectl exec` is the supported
// interactive path there. Full interactive attach for a NATIVE pod awaits
// stdin-pty retention work; the vm route above has no such limitation, because
// the guest retains the endpoints at spawn.
//
// LIVE-ONLY, deliberately. It follows output written from the moment of the
// attach and REPLAYS NOTHING. That is what CRI attach means upstream — it
// bridges a client to a running container's stdio, not to a history — and it is
// now also the only honest answer: runtimed retains no copy of a container's
// output. Everything the container said before the attach is in its log file,
// which is what `kubectl logs` reads.
//
// The two streams are kept apart (stdout to Stdout, stderr to Stderr) and the
// CRI partial tag decides the delimiter: a chunk that ENDS a logical line gets
// its newline back (the chunker stripped it), while a chunk that continues one
// is forwarded raw, so a 40 KiB line arrives as one line at the terminal rather
// than as three.
func (r *Runtime) Attach(stream runtimev1.Runtime_AttachServer) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if p, ok := r.lookupPod(first.GetPodId()); ok && p.isVM() {
		return r.attachGuest(stream, p, first)
	}

	_, cp, err := r.lookupContainer(first.GetPodId(), first.GetContainer())
	if err != nil {
		return err
	}
	if first.GetStdin() {
		return status.Error(codes.Unimplemented,
			"interactive attach (stdin/tty) to a running native process is not supported; use `kubectl exec`")
	}
	// Attach follows a PROCESS's output. A container that never started (Waiting
	// because its start failed before the spawn) has none, and cp.proc is nil —
	// which the exit select below would dereference.
	if cp.proc == nil {
		return status.Errorf(codes.FailedPrecondition,
			"attach %s/%s: container has not started", first.GetPodId(), first.GetContainer())
	}
	// A shim-backed container's output lives in its shim: follow it there.
	if conn := cp.proc.Shim(); conn != nil {
		return r.attachViaShim(stream, conn)
	}
	if cp.fanout == nil {
		return status.Errorf(codes.FailedPrecondition,
			"attach %s/%s: the container's output is not followed by this daemon", first.GetPodId(), first.GetContainer())
	}

	var sendMu sync.Mutex
	send := func(resp *runtimev1.AttachResponse) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(resp)
	}

	// Follow new output from now. There is deliberately no replay; see the doc
	// comment. A container that never started has no fanout either, which the
	// nil check above has already refused.
	follow, cancel := cp.fanout.subscribe()
	defer cancel()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-cp.proc.Done():
			code, _, _ := cp.proc.Wait(ctx)
			return send(&runtimev1.AttachResponse{Exit: &runtimev1.ExecResult{ExitCode: int32(code)}})
		case ent := <-follow:
			if err := send(attachChunk(ent)); err != nil {
				return err
			}
		}
	}
}

// portForwardRefusedSentence is the reply for a port-forward checkPortForward
// refused. It is fixed: which ports the profile denies, and why the check failed,
// are in the daemon log only.
const portForwardRefusedSentence = "port-forward refused: this port is not available through this pod; the daemon log has the cause"

// checkPortForward reports why the daemon must not dial port on p's address for
// a client, or nil when it may.
//
// A pod on a node with no pod network has the node's own loopback address, so a
// dial to "the pod" can reach any host listener there, and the daemon is not
// confined as the pod is. Three kinds of pod address are checked against the
// ports the pod's own sandbox profile denies it (sandbox.DeniedLocalPorts): a
// loopback address, an unspecified one (the kernel connects it to loopback), and
// one that does not parse. A list that cannot be read refuses the dial.
//
// No other address is checked, and that is narrower than the profile, whose
// denies cover every address the host owns. A pod's address can be the node's
// own (a hostNetwork pod, or a node given an address and no pod network), and a
// denied port is not refused there. A listener on loopback that the list does
// not name is not refused either.
func checkPortForward(p *pod, port int32) error {
	if addr, err := netip.ParseAddr(p.podIP); err == nil {
		addr = addr.Unmap().WithZone("")
		if !addr.IsLoopback() && !addr.IsUnspecified() {
			return nil
		}
	}
	denied, err := sandbox.DeniedLocalPorts(p.box.GetSandboxProfile())
	if err != nil {
		return fmt.Errorf("dial %s port %d: read the pod's denied local ports: %w", p.podIP, port, err)
	}
	if slices.Contains(denied, uint32(port)) {
		return fmt.Errorf("dial %s port %d: the pod's sandbox profile denies this local port", p.podIP, port)
	}
	return nil
}

// PortForward proxies bytes between the client and a pod-local TCP port
// (`kubectl port-forward`). The pod IP is the darwin-net lo0 alias, so the dial
// is a loopback connection on this node. One stream multiplexes multiple
// forwarded connections by connection_id: the first frame for an id dials the
// pod port and starts a reader that streams pod→client bytes; subsequent frames
// carry client→pod bytes (or a close). All connections + their reader goroutines
// are torn down when the stream ends (client close / context cancellation).
// Every dial passes checkPortForward first. A refused one is logged and answered
// once, on its own connection_id, and leaves the stream's other connections
// alone; later frames for that id are dropped until the client closes it.
func (r *Runtime) PortForward(stream runtimev1.Runtime_PortForwardServer) error {
	ctx := stream.Context()
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	r.mu.Lock()
	p, ok := r.pods[first.GetPodId()]
	r.mu.Unlock()
	if !ok {
		return status.Errorf(codes.NotFound, "pod %s not found", first.GetPodId())
	}
	podIP := p.podIP
	if podIP == "" {
		return status.Errorf(codes.FailedPrecondition, "pod %s has no IP yet", first.GetPodId())
	}

	var sendMu sync.Mutex
	send := func(resp *runtimev1.PortForwardResponse) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		return stream.Send(resp)
	}

	// conns is owned by this (single) recv loop; the per-connection reader
	// goroutines only send (serialized via send) and never touch the map.
	conns := make(map[uint64]net.Conn)
	// refused holds the ids checkPortForward refused and the client has not closed,
	// so the frames a client had in flight cost no second log line or reply. The
	// recv loop owns it too.
	refused := make(map[uint64]struct{})
	var wg sync.WaitGroup
	defer func() {
		for _, c := range conns {
			_ = c.Close() // unblocks each reader (Read errors), which then returns
		}
		wg.Wait()
	}()

	handle := func(req *runtimev1.PortForwardRequest) {
		id := req.GetConnectionId()
		if _, ok := refused[id]; ok {
			if req.GetClose() {
				delete(refused, id)
			}
			return
		}
		conn, ok := conns[id]
		if !ok {
			if req.GetClose() {
				return
			}
			if cerr := checkPortForward(p, req.GetPort()); cerr != nil {
				refused[id] = struct{}{}
				r.log.Warn("port-forward refused", "pod", first.GetPodId(), "err", failureLogText(cerr))
				_ = send(&runtimev1.PortForwardResponse{
					ConnectionId: id,
					Close:        true,
					Error:        rpcStatus(codes.PermissionDenied, "%s", portForwardRefusedSentence),
				})
				return
			}
			addr := net.JoinHostPort(podIP, strconv.Itoa(int(req.GetPort())))
			var dialer net.Dialer
			c, derr := dialer.DialContext(ctx, "tcp", addr)
			if derr != nil {
				_ = send(&runtimev1.PortForwardResponse{
					ConnectionId: id,
					Close:        true,
					Error:        rpcStatus(codes.Unavailable, "dial pod %s: %v", addr, derr),
				})
				return
			}
			conn = c
			conns[id] = c
			wg.Add(1)
			go func(id uint64, c net.Conn) {
				defer wg.Done()
				buf := make([]byte, pumpChunkSize)
				for {
					n, rerr := c.Read(buf)
					if n > 0 {
						if serr := send(&runtimev1.PortForwardResponse{ConnectionId: id, Data: append([]byte(nil), buf[:n]...)}); serr != nil {
							return
						}
					}
					if rerr != nil {
						_ = send(&runtimev1.PortForwardResponse{ConnectionId: id, Close: true})
						return
					}
				}
			}(id, c)
		}
		if d := req.GetData(); len(d) > 0 {
			if _, werr := conn.Write(d); werr != nil {
				_ = conn.Close()
				delete(conns, id)
				return
			}
		}
		if req.GetClose() {
			_ = conn.Close()
			delete(conns, id)
		}
	}

	handle(first)
	for {
		req, rerr := stream.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				// The client half-closed its send side; keep proxying pod→client until
				// the stream's context is cancelled (the kubectl-side teardown).
				<-ctx.Done()
				return nil
			}
			return rerr
		}
		handle(req)
	}
}

// lookupContainer resolves a pod + one of its running containers by id/name (an
// empty name selects the sole container), returning a gRPC NotFound status when
// either is absent.
func (r *Runtime) lookupContainer(podID, container string) (*pod, *containerProc, error) {
	r.mu.Lock()
	p, ok := r.pods[podID]
	r.mu.Unlock()
	if !ok {
		return nil, nil, status.Errorf(codes.NotFound, "pod %s not found", podID)
	}
	cp := r.findContainer(p, container)
	if cp == nil {
		return nil, nil, status.Errorf(codes.NotFound, "container %s not found in pod %s", container, podID)
	}
	return p, cp, nil
}

// attachChunk renders one live output chunk as an AttachResponse, on the field
// matching its stream.
//
// A FULL chunk (the CRI F tag) gets its line terminator back: the chunker
// stripped it so the log file could supply its own, and an attached terminal
// that received the bytes without it would run every line together. A PARTIAL
// chunk is forwarded raw — it is the middle of a line that has not ended yet,
// and inserting a newline there would fabricate a line break the container
// never wrote.
func attachChunk(ent logChunk) *runtimev1.AttachResponse {
	out := ent.chunk
	if !ent.partial {
		out = append(append(make([]byte, 0, len(ent.chunk)+1), ent.chunk...), '\n')
	}
	if ent.stream == crilog.StreamStderr {
		return &runtimev1.AttachResponse{Stderr: out}
	}
	return &runtimev1.AttachResponse{Stdout: out}
}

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
	"log/slog"
	"maps"
	"math"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"k3sm.io/runtimed/pkg/crilog"
	"k3sm.io/runtimed/pkg/guestagent"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"

	guestv1 "k3sm.io/apis/guest/v1"
	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The runtimed-PRIVATE guest-agent socket layout: <Root>/run/vm/<pod>/agent.sock.
//
// It is deliberately not in the pod dir. The pod dir is
// the one tree a pod's own confinement can reach — the SBPL re-allow tier is
// built from it — so an agent.sock placed there would put the pod's own control
// channel inside the pod's reach: a workload could then speak GuestAgent for its
// own VM (and, with a guessable neighbour path, ask the daemon to dial a socket a
// neighbour planted). Keeping it under <Root>/run, which no generated profile
// ever re-allows, makes "no pod SBPL allows any agent.sock" a property of the
// LAYOUT rather than of every future profile edit. TestGuestAgentSocketIsRuntimedPrivate
// (guest_test.go) pins it.
const (
	guestRunDirName      = "run"
	guestVMDirName       = "vm"
	guestAgentSocketName = "agent.sock"
)

// maxGuestFrameBytes bounds a single message read from a guest agent.
//
// Everything the agent sends is GUEST-CONTROLLED DATA (guest.proto §TRUST): the
// workload runs in that guest, so a compromised one shapes these frames. The
// bound is applied as the gRPC client's MaxCallRecvMsgSize, which rejects an
// oversized frame before its bytes are buffered — the only placement that
// actually bounds the read. Truncating after receipt would not: the allocation
// has already happened by the time a handler could trim it.
//
// 1 MiB is far above any legitimate frame (a guest streams exec output in the
// same ~32 KiB chunks the host pump uses, and a log entry is one line), and an
// over-bound frame ends that one pod's stream with a legible ResourceExhausted —
// it never touches the daemon or another pod.
const maxGuestFrameBytes = 1 << 20

// maxGuestMessageBytes bounds guest-authored TEXT that is relayed into a
// host-side status or exec result (an agent's error message). The frame bound
// above already caps what arrives; this caps what is quoted onward, so a guest
// cannot use the daemon as an amplifier for a megabyte of attacker-chosen text
// in an operator's terminal or the node's logs.
const maxGuestMessageBytes = 1024

// GuestDialer dials one vm pod's guest-agent socket. It is the transport seam of
// the vm Exec/Logs route: production dials the unix socket the per-pod vmhost
// proxies to the guest's vsock port (dialGuestUnix), and tests inject a dialer
// backed by an in-process listener so the full gRPC round trip — client conn,
// codec, streams — runs against a fake GuestAgent with no VM anywhere.
//
// addr is the socket path guestAgentSocket derived for the pod; a dialer must
// treat it as the address to reach and never as a path to create.
type GuestDialer func(ctx context.Context, addr string) (net.Conn, error)

// dialGuestUnix is the production GuestDialer: a plain unix-domain connection to
// the vmhost-proxied agent socket.
func dialGuestUnix(ctx context.Context, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", addr)
}

// isVM reports whether this pod runs under the vm backend, i.e. whether its
// verbs route to a guest agent instead of to host processes. It reads the
// RESOLVED backend createPod recorded (pod.backend), never the requested one,
// and that field is immutable after create — so no lock is taken or needed.
//
// The vm route is reachable exactly when a pod carries SANDBOX_BACKEND_VM here;
// createVMPod records it when it assembles a running vm pod via the live-boot
// path — until it succeeds it fails before assembling one, so a pod that
// never booted a guest is false for this predicate.
func (p *pod) isVM() bool {
	return p.backend == runtimev1.SandboxBackend_SANDBOX_BACKEND_VM
}

// lookupPod resolves a pod by id without touching its containers. Exec's route
// dispatch needs it because a vm pod's containers live in the GUEST and have no
// host containerProc, so the host-process lookupContainer cannot answer for one.
func (r *Runtime) lookupPod(podID string) (*pod, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.pods[podID]
	return p, ok
}

// guestAgentSocket returns the runtimed-private guest-agent socket path for
// podID under root (see the layout constants above).
//
// The id is parsed, not interpolated: like every other pod-path derivation in
// this daemon the layout is unreachable without validation having run, so no
// caller can build an agent-socket path — and then dial it — from an identifier
// that was never checked.
func guestAgentSocket(root, podID string) (string, error) {
	id, err := image.ParsePodID(podID)
	if err != nil {
		return "", err
	}
	return filepath.Join(root, guestRunDirName, guestVMDirName, id.String(), guestAgentSocketName), nil
}

// dialGuest returns a gRPC client connection to podID's guest agent over the
// injected transport seam.
//
// One connection per RPC, closed by the caller: a vm-pod exec or log stream is
// an operator action, not a hot path, and a per-call conn means no reconnect
// state machine, no cache to invalidate when a pod is deleted, and no way for
// one pod's dead socket to hold resources against another's. grpc.NewClient is
// lazy, so a missing socket surfaces as Unavailable on the first RPC rather than
// here.
func (r *Runtime) dialGuest(podID string) (*grpc.ClientConn, error) {
	addr, err := guestAgentSocket(r.cfg.Root, podID)
	if err != nil {
		return nil, err
	}
	// passthrough:// hands the address to the dialer verbatim — the seam, not a
	// gRPC name resolver, decides what "this pod's agent socket" connects to.
	return grpc.NewClient("passthrough:///"+addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(r.guestDialer),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxGuestFrameBytes)),
	)
}

// vmContainerName resolves which of the pod's declared containers a vm-pod verb
// selects, mirroring the host-process rule (findContainer): an empty name picks
// the sole container, otherwise the name must be one the box declares.
//
// It resolves against the PodBox rather than live containerProcs because a vm
// pod has none — its containers are guest processes. Resolving host-side anyway
// (instead of forwarding whatever the client sent) keeps container selection a
// host decision: the name that crosses to the guest is one this node declared,
// so a selector the pod never had cannot be smuggled through the daemon.
func vmContainerName(box *runtimev1.PodBox, requested string) (string, error) {
	declared := make([]string, 0, len(box.GetInitContainers())+len(box.GetContainers()))
	for _, c := range box.GetInitContainers() {
		declared = append(declared, c.GetName())
	}
	for _, c := range box.GetContainers() {
		declared = append(declared, c.GetName())
	}
	if requested == "" && len(declared) == 1 {
		return declared[0], nil
	}
	for _, name := range declared {
		if name == requested {
			return name, nil
		}
	}
	return "", status.Errorf(codes.NotFound, "container %s not found in pod %s", requested, box.GetPodId())
}

// execGuest is Exec's vm route: it proxies the client's exec stream to the pod's
// guest agent and relays the guest's stdout/stderr/exit back, preserving the two
// properties `kubectl exec` is built on — the stdout/stderr split stays
// demultiplexed byte for byte, and the command's exit code round-trips
// faithfully (a shell's `kubectl exec … && …` is exactly that code).
//
// The PARAMETERS come from the first frame alone and are re-stamped with the
// pod id this route resolved, which is what the agent's single-pod check
// (guest.proto: "the agent must reject a pod_id that is not the pod it booted")
// is asserting against. Subsequent frames are narrowed to stdin + resize by
// forwardExecInput, so no later frame can re-aim the stream.
func (r *Runtime) execGuest(stream runtimev1.Runtime_ExecServer, p *pod, first *runtimev1.ExecRequest) error {
	podID := p.box.GetPodId()
	if len(first.GetCommand()) == 0 {
		return status.Error(codes.InvalidArgument, "exec: command is required")
	}
	container, err := vmContainerName(p.box, first.GetContainer())
	if err != nil {
		return err
	}
	if first.GetTty() {
		// Only a tty exec needs negotiating: a plain exec has been served by
		// every initramfs this daemon has ever paired with, and gating it would
		// refuse working pods for nothing.
		if err := r.requireGuestCapability("exec", guestagent.CapabilityTTYExec, p); err != nil {
			return err
		}
	}

	// Cancelling on return tears down the guest stream (and with it the guest-side
	// process) when the client goes away mid-exec.
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()

	conn, err := r.dialGuest(podID)
	if err != nil {
		return r.guestVerbError(stream.Context(), "exec", podID, container, guestDialFault(err))
	}
	defer func() { _ = conn.Close() }()

	agent, err := guestv1.NewGuestAgentClient(conn).Exec(ctx)
	if err != nil {
		return r.guestVerbError(stream.Context(), "exec", podID, container, err)
	}
	// A Send that races the agent's rejection returns io.EOF, whose real status is
	// only readable from Recv — so an EOF here falls through to the relay loop
	// below, which reports the agent's actual code (that is how a pod_id-mismatch
	// rejection reaches the client as the agent's own error).
	if err := agent.Send(&runtimev1.ExecRequest{
		PodId:     podID,
		Container: container,
		Command:   first.GetCommand(),
		Tty:       first.GetTty(),
		Stdin:     first.GetStdin(),
		Stdout:    first.GetStdout(),
		Stderr:    first.GetStderr(),
	}); err != nil && !errors.Is(err, io.EOF) {
		return r.guestVerbError(stream.Context(), "exec", podID, container, err)
	}

	// Detached, exactly as the host-process exec session stdin pump (execsession.Run) is: a client that
	// holds stdin open must not block teardown, and the handler's return cancels
	// ctx, which unblocks this goroutine's Recv.
	go forwardExecInput(stream, agent)

	for {
		resp, rerr := agent.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil // the guest closed the stream after its terminal frame
			}
			return r.guestVerbError(stream.Context(), "exec", podID, container, rerr)
		}
		if serr := stream.Send(relayExecResponse(resp)); serr != nil {
			return serr
		}
	}
}

// forwardExecInput pumps the client's post-parameter frames to the guest agent
// and propagates the client's half-close as the guest's stdin EOF.
//
// It forwards only stdin bytes and tty resizes. pod_id, container and command
// are read once, from the first frame, so a later frame naming another pod or
// another command is inert — the stream stays bound to the pod the route
// resolved, and re-targeting is impossible rather than merely rejected.
func forwardExecInput(stream runtimev1.Runtime_ExecServer, agent guestv1.GuestAgent_ExecClient) {
	for {
		req, err := stream.Recv()
		if err != nil {
			// Client half-close (io.EOF) or stream teardown: close the send side so
			// the guest's process sees stdin EOF and can flush and exit.
			_ = agent.CloseSend()
			return
		}
		data, resize := req.GetStdinData(), req.GetResize()
		if len(data) == 0 && resize == nil {
			continue
		}
		fwd := &runtimev1.ExecRequest{StdinData: data}
		if resize != nil {
			fwd.Resize = &runtimev1.TerminalSize{Width: resize.GetWidth(), Height: resize.GetHeight()}
		}
		if err := agent.Send(fwd); err != nil {
			return
		}
	}
}

// relayExecResponse rebuilds the client-facing ExecResponse from the guest's,
// field by named field.
//
// Rebuilding rather than forwarding the received message is the untrusted-data
// discipline: only the fields this route means to relay cross to the client, so
// a field a future agent sets — deliberately or not — cannot ride through
// unexamined. The exit code is relayed verbatim (it is the conformance-bearing
// value, and the guest legitimately owns it: it ran the process). The agent's
// structured error is relayed as code + a length-bounded message, dropping its
// details: the provider reads that error as "the command could not run", which
// is worth keeping, while an Any-typed detail payload from a guest is not.
func relayExecResponse(resp *runtimev1.ExecResponse) *runtimev1.ExecResponse {
	out := &runtimev1.ExecResponse{Stdout: resp.GetStdout(), Stderr: resp.GetStderr()}
	if ex := resp.GetExit(); ex != nil {
		out.Exit = &runtimev1.ExecResult{ExitCode: ex.GetExitCode()}
		if st := ex.GetError(); st != nil {
			out.Exit.Error = rpcStatus(codes.Code(st.GetCode()), "%s", boundGuestMessage(st.GetMessage()))
		}
	}
	return out
}

// maxGuestCapabilityTokens bounds how many advertised tokens one Health
// response is scanned for.
//
// The frame bound already caps what arrives, so this is not what stops a flood;
// it caps the WORK a hostile agent can make the poll do on every tick, forever,
// on a node running many pods. A real agent advertises a handful.
const maxGuestCapabilityTokens = 64

// knownGuestCapability reports whether tok is a capability this daemon
// understands.
//
// It is an ALLOWLIST, and the filter is what makes the recorded set safe: only
// tokens from this package's own vocabulary are retained, so no guest-chosen
// string is ever stored on a pod, logged, or compared. An unknown token is
// ignored exactly as guest.proto says it should be.
func knownGuestCapability(tok string) bool {
	switch tok {
	case guestagent.CapabilityTTYExec, guestagent.CapabilityAttach, guestagent.CapabilityLogPartial,
		guestagent.CapabilityGuestPrivateMounts, guestagent.CapabilitySidecarInit, guestagent.CapabilityImageUser,
		guestagent.CapabilityRestartContainer, guestagent.CapabilityMemoryLimits:
		return true
	}
	return false
}

// guestCapVerdict is what the recorded capability state says about one token.
type guestCapVerdict int

// The three verdicts. They are three and not two because "the guest says it
// cannot" and "nobody has asked the guest yet" call for opposite behaviour, and
// collapsing them either refuses working pods or hides an unsupported pairing
// behind a bare Unimplemented.
const (
	// guestCapUnobserved means no Health response has been read for this pod
	// yet. The request proceeds: refusing on the strength of never having asked
	// would fail every verb issued before the first poll landed.
	guestCapUnobserved guestCapVerdict = iota
	// guestCapPresent means the agent advertised the token.
	guestCapPresent
	// guestCapAbsent means the agent answered and did NOT advertise it — a
	// positive statement, which an older initramfs makes by advertising nothing
	// at all.
	guestCapAbsent
)

// classifyGuestCapability is the verdict function, kept pure so the three-state
// rule is pinned by a table rather than by reading the two call sites.
func classifyGuestCapability(observed bool, caps map[string]struct{}, token string) guestCapVerdict {
	if !observed {
		return guestCapUnobserved
	}
	if _, ok := caps[token]; ok {
		return guestCapPresent
	}
	return guestCapAbsent
}

// setGuestCapabilities records the tokens an agent advertised, filtered to the
// ones this daemon knows. See the pod's guestCaps fields for the three states
// it maintains.
func (r *Runtime) setGuestCapabilities(p *pod, advertised []string) {
	caps := map[string]struct{}{}
	for i, tok := range advertised {
		if i >= maxGuestCapabilityTokens {
			break
		}
		if knownGuestCapability(tok) {
			caps[tok] = struct{}{}
		}
	}
	p.mu.Lock()
	p.guestCaps = caps
	p.guestCapsObserved = true
	p.mu.Unlock()
}

// vmReasonGuestCapabilityMissing is the pod reason enforceGuestCapabilities
// fails a vm pod with: its guest answered Health without a token the pod's
// spec relies on.
const vmReasonGuestCapabilityMissing = "GuestCapabilityMissing"

// vmRequiredGuestCapabilities returns the guest capability tokens spec relies
// on, in a stable order: one per new guest/v1 field the composed guest spec
// sets. Each field is absent from guest-spec.json when unset, so a spec that
// sets none of them relies on no token and boots against any initramfs.
//
//   - guestagent.CapabilityGuestPrivateMounts when the spec stages a pooled
//     share (sandbox.VMVolumePlan.HasGuestPrivateMounts — the composer's own
//     decision, not a second copy of it);
//   - guestagent.CapabilitySidecarInit when any container is a native sidecar;
//   - guestagent.CapabilityImageUser when any container hands the guest an
//     image user to resolve;
//   - guestagent.CapabilityMemoryLimits when any container sets a memory limit.
func vmRequiredGuestCapabilities(spec sandbox.VMSpec) []string {
	var sidecar, imageUser, memoryLimits bool
	for _, c := range spec.Containers {
		sidecar = sidecar || c.Sidecar
		imageUser = imageUser || c.ImageUser != ""
		memoryLimits = memoryLimits || c.MemoryLimitBytes != 0 || c.MemoryHighBytes != 0
	}
	var out []string
	if spec.Volumes.HasGuestPrivateMounts() {
		out = append(out, guestagent.CapabilityGuestPrivateMounts)
	}
	if sidecar {
		out = append(out, guestagent.CapabilitySidecarInit)
	}
	if imageUser {
		out = append(out, guestagent.CapabilityImageUser)
	}
	if memoryLimits {
		out = append(out, guestagent.CapabilityMemoryLimits)
	}
	return out
}

// enforceGuestCapabilities fails a vm pod whose guest has answered Health
// without a token the pod's spec relies on, and stops its VM.
//
// It runs on every Health answer (pollGuestLease), after the answer's tokens
// are recorded. Only guestCapAbsent is a verdict: a pod whose agent has not
// answered yet has said nothing, and a guest that never answers is decided by
// CreateVM's boot deadline (its readiness IS a Health round trip), so no timer
// of its own is needed here.
//
// what THIS ADDS, and what it does not. An initramfs that predates a guest/v1
// field refuses a spec that sets it, at boot, before any container runs — that
// refusal is what fails closed. This check is the legible half: it names the
// missing token and the fix instead of leaving a decode failure on a guest
// console, and it still holds if a guest's decoder ever stops refusing unknown
// fields. The only reachable way here is unsupported skew (a
// --guest-artifacts-dir override), since the initramfs is pinned in code.
//
// The verdict is latched (guestCapRefused), so the pod is failed and its VM
// stopped once. StopVM runs outside p.mu with the pod's own grace, the budget
// every other stop of this helper uses.
func (r *Runtime) enforceGuestCapabilities(ctx context.Context, p *pod) {
	if len(p.guestRequiredCaps) == 0 {
		return
	}
	p.mu.Lock()
	missing := ""
	for _, tok := range p.guestRequiredCaps {
		if classifyGuestCapability(p.guestCapsObserved, p.guestCaps, tok) == guestCapAbsent {
			missing = tok
			break
		}
	}
	if missing == "" || p.guestCapRefused {
		p.mu.Unlock()
		return
	}
	p.guestCapRefused = true
	p.mu.Unlock()

	podID := p.box.GetPodId()
	r.log.Error("vm pod guest lacks a capability its spec relies on; failing the pod and stopping its VM",
		"pod", podID, "capability", missing)
	r.failVMPod(p, vmReasonGuestCapabilityMissing,
		fmt.Sprintf("pod %s: guest initramfs predates %s; the daemon's pinned initramfs is required", podID, missing))
	if err := r.vmBackend.StopVM(ctx, podID, podDefaultGrace(0, p)); err != nil {
		// A helper that will not stop is kept on record for the next startup
		// sweep by the backend; the pod is already Failed either way.
		r.log.Warn("stop the vm host helper after a capability refusal", "pod", podID, "err", err)
	}
}

// requireGuestCapability refuses a verb the pod's guest agent has said it
// cannot serve, with a message that names the fix.
//
// the POINT IS the DIAGNOSTIC. Without it, a daemon paired with an older
// initramfs answers `kubectl attach` with "method Attach not implemented" and
// `kubectl exec -it` with a terminal refusal from inside the guest — both
// technically true and both indistinguishable, to the operator reading them,
// from a bug in this daemon. Compat is lockstep via the in-code initramfs
// sha256 pin (guest.proto §COMPAT POSTURE), so the only reachable way to be
// here is the dev-lab --guest-artifacts-dir override, and that is what the
// message says.
func (r *Runtime) requireGuestCapability(verb, token string, p *pod) error {
	p.mu.Lock()
	observed, caps := p.guestCapsObserved, p.guestCaps
	p.mu.Unlock()
	if classifyGuestCapability(observed, caps, token) != guestCapAbsent {
		return nil
	}
	return status.Errorf(codes.FailedPrecondition,
		"%s: the guest initramfs booted for pod %s does not advertise the %q capability, so it cannot serve this verb; "+
			"recreate the pod so it boots the initramfs this daemon pins (a --guest-artifacts-dir override is unsupported skew)",
		verb, p.box.GetPodId(), token)
}

// attachGuest is Attach's vm route: it bridges the client's attach stream to
// the pod's guest agent, which holds the container's RETAINED stdio.
//
// It mirrors execGuest — same first-frame re-stamp, same detached input pump,
// same field-by-field relay — with one difference that is the whole point of
// the verb: this route STARTS NOTHING and ENDS NOTHING. execGuest's ctx cancel
// on handler return tears down a guest-side process the client asked to run;
// the same cancel here tears down only the stream, because the agent's Attach
// never signals the container, never closes its endpoints, and never forwards a
// client half-close as stdin EOF (guest.proto: "DETACH IS NOT KILL"). A client
// that disconnects has unsubscribed, and the workload does not notice.
//
// The PARAMETERS come from the first frame alone and are re-stamped with the
// pod id and container name this route resolved host-side — the same
// narrowing execGuest applies, so no later frame can re-aim the stream.
func (r *Runtime) attachGuest(stream runtimev1.Runtime_AttachServer, p *pod, first *runtimev1.AttachRequest) error {
	podID := p.box.GetPodId()
	container, err := vmContainerName(p.box, first.GetContainer())
	if err != nil {
		return err
	}
	if err := r.requireGuestCapability("attach", guestagent.CapabilityAttach, p); err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()

	conn, err := r.dialGuest(podID)
	if err != nil {
		return r.guestVerbError(stream.Context(), "attach", podID, container, guestDialFault(err))
	}
	defer func() { _ = conn.Close() }()

	agent, err := guestv1.NewGuestAgentClient(conn).Attach(ctx)
	if err != nil {
		return r.guestVerbError(stream.Context(), "attach", podID, container, err)
	}
	// A Send that races the agent's rejection returns io.EOF, whose real status
	// is only readable from Recv — so an EOF here falls through to the relay
	// loop, which reports the agent's actual code (that is how the
	// no-retained-stdin FailedPrecondition reaches the client as the agent's own
	// error rather than as a bare stream failure).
	if err := agent.Send(&runtimev1.AttachRequest{
		PodId:     podID,
		Container: container,
		Stdin:     first.GetStdin(),
		Stdout:    first.GetStdout(),
		Stderr:    first.GetStderr(),
		Tty:       first.GetTty(),
	}); err != nil && !errors.Is(err, io.EOF) {
		return r.guestVerbError(stream.Context(), "attach", podID, container, err)
	}

	// Detached, exactly as the exec input pump is: a client holding stdin open
	// must not block teardown, and the handler's return cancels ctx, which
	// unblocks this goroutine's Recv.
	go forwardAttachInput(stream, agent)

	for {
		resp, rerr := agent.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil // the guest closed the stream after its terminal frame
			}
			return r.guestVerbError(stream.Context(), "attach", podID, container, rerr)
		}
		if serr := stream.Send(relayAttachResponse(resp)); serr != nil {
			return serr
		}
	}
}

// forwardAttachInput pumps the client's post-parameter frames to the guest
// agent, forwarding ONLY stdin bytes and terminal resizes.
//
// pod_id and container are read once, from the first frame, so a later frame
// naming another pod or another container is inert — the stream stays bound to
// what the route resolved, and re-targeting is impossible rather than merely
// rejected.
//
// The client's half-close ends the send side of the GUEST stream, and that is
// all it does. It is deliberately NOT the exec path's meaning: there,
// CloseSend gives the exec'd process stdin EOF so a filter can flush and exit.
// Here the far end's own input pump simply stops, and the container's stdin
// endpoint stays open for the next client — because the container is going to
// outlive this attach.
func forwardAttachInput(stream runtimev1.Runtime_AttachServer, agent guestv1.GuestAgent_AttachClient) {
	for {
		req, err := stream.Recv()
		if err != nil {
			_ = agent.CloseSend()
			return
		}
		data, resize := req.GetStdinData(), req.GetResize()
		if len(data) == 0 && resize == nil {
			continue
		}
		fwd := &runtimev1.AttachRequest{StdinData: data}
		if resize != nil {
			fwd.Resize = &runtimev1.TerminalSize{Width: resize.GetWidth(), Height: resize.GetHeight()}
		}
		if err := agent.Send(fwd); err != nil {
			return
		}
	}
}

// relayAttachResponse rebuilds the client-facing AttachResponse from the
// guest's, field by named field — the same untrusted-data discipline
// relayExecResponse applies, and for the same reason: only the fields this
// route means to relay cross to the client, so a field a future agent sets
// cannot ride through unexamined.
func relayAttachResponse(resp *runtimev1.AttachResponse) *runtimev1.AttachResponse {
	out := &runtimev1.AttachResponse{Stdout: resp.GetStdout(), Stderr: resp.GetStderr()}
	if ex := resp.GetExit(); ex != nil {
		out.Exit = &runtimev1.ExecResult{ExitCode: ex.GetExitCode()}
		if st := ex.GetError(); st != nil {
			out.Exit.Error = rpcStatus(codes.Code(st.GetCode()), "%s", boundGuestMessage(st.GetMessage()))
		}
	}
	return out
}

// guestRestartStartBudget bounds the guest's start of a restarted container,
// on top of the stop's grace: the RPC returns once the replacement runs, and a
// guest that never answers must not hold the verb open forever.
const guestRestartStartBudget = time.Minute

// guestRestartFoldWait bounds how long restartGuest waits, after the guest
// acknowledged the restart, for the replacement's started event to be folded
// into the pod's status. The guest publishes that event before it answers, so
// the wait is the event stream's delivery and nothing more; the bound is for a
// stream that is down, which the fold catches up on when it resubscribes.
//
// A var so a test can shorten it.
var guestRestartFoldWait = 10 * time.Second

// guestRestartUnsupported is the refusal a vm pod gets when its guest cannot
// restart a container in place: FailedPrecondition + UNSUPPORTED, because the
// condition is a fact about the booted initramfs that no retry changes, and the
// remedy is a new pod.
func guestRestartUnsupported(podID, container string) *runtimev1.RestartContainerResponse {
	return restartFailure(codes.FailedPrecondition, runtimev1.FailureReason_FAILURE_REASON_UNSUPPORTED,
		"restart %s/%s: the guest initramfs this pod booted predates the in-guest container restart "+
			"(it does not advertise the %q capability); a recreated pod boots an initramfs that has it",
		podID, container, guestagent.CapabilityRestartContainer)
}

// restartGuest is RestartContainer's vm route: the CRI container restart inside
// the pod's live guest. The guest stops the container and starts a new instance
// of it from the spec it booted with; the host keeps what CRI says the runtime
// keeps, the restart count and the previous instance's log.
//
// The order is what keeps the count, the state and the log in step:
//
//  1. Claim the container (guestRestarts) and choose the replacement's instance
//     through containerLogInstance, the helper the host spine's restart uses, so
//     the count and the file name are chosen one way on both spines.
//  2. Give the replacement its own log file before the guest is asked. The guest
//     ends the old instance's log stream when it exits, and the follower's next
//     connection then writes into the new file, while the old file keeps the old
//     run for `kubectl logs --previous`.
//  3. Ask the guest, detached from the caller's cancellation (a stop without its
//     start is a dead container) and bounded by the grace plus a start budget.
//  4. Wait for the ContainerEvents fold to consume the claim on the
//     replacement's started event, which is where last_termination_state and the
//     count advance together (foldGuestRestartLocked).
//
// A guest that does not advertise the capability is refused before anything is
// touched; one whose capabilities were not yet read is asked, and an older agent
// answering Unimplemented gets the same refusal.
//
// The claim is bounded by guestRestartFoldWait: a guest that acknowledges and
// never reports the replacement's start does not leave the container refused as
// in flight. A restart that fails leaves no new log file behind unless output
// reached it (settleGuestRestartLog), so refusals do not advance the numbering.
func (r *Runtime) restartGuest(ctx context.Context, p *pod, req *runtimev1.RestartContainerRequest) *runtimev1.RestartContainerResponse {
	podID := p.box.GetPodId()
	name, err := vmContainerName(p.box, req.GetContainer())
	if err != nil {
		return restartFailure(codes.NotFound, runtimev1.FailureReason_FAILURE_REASON_NOT_FOUND,
			"container %s not found in pod %s", req.GetContainer(), podID)
	}
	if err := r.requireGuestCapability("restart", guestagent.CapabilityRestartContainer, p); err != nil {
		return guestRestartUnsupported(podID, name)
	}
	rs, refused := r.claimGuestRestart(p, name, req.GetReason())
	if refused != nil {
		return restartFailure(refused.code, refused.reason, "%s", refused.msg)
	}

	// The replacement's instance and file. A file that cannot be opened costs
	// the replacement its log, not its restart, the policy the assembly applies.
	p.mu.Lock()
	oldCount := p.guestContainers[name].GetRestartCount()
	p.mu.Unlock()
	instance, logPath := r.containerLogInstance(podID, p.box.GetLogDirectory(), name, oldCount+1)
	w, lerr := crilog.Open(logPath)
	if lerr != nil {
		r.log.Error("the restarted vm container's output will not be recorded: its log file could not be opened",
			"pod", podID, "container", name, "path", logPath, "err", lerr)
		w = nil
	}
	p.mu.Lock()
	rs.instance = instance
	prev := p.guestLogs[name]
	if w != nil {
		if p.guestLogs == nil {
			p.guestLogs = map[string]*crilog.Writer{}
		}
		p.guestLogs[name] = w
	}
	p.mu.Unlock()

	grace := podDefaultGrace(req.GetGracePeriodSeconds(), p)
	err = r.callGuestRestart(ctx, podID, name, grace)
	if err != nil && !r.concludeFailedGuestRestart(p, name, rs) {
		r.settleGuestRestartLog(p, name, prev, w, false)
		if status.Code(err) == codes.Unimplemented {
			return guestRestartUnsupported(podID, name)
		}
		// The client reads the code and guestFailureSentence's text; the error's
		// own can be the transport's, which names the agent socket's host path.
		detail := guestStreamError("restart", podID, err)
		code := status.Code(detail)
		r.log.Error("restart: the guest did not restart the container",
			"pod", podID, "container", name, "code", code.String(), "err", failureLogText(detail))
		return restartFailure(code, guestRestartFailureReason(code),
			"restart %s/%s: %s", podID, name, guestFailureSentence("restart", err))
	}
	r.settleGuestRestartLog(p, name, prev, w, true)
	r.startGuestLogFollower(p, name)

	wait := time.NewTimer(guestRestartFoldWait)
	select {
	case <-rs.done:
		wait.Stop()
	case <-wait.C:
		r.expireGuestRestart(p, name, rs)
	case <-ctx.Done():
		// The caller left; the claim still expires on the same bound.
		go func() {
			defer wait.Stop()
			select {
			case <-rs.done:
			case <-wait.C:
				r.expireGuestRestart(p, name, rs)
			}
		}()
	}

	p.mu.Lock()
	var out *runtimev1.ContainerStatus
	if src := p.guestContainers[name]; src != nil {
		out, _ = proto.Clone(src).(*runtimev1.ContainerStatus)
		if cur := p.guestLogs[name]; cur != nil {
			out.LogPath = cur.Path()
		}
	}
	p.mu.Unlock()
	return &runtimev1.RestartContainerResponse{Status: out}
}

// claimGuestRestart takes the container's in-guest restart claim, or explains
// why the verb cannot act: the pod is being deleted, a restart is already in
// flight, or the container has never been seen to start. The refusals are the
// host spine's (refuseIneligible, refuseInFlight), so a caller reads one
// taxonomy for both spines.
func (r *Runtime) claimGuestRestart(p *pod, name, reason string) (*guestRestart, *verbRefusal) {
	podID := p.box.GetPodId()
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return nil, refusal(codes.FailedPrecondition, installFailureReason(errPodStopping),
			"restart %s/%s: %v", podID, name, errPodStopping)
	}
	if p.guestRestarts[name] != nil {
		p.mu.Unlock()
		return nil, r.refuseInFlight("restart", podID, name, "restart")
	}
	state := p.guestContainers[name].GetState()
	if state.GetRunning() == nil && state.GetTerminated() == nil {
		p.mu.Unlock()
		return nil, refusal(codes.FailedPrecondition, runtimev1.FailureReason_FAILURE_REASON_NOT_UPDATABLE,
			"restart %s/%s: container has not started", podID, name)
	}
	rs := &guestRestart{wasRunning: state.GetRunning() != nil, reason: reason, done: make(chan struct{})}
	if p.guestRestarts == nil {
		p.guestRestarts = map[string]*guestRestart{}
	}
	p.guestRestarts[name] = rs
	p.mu.Unlock()
	return rs, nil
}

// expireGuestRestart drops a restart's claim when the replacement's start has
// not been folded within guestRestartFoldWait, so a guest that acknowledged and
// then stayed silent cannot leave the container refused as in flight. The
// status is left as it stands: a start event arriving later is folded as an
// ordinary start, without the count advancing for a restart nobody saw.
func (r *Runtime) expireGuestRestart(p *pod, name string, rs *guestRestart) {
	p.mu.Lock()
	expired := p.guestRestarts[name] == rs
	if expired {
		select {
		case <-rs.done:
			expired = false
		default:
			delete(p.guestRestarts, name)
		}
	}
	p.mu.Unlock()
	if expired {
		r.log.Warn("the guest acknowledged a container restart but its start never reached the pod status; releasing the restart claim",
			"pod", p.box.GetPodId(), "container", name, "waited", guestRestartFoldWait)
	}
}

// callGuestRestart asks the pod's guest to restart one container.
func (r *Runtime) callGuestRestart(ctx context.Context, podID, name string, grace time.Duration) error {
	callCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grace+guestRestartStartBudget)
	defer cancel()
	conn, err := r.dialGuest(podID)
	if err != nil {
		return guestDialFault(err)
	}
	defer func() { _ = conn.Close() }()
	_, err = guestv1.NewGuestAgentClient(conn).RestartContainer(callCtx, &guestv1.RestartContainerRequest{
		PodId:        podID,
		Container:    name,
		GraceSeconds: guestGraceSeconds(grace),
	})
	return err
}

// guestGraceSeconds converts a grace to guest/v1's int32 seconds, saturating:
// a wrapped negative would read to the guest as "kill immediately".
func guestGraceSeconds(d time.Duration) int32 {
	secs := int64(d / time.Second)
	switch {
	case secs <= 0:
		return 0
	case secs > math.MaxInt32:
		return math.MaxInt32
	}
	return int32(secs)
}

// concludeFailedGuestRestart drops a failed restart's claim, unless the fold has
// already consumed it: a replacement whose start reached the status did restart,
// whatever the RPC's own fate, and it reports whether that happened.
func (r *Runtime) concludeFailedGuestRestart(p *pod, name string, rs *guestRestart) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-rs.done:
		return true
	default:
	}
	if p.guestRestarts[name] == rs {
		delete(p.guestRestarts, name)
	}
	return false
}

// settleGuestRestartLog decides which of a restart's two log writers stays the
// container's current one, and closes the other unless the follower holds it
// (the follower closes a writer it moves off itself). On success the new one
// stays. On failure the previous one is restored, unless the follower already
// began writing into the new one, in which case that is where output now goes.
//
// A new file a failed restart drops is also UNLINKED when nothing was written to
// it. The next instance number is one past the highest file on disk, so an
// empty file left by each refused attempt would advance the numbering with no
// run behind it and leave `kubectl logs --previous` pointing at nothing. A file
// any byte reached is kept: it is a run's output, and runtimed deletes none.
func (r *Runtime) settleGuestRestartLog(p *pod, name string, prev, w *crilog.Writer, succeeded bool) {
	if w == nil {
		return
	}
	p.mu.Lock()
	var bound *crilog.Writer
	if f := p.guestLogFollow[name]; f != nil {
		bound = f.bound
	}
	var drop *crilog.Writer
	switch {
	case p.guestLogs[name] != w:
		// Nothing of this restart's is current; nothing to settle.
	case !succeeded && bound != w:
		if prev != nil {
			p.guestLogs[name] = prev
		} else {
			delete(p.guestLogs, name)
		}
		drop = w
	case prev != nil && bound != prev:
		drop = prev
	}
	p.mu.Unlock()
	if drop == nil {
		return
	}
	r.closeGuestLog(p, name, drop)
	if drop != w {
		return
	}
	if fi, err := os.Stat(w.Path()); err == nil && fi.Size() == 0 {
		if err := os.Remove(w.Path()); err != nil {
			r.log.Warn("could not remove the unused log file of a failed restart",
				"pod", p.box.GetPodId(), "container", name, "path", w.Path(), "err", err)
		}
	}
}

// guestRestartFailureReason maps a guest's refusal code onto the typed reason,
// with the meaning the host spine gives the same answers.
func guestRestartFailureReason(code codes.Code) runtimev1.FailureReason {
	switch code {
	case codes.NotFound:
		return runtimev1.FailureReason_FAILURE_REASON_NOT_FOUND
	case codes.FailedPrecondition:
		return runtimev1.FailureReason_FAILURE_REASON_NOT_UPDATABLE
	}
	return runtimev1.FailureReason_FAILURE_REASON_INTERNAL
}

// vmLogFollowBaseBackoff / vmLogFollowMaxBackoff bound the reconnect cadence of
// a guest log follower. The first retry is fast because the common cause is the
// agent still coming up; the ceiling is what keeps a guest that will never
// answer again from being dialled once a second for the life of the pod.
const (
	vmLogFollowBaseBackoff = time.Second
	vmLogFollowMaxBackoff  = 30 * time.Second
)

// followGuestContainerLog appends one vm container's output to its CRI log file
// for as long as the pod lives.
//
// It is the vm path's answer to the same question the host path answers with a
// pipe and a pump: a container's output must end up in the file the node reads.
// A guest process writes into the guest's own capture, so the host pulls it
// across the agent's Logs stream (follow) and writes every entry into the same
// crilog.Writer a native container's pumps would have written — same file, same
// format, same stream labels, same P/F tags. That is what makes `kubectl logs`
// on a vm pod and on a native pod the same operation, served from disk, instead
// of two code paths with two retention stories.
//
// RESUMPTION is by since_time, carrying the timestamp of the LAST ENTRY WRITTEN.
// On the first connect it is unset (take everything the guest retained); after a
// disconnect it is the last write's own stamp, and entries at or before it are
// dropped host-side. The guest's Selector applies since_time inclusively
// ("entries at or after it"), so without that host-side drop the boundary entry
// would be written twice on every reconnect — a duplicate line in a log file is
// indistinguishable from the container having said it twice.
//
// THE WRITER IS RESOLVED PER CONNECTION (bindGuestLog). An in-guest restart
// gives the new instance its own file and swaps the pod's writer; the guest ends
// the old instance's stream when it exits, so the connection that drained the old
// tail into the old file is followed by one that writes the new instance into the
// new file, and the old writer is closed only once this follower has moved off it.
//
// THE GUEST'S STOP IS FOLLOWED TOO. A container's SIGTERM handler runs while the
// guest stops, so a delete holds the followers past the supervision cancel and
// ends them once the guest has gone (holdGuestLogFollowers,
// finishGuestLogFollowers). Every other cancel of the pod ends them with it.
//
// THE EXIT WAITS FOR THE FILE. The event watch folds a container's exit only
// after awaitGuestLogDrain has had a connection begun after the exit end cleanly
// into the current file, and a restart wakes the follower onto the new file at
// once, so a container that prints one line and exits has that line on disk
// before anyone can act on its exit, and before its restart can discard it.
//
// An old guest that never sets LogEntry.partial is handled by construction: the
// field defaults false, which is the F tag, so its lines are simply complete
// lines. Nothing here needs to know which guest it is talking to.
//
// Start it with startGuestLogFollower, never with a bare go statement: the
// registration is what keeps a container to one follower.
func (r *Runtime) followGuestContainerLog(ctx context.Context, p *pod, container string) {
	podID := p.box.GetPodId()
	defer r.endGuestLogFollow(p, container)
	var (
		last    = r.takeGuestLogResume(p, container)
		backoff = vmLogFollowBaseBackoff
	)
	for {
		if ctx.Err() != nil || r.guestLogsFinal(p) {
			return
		}
		w, asked := r.bindGuestLog(p, container)
		if w == nil {
			return // no file to write into for this container
		}
		wrote, err := r.streamGuestContainerLog(ctx, podID, container, w, &last)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			// The guest ended the stream: the container exited and every entry
			// it retained after *last is now in w. That answers every drain
			// asked for before this connection began (awaitGuestLogDrain).
			r.noteGuestLogDrained(p, container, w, asked)
		}
		if errors.Is(err, crilog.ErrWriterFailed) && r.guestLogCurrent(p, container, w) {
			// The file is gone for this container: reconnecting would pull the
			// guest's output across the boundary only to drop it. Stop, having
			// said why once. A writer that a restart already replaced is not
			// that case: the next connection binds the new one.
			r.log.Warn("stopping the guest log follower: the container log file is unwritable",
				"pod", podID, "container", container, "err", err)
			return
		}
		if r.guestLogsFinal(p) {
			return // the guest has gone, and this stream had all it wrote
		}
		if err != nil {
			r.log.Warn("guest log stream ended; reconnecting",
				"pod", podID, "container", container, "backoff", backoff, "err", err)
		}
		if wrote {
			// Progress was made, so the far end is healthy and a fresh
			// disconnect deserves a fresh fast retry rather than the ceiling a
			// long-running stream would otherwise inherit.
			backoff = vmLogFollowBaseBackoff
		}
		wait := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			wait.Stop()
			return
		case <-r.guestLogWake(p, container):
			// A drain was asked for, or a restart gave the container a new
			// file: reconnect now. The backoff paces a guest that keeps
			// failing; it must not delay output a caller is waiting for.
			wait.Stop()
			backoff = vmLogFollowBaseBackoff
			continue
		case <-wait.C:
		}
		if backoff *= 2; backoff > vmLogFollowMaxBackoff {
			backoff = vmLogFollowMaxBackoff
		}
	}
}

// takeGuestLogResume returns, and forgets, the point the container's first
// log connection resumes from: zero for a pod this daemon created (take
// everything the guest retained), the last written line's stamp for one it
// adopted (vmattach.go).
func (r *Runtime) takeGuestLogResume(p *pod, container string) time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	at := p.guestLogResume[container]
	delete(p.guestLogResume, container)
	return at
}

// vmExitLogDrainWait bounds how long the fold of a vm container's exit waits
// for the container's output to reach its log file (awaitGuestLogDrain). The
// drain is one Logs round trip to the guest; the bound only matters when the
// guest cannot answer one, and then the exit is folded without it rather than
// held.
const vmExitLogDrainWait = 5 * time.Second

// awaitGuestLogDrain blocks until every byte the container wrote before its exit
// is in its CRI log file, or until vmExitLogDrainWait passes or ctx ends, and
// reports whether it drained. The exit fold calls it before it records the
// terminated state, which is the ORDER `kubectl logs --previous` depends on: the
// kubelet restarts a container as soon as it sees the exit, the restart opens
// the next instance's file, and the guest's restart discards the old instance's
// retained output, so a line still on its way when the exit was recorded could
// be lost for good. Without this the file of a container that printed one line
// and exited at once was routinely empty.
//
// It asks the follower for a CONNECTION BEGUN AFTER THE ASK that ends cleanly
// into the container's current file. The guest publishes an exit only after the
// container's pumps drained and its stream was closed, so such a connection
// serves every retained entry past the follower's resume point and then ends:
// when it ends, the file holds them. A connection already open at the ask is
// not enough on its own (it may have ended before the exit and be about to be
// read as this one's end), so the ask wakes the follower to make a new one.
//
// A container with no follower (its file could not be opened, or the follower
// stopped) has nothing to wait for.
func (r *Runtime) awaitGuestLogDrain(ctx context.Context, p *pod, container string) bool {
	p.mu.Lock()
	f := p.guestLogFollow[container]
	if f == nil {
		p.mu.Unlock()
		return true
	}
	f.asked++
	want := f.asked
	f.wakeLocked()
	p.mu.Unlock()

	timer := time.NewTimer(vmExitLogDrainWait)
	defer timer.Stop()
	for {
		p.mu.Lock()
		if p.guestLogFollow[container] != f || f.drained >= want {
			p.mu.Unlock()
			return true
		}
		changed := f.changed
		p.mu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

// noteGuestLogDrained records that a connection begun at drain generation asked
// ended cleanly into w. It answers the drains up to that generation, and only
// when w is still the container's current file: a connection that drained the
// writer a restart replaced has not drained the new instance.
func (r *Runtime) noteGuestLogDrained(p *pod, container string, w *crilog.Writer, asked uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f := p.guestLogFollow[container]
	if f == nil || asked <= f.drained || p.guestLogs[container] != w {
		return
	}
	f.drained = asked
	f.signalLocked()
}

// guestLogWake returns the channel that wakes the container's follower from its
// reconnect backoff, or nil (which never fires) when no follower is registered.
func (r *Runtime) guestLogWake(p *pod, container string) <-chan struct{} {
	p.mu.Lock()
	defer p.mu.Unlock()
	if f := p.guestLogFollow[container]; f != nil {
		return f.wake
	}
	return nil
}

// guestLogFollower is one running vm-container log follower's registration:
// the writer it is currently writing into, and the drain handshake the exit
// fold waits on (awaitGuestLogDrain). Guarded by pod.mu.
type guestLogFollower struct {
	bound *crilog.Writer
	// cancel ends this follower's connection, wherever it is blocked.
	cancel context.CancelFunc
	// wake (capacity 1) cuts the follower's reconnect backoff short.
	wake chan struct{}
	// asked is the newest drain generation requested; drained the newest a
	// clean end of stream has answered. A connection carries the asked value
	// it began at, and answers only drains requested before it began.
	asked, drained uint64
	// changed is closed, and replaced, whenever drained advances or the
	// follower ends, so a waiter re-checks.
	changed chan struct{}
}

// newGuestLogFollower builds an idle registration.
func newGuestLogFollower(cancel context.CancelFunc) *guestLogFollower {
	return &guestLogFollower{cancel: cancel, wake: make(chan struct{}, 1), changed: make(chan struct{})}
}

// wakeLocked cuts the follower's reconnect backoff short. A wake already pending
// is the same wake. The caller holds pod.mu.
func (f *guestLogFollower) wakeLocked() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// signalLocked wakes every drain waiter to re-check. The caller holds pod.mu.
func (f *guestLogFollower) signalLocked() {
	close(f.changed)
	f.changed = make(chan struct{})
}

// startGuestLogFollower starts the container's log follower, unless one is
// already running. The registration is taken under p.mu before the goroutine
// starts, so two callers can never start two followers that would each write
// every entry into the same file.
//
// The follower's context is not p.supCtx, because a delete cancels that before it
// stops the guest, and the guest's last output comes after. It is detached from
// p.supCtx and ended by that cancel unless a delete holds it, so every other way
// a pod's supervision ends still ends the follower.
func (r *Runtime) startGuestLogFollower(p *pod, container string) {
	p.mu.Lock()
	if p.guestLogsDone {
		p.mu.Unlock()
		return // the guest has gone: nothing more will be written
	}
	if p.guestLogFollow == nil {
		p.guestLogFollow = map[string]*guestLogFollower{}
	}
	if f, running := p.guestLogFollow[container]; running {
		// A restart calls this after giving the container a new file. The
		// running follower must move onto it now, not after whatever backoff
		// it is sleeping out: the new instance may print and exit at once.
		f.wakeLocked()
		p.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.WithoutCancel(p.supCtx))
	p.guestLogFollow[container] = newGuestLogFollower(cancel)
	p.mu.Unlock()
	unwatch := context.AfterFunc(p.supCtx, func() {
		p.mu.Lock()
		held := p.guestLogsHeld
		p.mu.Unlock()
		if !held {
			cancel()
		}
	})
	go func() {
		defer cancel()
		defer unwatch()
		r.followGuestContainerLog(ctx, p, container)
	}()
}

// holdGuestLogFollowers keeps p's log followers running past the cancel of its
// supervision, for a delete about to stop the guest. Call it BEFORE that cancel,
// and follow the stop with finishGuestLogFollowers, which ends what this holds.
//
// A follower sitting out a long backoff is woken, so it is connected while the
// guest can still answer.
func (r *Runtime) holdGuestLogFollowers(p *pod) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.guestLogsHeld = true
	for _, f := range p.guestLogFollow {
		f.wakeLocked()
	}
}

// finishGuestLogFollowers ends p's log followers now that its guest has gone. A
// follower whose stream ends stops rather than reconnects, having written what
// the guest sent, and this waits for that. The guest's end ends the streams, so
// the wait is normally brief. After bound it cancels whatever is left: a stream
// that never ends costs its remaining output, not the delete.
func (r *Runtime) finishGuestLogFollowers(p *pod, bound time.Duration) {
	p.mu.Lock()
	p.guestLogsDone = true
	followers := maps.Clone(p.guestLogFollow)
	for _, f := range followers {
		f.wakeLocked()
	}
	p.mu.Unlock()

	timer := time.NewTimer(bound)
	defer timer.Stop()
	expired := false
	for name, f := range followers {
		for !expired {
			p.mu.Lock()
			running := p.guestLogFollow[name] == f
			changed := f.changed
			p.mu.Unlock()
			if !running {
				break
			}
			select {
			case <-changed:
			case <-timer.C:
				expired = true
			}
		}
		if expired {
			break
		}
	}
	if !expired {
		return
	}
	p.mu.Lock()
	left := make([]string, 0, len(p.guestLogFollow))
	for name, f := range p.guestLogFollow {
		left = append(left, name)
		f.cancel()
	}
	p.mu.Unlock()
	if len(left) > 0 {
		r.log.Warn("gave up on a stopped vm pod's log streams; output still in them is lost",
			"pod", p.box.GetPodId(), "containers", left, "waited", bound)
	}
}

// guestLogsFinal reports whether p's guest has gone, so that no further
// connection can bring a follower anything.
func (r *Runtime) guestLogsFinal(p *pod) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.guestLogsDone
}

// defaultVMStopLogDrain and vmStopLogDrainFloor shape the wait after a vm pod's
// guest has gone for its log followers to finish (guestStopLogDrainBound).
//
// The ceiling is short because the wait is short when anything is working: the
// helper's exit ends every stream, and what remains is reading what had already
// crossed. The floor is what lets a guest that spent its whole grace, or a grace
// 0 stop, still have what crossed reach the file.
const (
	defaultVMStopLogDrain = 2 * time.Second
	vmStopLogDrainFloor   = 250 * time.Millisecond
)

// guestStopLogDrainBound returns how long a delete may wait for p's log followers
// after the guest has gone, given what is left of the pod's grace: the ceiling,
// cut to the grace left so a stuck stream cannot extend the delete past the grace
// period, but never under the floor.
func (r *Runtime) guestStopLogDrainBound(graceLeft time.Duration) time.Duration {
	ceiling := defaultVMStopLogDrain
	if r.vmStopLogDrain > 0 {
		ceiling = r.vmStopLogDrain
	}
	return min(ceiling, max(graceLeft, vmStopLogDrainFloor))
}

// bindGuestLog returns the container's current writer and records it as the
// one the follower is writing into, with the drain generation the connection
// about to begin answers. A writer the follower is moving off (a restart
// replaced it) is closed here, by the one goroutine that wrote into it, after
// its last write.
func (r *Runtime) bindGuestLog(p *pod, container string) (*crilog.Writer, uint64) {
	p.mu.Lock()
	cur := p.guestLogs[container]
	var prev *crilog.Writer
	var asked uint64
	if f := p.guestLogFollow[container]; f != nil {
		prev, f.bound = f.bound, cur
		asked = f.asked
	}
	p.mu.Unlock()
	if prev != nil && prev != cur {
		r.closeGuestLog(p, container, prev)
	}
	return cur, asked
}

// endGuestLogFollow drops the follower's registration as it exits, closing the
// writer it held when a restart had already replaced it. The current writer is
// teardown's to close (closeContainerLogs), never this goroutine's.
func (r *Runtime) endGuestLogFollow(p *pod, container string) {
	p.mu.Lock()
	var bound *crilog.Writer
	if f := p.guestLogFollow[container]; f != nil {
		bound = f.bound
		delete(p.guestLogFollow, container)
		// A drain waiter re-checks, finds no follower, and stops waiting:
		// nothing will write this container's output any more.
		f.signalLocked()
	}
	cur := p.guestLogs[container]
	p.mu.Unlock()
	if bound != nil && bound != cur {
		r.closeGuestLog(p, container, bound)
	}
}

// guestLogCurrent reports whether w is still the container's current writer.
func (r *Runtime) guestLogCurrent(p *pod, container string, w *crilog.Writer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.guestLogs[container] == w
}

// closeGuestLog closes a replaced vm-container log writer. It closes the HANDLE;
// the file stays for `kubectl logs --previous` and for the node to delete.
func (r *Runtime) closeGuestLog(p *pod, container string, w *crilog.Writer) {
	if err := w.Close(); err != nil {
		r.log.Warn("close the replaced container log", "pod", p.box.GetPodId(),
			"container", container, "path", w.Path(), "err", err)
	}
}

// reopenGuestLog is ReopenContainerLog's vm route: it closes the vm container's
// current CRI log handle and opens the same path again, the runtime half of the
// node's rotation.
//
// The file is the host's, not the guest's: the guest's output crosses the agent's
// Logs stream and the container's follower appends it here, through the
// container's crilog.Writer. So the reopen is the native one, run on that
// Writer. Writer.Reopen swaps the handle under the lock every Write holds, which
// puts the switch BETWEEN two entries: an entry written before it lands whole in
// the renamed file, every later one in the fresh file, and the follower's resume
// point (the stamp of the last entry it wrote) is untouched, so nothing is lost
// or written twice across the switch. The call returns once the fresh file
// exists, which is what the node's rotation checks next.
//
// A container that is not running is refused with FailedPrecondition, the
// native route's (and containerd's) rule: the node rotates running containers
// only, and reopening a finished one would create an empty file at a path the
// node is about to prune. A running container with no live follower still has
// its Writer reopened, so the follower a restart or a reconnect starts next
// writes into the fresh file, not into the renamed one. A container whose output
// is not recorded at all (its file could not be opened) has nothing to reopen.
func (r *Runtime) reopenGuestLog(p *pod, container string) error {
	podID := p.box.GetPodId()
	name, err := vmContainerName(p.box, container)
	if err != nil {
		return err
	}
	// Two passes at most: a restart may replace the writer between the read and
	// the reopen, closing the one read, and the second pass reopens its
	// replacement instead.
	for pass := 0; ; pass++ {
		p.mu.Lock()
		running := p.guestContainers[name].GetState().GetRunning() != nil
		w := p.guestLogs[name]
		p.mu.Unlock()
		if !running {
			return status.Errorf(codes.FailedPrecondition, "reopen %s/%s: container is not running", podID, name)
		}
		if w == nil {
			return nil
		}
		rerr := w.Reopen()
		if rerr == nil {
			return nil
		}
		if pass == 0 && !r.guestLogCurrent(p, name, w) {
			continue
		}
		return status.Errorf(codes.Internal, "reopen %s/%s: %v", podID, name, rerr)
	}
}

// streamGuestContainerLog runs one connection of the follower: it dials the
// agent, opens a following Logs stream from *last, and writes every entry into
// w, advancing *last as it goes. It returns whether anything was written and the
// error that ended the stream (nil when the guest closed it cleanly).
func (r *Runtime) streamGuestContainerLog(ctx context.Context, podID, container string, w *crilog.Writer, last *time.Time) (bool, error) {
	conn, err := r.dialGuest(podID)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()

	req := &runtimev1.GetLogsRequest{PodId: podID, Container: container, Follow: true}
	if !last.IsZero() {
		req.SinceTime = timestamppb.New(*last)
	}
	stream, err := guestv1.NewGuestAgentClient(conn).Logs(ctx, req)
	if err != nil {
		return false, guestStreamError("logs", podID, err)
	}

	// resume is this connection's since_time. Entries at or before IT are
	// dropped, and entries strictly OLDER than the last write (a guest's
	// duplicate of an entry it already sent), but never an entry that ties the
	// last write: two lines can carry the same stamp (a guest older than the
	// one that makes its stamps strictly increasing), and dropping ties dropped
	// the second of every such pair from a live stream.
	resume := *last
	wrote := false
	for {
		ent, rerr := stream.Recv()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return wrote, nil
			}
			return wrote, guestStreamError("logs", podID, rerr)
		}
		at := ent.GetTimestamp().AsTime()
		if (!resume.IsZero() && !at.After(resume)) || at.Before(*last) {
			// The resume boundary: the guest's since_time filter is inclusive,
			// so the entry we resumed FROM comes back. Dropping it here is what
			// makes a reconnect lossless in both directions.
			continue
		}
		if werr := w.Write(guestLogStream(ent.GetStream()), ent.GetLine(), ent.GetPartial()); werr != nil {
			return wrote, werr
		}
		wrote = true
		*last = at
	}
}

// guestLogStream narrows a guest-reported stream label to the two the CRI log
// format defines, defaulting anything else to stdout. A guest is free to send an
// enum value this build does not know; it is not free to have that value reach a
// log file as an unmapped number, which no reader could parse.
func guestLogStream(s runtimev1.LogStream) crilog.Stream {
	if s == runtimev1.LogStream_LOG_STREAM_STDERR {
		return crilog.StreamStderr
	}
	return crilog.StreamStdout
}

// guestStreamError adds the verb and the pod to a guest-agent stream failure,
// keeping the agent's own code (so a pod_id mismatch stays the agent's
// InvalidArgument and an unreachable socket stays Unavailable) and its message
// under the guest-text bound.
//
// Its text is for the daemon log only: a transport failure names the agent
// socket's host path. A client reads guestFailureSentence instead.
//
// An oversized frame is named explicitly: gRPC reports the receive-bound refusal
// as ResourceExhausted, which on its own reads like a host resource problem when
// it is in fact this route refusing to buffer what the guest sent.
func guestStreamError(verb, podID string, err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return status.Errorf(codes.Unavailable, "%s: guest agent for pod %s: %v", verb, podID, err)
	}
	if st.Code() == codes.ResourceExhausted {
		return status.Errorf(codes.ResourceExhausted,
			"%s: guest agent for pod %s sent a frame over the %d-byte bound: %s",
			verb, podID, maxGuestFrameBytes, boundGuestMessage(st.Message()))
	}
	return status.Errorf(st.Code(), "%s: guest agent for pod %s: %s", verb, podID, boundGuestMessage(st.Message()))
}

// guestDialFault marks a dialGuest error as the daemon's own, so it is never
// read as something the guest answered. Its text can name the agent socket.
func guestDialFault(err error) error {
	return &hostFaultError{err: status.Error(codes.InvalidArgument, err.Error())}
}

// guestVerbError logs the failure of an exec or attach stream to podID's guest
// agent once and returns the status its caller reads: the failure's code and
// guestFailureSentence. ctx is the client's stream context: a client that has
// already gone away ended the stream itself, so that is logged at Debug.
func (r *Runtime) guestVerbError(ctx context.Context, verb, podID, container string, err error) error {
	detail := guestStreamError(verb, podID, err)
	code := status.Code(detail)
	level := slog.LevelWarn
	if ctx.Err() != nil {
		level = slog.LevelDebug
	}
	r.log.Log(ctx, level, "the guest agent stream failed",
		"verb", verb, "pod", podID, "container", container, "code", code.String(), "err", failureLogText(detail))
	return status.Errorf(code, "%s: guest agent for pod %s: %s", verb, podID, guestFailureSentence(verb, err))
}

// guestWroteStatus reports whether a status with this code came from the guest
// agent. These are the codes gRPC reserves for applications: its client never
// makes one of them for a failure of its own (gRFC A54). Every other code is
// ambiguous, because a dead transport and a guest can both produce it.
func guestWroteStatus(code codes.Code) bool {
	switch code {
	case codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.FailedPrecondition,
		codes.Aborted, codes.OutOfRange, codes.DataLoss:
		return true
	}
	return false
}

// quoteGuestText quotes guest-written text to printable ASCII for a client. The
// result, quotes and the "..." of a cut included, is at most
// maxGuestMessageBytes long: one input byte can take four once escaped, so the
// bound is on the escaped text, and a cut falls between two escapes, never in one.
func quoteGuestText(msg string) string {
	const cut = `"...`
	var b strings.Builder
	b.WriteByte('"')
	kept := b.Len() // the longest prefix that leaves room for cut
	for msg != "" {
		_, size := utf8.DecodeRuneInString(msg)
		quoted := strconv.QuoteToASCII(msg[:size])
		b.WriteString(quoted[1 : len(quoted)-1])
		msg = msg[size:]
		if b.Len()+len(`"`) > maxGuestMessageBytes {
			return b.String()[:kept] + cut
		}
		if b.Len()+len(cut) <= maxGuestMessageBytes {
			kept = b.Len()
		}
	}
	return b.String() + `"`
}

// guestFailureSentence is what a client reads for a failed guest-agent call: a
// fixed sentence per kind of failure, so no transport or daemon text, which
// names host paths, reaches it. The one text relayed is a refusal only the
// guest can have written (guestWroteStatus): it is guest-controlled, so it is
// bounded and quoted to printable ASCII. A restart that failed without such a
// refusal may have failed in its stop as well as in its start, and the guest's
// code does not say which, so the sentence claims neither.
func guestFailureSentence(verb string, err error) string {
	const logged = "; the daemon log has the cause"
	var fault *hostFaultError
	if errors.As(err, &fault) {
		return "the daemon could not address the pod's guest agent" + logged
	}
	st, ok := status.FromError(err)
	if ok && guestWroteStatus(st.Code()) {
		return "the guest refused the request: " + quoteGuestText(st.Message())
	}
	switch {
	case !ok || st.Code() == codes.Unavailable:
		return "the pod's guest agent is unavailable or its connection was lost" + logged
	case st.Code() == codes.DeadlineExceeded:
		return "the pod's guest agent did not finish the request in time" + logged
	case st.Code() == codes.Canceled:
		return "the request was canceled before the pod's guest agent finished it" + logged
	case st.Code() == codes.ResourceExhausted:
		return fmt.Sprintf("the guest agent hit a limit of its own or sent a frame over the %d-byte bound", maxGuestFrameBytes) + logged
	case st.Code() == codes.Unimplemented:
		return "the pod's guest agent does not serve this request" + logged
	case verb == "restart":
		return "the restart did not complete: the stop, the start or the request itself failed" + logged
	}
	return "the request failed in the pod's guest agent or on the way to it" + logged
}

// utf8HeadBytes returns the first n bytes of b, trimmed back so the result never
// ends in a partial rune. It only ever trims, so the n-byte bound still holds.
func utf8HeadBytes(b []byte, n int) []byte {
	if len(b) <= n {
		return b
	}
	b = b[:n]
	for i := len(b) - 1; i >= 0 && len(b)-i < utf8.UTFMax; i-- {
		if !utf8.RuneStart(b[i]) {
			continue
		}
		if r, size := utf8.DecodeRune(b[i:]); r == utf8.RuneError && size <= 1 {
			return b[:i] // an incomplete rune at the cut
		}
		break
	}
	return b
}

// boundGuestMessage trims guest-authored text to maxGuestMessageBytes on a rune
// boundary (utf8HeadBytes), so relayed text stays bounded and stays valid UTF-8.
func boundGuestMessage(msg string) string {
	return string(utf8HeadBytes([]byte(msg), maxGuestMessageBytes))
}

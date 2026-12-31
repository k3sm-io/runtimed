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
	"strconv"
	"strings"
	"time"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/sandbox"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// the VM POD'S CONTAINER mapper.
//
// It is the PRODUCER the guest-spec composer was written without: pkg/sandbox
// composes guest-spec.json from VMSpec.Containers, and until this file nothing
// stamped that field, so every vm pod booted with an empty container list and
// its guest init refused the pod with its own reason (guestinit.Plan: "the pod
// has no containers").
//
// every Kubernetes indirection is resolved here, on the host, because the guest
// has no cluster access: the argv is the four-quadrant merge of the pod spec
// against the image config, the environment is fully expanded "KEY=value"
// entries, and the identity is numeric — except for an image USER that is a
// name, which the guest resolves against the container's own rootfs (see
// vmImageUser). The merge is pkg/image.MergeRunSpec —
// the same function the host-process spine merges with (resolveBinary) — so a
// container's argv, env and working directory do not depend on which rung its
// pod was routed to.

// errVMHostBinaryImage reports a container whose image is the absolute-path
// host-binary convention (or the "native" sentinel) on the vm path.
//
// The convention names a Mach-O on this Mac; a vm pod's process runs inside a
// Linux guest, which cannot exec one and cannot even see the host filesystem.
// So it is refused where the box is read, with the reference quoted, rather than
// crossing into a guest as an argv[0] that would fail as a bare ENOENT with no
// account of why. Compare with errors.Is.
var errVMHostBinaryImage = errors.New("the host-binary image convention has no meaning in a Linux guest")

// errVMNoRootfsShare reports a share plan carrying no container-rootfs share.
// Every container mounts its rootfs lower layer BY TAG, so a plan without one
// describes a pod no guest can compose. Compare with errors.Is.
var errVMNoRootfsShare = errors.New("the share plan carries no container rootfs share")

// errVMFsGroupUnsupported reports a vm pod that requests fsGroup.
//
// Applying fsGroup to a guest's volumes means presenting host-owned files under
// the pod's supplemental group without a recursive chown, which is what an
// idmapped mount is for — and this host cannot provide one: Apple's virtiofs
// rejects mount_setattr(MOUNT_ATTR_IDMAP) with EINVAL, measured against a tmpfs
// control on the same guest that accepts it. So the mechanism is unavailable for
// the shares a vm pod's volumes arrive on, and no substitute is offered: a
// recursive chmod would be a second, weaker ownership path that behaves
// differently from the host-process spine's, which is precisely the dual path
// this project declines to ship.
//
// REFUSING is the least-bad of three options. Stamping VMSpec.FSGroup would make
// sandbox.idmapWanted mark the share binds Idmap, which guest init refuses
// outright — turning a silent drop into an unexplained boot failure. Dropping it
// silently, which is what shipped, lets an operator believe group ownership was
// applied to a pod's volumes when it was not; that is a security-relevant field
// reported as honoured while being ignored. Compare with errors.Is.
var errVMFsGroupUnsupported = errors.New(
	"fsGroup is not supported on the vm RuntimeClass on this platform: applying it requires " +
		"idmapped mounts, and this host's virtiofs rejects them (mount_setattr with MOUNT_ATTR_IDMAP " +
		"fails with EINVAL); the pod is refused rather than started with fsGroup silently ignored, " +
		"so remove fsGroup from the pod's security context to run it on the vm RuntimeClass")

// errVMSignedOnlyUnsupported reports a pod that asks for the vm backend and
// carries SIGNATURE_POLICY_REQUIRE_SIGNED. The policy is a check of a Mach-O
// program on the host before it starts; a guest's Linux programs have no such
// signature and nothing checks them, so accepting the pod would report a
// requirement as honoured while ignoring it. Compare with errors.Is.
var errVMSignedOnlyUnsupported = errors.New(
	"the signed-only signature policy is not supported on the vm RuntimeClass: programs in a guest are not " +
		"signature-checked, so the pod is refused rather than started with the policy ignored")

// errSignedOnlyNeedsSeatbelt reports a signed-only pod that named no backend on
// a node where Seatbelt is unavailable, so the ladder's only answer is the vm
// fallback. For this one property the vm rung is weaker than Seatbelt, not
// stronger, so the pod fails instead of degrading. Compare with errors.Is.
var errSignedOnlyNeedsSeatbelt = errors.New(
	"the signed-only signature policy needs the native Seatbelt sandbox, which is unavailable on this node; " +
		"the pod is not moved to a vm guest, where programs are not signature-checked")

// refuseSignedOnlyVM refuses box, which was routed to the vm backend, when it
// carries the signed-only policy. A pod that asked for the vm backend is an
// invalid box; a pod the ladder degraded to it is a valid box this node cannot
// sandbox, so it fails with SANDBOX_SETUP, as every other unavailable backend
// does. Any other policy is admitted unchanged.
func refuseSignedOnlyVM(box *runtimev1.PodBox, sp *runtimev1.SandboxProfile) (runtimev1.FailureReason, error) {
	if box.GetSignaturePolicy() != runtimev1.SignaturePolicy_SIGNATURE_POLICY_REQUIRE_SIGNED {
		return runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
	}
	if sp.GetBackend() == runtimev1.SandboxBackend_SANDBOX_BACKEND_VM {
		return runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: pod %s: %w", errInvalidPodBox, box.GetPodId(), errVMSignedOnlyUnsupported)
	}
	return runtimev1.FailureReason_FAILURE_REASON_SANDBOX_SETUP,
		tenantText(fmt.Errorf("pod %s: %w", box.GetPodId(), errSignedOnlyNeedsSeatbelt))
}

// vmContainer pairs a container with the list it was declared in.
type vmContainer struct {
	spec *runtimev1.Container
	init bool
}

// vmImagePull records what one vm container's IMAGE STEP did — the fact
// ContainerStatus.image_pull publishes, held as plain host-side data.
//
// It exists because guest/v1 has no field for it and could not have one that
// meant anything: the image is resolved on the HOST, at plan time, before the
// machine exists, and the guest that later reports the container started never
// saw a registry. So the fold has no way to derive it from the event it is
// folding, and the only honest source is the pull the host itself performed.
type vmImagePull struct {
	// pulled reports a REGISTRY ROUND TRIP for this pod's resolution of the
	// container's image (image.PullResult.Fetched), as opposed to a serve from
	// the node's local index. It is the puller's answer, never inferred from the
	// duration below or from a cache-hit flag — see image.PullResult.Fetched for
	// why CacheHit is a different question.
	pulled bool
	// duration is the wall time of the whole image step: the credential
	// resolution, the pull, the materialization of the layers into the pod's
	// rootfs share, and the image-config merge. That is the span between "this
	// container has a reference" and "this container has a runnable program",
	// which is the span the host-process spine times (startContainer) — timing
	// the transfer alone would report a fraction of the same wait on the two
	// spines for the same image.
	duration time.Duration
	// imageID is the digested reference ContainerStatus.image_id publishes for
	// this container (repoDigestImageID over the same pull result), recorded
	// with pulled so a fetched image and one served from the local index report
	// the same identity. Empty when the pull result carries no usable digest,
	// exactly as on the host-process spine.
	imageID string
}

// vmContainerPlan is the host-side result of resolving a vm pod's containers:
// the carriers the guest boot spec is composed from, plus the per-container
// facts that stay on the host because the guest has no field for them.
type vmContainerPlan struct {
	// containers is VMSpec.Containers, in start order.
	containers []sandbox.VMContainer
	// imagePulls is what each container's image step did, keyed by container
	// NAME — the key the ContainerEvents fold resolves an event by, so the two
	// sides need no second index to agree. A container absent from the map has
	// no outcome to report and its status carries none.
	imagePulls map[string]vmImagePull
}

// resolvedVMContainer is one container's half of that plan.
type resolvedVMContainer struct {
	guest     sandbox.VMContainer
	imagePull vmImagePull
}

// vmContainerOrder returns the pod's containers in START order: every init
// container, in declaration order, then every main container.
//
// The order is produced here and carried as a list, because that is the only
// ordering guest/v1 can express — GuestSpec.containers is documented as being in
// start order and GuestContainer.init is the bit that says which phase a
// container belongs to (GuestContainer.sidecar only refines an init container's
// wait). It matches the order mount.ComputeSharePlan walks its
// own container lists in, so the two host-side derivations of "the pod's
// containers" cannot disagree about membership.
func vmContainerOrder(box *runtimev1.PodBox) []vmContainer {
	out := make([]vmContainer, 0, len(box.GetInitContainers())+len(box.GetContainers()))
	for _, c := range box.GetInitContainers() {
		out = append(out, vmContainer{spec: c, init: true})
	}
	for _, c := range box.GetContainers() {
		out = append(out, vmContainer{spec: c})
	}
	return out
}

// vmRootfsShareTag returns the tag of the share carrying a container's read-only
// rootfs lower layer, AS the SHARE PLAN named IT.
//
// It reads the tag off the plan rather than restating the constant at the stamp
// site, so the two cannot drift: pkg/mount is the single authority on what a
// pod's shares are called, and a plan that stopped emitting the share fails here
// — where both the plan and the containers are in hand — instead of as a
// virtiofs mount failure inside a booted guest.
//
// ceiling, recorded rather than hidden: the plan carries one rootfs share for
// the whole pod (mount.ShareTagRootfs, rooted at the pod data volume), so every
// container of a vm pod is given the same lower layer today. A pod whose
// containers run different images therefore cannot yet be composed faithfully —
// per-container (and per-layer) rootfs shares are the rootfs-builder
// deliverable's to add, and when they arrive this function is the one place that
// has to learn to select among them.
func vmRootfsShareTag(plan mount.SharePlan) (string, error) {
	for _, s := range plan.Shares {
		if s.Tag == mount.ShareTagRootfs {
			return s.Tag, nil
		}
	}
	return "", errVMNoRootfsShare
}

// resolveVMContainers resolves every container of a vm pod into the plain-data
// carriers the guest boot spec is composed from (sandbox.VMContainer), in start
// order, plus the per-container image-step record the pod's statuses are later
// stamped from (vmContainerPlan.imagePulls).
//
// what IT does and deliberately does not DO. Each container is pulled — the
// merge needs the image's own Entrypoint/Cmd/Env/WorkingDir/User, and a pull is
// the only way to hold a verified config for them — and its blobs are recorded
// as this pod's reachability roots before the pull lease is released, in that
// order, exactly as the host-process spine does it. Only the first
// container's image, in start order, is materialized into the pod's single
// rootfs share (see vmRootfsShareTag for the one-share ceiling); materializing
// every container's image into that share would have them overwrite each other.
//
// none OF the HOST-PROCESS RESOLUTION HAPPENS. argv[0] is not resolved against a
// host rootfs (resolveImageArgv0's containment check is about a path this daemon
// is about to exec; the guest execs inside its own chroot, and no host path ever
// crosses the boundary) — the guest resolves it execvp-style against its own root
// and the container's own PATH instead (guestinit.ResolveProgram), which is the
// only side that can, since the rootfs a bare-name Entrypoint has to be searched
// in exists only there. Nothing is ad-hoc signed or signature-gated (a Linux ELF
// is not a Mach-O), and the environment is the MERGE only — containerEnv's TMPDIR
// and DYLD inserts are macOS host-process facts that would be noise or worse
// inside a guest.
//
// backend is the pod's RESOLVED sandbox backend, threaded rather than restated so
// the image-platform policy of these pulls is the rung the pod is actually
// confined by (see pullPolicy).
func (r *Runtime) resolveVMContainers(ctx context.Context, box *runtimev1.PodBox, plan mount.SharePlan, backend runtimev1.SandboxBackend, rootfs string) (vmContainerPlan, runtimev1.FailureReason, error) {
	rootfsTag, err := vmRootfsShareTag(plan)
	if err != nil {
		return vmContainerPlan{}, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: pod %s: %w", errInvalidPodBox, box.GetPodId(), err)
	}
	ordered := vmContainerOrder(box)
	// The plan carries ONE rootfs share for the whole pod (vmRootfsShareTag's
	// recorded ceiling), so exactly one image can be materialized into it: the
	// first container's, in start order. A pod naming a second image is a pod
	// this layout cannot represent — the second container would run its own
	// merged argv against the first container's tree. That is logged loudly
	// rather than overlaid: unpacking image N over image 1 would produce a tree
	// no manifest describes, which is strictly worse than a legible warning
	// beside the same broken pod the empty-rootfs build already produced.
	// Per-container rootfs shares are the layout change that lifts this, and
	// vmRootfsShareTag is where the selection would then live.
	if extra, ok := vmExtraRootfsImage(ordered); ok {
		r.log.Warn("vm pod names more than one image; only the first is materialized into the pod-wide rootfs share",
			"pod", box.GetPodId(), "rootfs_image", ordered[0].spec.GetImage(), "unmaterialized_image", extra)
	}
	out := vmContainerPlan{
		containers: make([]sandbox.VMContainer, 0, len(ordered)),
		imagePulls: make(map[string]vmImagePull, len(ordered)),
	}
	for i, e := range ordered {
		// The pod's single rootfs share is materialized once, from the first
		// container in start order.
		dst := ""
		if i == 0 {
			dst = rootfs
		}
		rc, reason, err := r.resolveVMContainer(ctx, box, e, rootfsTag, backend, dst)
		if err != nil {
			return vmContainerPlan{}, reason, err
		}
		out.containers = append(out.containers, rc.guest)
		out.imagePulls[rc.guest.Name] = rc.imagePull
	}
	return out, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// vmExtraRootfsImage reports the first image in start order that differs from
// the one the pod's single rootfs share will carry, if any — the observable the
// multi-image warning above is made from. An empty image is skipped:
// resolveVMContainer refuses it with its own per-container message.
func vmExtraRootfsImage(ordered []vmContainer) (string, bool) {
	first := ""
	for _, e := range ordered {
		ref := e.spec.GetImage()
		if ref == "" {
			continue
		}
		if first == "" {
			first = ref
			continue
		}
		if ref != first {
			return ref, true
		}
	}
	return "", false
}

// materializeStartError is the start failure for vm container name whose image
// ref could not be materialized into the pod's rootfs; err names the rootfs
// and the store's paths. A path collision is the one cause a client can act on,
// so its sentence carries the collision's own text (the image's case-only pair
// and the remedy, never the probe error); any other cause is a fixed sentence.
func materializeStartError(name, ref string, err error) error {
	if msg, ok := image.PathCollisionMessage(err); ok {
		return withClientMessage(fmt.Sprintf("container %s: image %q could not be unpacked: %s; the daemon log has the full error", name, ref, msg), err)
	}
	return withClientMessage(fmt.Sprintf("container %s: image %q could not be materialized; the daemon log has the cause", name, ref), err)
}

// vmMergeFailure is the reason and error of a vm pod's container name whose
// image.MergeRunSpec failed with err. Only the merge's own refusals publish
// their text (mergeRunSpecError).
func vmMergeFailure(name string, err error) (runtimev1.FailureReason, error) {
	merged := mergeRunSpecError(err)
	switch {
	case errors.Is(err, image.ErrRunAsNonRoot):
		// The kubelet's surface for this refusal is the CONTAINER waiting with
		// CreateContainerConfigError and the pod Pending, not a dead pod.
		// CONTAINER_CONFIG is container-class, which is what the provider
		// parks as a waiting container on the vm spine (one guest per pod, so
		// there is no partly started pod to hold the state). The message
		// starts with "container <name>:" so the provider can attribute it,
		// and the kubelet's refusal is its text (tenantText).
		return runtimev1.FailureReason_FAILURE_REASON_CONTAINER_CONFIG, fmt.Errorf("container %s: %w", name, merged)
	case errors.Is(err, image.ErrRunSpecInvalid):
		// No command anywhere is a POD-SPEC verdict with nothing to retry.
		return runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX, fmt.Errorf("%w: %w", errInvalidPodBox, merged)
	default:
		// Never errInvalidPodBox, which would publish the text of an error not
		// worded for the pod's owner.
		return runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX, fmt.Errorf("container %s: %w", name, merged)
	}
}

// resolveVMContainer resolves one container: pull, read the image config, merge
// it with the pod spec, and map the result onto the guest carrier — plus the
// host-side record of what the image step did (vmImagePull).
//
// rootfsDest, when non-empty, is the host directory the pod's k3sm.rootfs share
// exports: this container's image is materialized into it (the guest composes
// its root as an overlay over that share). It is set for exactly one container
// per pod — see resolveVMContainers.
func (r *Runtime) resolveVMContainer(ctx context.Context, box *runtimev1.PodBox, e vmContainer, rootfsTag string, backend runtimev1.SandboxBackend, rootfsDest string) (resolvedVMContainer, runtimev1.FailureReason, error) {
	c := e.spec
	name := c.GetName()
	invalid := func(err error) (resolvedVMContainer, runtimev1.FailureReason, error) {
		return resolvedVMContainer{}, runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
			fmt.Errorf("%w: container %s: %w", errInvalidPodBox, name, err)
	}
	// The image-failure taxonomy is the HOST SPINE'S, applied by the same
	// classifier (pullFailureReason / the credential reason resolveBinary
	// stamps), not a vm-local flattening. The provider reads these reasons to
	// decide whether a retry can help, and it does not know or care which
	// runtime ran the pod — so an unparseable reference, an absent image under
	// Never, and an unmatched platform have to be terminal on both spines or
	// the same pod spec is retried forever on one of them.
	failed := func(reason runtimev1.FailureReason, err error) (resolvedVMContainer, runtimev1.FailureReason, error) {
		return resolvedVMContainer{}, reason, fmt.Errorf("container %s: %w", name, err)
	}
	rootfsFailed := func(err error) (resolvedVMContainer, runtimev1.FailureReason, error) {
		return failed(runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP, err)
	}

	ref := c.GetImage()
	switch {
	case ref == "":
		return invalid(errors.New("image is required"))
	case ref == NativeImage || image.IsHostPathReference(ref):
		return invalid(fmt.Errorf("%w: image %q names a host binary, and this pod runs in a Linux guest", errVMHostBinaryImage, ref))
	}
	// Refused here rather than left to the guest, whose refusal of a negative
	// value would surface as a failed boot with the reason on its console.
	memoryLimit := c.GetMemoryLimitBytes()
	if memoryLimit < 0 {
		return invalid(fmt.Errorf("memory limit %d is negative", memoryLimit))
	}
	// The identity the merge reasons about is the same one the container will
	// run as (the container > pod > box precedence chain), so the runAsNonRoot
	// verdict is made about the identity that actually runs — the host-process
	// spine's rule, applied here for the same reason.
	cred := resolveCredential(box, c)

	// The image step starts HERE and ends at the merge below, so the duration
	// reported for a vm container covers the same work the host spine's covers
	// (startContainer times resolveBinary as a whole): credential, pull,
	// materialization, config read, merge.
	imageStart := time.Now()

	pullCred, err := r.pullCredential(ctx, box, ref)
	if err != nil {
		// Before any registry round trip, which is why it is its own reason and
		// not a pull failure: no retry against the registry can fix a secret
		// that will not parse.
		return failed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL_CREDENTIAL, err)
	}
	res, err := r.puller.Pull(ctx, ref, pullCred, pullPolicy(backend), c.GetImagePullPolicy())
	if err != nil {
		return failed(pullFailureReason(c, err), withClientMessage(fmt.Sprintf("container %s: image %q could not be pulled; the daemon log has the cause", name, ref), fmt.Errorf("pull image %q: %w", ref, err)))
	}
	// RECORD the ROOT, then release the LEASE — the ordering resolveBinary
	// documents: the blobs are on disk and named by nothing until the record
	// exists, so releasing first reopens the window a concurrent reclaim
	// deletes into.
	if err := r.recordPodImage(box.GetPodId(), res.Manifest); err != nil {
		res.Lease.Release()
		return failed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			withClientMessage(fmt.Sprintf("container %s: image %q could not be recorded for the pod; the daemon log has the cause", name, ref), err))
	}
	res.Lease.Release()

	// Materialize the image's layers into the pod's rootfs share (the
	// unpacker, on the vm spine). Until this call the vm path pulled and then
	// left <podDir>/rootfs EMPTY: the guest mounted an empty lower layer, its
	// first container exec found no /bin/sh, the container exited instantly and
	// guest init powered the VM off with containers=0. The blobs being in the
	// store is not the same fact as the pod's rootfs holding runnable files —
	// MaterializeTree is the one call that turns one into the other.
	//
	// It runs after the lease release for the reason the host-process spine
	// gives (resolveBinary): the reachability root recorded just above is what
	// protects these blobs for the whole of the unpack, and it is durable where
	// the lease expires. The dialect comes from the pod's own backend, so a
	// Linux image is never applied under the native rules.
	//
	// A failure is ROOTFS_SETUP, not IMAGE_PULL: the registry did its part.
	//
	// The tree's OWNERSHIP SIDECAR is kept rather than discarded: the host wrote
	// the tree as the daemon's uid with setuid stripped, and the sidecar is the
	// tar's true uid/gid/mode, which the guest restores onto the container's
	// overlay before the container starts (guestinit.OwnershipStep). It rides
	// the container as a host path only; pkg/sandbox stages it beside
	// guest-spec.json in the k3sm.spec share, and no apis field carries it.
	//
	// It inherits the single-rootfs ceiling deliberately (vmRootfsShareTag,
	// vmcontainers.go:186-202): only the first image's tree is materialized, so
	// only its ownership exists to apply — to every container naming that share,
	// which is correct for the tree each of them actually sees.
	ownership := ""
	if rootfsDest != "" {
		policy, perr := unpackPolicy(backend)
		if perr != nil {
			return rootfsFailed(perr)
		}
		mat, merr := r.unpacker.MaterializeTree(ctx, res.Manifest, policy, rootfsDest)
		if merr != nil {
			return rootfsFailed(materializeStartError(name, ref, fmt.Errorf("materialize image %q into %s: %w", ref, rootfsDest, merr)))
		}
		r.log.Debug("materialized vm pod rootfs",
			"pod", box.GetPodId(), "container", name, "image", ref, "rootfs", rootfsDest,
			"tree", mat.Tree.Key, "tree_cache_hit", mat.Tree.CacheHit, "cloned", mat.Cloned,
			"ownership", mat.Tree.Ownership)
		ownership = mat.Tree.Ownership
	}

	runCfg, err := r.unpacker.ImageRunConfig(res.Manifest)
	if err != nil {
		return failed(runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			withClientMessage(fmt.Sprintf("container %s: image %q could not be read; the daemon log has the cause", name, ref), fmt.Errorf("read image config for %q: %w", ref, err)))
	}
	run, err := image.MergeRunSpec(runCfg, runSpecRequest(box, c, int64(cred.UID)))
	if err != nil {
		reason, err := vmMergeFailure(name, err)
		return resolvedVMContainer{}, reason, err
	}
	run.Env = withHostnameEnv(run.Env, box.GetHostname())
	imageUser := vmImageUser(run, cred.GID)

	// The supplemental set is the resolved credential's, which already carries
	// the pod's fsGroup alongside the primary gid (resolveCredential), and it is
	// kept even when the guest resolves an image user. For a NUMERIC image USER
	// the gid comes from the securityContext chain alone: the group half of
	// "1000:1000" is not carried across guest/v1, and a lost group half cannot
	// promote a container to root, so it is recorded here rather than refused.
	gids := make([]int64, 0, len(cred.Groups))
	for _, g := range cred.Groups {
		gids = append(gids, int64(g))
	}
	// The image question is answered: this container has a runnable program.
	// Everything below is mapping, so the step is stopped here rather than at
	// the return.
	imagePull := vmImagePull{pulled: res.Fetched, duration: time.Since(imageStart), imageID: repoDigestImageID(ref, res)}
	return resolvedVMContainer{guest: sandbox.VMContainer{
		Name: name,
		Init: e.init,
		// A native sidecar is an init container with restartPolicy Always.
		// The guest starts it in its init slot without waiting for it to
		// exit, and stops it after the mains (GuestContainer.sidecar).
		Sidecar:   e.init && c.GetRestartPolicy() == runtimev1.ContainerRestartPolicy_CONTAINER_RESTART_POLICY_ALWAYS,
		RootfsTag: rootfsTag,
		// The merged vector, unsplit: guest/v1 defines argv as command + args
		// and states the merge already happened host-side, so the composer
		// carries it whole (sandbox.guestContainers).
		Argv:             run.Argv,
		Env:              run.Env,
		WorkingDir:       run.WorkingDir,
		TTY:              c.GetTty(),
		Stdin:            c.GetStdin(),
		UID:              run.UID,
		GID:              int64(cred.GID),
		ImageUser:        imageUser,
		SupplementalGIDs: gids,
		OwnershipPath:    ownership,
		MemoryLimitBytes: memoryLimit,
		MemoryHighBytes:  vmMemoryHighBytes(memoryLimit),
	}, imagePull: imagePull}, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// vmMemoryHighBytes derives a container's memory.high from its memory limit: 90
// percent, rounded down, so it never exceeds the limit the guest checks it
// against. No limit means no memory.high, and so does a limit of 1 byte, whose
// 90 percent rounds to the 0 guest/v1 reads as unset. Splitting off the tens
// keeps the multiplication inside int64 for every limit.
func vmMemoryHighBytes(limit int64) int64 {
	return limit/10*9 + limit%10*9/10
}

// hostnameEnv is the variable a container runtime sets to the sandbox hostname.
const hostnameEnv = "HOSTNAME"

// withHostnameEnv gives a vm container HOSTNAME=<hostname> as the LOWEST env
// layer: it is prepended only when the merged env (the image config env under
// the pod spec env) names no HOSTNAME, so an image ENV HOSTNAME wins over it and
// a spec env wins over both. That is containerd's layering: the CRI runtime
// sets HOSTNAME to the sandbox hostname beneath the image env, and the kubelet
// sets none. An empty hostname (a hostNetwork pod) injects nothing.
//
// It is vm only. A native container shares the node's UTS namespace, so the
// host-process spine sets no HOSTNAME of its own.
func withHostnameEnv(env []string, hostname string) []string {
	if hostname == "" {
		return env
	}
	for _, e := range env {
		if name, _, _ := strings.Cut(e, "="); name == hostnameEnv {
			return env
		}
	}
	return append([]string{hostnameEnv + "=" + hostname}, env...)
}

// vmImageUser returns the image user the guest must resolve for a container,
// or "" when the host already determined the numeric uid.
//
// The uid is undetermined exactly when the pod set no runAsUser and the image's
// USER did not parse as a number — the RunSpec contract, read rather than
// re-derived by parsing the directive a second time here. Then the name crosses
// as GuestContainer.image_user and the guest resolves it against the
// container's own rootfs, after that rootfs is mounted and before the container
// starts. The host never reads the image's /etc/passwd itself: that file is
// registry-supplied content inside the tree being run. A name that does not
// resolve fails the container's start in the guest; it never becomes uid 0.
//
// runAsNonRoot is decided BEFORE this hand-off, by the merge (MergeRunSpec
// refuses a non-numeric USER under runAsNonRoot with no runAsUser), so the
// guest's resolution never answers a privilege question.
//
// THE GROUP HALF. gid is the primary group the securityContext chain resolved
// (resolveCredential: container runAsGroup, then pod runAsGroup, then the
// PodBox gid). When it is set, it is the group the container runs as, whatever
// the image says: "name" becomes "name:<gid>", and the group half of a
// "name:group" directive is REPLACED by it — a pod's runAsGroup overrides the
// image on every Kubernetes node, and keeping the image's group would leave a
// set securityContext field silently unapplied, because the guest's image_user
// resolution replaces the stamped uid/gid. When the chain sets no group, the
// directive crosses verbatim: "name" takes the name's primary group from the
// image's /etc/passwd, and "name:group" takes the image's own group.
func vmImageUser(run image.RunSpec, gid int) string {
	if run.HasUID || run.User == "" {
		return ""
	}
	if gid == 0 {
		return run.User
	}
	name, _, _ := strings.Cut(run.User, ":")
	return name + ":" + strconv.Itoa(gid)
}

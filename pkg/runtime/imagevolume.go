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
	"strings"

	"k3sm.io/runtimed/pkg/artifact"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/mount"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The stable reasons a refused image volume carries, for the provider's Pod
// Event. A CreatePod error that wraps one of these begins with its text.
//
// Consumer contract: the provider matches a refusal BY TEXT. It reads the
// leading sentinel text ("ArtifactPullRefused" / "ArtifactMountRefused"), then
// ": ", then the subject token "pod <id> image volume <name>:" (or "pod <id>:"
// for a pod-level refusal) to attribute the refusal to a volume. Changing a
// sentinel's text or that token's shape breaks the provider; the one renderer
// is artifactRefusal, and TestArtifactRefusalReplyShape pins every sentence.
var (
	// ErrArtifactPullRefused: the artifact could not be fetched into the node
	// cache (a foreign registry, a refused type, a short volume, a transfer
	// failure, no cluster registry on this node). Its FailureReason says which
	// kind (artifactPullReason).
	ErrArtifactPullRefused = errors.New("ArtifactPullRefused")
	// ErrArtifactMountRefused: the artifact is not mountable as asked (a subset
	// of paths, which this runtime does not serve) or its view could not be
	// built or linked into the pod. It is marked tenantText: the provider
	// matches its leading text, and every site raises it through
	// artifactRefusal, whose fixed sentence is what the client reads.
	ErrArtifactMountRefused = tenantText(errors.New("ArtifactMountRefused"))

	// errArtifactCredential marks a failure to resolve the pod's pull
	// credential, before any registry request.
	errArtifactCredential = errors.New("resolve pull credential")
	// errHoldNotWritten marks a pull that returned without running the pod's
	// hold (artifact.WithHold); the mount fails closed on it.
	errHoldNotWritten = errors.New("the artifact puller returned without writing the pod's hold")
	// errHoldRunTwice marks a puller that ran the pod's hold callback more
	// than once (artifact.WithHold allows one run); the mount fails closed.
	errHoldRunTwice = errors.New("the artifact puller ran the pod's hold more than once")
)

// artifactPullReason types an ArtifactPullRefused failure, so the provider can
// tell what a retry can fix from what it cannot without reading the message:
//
//   - IMAGE_PULL_CREDENTIAL: the pod's imagePullSecret could not be resolved,
//     as the image path reports it;
//   - RESOURCE_EXHAUSTED: the store volume would fall below its free-space
//     floor; the node, not the artifact, is short;
//   - INVALID_POD_BOX: the reference names a registry other than the cluster
//     registry, which this node never fetches from, so no retry succeeds;
//   - IMAGE_PULL: everything else, a transfer or registry failure among them.
func artifactPullReason(err error) runtimev1.FailureReason {
	switch {
	case errors.Is(err, errArtifactCredential):
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL_CREDENTIAL
	case errors.Is(err, artifact.ErrInsufficientSpace):
		return runtimev1.FailureReason_FAILURE_REASON_RESOURCE_EXHAUSTED
	case errors.Is(err, artifact.ErrNotClusterRegistry):
		return runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX
	default:
		return runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL
	}
}

// imageVolumeViews fetches every mounted image volume of box into the node
// cache, through the same puller, IMAGE_VOLUME policy and pull credentials
// Images.PullArtifact uses, and builds each one's read-only view. A pod with no
// mounted image volume returns the zero ImageViews and touches nothing.
//
// The fetch is idempotent: an artifact the provider already pulled with
// PullArtifact resolves its manifest and finds every layer cached. A non-empty
// paths is refused before any request, never served as the whole artifact.
func (r *Runtime) imageVolumeViews(ctx context.Context, box *runtimev1.PodBox) (mount.ImageViews, runtimev1.FailureReason, error) {
	pod := podSubject(box.GetPodId())
	vols, err := mount.ImageVolumes(box)
	if err != nil {
		// The only refusal ImageVolumes has is a volume naming a subset of
		// paths; its error carries the volume's name raw, so the sentence
		// names the volume through volumeSubject instead.
		subject := pod
		if v := pathsVolume(box); v != nil {
			subject = volumeSubject(box.GetPodId(), v.GetName())
		}
		return mount.ImageViews{}, runtimev1.FailureReason_FAILURE_REASON_UNSUPPORTED,
			artifactRefusal(ErrArtifactMountRefused, subject,
				"it names a subset of the artifact's paths, which this runtime does not serve", err)
	}
	if len(vols) == 0 {
		return mount.ImageViews{}, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
	}
	if r.artifacts == nil {
		return mount.ImageViews{}, runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL,
			artifactRefusal(ErrArtifactPullRefused, pod, "this node has no cluster registry configured",
				errors.New("no artifact puller"))
	}
	if r.views == nil {
		return mount.ImageViews{}, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			artifactViewsUnavailable(box.GetPodId(), r.viewsErr)
	}
	if err := r.holdArtifacts(ctx, box, vols); err != nil {
		return mount.ImageViews{}, runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			artifactRefusal(ErrArtifactMountRefused, pod, "its artifact hold could not be recorded", err)
	}
	views := mount.ImageViews{Root: r.views.Root(), ByVolume: make(map[string]string, len(vols))}
	for _, v := range vols {
		view, reason, err := r.imageVolumeView(ctx, box, v)
		if err != nil {
			return mount.ImageViews{}, reason, err
		}
		views.ByVolume[v.GetName()] = view
	}
	return views, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// imageVolumeView fetches vol's reference and returns its whole-artifact view.
// An error begins with its stable reason, then names the pod and the volume.
// Every refusal is a fixed sentence (artifactRefusal): a reference error
// quotes what the pod wrote, a credential or fetch error can name the
// artifact store, the cache or a staging path, so none is published.
func (r *Runtime) imageVolumeView(ctx context.Context, box *runtimev1.PodBox, vol *runtimev1.Volume) (string, runtimev1.FailureReason, error) {
	ref := vol.GetImage().GetReference()
	subject := volumeSubject(box.GetPodId(), vol.GetName())
	quoted := image.QuoteBounded(ref, maxArtifactRefBytes)
	// pullRefused publishes the fixed sentence of err's class, which
	// artifactPullReason types; never err's text.
	pullRefused := func(what string, err error) (string, runtimev1.FailureReason, error) {
		reason := artifactPullReason(err)
		return "", reason, artifactRefusal(ErrArtifactPullRefused, subject,
			fmt.Sprintf("image %s %s%s", quoted, what, artifactPullClass(reason)), err)
	}
	if err := image.ValidateReference(ref); err != nil {
		return pullRefused("is not a valid reference", err)
	}
	// The host is checked before any credential is resolved, as the RPC does,
	// so naming a foreign registry never makes the daemon read a Secret.
	if err := r.artifacts.CheckHost(ref); err != nil {
		return pullRefused("could not be fetched", err)
	}
	select {
	case r.artifactSem <- struct{}{}:
	case <-ctx.Done():
		return pullRefused("was not fetched before the request ended", ctx.Err())
	}
	// The lease pins the blobs until the pod's hold names the manifest; from
	// then on the hold keeps the manifest's blobs and views for the pod's life,
	// even if a moved tag replaces the record that names it. The hold is
	// written inside the pull (artifact.WithHold), so the pull re-checks the
	// blobs after it, still under the lease, and refetches any a reclaim pass
	// unlinked in between; that narrows the race to the window in which
	// reclaim's lease check and its unlink are not atomic with the lease.
	//
	// holdErr stays errHoldNotWritten until the puller runs the hold. A pull
	// that fails after its hold was written leaves the hold in place; the
	// failed create releases it (CreatePod's failure path,
	// releasePodArtifacts).
	//
	// A second run never overwrites the first one's result: it fails the
	// mount closed, so a puller that runs the hold twice cannot turn a failed
	// hold into a success.
	holdErr := errHoldNotWritten
	holdRan := false
	hold := artifact.WithHold(func(ctx context.Context, res *artifact.Result) error {
		if holdRan {
			holdErr = errHoldRunTwice
			return holdErr
		}
		holdRan = true
		holdErr = r.holdManifest(ctx, box, res)
		return holdErr
	})
	res, err := func() (*artifact.Result, error) {
		defer func() { <-r.artifactSem }()
		cred, err := r.pullCredential(ctx, box, ref)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errArtifactCredential, err)
		}
		return r.artifacts.PullForPod(ctx, ref, cred, runtimev1.ArtifactPolicy_ARTIFACT_POLICY_IMAGE_VOLUME, nil, hold)
	}()
	if err != nil && (holdErr == nil || errors.Is(holdErr, errHoldNotWritten)) {
		return pullRefused("could not be fetched", err)
	}
	if err == nil {
		defer res.Lease.Release()
	}
	if holdErr != nil {
		// The hold failed, a pull that reported success never wrote it, or
		// the puller ran it twice: no hold the mount can trust names the
		// blobs, so the mount fails closed.
		return "", runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			artifactRefusal(ErrArtifactMountRefused, subject,
				fmt.Sprintf("image %s could not be recorded in the pod's artifact hold", quoted), holdErr)
	}
	view, err := r.views.View(ctx, res.ManifestDigest, nil)
	if err != nil {
		return "", runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			artifactRefusal(ErrArtifactMountRefused, subject,
				fmt.Sprintf("the view of image %s could not be built", quoted),
				fmt.Errorf("build view of %s: %w", res.ManifestDigest, err))
	}
	r.log.Info("image volume view ready", "pod", box.GetPodId(), "reference", ref, "digest", res.ManifestDigest, "fetched", res.Fetched)
	return view, runtimev1.FailureReason_FAILURE_REASON_UNSPECIFIED, nil
}

// pathsVolume is the volume mount.ImageVolumes refuses for naming a subset of
// paths: the first mounted image volume of box, in declaration order, with a
// non-empty paths. nil if there is none.
func pathsVolume(box *runtimev1.PodBox) *runtimev1.Volume {
	mounted := map[string]bool{}
	for _, c := range append(append([]*runtimev1.Container{}, box.GetInitContainers()...), box.GetContainers()...) {
		for _, vm := range c.GetVolumeMounts() {
			mounted[vm.GetName()] = true
		}
	}
	for _, v := range box.GetVolumes() {
		if v.GetImage() != nil && mounted[v.GetName()] && len(v.GetImage().GetPaths()) > 0 {
			return v
		}
	}
	return nil
}

// daemonLogTail ends every fixed refusal sentence. artifactRefusal keeps it
// whole however long the detail before it is.
const daemonLogTail = "; the daemon log has the cause"

// artifactRefusal is the one renderer of an image volume's refusal. Its client
// sentence is sentinel.Error() + ": " + subject + ": " + sentence +
// daemonLogTail, bounded to maxReplyMessageBytes with the tail kept, and is
// published unquoted (startErrorReply) because the provider matches its
// leading text. Its error wraps sentinel and cause, and reads the same prefix,
// so the daemon log keeps the cause. subject is podSubject or volumeSubject,
// never a raw name; sentence quotes anything else the pod wrote.
func artifactRefusal(sentinel error, subject, sentence string, cause error) error {
	head := sentinel.Error() + ": " + subject + ": "
	return &clientMessageError{
		message:  head + boundKeepingTail(sentence, maxReplyMessageBytes-len(head)-len(daemonLogTail)) + daemonLogTail,
		err:      fmt.Errorf("%w: %s: %w", sentinel, subject, cause),
		unquoted: true,
	}
}

// boundKeepingTail cuts s to at most limit bytes on a rune boundary, marking a
// cut with "...".
func boundKeepingTail(s string, limit int) string {
	if limit < len("...") {
		limit = len("...")
	}
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit-len("...")], "") + "..."
}

// podSubject is the "pod <id>" token of a pod-level refusal. An id that is
// not a valid pod id is not echoed as written: it is quoted and bounded, so
// no control byte or newline reaches the reply.
func podSubject(podID string) string {
	if _, err := image.ParsePodID(podID); err != nil {
		return "pod " + image.QuoteBounded(podID, maxReplyNameBytes)
	}
	return "pod " + podID
}

// volumeSubject is the "pod <id> image volume <name>" token the provider
// attributes a refusal by. A name that is not a DNS-1123 label (what a
// Kubernetes volume name is) is never echoed: the token then reads
// "pod <id> image volume (an invalid name)", which carries no byte the pod
// wrote.
func volumeSubject(podID, name string) string {
	if validContainerLabel(name) != nil {
		return podSubject(podID) + " image volume " + invalidVolumeName
	}
	return podSubject(podID) + " image volume " + name
}

// invalidVolumeName stands in volumeSubject for a name that is not a DNS-1123
// label; the parentheses cannot begin a label, so it cannot be mistaken for one.
const invalidVolumeName = "(an invalid name)"

// maxReplyNameBytes bounds a name the pod wrote (a pod id, a container or a
// volume name) quoted into a reply's fixed sentence.
const maxReplyNameBytes = 128

// linkedImageViews re-derives a host-process pod's granted artifact views from
// its links (mount.LinkedImageViews), for a profile recompiled at attach.
func (r *Runtime) linkedImageViews(box *runtimev1.PodBox, rootfs string) ([]string, error) {
	vols, err := mount.ImageVolumes(box)
	if err != nil || len(vols) == 0 {
		return nil, err
	}
	if r.views == nil {
		return nil, artifactViewsUnavailable(box.GetPodId(), r.viewsErr)
	}
	return mount.LinkedImageViews(box, rootfs, r.views.Root())
}

// maxArtifactRefBytes bounds the quoted image reference in an image volume's
// fixed refusal sentence.
const maxArtifactRefBytes = 512

// artifactViewsUnavailable is the refusal of pod podID's image volumes when
// the daemon could not open its artifact views; viewsErr names the views root.
func artifactViewsUnavailable(podID string, viewsErr error) error {
	return artifactRefusal(ErrArtifactMountRefused, podSubject(podID), "artifact views are unavailable on this node",
		fmt.Errorf("artifact views unavailable: %w", viewsErr))
}

// artifactPullClass names, for a fixed fetch refusal, the class a pod author
// or operator acts on, in the terms artifactPullReason types it; "" for a
// transfer or registry failure, whose detail only the daemon log has.
func artifactPullClass(reason runtimev1.FailureReason) string {
	switch reason {
	case runtimev1.FailureReason_FAILURE_REASON_IMAGE_PULL_CREDENTIAL:
		return " (its pull credential could not be resolved)"
	case runtimev1.FailureReason_FAILURE_REASON_RESOURCE_EXHAUSTED:
		return " (the node's artifact store is short of space)"
	case runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX:
		return " (it is not served by this node's cluster registry)"
	default:
		return ""
	}
}

// holdArtifacts records, durably and before any fetch, that box's pod holds
// the references of vols. Under holdMu, so a release pass either sees the hold
// or finishes before the fetch re-records what it forgot (see Runtime.holdMu).
func (r *Runtime) holdArtifacts(ctx context.Context, box *runtimev1.PodBox, vols []*runtimev1.Volume) error {
	id, err := image.ParsePodID(box.GetPodId())
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	refs := make([]string, 0, len(vols))
	for _, v := range vols {
		refs = append(refs, v.GetImage().GetReference())
	}
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	if err := r.index.AddArtifactHoldReferences(ctx, id, refs); err != nil {
		return fmt.Errorf("record the pod's artifact hold: %w", err)
	}
	return nil
}

// holdManifest adds the manifest res resolved, with its blobs, to box's pod's
// hold.
func (r *Runtime) holdManifest(ctx context.Context, box *runtimev1.PodBox, res *artifact.Result) error {
	id, err := image.ParsePodID(box.GetPodId())
	if err != nil {
		return fmt.Errorf("%w: %w", errInvalidPodBox, err)
	}
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	if err := r.index.AddArtifactHoldManifest(ctx, id, image.HeldManifest{
		Digest: res.ManifestDigest, Config: res.ConfigDigest, Layers: res.LayerDigests,
	}); err != nil {
		return fmt.Errorf("record the mounted manifest in the pod's hold: %w", err)
	}
	return nil
}

// hasImageVolume reports whether box declares any image volume, so may hold
// an artifact.
func hasImageVolume(box *runtimev1.PodBox) bool {
	for _, v := range box.GetVolumes() {
		if v.GetImage() != nil {
			return true
		}
	}
	return false
}

// releasePodArtifacts ends a deleted (or never created) pod's artifact hold,
// for a pod that declared an image volume; ownCreates is how many in-flight
// creates of the id the caller itself is (see releaseArtifactHolds). It is
// detached from the caller's cancellation: a delete that has removed the pod
// must not leave its hold.
func (r *Runtime) releasePodArtifacts(ctx context.Context, box *runtimev1.PodBox, ownCreates int) {
	if !hasImageVolume(box) {
		return
	}
	r.releaseArtifactHolds(context.WithoutCancel(ctx), box.GetPodId(), ownCreates)
}

// releaseArtifactHolds removes podID's artifact hold (none when podID is
// empty) when the caller owns it, then forgets every pod-only artifact record no remaining pod holds
// (artifact.Views.ReleasePodOnly): its views go with its last record, and its
// blobs become collectable after the store's grace. An operator-pinned record
// is never released.
//
// A hold counts unless its pod is one the daemon provably holds nothing for
// (podUntracked): a pod that was not re-attached after a restart has no live
// mount, so its stale hold is removed here. Before the startup reap every hold
// counts. It fails closed: when the holds cannot all be read, nothing is
// released, and the unreadable hold is logged at Error with its path (and
// reported by GetRuntimeInfo, artifactHoldsCondition).
//
// The caller owns podID's hold when the pod is not live and no create of the
// id is in flight beyond the ownCreates the caller itself is: a DeletePod
// passes 0, a failed CreatePod 1 (its own count). Otherwise another create or
// registration of the same id holds it, and it is left. The check runs under
// holdMu, which a create takes to write its hold, so a create that starts
// after it writes its hold after this pass ends.
func (r *Runtime) releaseArtifactHolds(ctx context.Context, podID string, ownCreates int) {
	if r.index == nil {
		return
	}
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	if podID != "" {
		if id, err := image.ParsePodID(podID); err == nil {
			r.mu.Lock()
			_, live := r.pods[podID]
			owned := !live && r.creating[podID] <= ownCreates
			r.mu.Unlock()
			if !owned {
				r.log.Info("artifact hold left to the pod's other create or registration", "pod", podID)
			} else if err := r.index.RemoveArtifactHold(id); err != nil {
				// The hold is still there, so the read below still counts it.
				r.log.Warn("remove the pod's artifact hold", "pod", podID, "err", err)
			}
		}
	}
	if r.views == nil {
		return
	}
	holds, err := r.index.ArtifactHolds(ctx)
	if err != nil {
		r.logHoldsUnreadable("artifact release skipped: the pods' holds cannot all be read, releasing nothing", err)
		return
	}
	held := map[string]bool{}
	for id, h := range holds {
		if r.podUntracked(id) {
			if err := r.index.RemoveArtifactHold(id); err != nil {
				r.log.Warn("remove a gone pod's artifact hold", "pod", id.String(), "err", err)
			}
			continue
		}
		for _, ref := range h.References {
			held[ref] = true
		}
	}
	released, err := r.views.ReleasePodOnly(ctx, func(ref string) bool { return held[ref] })
	if len(released) > 0 {
		r.log.Info("released artifacts no pod holds", "keys", len(released))
	}
	if err != nil {
		r.log.Warn("artifact release", "err", err)
	}
}

// logHoldsUnreadable logs a hold read failure at Error, naming the hold's
// path when the failure is one hold file's.
func (r *Runtime) logHoldsUnreadable(msg string, err error) {
	path := ""
	var he *image.HoldReadError
	if errors.As(err, &he) {
		path = he.Path
	}
	r.log.Error(msg, "path", path, "err", err)
}

// sweepArtifactHolds runs once, at the end of the start-up reap, when the
// daemon knows its complete pod set: it removes every hold of a pod that is
// neither live nor re-attached (podUntracked), readable or not, and every
// entry of the hold store that can never be a hold. A broken hold of a live
// pod stays, and keeps every release failing closed.
func (r *Runtime) sweepArtifactHolds() {
	if r.index == nil {
		return
	}
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	removed, err := r.index.SweepArtifactHolds(func(id image.PodID) bool { return !r.podUntracked(id) })
	if len(removed) > 0 {
		r.log.Info("removed artifact holds of pods gone at start-up", "entries", removed)
	}
	if err != nil {
		r.log.Warn("sweep artifact holds", "err", err)
	}
}

// ConditionArtifactHoldsReadable is the RuntimeCondition Type GetRuntimeInfo
// appends, FALSE, while some pod's artifact hold cannot be read. Every artifact
// release and every view or blob removal fails closed meanwhile, so artifacts
// accumulate until an operator repairs or removes the named file. Absent when
// the holds read.
const ConditionArtifactHoldsReadable = "ArtifactHoldsReadable"

// artifactHoldsCondition reads the holds and renders the degraded condition,
// or nil when they read.
func (r *Runtime) artifactHoldsCondition(ctx context.Context) *runtimev1.RuntimeCondition {
	if r.index == nil {
		return nil
	}
	_, err := r.index.ArtifactHolds(ctx)
	if err == nil || ctx.Err() != nil {
		return nil
	}
	return &runtimev1.RuntimeCondition{
		Type:    ConditionArtifactHoldsReadable,
		Status:  runtimev1.ConditionStatus_CONDITION_STATUS_FALSE,
		Reason:  "Unreadable",
		Message: image.QuoteBounded(err.Error(), 1024) + "; artifact release and view/blob removal are refused until it is repaired",
	}
}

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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"k3sm.io/runtimed/internal/shadowexec"
	"k3sm.io/runtimed/pkg/artifact"
	"k3sm.io/runtimed/pkg/hostshare"
	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/sandbox"
	"k3sm.io/runtimed/pkg/supervisor"
	"k3sm.io/runtimed/pkg/volume"

	runtimev1 "k3sm.io/apis/runtime/v1"
	storagev1 "k3sm.io/apis/storage/v1"
)

// Ensure Runtime implements the apis runtime/v1 server contract. The daemon
// split registers this same type with a gRPC server — making the split a
// relocation, not a redesign.
var _ runtimev1.RuntimeServer = (*Runtime)(nil)

// RuntimeName and apiVersion identify this implementation in GetRuntimeInfo.
const (
	RuntimeName = "k3sm-runtimed"
	apiVersion  = "runtime.v1"
)

// Puller is the image-pull seam the Runtime consumes (the concrete *image.Puller
// satisfies it). Defined at the consumer per the standards so tests can inject a
// fake that never touches a registry. cred is the imagePullSecret
// credential, consumed only by the pull client; nil = anonymous pull.
//
// policy chooses which platform of a multi-platform image is pulled. It
// rides on the call, not on the Puller, because the sandbox backend that decides
// it is resolved per pod (sandbox.SelectBackend in createPod).
//
// pull is the container's stamped imagePullPolicy, forwarded from the
// PodBox exactly as the provider translated it from the apiserver-defaulted pod
// spec. runtimed never derives it from the image tag, and never reads the
// UNSPECIFIED zero value as anything but the legacy pull-through.
type Puller interface {
	Pull(ctx context.Context, ref string, cred *image.RegistryCredential, policy image.PlatformPolicy, pull runtimev1.ImagePullPolicy) (*image.PullResult, error)
}

// ArtifactPuller is the platform-less artifact fetch seam Images.PullArtifact
// consumes (the concrete *artifact.Puller satisfies it). It is a second entry
// point beside Puller, never a relaxation of it: an artifact sent down Puller
// still fails with image.ErrNoPlatformMatch.
type ArtifactPuller interface {
	// CheckHost refuses a reference that does not name the cluster registry,
	// with no request; the RPC runs it before resolving any credential.
	CheckHost(ref string) error
	// PullArtifact is the operator's pull: its record is pinned.
	PullArtifact(ctx context.Context, ref string, cred *image.RegistryCredential, policy runtimev1.ArtifactPolicy, paths []string, opts ...artifact.PullOption) (*artifact.Result, error)
	// PullForPod is a pod's image-volume pull: its record is released when no
	// pod holds the reference (artifact.Puller.PullForPod).
	PullForPod(ctx context.Context, ref string, cred *image.RegistryCredential, policy runtimev1.ArtifactPolicy, paths []string, opts ...artifact.PullOption) (*artifact.Result, error)
}

// Unpacker turns a pulled image into files in a pod's rootfs: it
// builds (or serves) the image's content-addressed unpacked tree and clones that
// tree into the pod rootfs. The concrete *image.Unpacker satisfies it; it is
// defined at the consumer per the standards so tests can inject a fake that
// touches no blob store.
//
// It is one method, not "unpack" plus "materialize", on purpose. Splitting it
// would let a caller record an image as materialized when only the tree was
// built — the exact half-done state an earlier placeholder left behind, where the
// blobs were cached and the pod rootfs was empty.
//
// policy (the layer dialect) rides on the call for the same reason the pull's
// PlatformPolicy does: the dialect follows the pod's resolved sandbox backend,
// which is decided per pod.
//
// ImageRunConfig is the second half of the same seam and is deliberately on the
// same interface: the run config and the tree come from one image, read through
// one verified config blob, so a fake that serves a tree without a matching
// config could make the merge green against an image the pod would never run.
type Unpacker interface {
	MaterializeTree(ctx context.Context, mfst *runtimev1.ImageManifest, policy image.UnpackPolicy, dstRootfs string) (*image.MaterializeResult, error)
	ImageRunConfig(mfst *runtimev1.ImageManifest) (image.ImageRunConfig, error)
}

// mountAwareUnpacker is the optional half of Unpacker the host-process spine
// uses when the pod has volume mounts: mounted names the container paths where
// volumes are mounted, and the image is not laid over any link at one of them.
// image.Unpacker has it. An Unpacker without it materializes with no path
// named, and a volume link in the image's way is then refused, never followed.
type mountAwareUnpacker interface {
	MaterializeTreeUnderMounts(ctx context.Context, mfst *runtimev1.ImageManifest, policy image.UnpackPolicy, dstRootfs string, mounted []string) (*image.MaterializeResult, error)
}

// Signer ad-hoc signs a pulled binary and gates it against a SignaturePolicy
// before exec. The image package provides both halves; the Runtime consumes them
// as one seam (fakeable in tests). gateSignature orders the two correctly per
// policy: ad-hoc sign only for adhoc-ok; check-without-sign for
// require-signed/require-notarized so a real signature is never silently
// downgraded.
type Signer interface {
	// Sign ad-hoc signs the Mach-O at path, which lies inside the pod rootfs
	// rootfs (codesign -s - -f, no hardened runtime) so a later DYLD insert can
	// load. A symlinked path is resolved inside rootfs and the file it names is
	// signed. It must never write an existing inode in place: a running process
	// may have it mapped, and re-signing a mapped Mach-O in place gets every
	// later exec of it killed.
	Sign(ctx context.Context, rootfs, path string) error
	// Check enforces policy against path's signature, fail-closed on UNSPECIFIED.
	Check(ctx context.Context, policy runtimev1.SignaturePolicy, path string) error
}

// rootSigner is the optional half of Signer: Sign for a rootfs whose directory
// the caller knows. want is the directory the image was materialized into
// (image.MaterializeResult.Root); signing is refused when rootfs no longer names
// it. defaultSigner has it. A nil want means the directory is not known.
type rootSigner interface {
	SignInRoot(ctx context.Context, rootfs string, want os.FileInfo, path string) error
}

var _ rootSigner = defaultSigner{}

// CredentialResolver resolves the registry pull credential for an image from the
// pod's imagePullSecrets. Like mount.Resolver it is a consumer-side seam:
// runtimed never reads the apiserver, so the provider (k3sm) supplies one backed
// by its client (it reads the referenced docker-config Secrets); unit tests fake
// it. A nil resolver, an empty imagePullSecrets list, or an ok==false result means
// an anonymous pull (public images).
//
// The resolved credential is consumed only by the image pull client and is never
// written into the pod dir / materialized filesystem — the security invariant.
//
// # The error contract
//
// An implementation READS Secret bytes to do its job, so its ERRORS are part of
// that invariant: a returned error must name only the failure class and the
// operator's own references (the Secret name, the namespace, the image), and must
// NEVER quote, echo, or paraphrase Secret content — not the auth blob it could
// not decode, not the field it could not parse, not a prefix of either. Sentinel
// errors wrapped with those references are the shape that satisfies this.
//
// The runtime does not rely on that contract alone. Whatever it receives is
// bounded and ASCII-quoted before it reaches any sink (pullCredential), and the
// caller-facing status message carries a fixed sentence built from the pod's own
// imagePullSecret names rather than the resolver's text at all — because a
// waiting message reaches `kubectl describe pod`, and the node log reaches every
// local account on the machine.
type CredentialResolver interface {
	// PullCredential returns the credential for pulling ref given the pod's
	// namespace-local imagePullSecret references, or ok=false for an anonymous pull.
	PullCredential(ctx context.Context, namespace string, secrets []*runtimev1.LocalObjectReference, ref string) (cred *image.RegistryCredential, ok bool, err error)
}

// VMBackend is the consumer-side seam for the Virtualization.framework micro-VM
// isolation backend. The Runtime queries Available() during fail-closed
// backend selection — a pod that requested the vm backend on a host without it is
// refused, never downgraded to Seatbelt — and, when the vm rung is selected,
// routes the pod to CreateVM instead of the host-process exec-shim path. The
// concrete *sandbox.VMBackend satisfies it; tests inject a fake. It is
// intentionally narrower than sandbox.Backend: the vm path never uses WrapCommand
// (a Linux guest is not a confined host process).
type VMBackend interface {
	// Available reports whether the vm backend can run a guest on this host
	// (Virtualization.framework supported + the com.apple.security.virtualization
	// entitlement). It is a safe probe — it never constructs or boots a VM.
	Available() bool
	// Name identifies the backend for logging/diagnostics.
	Name() string
	// CreateVM boots the pod's Linux guest from spec and returns once the guest
	// agent has answered a Health RPC. An error means no helper and no machine
	// were left behind (CreateVM is atomic in effect), and its message names the
	// boot sub-cause and the pod's console log.
	CreateVM(ctx context.Context, spec sandbox.VMSpec) error
	// StopVM terminates the pod's vm host helper within grace and releases what
	// the vm spine recorded for it. Idempotent: a pod with no live helper
	// succeeds, which is what makes DeletePod idempotent for a vm pod too.
	StopVM(ctx context.Context, podID string, grace time.Duration) error
	// StopAllVMs stops every live helper concurrently, inside its own bound
	// (sandbox.VMStopAllBound), for an explicit caller that means to end every
	// guest on the node. A daemon exit does not call it: vm helpers survive the
	// daemon, as host-process pods do (see Close).
	StopAllVMs(ctx context.Context) error
	// AdoptVM takes ownership of the pod's helper a previous daemon run left
	// running, when it is provably that exact, compatible helper; any refusal
	// wraps sandbox.ErrVMNotAdopted and leaves the helper to ReapOrphanVMs.
	// AttachPod's vm branch calls it.
	AdoptVM(ctx context.Context, podID string) error
	// DetachVMs lets go of every live helper without signalling one, for a
	// daemon exit: the helpers keep running for the next daemon to adopt.
	DetachVMs()
	// ReapOrphanVMs kills every helper a previous daemon run left behind that
	// no AdoptVM claimed, before this one serves CreatePod.
	ReapOrphanVMs() error
	// VMDone returns the edge closed when the pod's helper exits, and whether
	// the pod has a live helper. It is what lets the runtime notice a post-boot
	// hypervisor crash instead of leaving the pod at Running forever.
	VMDone(podID string) (<-chan struct{}, bool)
	// VMHelperOutput returns the retained tail of a live helper's output — the
	// diagnosis for a helper that died after readiness, where the boot-time
	// error path is long gone.
	VMHelperOutput(podID string) string
	// GuestRosettaShareSupported reports whether the guests this node builds carry
	// a Rosetta directory share — i.e. whether a linux/amd64 ELF could actually
	// execute in one of them. It is a second, independent term of the node's
	// guest-Rosetta advertisement, distinct from Deps.GuestRosetta: Apple's
	// probe answers "can this Mac do Rosetta for Linux", while this answers "does
	// the VM this node builds carry it". Advertising on the first alone would put
	// linux/amd64 in the pull candidate set for every vm pod on a host whose
	// helper attaches no share, so every amd64 image would be pulled and then fail
	// to exec. See evalGuestRosetta.
	GuestRosettaShareSupported() bool
}

// Ensure the concrete vm backend satisfies the consumer seam.
var _ VMBackend = (*sandbox.VMBackend)(nil)

// Config configures a Runtime. Zero values get sensible defaults via New.
type Config struct {
	// Root is the on-disk root (image cache + pod dirs). Defaults to
	// image.DefaultRoot (/var/lib/k3sm); tests pass a temp dir.
	Root string
	// RuntimeVersion is reported by GetRuntimeInfo.
	RuntimeVersion string
	// Logger is the structured logger; a discard logger is used if nil.
	Logger *slog.Logger
	// SampleInterval is the memory sampler's polling period. Defaults to
	// 1s (the ~1 Hz the design calls for); tests set it small.
	SampleInterval time.Duration
	// ResolverVIP is the cluster DNS Service VIP for this node, threaded into
	// sandbox.Posture.ResolverVIP. PLUMBING-only: it renders NO SBPL
	// rule (per-IP network filters do not compile on macOS 26 — see
	// sandbox.Generate); it is the node-level DNS configuration the env/status
	// plumbing reads. The control plane (k3sm) sets it from the service CIDR;
	// empty falls back to sandbox.DefaultResolverVIP.
	ResolverVIP string
	// APIServerVIP is the in-cluster Kubernetes API Service VIP (the `kubernetes`
	// ClusterIP), threaded into sandbox.Posture.APIServerVIP. PLUMBING-only since
	// like ResolverVIP it renders NO SBPL rule — an allow_network pod has
	// unfiltered egress. The control plane (k3sm) sets it from the service CIDR.
	APIServerVIP string
	// PodLogsDir is the node's container-log root — the directory the node
	// creates each pod's <ns>_<pod>_<uid>/<container>/ tree under, and the
	// kubelet's --pod-logs-dir by name. It is threaded into
	// sandbox.Posture.PodLogsDir, where it renders a read+write DENY for every
	// confined pod.
	//
	// It is REQUIRED: New fails when it is empty. Unlike ResolverVIP it cannot
	// take a default, because the value is the enforcement — a deny emitted for
	// /var/log/pods on a node whose logs are actually under a `k3sm dev`
	// instance dir protects an empty directory while reading like protection.
	// The pod-logs tree itself is created by the node, and each PodBox names
	// its own subtree in log_directory; this is the ROOT the deny is written
	// against, never a path runtimed derives a log file from.
	PodLogsDir string
	// StatusRecordDir is where the node's status records really live (the k3sm
	// data root's status directory), threaded into
	// sandbox.Posture.StatusRecordDir, where it renders a read+write DENY for every
	// confined pod in addition to the <Root>/status deny. Empty adds nothing: the
	// <Root>/status deny stands alone, which leaves a record kept elsewhere
	// undefended. New refuses a set value the deny cannot be written from.
	StatusRecordDir string
	// DataRoot is the k3sm data root, whose server and agent directories hold the
	// CA keys, the kine database and the node password, threaded into
	// sandbox.Posture.DataRoot, where those two render a read+write DENY for every
	// confined pod in addition to the <Root>/server and <Root>/agent denies. Empty
	// adds nothing: those denies stand alone, which leaves state kept elsewhere to
	// default-deny. New refuses a set value the denies cannot be written from.
	DataRoot string
	// StateDir is the k3sm role's real state directory, its --work-dir itself,
	// which holds the CA keys, the kine database and the node password whatever
	// its leaf. It is threaded into sandbox.Posture.StateDir, where it renders a
	// read+write DENY for every confined pod beside the DataRoot ones, which name
	// only the fixed server and agent leaves. Empty adds nothing, and a default
	// leaf renders the profile unchanged. New refuses a set value the deny cannot
	// be written from (sandbox.ErrInvalidStateDir).
	StateDir string
	// PathShimPath is the on-disk path of the path-rebase DYLD interpose shim
	// (shim/pathrebase_shim.c). When set, containerEnv injects it into a mounting
	// container's DYLD_INSERT_LIBRARIES with K3SM_ROOTFS + K3SM_MOUNT_PATHS so an
	// absolute volume mount resolves to its materialized copy under the pod data
	// volume (no chroot — see pod.go containerEnv). Empty disables the rebase (a
	// pod's absolute mount path then reaches the host, the pre-shim behavior). The
	// shim cannot load into a SIP platform binary (/bin/sh) — only custom Go/C
	// workloads — a documented ceiling, narrowed by ShadowBinDir for the host
	// shells, tar and the common coreutils, which this same shim then also
	// rewrites at every exec.
	PathShimPath string
	// HostSharesFile is the node's host-share allowlist (hostshare.DefaultFile
	// on an installed node): the host directories and sockets a native pod may
	// mount with a hostPath volume at their own path. It is read on every
	// profile compile, so an edit takes effect for the next pod and a removed
	// share is not re-granted to a pod re-attached after a restart. Empty, or
	// a missing file, shares nothing; a file that is not root-owned and
	// root-only-writable fails every pod that mounts a hostPath volume.
	HostSharesFile string
	// ShadowBinDir is the node's directory of ad-hoc re-signed copies of the
	// host binaries in the shadowset list (the shells bash, zsh, dash and env,
	// bash also serving /bin/sh; tar; the common coreutils such as cat, cp,
	// sed, awk and grep), made by the installer, root-owned and never writable
	// by the daemon user. When set, a host-binary container whose argv[0] is
	// one of the list's exec paths, or a script whose shebang names one, runs
	// the copy instead (shadowexec.Rewrite), and the path-rebase shim is injected
	// with K3SM_SHADOW_DIR so the pod's own execs of those binaries (kubectl
	// cp's tar among them) are rewritten the same way, from the shim's table
	// generated from the same list. The copies are not platform binaries, so
	// dyld keeps DYLD_INSERT_LIBRARIES (the DNS and path shims) across them. A
	// copy missing from the directory (a node installed before the list grew)
	// is not used: the host binary runs, as before. Empty disables both.
	//
	// Trust: a copy is used only when the directory and the file are
	// root-owned, a directory / a regular file (never a symlink), and free of
	// group and other write bits, checked at every use on both sides (runtimed
	// before the spawn, the interposer before each exec); anything else runs
	// the host binary. The per-pod profile grants a read of this directory
	// explicitly (sandbox.Posture.ShadowBinDir) as well as through the /Library
	// baseline.
	//
	// Invariant that keeps K3SM_SHADOW_DIR safe although it is not scrubbed
	// from the pod's environment: runtimed never reads it back from a pod.
	// containerEnv writes it from this field only and drops a spec-supplied
	// K3SM_SHADOW_DIR, and an Exec session (kubectl exec, exec probes) enters
	// the stored containerProc.env or re-derives it through containerEnv,
	// never a live process environment. A pod can change the variable inside
	// its own processes, but only for itself, and the trust check still bounds
	// what it can point at.
	//
	// vm RuntimeClass pods are unaffected by construction: their containers
	// are guest processes that never enter startContainer, so neither the
	// rewrite nor the exec observation runs for them.
	ShadowBinDir string
	// FSGroupAdmitted are gids this node admits as a pod's fsGroup beside the
	// default allow-list (an unassigned gid from 1000 up; see
	// supervisor.FSGroupGidAllowed): a group the operator made for sharing
	// files with pods. A gid whose membership is a privilege on any macOS
	// host (staff, admin, wheel and the like) is refused even when named
	// here. No flag sets it yet; empty means the default allow-list only.
	FSGroupAdmitted []int
	// LocalBlobSource is a blob store on this machine the puller offers each
	// blob to before fetching it (image.WithLocalBlobSource). Optional: set it
	// only on a node whose cluster registry store shares the image cache's
	// volume, where a held blob is cloned and re-hashed instead of copied over
	// HTTP. Nil — the default — keeps every pull HTTP-only. Like the pull seams
	// on Deps it is ignored when Deps.Puller is set.
	LocalBlobSource image.LocalBlobSource
}

// Runtime is the in-process node runtime implementing runtimev1.RuntimeServer.
//
// Concurrency: mu guards pods. Subsystem seams (puller, signer, backend,
// spawner, waiter, network, broker) are set at construction and are themselves
// concurrency-safe. Status changes are published through broker outside mu.
type Runtime struct {
	runtimev1.UnimplementedRuntimeServer

	cfg Config
	// lookupService and installedOwner resolve the service user and the
	// owners of its installed directories (supervisor.ResolveServiceIdentity).
	// checkPodUID resolves through them at every check, so a directory
	// installed after New counts from the next start or exec. Read-only after
	// New.
	lookupService  func() (supervisor.ServiceIdentity, error)
	installedOwner func(path string) (uid int, ok bool, err error)
	// lookupGroup is the group lookup checkPodUID judges a drop's gids below
	// the login range with (supervisor.Credential.CheckPodGroups); nil is
	// supervisor.LookupGroupID. Read-only after New.
	lookupGroup supervisor.GroupLookup
	// userDirs is the node user's shared Darwin temp and cache trees the
	// per-pod user dir links live in (userdirs.go); zero means off. Set once by
	// New, read-only after.
	userDirs darwinUserDirs
	// xcodeCache is the node's Xcode build cache (xcodecache.go).
	xcodeCache xcodeCacheState
	// workVolume is the mount point of the volume cfg.Root is on, as statfs
	// spells it; "" when New could not tell. The profile denies its shared
	// replacement directory and the path-rebase shim rebases it
	// (shimRebasePrefixes): one value for both, set once by New.
	workVolume string
	// home is the daemon user's home when the work-dir (cfg.Root) lives under it
	// (the unprivileged user-space posture); else "". It is passed to the SBPL
	// generator as the work-dir containment bound (sandbox.Posture.Home) so a
	// misconfigured work-dir cannot point a pod's writable re-allow outside the
	// daemon's data area. Empty disables the check (legacy root work-dir / tests).
	home   string
	log    *slog.Logger
	cache  *image.Cache
	puller Puller
	// unpacker materializes a pulled image's unpacked tree into the pod rootfs.
	// It is the seam that replaced resolveBinary's earlier "the blobs are
	// cached, the rootfs is empty" placeholder.
	unpacker Unpacker
	// index is the node's ref->digest image index — the record of which
	// references this daemon pulled or ingested, and to which manifest. It is
	// the same instance the puller writes through (New builds
	// exactly one), which is what makes the Images service's listing agree with
	// what a warm IfNotPresent pull will find.
	//
	// It is the LISTING source, never a GC input for images: image entries are
	// edges no reachability enumerator reads (see image.FileIndex). Its
	// artifact namespace is the exception: artifact records are GC roots.
	index       *image.FileIndex
	signer      Signer
	credentials CredentialResolver
	// artifacts serves Images.PullArtifact; nil when no cluster registry is
	// configured.
	artifacts ArtifactPuller
	// guestPuller is artifacts as the concrete *artifact.Puller GuestClusterStore
	// pulls through; nil when no cluster registry is configured or an injected
	// ArtifactPuller is not one. Set once in New.
	guestPuller *artifact.Puller
	// artifactSem bounds concurrent PullArtifact RPCs
	// (maxConcurrentArtifactPulls).
	artifactSem chan struct{}
	// views builds the read-only artifact views the mount path serves; nil,
	// with viewsErr set, when the views root was refused at start.
	views    *artifact.Views
	viewsErr error
	// holdMu orders a pod's artifact hold before its fetch against a release
	// pass (releaseArtifactHolds): a release reads every hold and forgets what
	// none names under it, and CreatePod writes its hold under it before the
	// fetch writes a record. So a record a create is about to use is either
	// held when the release reads, or forgotten before the create's fetch
	// re-records it.
	holdMu  sync.Mutex
	backend sandbox.Backend
	// vmBackend is the Virtualization.framework micro-VM rung. createPod
	// queries Available() so a vm-requested pod fails closed when it is absent, and
	// routes a selected vm pod to CreateVM (away from the host-process path).
	vmBackend VMBackend
	// guestDialer dials a vm pod's runtimed-private guest-agent socket.
	// It is the transport seam under the Exec and guest log follower vm routes; production dials
	// the unix socket, tests inject an in-process listener. Never nil after New.
	guestDialer GuestDialer
	// rosettaHost / rosettaGuest are the two Rosetta capability probes' outcomes
	// evaluated eagerly exactly once in New and IMMUTABLE thereafter, so the
	// concurrent GetRuntimeInfo handler reads them with no lock and no race (see
	// rosetta.go for why eager beats a sync.Once cache here). They are advertised as
	// additive RuntimeConditions only — nothing in the pod spine consumes them.
	rosettaHost  rosettaCondition
	rosettaGuest rosettaCondition
	// pressureKill is why the default spawner runs pods WITHOUT the
	// pressure-kill mark (its startup self-check failed), or nil. Set once in
	// New and immutable, so GetRuntimeInfo reads it with no lock.
	pressureKill error
	// processInfo is how much of the pod profile's process-information rule
	// this host enforces. Set once in New and immutable, like pressureKill.
	processInfo processInfoState
	// gpuFacts is the host's GPU observation, probed eagerly exactly once
	// in New and IMMUTABLE thereafter — so the concurrent GetRuntimeInfo handler
	// reads it with no lock and no race, and the Metal driver round trip happens
	// once per daemon lifetime (see gpu.go). Plain data, never a proto pointer.
	gpuFacts sandbox.GPUFacts
	// gpuDevice is the probed Metal device name, kept beside the facts for the one
	// construction-time log line: it is a diagnostic string, never a reported fact
	// (a device name is not a scheduling input), so it is not on the wire.
	gpuDevice string
	spawner   supervisor.Spawner
	waiter    supervisor.ExitWaiter
	network   supervisor.PodNetwork
	resolver  mount.Resolver
	binder    *volume.Binder
	// exposeACL lets a host account into a pod's exposure volumes
	// (Deps.ExposeACL); nil refuses every pod with one. exposeGrants and
	// accountName are test seams: nil reads the grants from
	// Config.HostSharesFile and names a uid through os/user.
	exposeACL    volume.ExposeACL
	exposeGrants func() ([]hostshare.ExposeGrant, error)
	accountName  hostshare.AccountName
	footprinter  supervisor.Footprinter
	broker       *broker
	// loadShares and shareFiles are test seams for hostShares: nil reads
	// Config.HostSharesFile with hostshare.LoadEffective, and checks the
	// paths on this node's filesystem.
	loadShares func(file string) (hostshare.Effective, error)
	shareFiles hostshare.FileChecker

	// signalGroup signals a pod's process GROUP (supervisor.SignalGroup in
	// production); it is a field so the graceful-stop and OOM-kill
	// paths are unit-testable with a recorder.
	signalGroup func(pgid int, sig os.Signal) error

	// drainGrace bounds watchContainerExit's wait for a terminated container's log
	// pump to reach EOF before publishing the terminated status; 0
	// selects defaultDrainGrace. It is a field (not a const) so tests can shrink it
	// for fast, deterministic runs — there is no clock seam in this package.
	drainGrace time.Duration

	// exitObsGrace bounds every graceful stop's post-SIGKILL wait for the kqueue
	// reaper's exit observation (supervisor.GracefulStop); 0 selects
	// supervisor.DefaultExitObservationGrace. A field for the same reason
	// drainGrace is one: tests shrink it, there being no clock seam here.
	exitObsGrace time.Duration

	// closeGrace bounds Close's per-pod wait for the supervision goroutines to
	// observe the shutdown cancel; 0 selects defaultCloseGrace. Same rationale.
	closeGrace time.Duration

	// guestLeasePoll is the base cadence of a vm pod's guest-lease Health poll
	// 0 selects defaultGuestLeasePoll. A field for the same reason
	// drainGrace is one: tests shrink it, there being no clock seam here.
	guestLeasePoll time.Duration

	// vmStopLogDrain caps how long a vm pod's delete waits, after its guest has
	// gone, for the log followers to finish writing what the guest sent; 0
	// selects defaultVMStopLogDrain. A field for the same reason drainGrace is
	// one: tests move it, there being no clock seam here.
	vmStopLogDrain time.Duration

	// netReconcileOnce/netReconcileErr make the optional network startup
	// reconcile (NetworkReconciler) run exactly once per Runtime, before any
	// CreatePod is served. Once.Do provides the happens-before for the error
	// read; a repeated Serve re-reports the sticky first result.
	netReconcileOnce sync.Once
	netReconcileErr  error

	// procStart reports a live process's kernel start time — the leader
	// identity recorded at spawn for the startup pod reap (podreap.go).
	// Production wires supervisor.ProcStartTimeNano; tests inject a fake table.
	procStart procStartTime

	// procGroup reports the live members (pid + start time) of a process group —
	// the startup reap probes the GROUP so it can match the leader member
	// (Pid == pgid) exactly and see a leaked group whose leader has exited
	// (podreap.go). Production wires supervisor.ProcGroupMembers; tests inject a
	// fake group table.
	procGroup procGroupInspector

	// procTable and killProcess back each container's process-tree tracking
	// (treeConfig); a nil procTable turns tracking off (Deps.ProcTable).
	procTable   supervisor.ProcTable
	killProcess func(pid int, sig syscall.Signal) error
	// procCache is the one process-table snapshot every container's tracker
	// shares (supervisor.TreeConfig.Cache); nil when tracking is off.
	procCache *supervisor.ProcTableCache
	// procSession reads a process's session id (Deps.ProcSession).
	procSession func(pid int) (int, bool)
	// selfPgid is the daemon's own process group (Deps.SelfPgid), which the
	// startup reap never signals.
	selfPgid int
	// policyProbe asks a process's Seatbelt policy about a path; it is how the
	// descendant sweep tells a pod's setsid descendants from every other
	// process (poddescendants.go). Nil turns that sweep off (Deps.PolicyProbe).
	policyProbe podPolicyProbe
	// startedAtNano is when New ran (unix nanoseconds): the startup sweep
	// spares every process that started after it, so a pod this run created
	// under a reused id is never taken for the previous run's leftovers.
	startedAtNano int64
	// procStartMono reads a process's start on the kernel's monotonic clock
	// and startedAtMono is that clock when New ran (supervisor.AbstimeNow).
	// Together they are the startup sweep's cutoff that a wall-clock step
	// cannot move (podSweep.bornBeforeMono). Nil and zero when the process
	// start source is injected (tests); the wall-clock cutoff then decides.
	procStartMono func(pid int) (uint64, bool)
	startedAtMono uint64

	// codeSignStatus reads a process's code-signing flags for the
	// restricted-main-process detection; nil disables it (Deps.CodeSignStatus).
	codeSignStatus func(pid int) (uint32, error)

	// childRestricted decides whether a path a pod reported as an unshimmed
	// child is a restricted platform file (childreport.go); nil means the
	// production supervisor.RestrictedPlatformFile. Unit tests set it.
	childRestricted func(path string) bool

	// shadowLstat is the trust check's lstat (shadow.go shadowexec.Verify); nil
	// means the production shadowexec.Lstat. Unit tests set it, because they cannot
	// create root-owned files.
	shadowLstat func(string) (shadowexec.Stat, error)

	// podReapOnce/podReapErr make the startup pod reap run exactly once per
	// Runtime, before any CreatePod is served (same shape as the network
	// startup reconcile above, and like it sticky/fail-closed).
	podReapOnce sync.Once
	podReapErr  error

	// reapStoreMu serializes every write and removal under the pod-reap store
	// (<root>/podreap/<pod>/), so a pod's directory can be removed with its last
	// record without racing a writer that has created the directory and not
	// yet committed its file. It is a leaf lock: no other lock of the runtime is
	// acquired while it is held. procGroup, procStart and procTable may be called
	// under it.
	reapStoreMu sync.Mutex
	// reapLimitWarned holds the pods whose full reap record directory has been
	// logged (addPodProcRecord), until their records are removed. Guarded by
	// reapStoreMu.
	reapLimitWarned map[string]bool
	// unsweptPods holds the pods a descendant sweep could not look for and
	// whose reap record may not say so (PodReapRecord.Unswept): the startup
	// reap adds one when the mark could not be written, and a refused create's
	// unwind adds every one, marked or not. A create of one sweeps first
	// (sweepUnsweptPod), and so does a delete (settleUnswept), as they do over a
	// marked record; either takes the pod out once it has its answer. It lasts as long as the daemon; the next start sweeps every pod a
	// record names. Guarded by reapStoreMu.
	unsweptPods map[string]bool
	// writeReapRecord writes one record file (writePodReapRecordFile). Set in
	// New; tests replace it to fail a write. Called under reapStoreMu.
	writeReapRecord func(d *os.File, rec podProcRecord) error

	// fingerprint identifies the build of this daemon (runtimeFingerprint). It
	// is written into every podreap record and AttachPod adopts only records
	// carrying the same value. Immutable after New.
	fingerprint string

	// adoptWaiter observes the exit of a re-attached (non-child) pod process;
	// see AttachPod. Never nil after New.
	adoptWaiter supervisor.ExitWaiter

	// shimDialer reaches a container's resident shim (residentshim.go). Never nil after
	// New.
	shimDialer supervisor.ShimDialer

	// rootLock is the exclusive flock on cfg.Root that New took (rootlock.go);
	// Close releases it once supervision has confirmed stopped. Never nil after New.
	rootLock *rootLock

	mu   sync.Mutex
	pods map[string]*pod
	// creating counts the CreatePod calls in flight per pod id, under mu: from
	// the registry check until the pod is registered or the create has failed.
	// A pod in it has a dir that may not carry its reachability record yet.
	creating map[string]int
	// createClaims names, under mu, the pods a CreatePod owns, from the registry
	// check until it returns: the pod is registered, or its failure is unwound.
	// A second CreatePod of a pod in it is refused (ErrPodCreateInFlight). It is
	// separate from creating, whose readers (the image GC, the artifact holds)
	// account for any number of creates.
	createClaims map[string]bool
	// removingDir names, under mu, the pods whose dir a DeletePod is removing
	// from the start of tracked teardown or the untracked check until
	// the removal ends. CreatePod refuses a pod in it, so no create can build
	// a dir that removal would then delete.
	removingDir map[string]bool
	// deleting names, under mu, the DeletePod teardown in flight per pod id,
	// from the moment the pod leaves pods until its teardown ends, and the delete
	// in flight of a pod that is not in pods. A DeletePod
	// that finds its id here waits for that teardown (see podTeardown).
	deleting map[string]*podTeardown

	// podReapStarted is set, under mu, at the moment the startup pod reap
	// snapshots the pods it must not touch. AttachPod registers an adopted pod
	// under the same lock and refuses once it is set: an attach that lost that
	// race would install a pod whose process group the reap is about to kill.
	podReapStarted bool
	// podReapSkipped is set, under mu, when the startup pod reap ended before
	// that because the reap store root could not be read. It stays set for the
	// run: what an earlier run left was never looked for (podTracking).
	podReapSkipped bool
	// vmSweepDeferred and vmSweepDeferReason are set, under mu, by DeferVMSweep:
	// the startup reap then leaves vm host helpers running.
	vmSweepDeferred    bool
	vmSweepDeferReason string
}

// NetworkReconciler is the OPTIONAL startup-reconcile seam a Deps.Network may
// additionally implement. The real IPAM adapter (k3sm-injected, over
// darwin-net's podnet) keeps its allocation state IN MEMORY while the /32 lo0
// aliases it binds are DURABLE on the interface — so after a daemon restart
// (`launchctl kickstart -k`) the fresh allocator and the surviving aliases
// disagree: new allocations collide with stale aliases and orphaned aliases
// leak pool addresses. ReconcileStartup runs once, before the runtime serves
// CreatePod, to sweep stale aliases / reattach state (implemented adapter-side;
// runtimed only provides the hook). The no-op NodeNetwork does not implement it.
type NetworkReconciler interface {
	// ReconcileStartup reconciles durable node network state (lo0 aliases)
	// with the adapter's allocator before any pod is created.
	ReconcileStartup(ctx context.Context) error
}

// reconcileNetworkStartup runs the network's optional startup reconcile exactly
// once (see NetworkReconciler). A Network that does not implement the seam is a
// nil hook: the call is a no-op returning nil. The first result is sticky — a
// failed reconcile keeps failing every Serve rather than serving CreatePod over
// an inconsistent alias table (fail closed).
func (r *Runtime) reconcileNetworkStartup(ctx context.Context) error {
	r.netReconcileOnce.Do(func() {
		nr, ok := r.network.(NetworkReconciler)
		if !ok {
			return
		}
		r.log.Info("reconciling pod network startup state")
		r.netReconcileErr = nr.ReconcileStartup(ctx)
	})
	return r.netReconcileErr
}

// GuestNetworker is the OPTIONAL guest-network seam a Deps.Network may
// additionally implement, mirroring NetworkReconciler above. A vm pod
// runs no host process, binds no lo0 alias, and reaches the cluster over its
// NAT attachment — so PodNetwork.Setup, which allocates and returns a host /32,
// answers the wrong question for it. GuestNetwork answers the right one: the DNS
// configuration plus the NAT advisory fields the guest is provisioned with.
//
// It is the sole production source of sandbox.VMSpec.Network. runtimed cannot
// import darwin-net (the two are co-equal leaves of the cross-repo DAG), so the
// config arrives as plain data from the k3sm provider — which owns both
// darwin-net producers and is therefore the one mapper. The seam is a type
// assertion rather than a Deps field for the same reason NetworkReconciler is:
// the capability belongs to the adapter that already holds the pod's network
// state, and a second field would let a node wire two disagreeing producers.
//
// Teardown stays PROVIDER-side (releasePodNetwork): runtimed must not release
// what it did not allocate, so there is deliberately no release counterpart here.
type GuestNetworker interface {
	// GuestNetwork returns the guest network config the provider allocated for
	// podID. The bool is comma-ok: false means this producer has no config for
	// this pod (not an error — the pod is networked by something else, or the
	// allocation has not happened), and the caller uses the inert zero value.
	GuestNetwork(podID string) (sandbox.GuestNetworkConfig, bool)
}

// guestNetworkConfig resolves the pod's guest network config through the optional
// GuestNetworker seam. A Network that does not implement the seam, or that
// reports no config for this pod, yields the inert zero value.
//
// What the CALLER does with that zero value differs by field, and this function
// deliberately does not decide it: the DNS and NAT-advisory fields degrade (the
// guest boots with no /etc/resolv.conf), while an absent PodIP is fatal to a vm
// pod because it is that pod's only source of a published identity. createVMPod
// owns that split; the seam stays general, and its comma-ok stays "not an error"
// as GuestNetworker documents.
//
// Both misses are LOGGED, which is the deliberate divergence from
// reconcileNetworkStartup's silent nil hook: a vm pod with no resolver boots
// healthy, passes readiness, and fails only on the first in-app DNS lookup —
// indistinguishable at that point from an application bug. The log is what makes
// the node-side cause visible. It is emitted here, on the vm route, and never for
// a host-process pod, which is served by PodNetwork.Setup and wants no guest
// config at all.
func (r *Runtime) guestNetworkConfig(podID string) sandbox.GuestNetworkConfig {
	gn, ok := r.network.(GuestNetworker)
	if !ok {
		r.log.Warn("vm pod has no guest network config",
			"pod", podID, "reason", "no GuestNetworker producer is wired")
		return sandbox.GuestNetworkConfig{}
	}
	cfg, ok := gn.GuestNetwork(podID)
	if !ok {
		r.log.Warn("vm pod has no guest network config",
			"pod", podID, "reason", "the GuestNetworker producer reported no config for this pod")
		return sandbox.GuestNetworkConfig{}
	}
	return cfg
}

// Deps are the swappable subsystem seams a Runtime is built from. New fills any
// nil field with its production default (real image puller/signer, the exec-shim
// sandbox backend, posix_spawn/kqueue, single-node network).
type Deps struct {
	Cache  *image.Cache
	Puller Puller
	// ImageMirrors supplies the CLUSTER MIRROR candidates the daemon's own puller
	// falls back to when this node's ingest registry misses a node-relative
	// reference (image.MirrorSource). Nil — the default, and what the STANDALONE
	// daemon always has — means no fallback: the pull fails with the primary
	// registry's own error, exactly as before this seam existed.
	//
	// It is a Deps field and not a Config one because it is a behavior this
	// process cannot derive: runtimed neither reads the apiserver nor speaks the
	// mesh, so only the EMBEDDING control plane (k3sm), which knows the peers,
	// can supply one. It is ignored when Deps.Puller is set — a caller that
	// brings its own puller has already made every pull decision, mirrors
	// included.
	ImageMirrors image.MirrorSource
	// ClusterRegistries names ADDITIONAL registry authorities that spell THIS
	// cluster's own ingest registry — a Service DNS name:port or a Service VIP:port
	// a workload may write into an image reference instead of the loopback
	// spelling. Empty — the default, and what the STANDALONE daemon always has —
	// leaves the loopback-only behavior exactly as it was.
	//
	// A reference carrying one of these authorities is treated as node-relative:
	// it is dialled over plain HTTP (go-containerregistry infers http only for
	// loopback and RFC 1918, so a Service address would otherwise fail a TLS
	// handshake against a plain-HTTP registry), and the cluster-mirror fallback
	// brokers it identically to the loopback spelling of the same pull. The
	// plaintext is scoped to exactly these authorities; every other reference
	// keeps the primary fetcher and its TLS.
	//
	// Like ImageMirrors it is a Deps field and not a Config one, and for the same
	// reason: runtimed neither reads the apiserver nor resolves Services, so only
	// the EMBEDDING control plane (k3sm) — which knows how its registry is
	// published — can supply the list. It is ignored when Deps.Puller is set.
	ClusterRegistries []string
	// LocalRegistryHost names THIS NODE's own ingest registry (host[:port]).
	// When set, a pull for an image reference that names no registry at all —
	// "app:v1", which would otherwise normalise to Docker Hub — consults that
	// registry FIRST and falls through to the upstream reference on a miss. Empty
	// — the default, and what the STANDALONE daemon always has — leaves bare-name
	// resolution bit-identical to stock.
	//
	// This is a deliberate divergence and the reason to want it is the local
	// development loop: an image built or loaded on this node answers the bare
	// name a manifest already carries, instead of every locally built image
	// needing a registry prefix nobody's manifests have. It is the precedent kind
	// and k3d set. The cost — a bare name that exists locally shadows the Docker
	// Hub image of the same name — is bounded to references that name no registry
	// and to miss-class failures only; see image.WithLocalRegistry, which states
	// it in full.
	//
	// The host must be cluster-local: a loopback spelling, or one of the
	// ClusterRegistries above. image.NewPuller refuses anything else, so a node
	// cannot be configured to treat some third-party registry as its own. Like
	// the two seams above it is ignored when Deps.Puller is set.
	LocalRegistryHost string
	// FlatRegistry maps the cluster's one registry name ("registry-k3sm:6450")
	// to the endpoint this node reaches it at, and names the loopback spellings
	// recorded under it (image.FlatRegistry). The zero value — the default, and
	// what the STANDALONE daemon always has — leaves every reference resolving as
	// before. Like the seams above it is supplied by the embedding control plane,
	// which knows where the cluster's registry is served, and it is ignored when
	// Deps.Puller is set.
	FlatRegistry image.FlatRegistry
	// ImageIndexObserver is notified after every committed change to this node's
	// local image index — a pull, a `k3sm image load`, a tag, an untag
	// (image.IndexObserver). Nil — the default, and what the STANDALONE daemon
	// always has — means no notification at all and leaves the index behaving
	// exactly as it did before this seam existed.
	//
	// It exists so an embedder can learn WHEN what this node holds changed
	// without polling, and it is deliberately the narrowest seam that answers
	// that: runtimed neither reads nor writes an apiserver, so an observer here
	// learns nothing about one. Whatever the embedding control plane (k3sm) does
	// with a change — publishing an inventory, invalidating a cache — is its own
	// business and is invisible to this package.
	//
	// The callback runs SYNCHRONOUSLY on the goroutine that made the change and
	// must not block: a pull, a load and an untag all sit behind it. Delivery is
	// therefore best-effort, and an observer recovers from a missed change with
	// Runtime.ImageIndexSnapshot rather than by assuming it saw every event. See
	// image.IndexObserver for the full contract.
	//
	// Unlike the puller seams above it is NOT ignored when Deps.Puller is set:
	// the index is the daemon's own and every write path — including a
	// caller-supplied puller that records into it — goes through it.
	ImageIndexObserver image.IndexObserver
	// ArtifactPuller fetches platform-less OCI artifacts (Images.PullArtifact).
	// Nil builds the daemon's own artifact.Puller when FlatRegistry names the
	// cluster registry, the one host it may fetch from; with no FlatRegistry
	// (the standalone daemon) PullArtifact refuses every request.
	ArtifactPuller ArtifactPuller
	// Unpacker materializes a pulled image into a pod rootfs.
	// Defaults to image.NewUnpacker(cache) — the same cache the puller commits
	// blobs to, which is load-bearing: an unpacker over a different store could
	// not verify a byte it applies, because the digests it checks against come
	// from the manifest that store's pull resolved. Tests inject a fake.
	Unpacker Unpacker
	Signer   Signer
	Backend  sandbox.Backend
	// VMBackend is the Virtualization.framework micro-VM backend. Defaults
	// to sandbox.NewVMBackend(), whose Available() is false unless the host has
	// Virtualization.framework + the com.apple.security.virtualization entitlement
	// (so a vm-requested pod fails closed off a capable host). Tests inject a fake.
	VMBackend VMBackend
	// GuestDialer dials one vm pod's guest-agent socket for the Exec and guest log
	// follower vm routes. Defaults to dialGuestUnix, a plain unix-domain dial of
	// the vmhost-proxied <Root>/run/vm/<pod>/agent.sock; tests inject a dialer
	// backed by an in-process listener so the whole gRPC round trip runs against
	// a fake GuestAgent with no VM. See GuestDialer (guest.go).
	GuestDialer GuestDialer
	// HostRosetta probes whether this host can translate darwin/amd64 MACH-O
	// payloads (Rosetta 2 — the NATIVE host-process spine's capability). Defaults to
	// sandbox.ProbeHostRosetta; tests inject a fake. New calls it eagerly exactly
	// once (see the rosettaHost field), so it forks at most once per daemon lifetime.
	HostRosetta func(ctx context.Context) sandbox.HostRosettaState
	// DarwinUserDirs answers this daemon's own Darwin user temp and cache trees
	// (the per-pod user dirs, userdirs.go). Defaults to sandbox.DarwinUserDirs
	// (confstr); tests inject temp dirs. An error turns the feature off.
	DarwinUserDirs func() (temp, cache string, err error)
	// VolumeMountPoint answers the mount point of the volume a path is on
	// (shimRebasePrefixes, sandbox.Posture.WorkVolume). Defaults to statfs;
	// tests inject a fixed volume. An error leaves the work volume unknown: the
	// <Root>/.TemporaryItems deny stays, and nothing is rebased.
	VolumeMountPoint func(path string) (string, error)
	// GuestRosetta probes whether a Linux GUEST on this host could translate
	// linux/amd64 ELF payloads (Rosetta for Linux — the vm backend's capability).
	// Defaults to sandbox.ProbeGuestRosetta; tests inject a fake. It takes no ctx
	// because the underlying framework-property read has nothing to cancel (its host
	// sibling spawns a process and therefore does). New calls it eagerly exactly
	// once, and only when VMBackend.Available() — see evalGuestRosetta.
	GuestRosetta func() sandbox.GuestRosettaState
	// GPUProbe observes this host's GPU: the functional Metal compile+dispatch probe
	// plus the host sysctl facts. Defaults to sandbox.ProbeGPU; tests
	// inject a fake, which is what makes the whole advertisement decision — the
	// VZ-paravirtual discrimination, the wired-limit sentinel, the backend scoping —
	// unit-provable on a machine with no GPU. New calls it eagerly exactly once (see
	// the gpuFacts field), so the GPU driver is touched once per daemon lifetime.
	GPUProbe func() sandbox.GPUProbeResult
	// ProcessInfoScope answers how much of the pod profile's
	// process-information rule this host enforces. It is only reported: the
	// profiles follow the host's own answer. Defaults to
	// sandbox.HostProcessInfoScope; tests inject a fixed answer.
	ProcessInfoScope func() (sandbox.ProcessInfoScope, error)
	Spawner          supervisor.Spawner
	// PressureKillProbe proves the default spawner's pressure-kill mark on
	// this host. It runs once in New, and only when Spawner is unset (the
	// default spawner is the one it vouches for). Defaults to
	// supervisor.VerifyPressureKill, which spawns and kills one /bin/sleep;
	// tests inject a fake.
	PressureKillProbe func(ctx context.Context) error
	Waiter            supervisor.ExitWaiter
	Network           supervisor.PodNetwork
	// Resolver supplies ConfigMap/Secret data and SA tokens for volume
	// materialization. It has NO production default: runtimed never talks
	// to the apiserver, so the provider (k3sm) wires one backed by its apiserver
	// client. A pod with a data-backed volume and no Resolver fails closed.
	Resolver mount.Resolver
	// Credentials resolves imagePullSecret registry credentials. Like
	// Resolver it has NO production default (runtimed never reads the apiserver):
	// the provider wires one. nil means anonymous pulls only.
	Credentials CredentialResolver
	// Binder materializes APFS-backed persistent volumes (PVCs) for a pod.
	// Defaults to a volume.Binder rooted at <Config.Root>/storage with the default
	// local-path class and empty-create only (no seed template). Tests inject one
	// with a custom class/template; the provider may wire a TemplateResolver.
	Binder *volume.Binder
	// ExposeACL lets a host account into a pod's exposure volumes. It has NO
	// default: the node (k3sm) wires one backed by acl(3). nil refuses every
	// pod with an exposure volume (fail closed).
	ExposeACL volume.ExposeACL
	// Footprinter samples per-PID memory footprints for the OOM/metering sampler
	// Defaults to supervisor.PhysFootprinter (proc_pid_rusage); tests
	// inject a fake.
	Footprinter supervisor.Footprinter
	// SignalGroup signals a process group (graceful stop / OOM kill).
	// Defaults to supervisor.SignalGroup; tests inject a recorder.
	SignalGroup func(pgid int, sig os.Signal) error
	// ProcStartTime reports a live process's kernel start time (the leader
	// identity recorded at spawn). Defaults to supervisor.ProcStartTimeNano;
	// tests inject a fake process table.
	ProcStartTime func(pid int) (startUnixNano int64, ok bool)
	// ProcGroup reports a process group's live members (pid + start time — the
	// startup reap's group probe). Defaults to supervisor.ProcGroupMembers; tests
	// inject a fake group table.
	ProcGroup func(pgid int) (members []supervisor.ProcMember, ok bool)
	// CodeSignStatus reads a live process's kernel code-signing flags, the
	// restricted-main-process detection's one input (shiminactive.go). It
	// defaults to supervisor.CodeSignStatus ONLY when Spawner is also the
	// production default: a fake spawner's pids name no process it started, so
	// asking the kernel about them would describe some unrelated process. With
	// an injected Spawner and no CodeSignStatus the detection is off.
	CodeSignStatus func(pid int) (uint32, error)
	// AdoptedWaiter observes the exit of a pod process AttachPod re-attached —
	// a process a previous daemon spawned, which is not this daemon's child.
	// Defaults to supervisor.AdoptedExitWaiter; tests inject a fake.
	AdoptedWaiter supervisor.ExitWaiter
	// ShimDialer dials a container's resident shim and reports the socket's
	// peer pid. Defaults to supervisor.UnixShimDialer; tests inject a fake
	// shim behind it.
	ShimDialer supervisor.ShimDialer
	// RuntimeFingerprint overrides the build fingerprint every podreap record
	// carries and AttachPod requires to match (see runtimeFingerprint). Empty —
	// the production default — derives it from this binary's own code-directory
	// hash. Tests set it so records and the decision agree deterministically.
	RuntimeFingerprint string
	// ProcTable reads the host process table for each container's process-tree
	// tracking (supervisor.TrackTree): the members SIGKILLed when the
	// container's leader exits and at DeletePod. It defaults to
	// supervisor.ReadProcTable ONLY when Spawner is also the default, for the
	// same reason CodeSignStatus does: an injected Spawner hands out pids no
	// real process tree stands behind, and tracking one would aim real kills
	// at whatever unrelated process holds that pid. With an injected Spawner
	// and no ProcTable, tracking is off.
	ProcTable supervisor.ProcTable
	// ProcSession reports a live process's session id (getsid), which the
	// startup reap checks before signalling a recorded survivor. Defaults to
	// supervisor.ProcSessionID.
	ProcSession func(pid int) (sid int, ok bool)
	// SelfPgid is the daemon's own process group, which the startup reap never
	// signals and AttachPod never adopts, whatever a record says. 0 means
	// getpgrp(2).
	SelfPgid int
	// PolicyProbe asks a process's Seatbelt policy whether it allows an
	// operation on a path, the identity the pod descendant sweep uses to find
	// a pod's setsid descendants. It defaults to sandbox.ProbePolicy ONLY when
	// Spawner is also the default, for the ProcTable reason above; with an
	// injected Spawner and no PolicyProbe the sweep is off.
	PolicyProbe func(pid int, op sandbox.PolicyOp, path string) (sandboxed, allowed, ok bool)
	// KillProcess signals one process by pid (a tree member, or a survivor a
	// reap record names). Defaults to supervisor.KillPID.
	KillProcess func(pid int, sig syscall.Signal) error
	// RootLockWait bounds New's wait for another Runtime to release the root's
	// lock (RootLockName) before it fails with ErrRootInUse. Zero selects
	// DefaultRootLockWait; tests shrink it.
	RootLockWait time.Duration
	// rootLockBusy, when set, is called each time New finds the root's lock held
	// and is about to wait a poll tick. It is a test seam: a test releases the
	// holder on the first call, so the release is ordered after the wait began
	// by an event rather than by a sleep. Nil in production.
	rootLockBusy func()
	// lookupService resolves the service user, whose uid no pod may drop to
	// (supervisor.Credential.CheckPodUID). Nil selects
	// supervisor.LookupServiceIdentity; tests pin an identity.
	lookupService func() (supervisor.ServiceIdentity, error)
	// installedOwner reads the owner uid of an installed directory when the
	// service user lookup finds no account (supervisor.ResolveServiceIdentity).
	// Nil selects supervisor.DirOwner; tests pin an owner.
	installedOwner func(path string) (uid int, ok bool, err error)
	// lookupGroup answers whether the host assigns a gid below the login
	// range a group (supervisor.GroupLookup), which a pod drop may then not
	// hold. Nil selects supervisor.LookupGroupID; tests pin the answers.
	lookupGroup supervisor.GroupLookup
}

// New constructs a Runtime from cfg and deps, filling production defaults for any
// unset dep. It returns an error if a required default cannot be built (e.g. the
// image cache dir).
func New(cfg Config, deps Deps) (*Runtime, error) {
	if cfg.Root == "" {
		cfg.Root = image.DefaultRoot
	}
	// Absolute is required, not merely conventional: the fsGroup sink bounds its
	// recursive chown with a strict-containment check that admits nothing when
	// either operand is relative (supervisor.ChownForFSGroup). A relative --root
	// would therefore refuse fsGroup for every pod on the node at create time,
	// reported as a per-pod rootfs-setup failure. Failing here turns a node-wide
	// outage with a misleading reason into one clear startup error.
	if !filepath.IsAbs(cfg.Root) {
		return nil, fmt.Errorf("runtime root %q must be an absolute path", cfg.Root)
	}
	// CLEAN is required for the same class of reason, and the failure it prevents
	// already exists: the root is passed through as sandbox.Posture.WorkDir, which
	// resolvePosture rejects unless filepath.Clean(workDir) == workDir — so an
	// unclean root ("/var/lib/k3sm/", "/var/lib//k3sm") fails SBPL generation for
	// every pod on the node, reported per-pod as a sandbox-setup fault. It also
	// splits the pod-path derivations: the provider spells the data volume by
	// concatenation while the cache spells it with filepath.Join, and the two agree
	// only when the root is already clean (a byte-equality check). One startup error
	// beats a node-wide outage reported one pod at a time.
	if filepath.Clean(cfg.Root) != cfg.Root {
		return nil, fmt.Errorf("runtime root %q must be a clean path (no trailing or doubled separator, no \"..\")", cfg.Root)
	}
	// The container-log root is required and validated here, once, rather than
	// per pod: it renders the SBPL deny that keeps every pod off every other
	// pod's output, so a node that came up without one would serve pods with
	// that deny missing and nothing would say so until someone went looking.
	// sandbox.resolvePosture re-checks it as the sink-side guard; this is the
	// startup-side one, which turns a node-wide misconfiguration into a single
	// clear error instead of one sandbox-setup failure per pod.
	if _, err := sandbox.ValidatePodLogsDir(cfg.PodLogsDir); err != nil {
		return nil, err
	}
	// The same startup-side check for the status record deny, which is optional
	// but must be sound when set.
	if err := sandbox.ValidateStatusRecordDir(cfg.StatusRecordDir, cfg.Root); err != nil {
		return nil, err
	}
	if err := sandbox.ValidateDataRoot(cfg.DataRoot, cfg.Root); err != nil {
		return nil, err
	}
	if err := sandbox.ValidateStateDir(cfg.StateDir, cfg.Root); err != nil {
		return nil, err
	}
	// Own the root before touching anything under it: two live Runtimes over one
	// root race on the podreap records, the image index and the pod dirs (one
	// removes a pod's reap dir while the other commits a record into it).
	// launchd's one-instance-per-label rule is the only other thing keeping a
	// second daemon off the root, and it does not cover a hand-started daemon
	// or an embedder's second Runtime. The lock is held for the Runtime's life
	// and released by Close (or by the process exit).
	if err := os.MkdirAll(cfg.Root, 0o755); err != nil {
		return nil, fmt.Errorf("create runtime root %s: %w", cfg.Root, err)
	}
	lock, err := acquireRootLock(cfg.Root, deps.RootLockWait, deps.rootLockBusy, nil)
	if err != nil {
		return nil, err
	}
	constructed := false
	defer func() {
		if !constructed {
			_ = lock.release() // New is failing; its own error is the one reported
		}
	}()
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	cache := deps.Cache
	if cache == nil {
		c, err := image.NewCache(cfg.Root)
		if err != nil {
			return nil, fmt.Errorf("init image cache: %w", err)
		}
		cache = c
	}
	// The on-disk ref->digest index is the presence-by-reference binding: it
	// records what this daemon pulled or ingested and verified, which is what
	// makes IfNotPresent serve a warm reference with no registry traffic and
	// Never satisfiable at all. It is constructed here — not lazily on first use
	// — so a node whose index tree is missing, substituted, or not owned by this
	// daemon (image.ErrIndexNotOwned) fails at startup with one clear error
	// instead of one per pod. It is built outside the puller branch because the
	// ingest path records into the same index: two indexes would let a loaded
	// reference and a pulled one disagree about what this node has.
	index, err := image.NewFileIndex(cache, image.WithIndexObserver(deps.ImageIndexObserver))
	if err != nil {
		return nil, fmt.Errorf("init image index: %w", err)
	}
	// ONE space ledger for both pull paths: the image puller and the artifact
	// puller reserve declared bytes on it before they fetch, so neither can
	// overcommit the store volume against the other.
	space := &image.SpaceLedger{}
	// The cache's one partial store keeps the bytes of a layer cut mid-fetch,
	// so the next pull asks for the rest with a Range request instead of
	// starting the layer again. It is opened whatever the puller, so its
	// directory exists, is swept at start and counts in the store's bytes
	// even under an injected Puller. A refused directory is logged by
	// OpenPartialStore and yields nil, and a nil store fetches every layer
	// from byte 0: the daemon still pulls.
	partials := cache.OpenPartialStore(log)
	puller := deps.Puller
	if puller == nil {
		// image.RemoteFetch is named explicitly: it is the decision that chooses
		// which platform's bytes a pod runs, so the daemon states its production
		// fetcher here instead of inheriting a constructor default.
		opts := []image.PullerOption{image.WithPullLogger(log), image.WithSpaceLedger(space)}
		if len(deps.ClusterRegistries) > 0 {
			// image.RemoteInsecureFetch is named here for the same reason
			// RemoteFetch is: it is the transport decision for a named set of
			// authorities, so the node states it rather than inheriting it. Both
			// halves go in one call — NewPuller refuses a half-wiring.
			opts = append(opts, image.WithClusterRegistries(deps.ClusterRegistries, image.RemoteInsecureFetch))
		}
		if deps.LocalRegistryHost != "" {
			opts = append(opts, image.WithLocalRegistry(deps.LocalRegistryHost))
		}
		if deps.FlatRegistry.Host != "" {
			opts = append(opts, image.WithFlatRegistry(deps.FlatRegistry))
		}
		if deps.ImageMirrors != nil {
			// image.RemoteMirrorFetch is named here for the same reason
			// RemoteFetch is: it is the second place bytes can come from, so the
			// node states it rather than inheriting it. Both halves go in one
			// call — NewPuller refuses a half-wiring.
			opts = append(opts, image.WithMirrors(deps.ImageMirrors, image.RemoteMirrorFetch))
		}
		if cfg.LocalBlobSource != nil {
			opts = append(opts, image.WithLocalBlobSource(cfg.LocalBlobSource))
		}
		// The partial store is fed over the direct blob routes paired with
		// RemoteFetch and RemoteMirrorFetch, named here for the same reason
		// those are.
		opts = append(opts,
			image.WithRegistryBlobSource(image.RemoteBlobSource, image.RemoteMirrorBlobSource),
			image.WithPartialStore(partials))
		p, err := image.NewPuller(cache, image.RemoteFetch, index, opts...)
		if err != nil {
			return nil, fmt.Errorf("init image puller: %w", err)
		}
		puller = p
	}
	artifacts := deps.ArtifactPuller
	if artifacts == nil && deps.FlatRegistry.Host != "" {
		a, err := newArtifactPuller(cache, index, deps.FlatRegistry, space, log)
		if err != nil {
			return nil, fmt.Errorf("init artifact puller: %w", err)
		}
		artifacts = a
	}
	// A nil interface asserts to nil, which GuestClusterStore reports.
	guestPuller, _ := artifacts.(*artifact.Puller)
	// Built unconditionally, so the start-time reap of half-built views runs
	// whether or not this node has a cluster registry. A refused views root
	// disables views, loudly, and nothing else: the daemon still serves pods.
	//
	// context.Background() is the residual described at evalHostRosetta below:
	// New takes no ctx. The reap reads only the local store and consults the ctx
	// for nothing but an early cancellation check, so it cannot wedge.
	views, viewsErr := artifact.NewViews(context.Background(), artifact.ViewsConfig{
		StorePath: cache.Root(),
		Log:       log,
		Holds:     index,
	}, cache, index)
	if viewsErr != nil {
		log.Error("artifact views disabled: views root refused", "err", viewsErr)
	}
	unpacker := deps.Unpacker
	if unpacker == nil {
		u, err := image.NewUnpacker(cache, image.WithUnpackLogger(log))
		if err != nil {
			return nil, fmt.Errorf("init image unpacker: %w", err)
		}
		unpacker = u
	}
	signer := deps.Signer
	if signer == nil {
		signer = defaultSigner{staging: cache.SignStagingDir()}
	}
	backend := deps.Backend
	if backend == nil {
		b, err := sandbox.NewExecShimBackend("", cfg.Root)
		if err != nil {
			return nil, fmt.Errorf("init sandbox backend: %w", err)
		}
		backend = b
	}
	vmBackend := deps.VMBackend
	if vmBackend == nil {
		// Available() is false unless this host has Virtualization.framework + the
		// com.apple.security.virtualization entitlement, so a vm-requested pod fails
		// closed off a capable host.
		//
		// The state root is always supplied: it is where the vm orphan store lives
		// (<Root>/vmreap), and a backend without one cannot record the helpers it
		// spawns — so a `kill -9`ed daemon would leave guests running that no
		// later start could find. No guest-artifact locator is wired on this
		// fallback path (the daemon's main supplies a VMBackend built with
		// sandbox.WithGuestArtifacts(guestartifacts.Locator(...))), so a Runtime
		// built with no VMBackend fails every vm pod closed with
		// sandbox.ErrGuestArtifactsUnavailable rather than booting an unpinned
		// kernel off a guessed path.
		vmBackend = sandbox.NewVMBackend(
			sandbox.WithStateRoot(cfg.Root),
			sandbox.WithLogger(log),
		)
	}
	guestDialer := deps.GuestDialer
	if guestDialer == nil {
		guestDialer = dialGuestUnix
	}
	userDirsProbe := deps.DarwinUserDirs
	if userDirsProbe == nil {
		userDirsProbe = sandbox.DarwinUserDirs
	}
	hostRosettaProbe := deps.HostRosetta
	if hostRosettaProbe == nil {
		hostRosettaProbe = sandbox.ProbeHostRosetta
	}
	guestRosettaProbe := deps.GuestRosetta
	if guestRosettaProbe == nil {
		guestRosettaProbe = sandbox.ProbeGuestRosetta
	}
	spawner := deps.Spawner
	codeSignStatus := deps.CodeSignStatus
	// pressureKillErr is the default spawner's startup self-check verdict; nil
	// when the mark is proven or the spawner was injected (an injected spawner
	// is not this daemon's mark to verify).
	var pressureKillErr error
	if spawner == nil {
		spawner, pressureKillErr = defaultPodSpawner(log, deps.PressureKillProbe)
		if codeSignStatus == nil {
			codeSignStatus = supervisor.CodeSignStatus
		}
	}
	waiter := deps.Waiter
	if waiter == nil {
		waiter = supervisor.KqueueReaper{}
	}
	network := deps.Network
	if network == nil {
		network = supervisor.NodeNetwork{}
	}
	footprinter := deps.Footprinter
	if footprinter == nil {
		footprinter = supervisor.PhysFootprinter{}
	}
	signalGroup := deps.SignalGroup
	if signalGroup == nil {
		signalGroup = supervisor.SignalGroup
	}
	procStart := deps.ProcStartTime
	var procStartMono func(pid int) (uint64, bool)
	var startedAtMono uint64
	if procStart == nil {
		procStart = supervisor.ProcStartTimeNano
		procStartMono = supervisor.ProcStartAbstime
		startedAtMono = supervisor.AbstimeNow()
	}
	procGroup := deps.ProcGroup
	if procGroup == nil {
		procGroup = supervisor.ProcGroupMembers
	}
	procTable := deps.ProcTable
	if procTable == nil && deps.Spawner == nil {
		procTable = supervisor.ReadProcTable
	}
	procSession := deps.ProcSession
	if procSession == nil {
		procSession = supervisor.ProcSessionID
	}
	selfPgid := deps.SelfPgid
	if selfPgid == 0 {
		selfPgid = syscall.Getpgrp()
	}
	var policyProbe podPolicyProbe = deps.PolicyProbe
	if policyProbe == nil && deps.Spawner == nil {
		policyProbe = sandbox.ProbePolicy
	}
	killProcess := deps.KillProcess
	if killProcess == nil {
		killProcess = supervisor.KillPID
	}
	adoptWaiter := deps.AdoptedWaiter
	if adoptWaiter == nil {
		adoptWaiter = supervisor.AdoptedExitWaiter{}
	}
	shimDialer := deps.ShimDialer
	if shimDialer == nil {
		shimDialer = supervisor.UnixShimDialer{}
	}
	fingerprint := deps.RuntimeFingerprint
	if fingerprint == "" {
		fingerprint = runtimeFingerprint(log)
	}
	binder := deps.Binder
	if binder == nil {
		// The PV storage root is a sibling of the pods root under the runtime root
		// (so it shares the APFS volume but is not under the pod dir removePodDir
		// tears down — that is the lifecycle decoupling). With the default
		// Config.Root this is storagev1.DefaultBasePath (/var/lib/k3sm/storage).
		class := storagev1.DefaultLocalPathClass()
		class.BasePath = filepath.Join(cfg.Root, "storage")
		binder = volume.NewBinder(class, image.APFSCloner{}, nil, log)
	}

	// Evaluate the two Rosetta capability probes eagerly, exactly once, before the
	// Runtime pointer escapes: the results then need no synchronisation in the
	// concurrent GetRuntimeInfo handler (see the rosettaHost/rosettaGuest fields).
	//
	// context.Background() here is a KNOWN residual, not a claim that no ctx exists.
	// New takes none, and both production callers hold a live one they DROP: this
	// repo's own cmd/k3sm-runtimed/main.go builds a signal.NotifyContext in the very
	// function that calls New, and in the shipped single binary k3sm's startNode(ctx) →
	// buildProvider(ctx, …) → provider.NewRuntimed(ctx, cfg) uses the ctx for the startup re-attachment
	// and does not pass it on to runtime.New. So this genuinely IS a background context below a live one, and the
	// GO-STANDARDS §Context rule against that is not satisfied by call depth.
	//
	// What makes it safe is the probe's own internal ceiling, chosen as the deliberate
	// substitute for cancellation: sandbox.ProbeHostRosetta time-boxes its spawn leg
	// (2s) and bounds Wait after cancellation (500ms WaitDelay), so the constructor
	// cannot wedge even on a never-done ctx. Fixing it properly means New(ctx, …) — a
	// signature change across this repo's daemon main and k3sm's provider — for a
	// probe that must degrade anyway; that cross-repo cut is a filed residual and
	// is deliberately not taken here.
	rosettaHost := evalHostRosetta(context.Background(), hostRosettaProbe)
	rosettaGuest := evalGuestRosetta(vmBackend, guestRosettaProbe)
	// The GPU probe joins them on the same terms (eager, once, immutable). It is
	// scoped to the HOST-PROCESS backend resolved above, because that is the rung
	// whose profile can carry the Metal allow-set — sandbox_gpu_supported is a
	// property of the selected backend, not of the machine.
	gpuProbe := deps.GPUProbe
	if gpuProbe == nil {
		gpuProbe = sandbox.ProbeGPU
	}
	gpuResult := gpuProbe()
	gpuFacts := sandbox.DeriveGPUFacts(gpuResult, backend)
	// Log both outcomes, available or not. GetRuntimeInfo's consumer discards Reason
	// and Message today, so this pair of lines is the only place an operator can
	// answer "why is my node not labelled for Rosetta?".
	logRosettaProbe(log, ConditionRosettaHostAvailable, rosettaHost)
	logRosettaProbe(log, ConditionRosettaGuestAvailable, rosettaGuest)
	logGPUProbe(log, gpuFacts, gpuResult.Metal.DeviceName)

	processInfoScope := deps.ProcessInfoScope
	if processInfoScope == nil {
		processInfoScope = sandbox.HostProcessInfoScope
	}
	var processInfo processInfoState
	processInfo.scope, processInfo.err = processInfoScope()
	processInfo.log(log)

	volumeProbe := deps.VolumeMountPoint
	if volumeProbe == nil {
		volumeProbe = statfsMountPoint
	}
	workVolume, err := volumeProbe(cfg.Root)
	if err != nil {
		log.Warn("work volume unknown: confined atomic writes into pod data volumes may fail", "root", cfg.Root, "err", err)
		workVolume = ""
	}

	lookupService := deps.lookupService
	if lookupService == nil {
		lookupService = supervisor.LookupServiceIdentity
	}
	installedOwner := deps.installedOwner
	if installedOwner == nil {
		installedOwner = supervisor.DirOwner
	}
	// Resolved here only to warn at startup; checkPodUID resolves again at
	// every check and refuses a drop on the failure it then sees.
	if _, err := supervisor.ResolveServiceIdentity(lookupService, installedOwner, serviceInstalledDirs(cfg)...); err != nil {
		log.Warn("service user unknown: every pod privilege drop is refused", "user", supervisor.ServiceUser, "err", err)
	}

	rt := &Runtime{
		cfg:            cfg,
		lookupService:  lookupService,
		installedOwner: installedOwner,
		lookupGroup:    deps.lookupGroup,
		workVolume:     workVolume,
		userDirs:       resolveDarwinUserDirs(userDirsProbe, log),
		home:           daemonHome(cfg.Root),
		log:            log,
		cache:          cache,
		puller:         puller,
		unpacker:       unpacker,
		index:          index,
		signer:         signer,
		credentials:    deps.Credentials,
		artifacts:      artifacts,
		guestPuller:    guestPuller,
		artifactSem:    make(chan struct{}, maxConcurrentArtifactPulls),
		views:          views,
		viewsErr:       viewsErr,
		backend:        backend,
		vmBackend:      vmBackend,
		guestDialer:    guestDialer,
		rosettaHost:    rosettaHost,
		rosettaGuest:   rosettaGuest,
		pressureKill:   pressureKillErr,
		processInfo:    processInfo,
		gpuFacts:       gpuFacts,
		gpuDevice:      gpuResult.Metal.DeviceName,
		spawner:        spawner,
		waiter:         waiter,
		network:        network,
		resolver:       deps.Resolver,
		binder:         binder,
		exposeACL:      deps.ExposeACL,
		footprinter:    footprinter,
		signalGroup:    signalGroup,
		procStart:      procStart,
		procGroup:      procGroup,
		broker:         newBroker(),
		pods:           make(map[string]*pod),
		creating:       make(map[string]int),
		createClaims:   make(map[string]bool),
		unsweptPods:    make(map[string]bool),
		removingDir:    make(map[string]bool),
		deleting:       make(map[string]*podTeardown),
		codeSignStatus: codeSignStatus,
		fingerprint:    fingerprint,
		adoptWaiter:    adoptWaiter,
		procTable:      procTable,
		procCache:      newProcCache(procTable),
		procSession:    procSession,
		selfPgid:       selfPgid,
		killProcess:    killProcess,
		policyProbe:    policyProbe,
		startedAtNano:  time.Now().UnixNano(),
		procStartMono:  procStartMono,
		startedAtMono:  startedAtMono,
		shimDialer:     shimDialer,
		rootLock:       lock,

		writeReapRecord: writePodReapRecordFile,
	}
	// The links of pods deleted while this daemon was down.
	rt.sweepDanglingUserDirLinks()
	constructed = true
	return rt, nil
}

// ImageIndexSnapshot returns every image currently recorded in this node's local
// index — the full (reference x platform) inventory, sorted by reference.
//
// It is the IN-PROCESS companion to Deps.ImageIndexObserver, and the two answer
// different questions on purpose. The observer says WHEN something changed and
// is best-effort by construction (see image.IndexObserver); this says WHAT this
// node holds, authoritatively, at the moment it is called. An embedder that
// publishes an inventory therefore reconciles from a snapshot and uses the
// observer only to decide when to take the next one — which is what makes a
// missed notification a latency bug rather than a correctness one.
//
// It is read-only and takes no lease: entries are edges, never reachability
// roots (see image.FileIndex), so listing them cannot make content survive a
// prune and a listed image may already have had its blobs reclaimed. It fails
// CLOSED on a damaged record for the reason List does — the caller asking what
// is on this node is the one who most needs to hear that the index is broken.
//
// It is a method on Runtime rather than an exported *image.FileIndex because
// the index is the daemon's own single-writer state: handing it out would hand
// out Record and Remove with it.
func (r *Runtime) ImageIndexSnapshot(ctx context.Context) ([]image.IndexEntry, error) {
	return r.index.List(ctx)
}

// sampleInterval is the memory sampler's polling period (Config.SampleInterval,
// default 1s ≈ the ~1 Hz the design calls for).
func (r *Runtime) sampleInterval() time.Duration {
	if r.cfg.SampleInterval > 0 {
		return r.cfg.SampleInterval
	}
	return time.Second
}

// defaultDrainGrace bounds the log-drain wait when a leaked/inherited stdout+stderr
// pipe write-end (a forked grandchild that outlives the direct child) defers the
// supervisor pump's EOF indefinitely. It is small: the terminated-status path must
// finalize promptly with whatever tail is buffered, not wedge the pod in Running.
const defaultDrainGrace = 2 * time.Second

// drainGraceDuration is the bounded wait (Runtime.drainGrace, default
// defaultDrainGrace) watchContainerExit gives the log pump to reach EOF before it
// publishes the terminated status.
func (r *Runtime) drainGraceDuration() time.Duration {
	if r.drainGrace > 0 {
		return r.drainGrace
	}
	return defaultDrainGrace
}

// exitObservationGrace is the bounded post-SIGKILL wait every graceful stop
// gives the kqueue reaper to report the exit before the teardown continues
// (Runtime.exitObsGrace, default supervisor.DefaultExitObservationGrace). It is
// what keeps a SIGKILLed container's terminated status honest: the pod-lifetime
// cancel that follows a stop would otherwise be able to preempt the reaper and
// record "context canceled" for a process the daemon killed.
func (r *Runtime) exitObservationGrace() time.Duration {
	if r.exitObsGrace > 0 {
		return r.exitObsGrace
	}
	return supervisor.DefaultExitObservationGrace
}

// defaultSigner is the production Signer backed by the image package's codesign
// tooling and the SignaturePolicy gate. staging is the daemon-private directory
// the signed copy is made in (image.Cache.SignStagingDir).
type defaultSigner struct {
	staging string
}

// Sign signs a copy in the staging dir and renames it over the file path
// resolves to inside rootfs (image.AdHocSignByReplace), so the inode a
// still-running container instance maps is never rewritten.
func (s defaultSigner) Sign(ctx context.Context, rootfs, path string) error {
	return s.SignInRoot(ctx, rootfs, nil, path)
}

// SignInRoot is Sign, refused unless rootfs still names the directory want.
func (s defaultSigner) SignInRoot(ctx context.Context, rootfs string, want os.FileInfo, path string) error {
	return image.AdHocSignByReplace(ctx, s.staging, rootfs, want, path)
}

func (defaultSigner) Check(ctx context.Context, policy runtimev1.SignaturePolicy, path string) error {
	return image.CheckSignaturePolicy(ctx, image.CodesignTool{}, policy, path)
}

// nowProto returns the current time as a proto timestamp (indirected for tests).
var nowProto = func() *timestamppb.Timestamp { return timestamppb.New(time.Now()) }

// daemonHome returns the daemon user's home directory when workDir lives under
// it (the unprivileged user-space posture, where the runtime work-dir is inside
// the _k3sm home), enabling the SBPL generator's work-dir containment check
// (sandbox.Posture.Home). It returns "" — disabling the check — when the home
// cannot be determined or workDir is elsewhere (the legacy /var/lib root work-dir
// or a test temp dir), where the generator falls back to its intrinsic work-dir
// sanity check (absolute, clean, not the filesystem root).
func daemonHome(workDir string) string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return ""
	}
	h = filepath.Clean(h)
	wd := filepath.Clean(workDir)
	if wd == h || strings.HasPrefix(wd, h+string(filepath.Separator)) {
		return h
	}
	return ""
}

// treeConfig is the process-tree tracking every container process gets
// (supervisor.TrackTree), and false when tracking is off. The sweep's budget is
// the exit-observation bound, read now so a test that shrinks it is honoured.
// The logger names the pod and the container, which a tree does not know.
func (r *Runtime) treeConfig(podID, container string) (supervisor.TreeConfig, bool) {
	if r.procTable == nil {
		return supervisor.TreeConfig{}, false
	}
	return supervisor.TreeConfig{
		Table:     r.procTable,
		Kill:      r.killProcess,
		KillGroup: r.signalGroup,
		ProcStart: r.procStart,
		Budget:    r.exitObservationGrace(),
		Logger:    r.log.With("pod", podID, "container", container),
		Cache:     r.procCache,
	}, true
}

// newProcCache is the shared process-table snapshot over read, or nil when
// tracking is off.
func newProcCache(read supervisor.ProcTable) *supervisor.ProcTableCache {
	if read == nil {
		return nil
	}
	return supervisor.NewProcTableCache(read)
}

// trackTree starts the process-tree tracking of proc, the named container's
// process, under ctx (the pod-lifetime supervision context), when tracking is on.
func (r *Runtime) trackTree(ctx context.Context, podID, container string, proc *supervisor.Process) {
	if cfg, ok := r.treeConfig(podID, container); ok {
		proc.TrackTree(ctx, cfg)
	}
}

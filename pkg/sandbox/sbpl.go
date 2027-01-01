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
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"k3sm.io/runtimed/internal/nativepolicy"
	"k3sm.io/runtimed/pkg/keystorepaths"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// DefaultWorkDir is the runtimed on-disk work-dir assumed when a Posture leaves
// WorkDir empty: the legacy root-daemon location. The per-pod pods-root is
// pinned at <WorkDir>/pods and the protected-prefix denies track it. The
// unprivileged user-space posture (the _k3sm daemon) passes an explicit WorkDir
// under the daemon's home instead of relying on this default.
const DefaultWorkDir = "/var/lib/k3sm"

// PodReapSubdir is the daemon-private startup-reap store dir name: a sibling of
// the pods root under the runtime work-dir (<WorkDir>/podreap) holding one
// <podID>/<pgid>.json record per live container process group. It is exported so
// pkg/runtime single-sources the on-disk store name from the same literal the
// SBPL generator defends: resolvePosture pins <WorkDir>/podreap into the
// protected deny-set and Generate emits a matching (deny ...) for it, so a
// confined pod can never forge a reap record (which would drive a root-SIGKILL
// at a process group of its choosing). If the two literals drifted, the deny
// would protect a non-existent sibling while the real store stayed writable.
const PodReapSubdir = "podreap"

// The control-plane and daemon-private work-dir subtrees a confined pod may
// never read or write. They are the first members of DaemonTreeSubdirs, which is
// the one place the whole set is stated — the image-store and guest-artifact
// siblings, whose names are mirrored from their owning packages, live beside it
// in workdirtrees.go.
//
// Like PodReapSubdir they are exported consts so the leaf
// name has exactly one spelling: resolvePosture joins each onto the work-dir,
// pins the result into the protected deny-set, and Generate emits a matching
// (deny ...) for it. A second, drifted literal would leave the deny guarding a
// non-existent sibling while the real tree stayed writable.
//
// Scope — these denies close the caller-supplied extra/PV-path tier. The
// data-volume tier that used to defeat them (validateExtraPaths carves out every
// path under the data volume, and Generate re-allows the data volume after these
// denies, so SBPL's last-match-wins beat them) is closed separately, by the
// ErrDataVolumeUnbounded bound Generate applies to dataVol before either of those
// two consumers runs.
const (
	// ServerSubdir is the control-plane state dir (<WorkDir>/server): the cluster
	// CA private keys, the generated kubeconfigs, and the kine SQLite datastore.
	// It is written by the k3sm control plane rather than by runtimed, and
	// runtimed cannot import k3sm, so the name cannot be single-sourced across
	// the repo boundary today. The control plane keeps it at its data root, which
	// is this work-dir only when the runtime root is left at its default;
	// Posture.DataRoot names the real location. residual: without that field, on a
	// node started with a different root this deny guards a directory nothing
	// writes. Posture.StateDir names a role state dir with another leaf.
	ServerSubdir = "server"
	// AgentSubdir is the node-agent state dir (<WorkDir>/agent): the node
	// password and the agent kubeconfig. Same data-root rule, and same residual
	// without Posture.DataRoot, as ServerSubdir.
	AgentSubdir = "agent"
	// RunSubdir is the daemon socket + key dir (<WorkDir>/run): the runtimed and
	// k3sm-netd control sockets and the wireguard mesh private key under
	// run/keys. The vm backend already refuses to export any slice of this tree
	// (see pkg/mount's share-root guard), so without this deny the Seatbelt
	// fallback was the weaker of the two backends — inverting the invariant that
	// falling back degrades toward stronger isolation.
	RunSubdir = "run"
	// BlobsSubdir is the content-addressed image blob store (<WorkDir>/blobs). A
	// blob path is validated, not verified, and a cache probe treats any regular
	// file at the path as a hit — so a pod able to write here could replace a
	// layer that every subsequent pod materializes without re-verification.
	// pkg/image derives the same dir from its own copy of this literal; the
	// sandbox gate asserts the two still agree.
	BlobsSubdir = "blobs"
	// StatusSubdir is the node's status record dir (<WorkDir>/status): the
	// world-readable records `k3sm status` reports, including the node-local
	// budget record, which has no other copy and is read as evidence. A pod able
	// to write here could forge it. The k3sm control plane writes it at its data
	// root, which is this work-dir only when the runtime root is left at its
	// default; Posture.StatusRecordDir names the real location, and without it
	// this deny carries the same residual as ServerSubdir.
	StatusSubdir = "status"
)

// DefaultResolverVIP is the cluster DNS Service VIP assumed when a Posture
// leaves ResolverVIP empty. It is PLUMBING-only: the VIP renders NO
// SBPL rule (the macOS 26 Seatbelt grammar cannot express per-IP network
// filters — see the AllowNetwork stanza in Generate), but the field and its
// default are kept as the node-level DNS configuration the env/status plumbing
// reads. Overridable per-node via Posture.
const DefaultResolverVIP = "10.96.0.10"

// systemProtectedPrefixes are the fixed host subtrees a pod may never be granted
// via a caller-supplied extra path, independent of the work-dir: user homes, the
// system secrets/state store, and the dyld cryptex (the system read-only content
// volume). They are absolute literals by definition — anything work-dir-relative
// belongs in resolvePosture instead, which appends the pods-root (sibling pods),
// the daemon-private reap stores (ReapStoreSubdirs) and the control-plane and
// daemon-private trees (DaemonTreeSubdirs) to this set.
// validateExtraPaths rejects any extra read/write path at or under one of these
// (the pod's own data volume is carved out), and Generate emits a matching
// (deny ...) for each after the extra-path allows so an unvalidated path cannot
// override the deny (SBPL is last-match-wins).
var systemProtectedPrefixes = []string{
	"/Users",
	"/private/var/db",
	"/System/Volumes/Preboot/Cryptexes",
	"/System/Cryptexes",
}

// podSignal is the native pod profile's signal tier (see Generate): its own
// children and its own process group, the pair the resident shim's grant
// carries (shimSignal).
const podSignal = "(allow signal (target children))\n(allow signal (target pgrp))\n"

// podPTY lets a pod process allocate and use pseudo-terminals of its own and
// nothing else under /dev beyond the four literals of the read tier. It is the
// App Sandbox's own pty stanza (/System/Library/Sandbox/Profiles/application.sb
// on macOS 27), narrowed:
//
//   - (allow pseudo-tty): the clone operation posix_openpt(3) performs. Without
//     it the open of /dev/ptmx fails even when the path is allowed.
//   - read, write and ioctl on the /dev/ptmx clone device. Opening it always
//     makes a NEW pair, so it reaches no existing terminal; the ioctls are the
//     grant, unlock and name calls (TIOCPTYGRANT, TIOCPTYUNLK, TIOCPTYGNAME) that
//     grantpt, unlockpt and ptsname make on the master.
//   - read, write and ioctl on a slave /dev/ttysNNN only while it carries the
//     com.apple.sandbox.pty extension. The sandbox issues that extension to the
//     sandbox instance that cloned the pair, and it does not outlive the pair.
//     Measured on macOS 27.2 (TestPodProfileAllocatesOnlyItsOwnPTY): another
//     pod under identical profile text and the same uid is denied the slave;
//     the host's own terminals are denied; and once a pod frees a pair and the
//     host is given the same number, the pod that freed it is denied. Pods share
//     the daemon's uid (no per-pod uid isolation, supervisor.Credential), so
//     this extension, not the node's mode bits, is what keeps a pod off every
//     terminal but its own. The pattern needs three or more digits, the clone
//     naming (ttys%03d), so the legacy BSD pty slaves /dev/ttys0 to ttysf, which
//     are mode 0666, never match; libsandbox ignores a {3,} bound, so the
//     digits are spelled out. The ioctls are every tty request (termios,
//     winsize, TIOCSCTTY, the process-group calls), on terminals the pod owns.
//   - read, write and ioctl on /dev/tty. It is not a device of its own: the
//     kernel opens the caller's controlling terminal (ENXIO without one).
//     Every pod process starts as or under a session leader with no inherited
//     terminal (the container's POSIX_SPAWN_SETSID, an exec session's Setsid,
//     execsession.TestRunWithoutTTYLeadsItsOwnSession), so a pod's controlling
//     terminal is one it allocated or the one runtimed handed to a kubectl exec
//     -t session, never the terminal of a daemon started in a Terminal or SSH
//     window. Programs that read keys or a password from the terminal rather
//     than stdin (less, a pager, git and ssh prompts, fzf) open it.
//   - a deny of TIOCSTI (push bytes into a terminal's input) and TIOCCONS
//     (redirect console output) on every file. The kernel already refuses both
//     to a non-root process that does not own the terminal as its controlling
//     one; the deny keeps a pod that runs as root off them too. The shim
//     profile repeats it after its own tty ioctl tier (ShimProfile).
//
// No listing of /dev is granted, so ttyname(3) fails with ERANGE in a pod;
// ptsname(3) or fcntl(F_GETPATH) on the slave name it instead.
const podPTY = ";; pty: allocate pseudo-terminals of the pod's own; a slave only with the\n" +
	";; sandbox's per-instance pty extension; /dev/tty is the caller's own ctty.\n" +
	"(allow pseudo-tty)\n" +
	"(allow file-read* file-write* file-ioctl\n" +
	"  (literal \"/dev/ptmx\")\n" +
	"  (literal \"/dev/tty\"))\n" +
	"(allow file-read* file-write* file-ioctl\n" +
	"  (require-all\n" +
	"    (regex #\"^/dev/ttys[0-9][0-9][0-9]+$\")\n" +
	"    (extension \"com.apple.sandbox.pty\")))\n" +
	podTTYIoctlDeny

// podTTYIoctlDeny denies the two terminal ioctls no pod needs (see podPTY). It
// names no path, so it holds for every file, and ShimProfile emits it again after
// its tty ioctl allow so last-match-wins keeps it denied there too.
const podTTYIoctlDeny = "(deny file-ioctl (ioctl-command TIOCSTI) (ioctl-command TIOCCONS))\n"

// systemTLSConfigDir is the system TLS configuration directory (LibreSSL's
// openssl.cnf, the CA bundle cert.pem, certs/) a pod may read. Generate grants
// it read-only in both firmlink forms.
const systemTLSConfigDir = "/etc/ssl"

// systemTLSPrivateDir is the conventional private-key subdirectory of
// systemTLSConfigDir. Generate denies it in the protected tier, after every
// allow, so neither the TLS grant nor a caller's extra read path reaches it.
const systemTLSPrivateDir = systemTLSConfigDir + "/private"

// ErrInvalidShadowBinDir reports a Posture.ShadowBinDir that is not an
// absolute, clean, non-root path. It fails the profile rather than rendering a
// read grant for a path nobody meant.
var ErrInvalidShadowBinDir = errors.New("sandbox: shadow bin dir must be an absolute clean path")

// DefaultPodLogsDir is the container-log root a Posture assumes when it names
// none: upstream's /var/log/pods, unchanged, because the whole point of the
// path is that a Kubernetes operator already knows it.
const DefaultPodLogsDir = "/var/log/pods"

// ContainerLogSymlinkDir is the node's container-log SYMLINK tree — upstream's
// /var/log/containers, one link per container pointing into the pod-logs tree.
//
// It is denied alongside PodLogsDir and separately from it, because it is a
// separate hazard: unlink(2) is a write on the PARENT directory, so a pod able
// to write here could delete another container's symlink (breaking every
// host-level log shipper that reads the tree) without ever touching a file the
// pod-logs deny covers. It is a fixed absolute literal rather than a configured
// value because the path is upstream's and the node does not make it settable.
const ContainerLogSymlinkDir = "/var/log/containers"

// ErrMissingDenyDefault reports an SBPL profile that does not start its rule set
// with (deny default) — a profile without it is fail-open and is rejected.
var ErrMissingDenyDefault = errors.New("sbpl: profile missing (deny default)")

// ErrMissingSystemImport reports an SBPL profile that does not (import
// "system.sb"). Without the baseline every binary aborts (SIGABRT) during dyld
// init, so a profile lacking it is rejected.
var ErrMissingSystemImport = errors.New(`sbpl: profile missing (import "system.sb")`)

// ErrNoDataVolume reports a SandboxProfile with no data_volume_path (empty, or a
// path that cleans to "."): there is nowhere the pod may write, so the profile
// cannot be generated. A data_volume_path that is present but too wide — "/"
// included — is ErrDataVolumeUnbounded instead: "the caller sent nothing" and
// "the caller sent the whole filesystem" are different operator signals, and only
// the second is an attempted grant.
var ErrNoDataVolume = errors.New("sbpl: sandbox profile has no data_volume_path")

// ErrProtectedPath reports a caller-supplied extra read/write path that resolves
// at or under a protected prefix (see systemProtectedPrefixes plus the
// work-dir-derived roots resolvePosture adds). Such a path is rejected rather
// than emitted, so a hostPath-style mount can never widen the allow-list into
// /Users, the secrets store, a sibling pod's dir, a control-plane/daemon tree,
// or the dyld cryptex.
var ErrProtectedPath = errors.New("sbpl: extra path is under a protected deny-set")

// ErrDataVolumeUnbounded reports a SandboxProfile.data_volume_path that is not a
// proper descendant of the posture's pods root (<Posture.WorkDir>/pods). The data
// volume is the one tree Generate re-allows read+write after the protected denies
// (SBPL is last-match-wins) and the one carve-out validateExtraPaths grants every
// other caller-supplied path, so an unbounded value overrides the whole deny-set
// in a single emitted line and disarms the extra-path validator with it.
//
// It is a distinct sentinel from ErrProtectedPath, not a reuse, for two reasons:
//
//   - The inputs are different classes. ErrProtectedPath is documented for a
//     caller-supplied extra path that lands inside the deny-set; the values this
//     rejects are mostly ancestors of every protected prefix (`/`, `/var/lib`, the
//     work-dir itself, the pods root itself), which are under none of them. A
//     deny-set membership test would wave all of those through.
//   - ErrProtectedPath is already returned for eight distinct conditions, so a
//     test asserting it could pass because an unrelated fixture path tripped the
//     same sentinel, proving nothing about this bound.
var ErrDataVolumeUnbounded = errors.New("sbpl: data volume is not under the pods root")

// ErrInvalidWorkDir reports a Posture.WorkDir that is not a usable runtime
// work-dir: it must be an absolute, clean path other than the filesystem root.
// A relative, unclean (".."/trailing-slash/double-slash), or "/" work-dir would
// point the per-pod pods-root — and thus a pod's writable data-volume re-allow —
// at an unintended location, so it is rejected (fail closed).
var ErrInvalidWorkDir = errors.New("sbpl: invalid work-dir")

// ErrInvalidPodLogsDir reports a Posture.PodLogsDir that is not a usable
// container-log root: it must be an absolute, clean path other than the
// filesystem root, and it must be SET. It is the sibling of ErrInvalidWorkDir
// and fails closed for a sharper reason: the emitted deny IS the entire
// enforcement, so a malformed or empty value would leave every pod on the node
// able to read — and rewrite — every other pod's log file, silently.
var ErrInvalidPodLogsDir = errors.New("sbpl: invalid pod-logs dir")

// ErrInvalidStatusRecordDir reports a set Posture.StatusRecordDir that cannot
// hold its deny: not absolute and clean, the filesystem root, a path whose
// rendered SBPL string would differ from its bytes, or a path at or under the
// pods root, where the data-volume re-allow emitted after the denies could beat
// it. An empty value is not this error (see Posture.StatusRecordDir).
var ErrInvalidStatusRecordDir = errors.New("sbpl: invalid status record dir")

// ErrInvalidWorkVolume reports a Posture.WorkVolume that is not an absolute,
// clean path.
var ErrInvalidWorkVolume = errors.New("sbpl: invalid work volume")

// checkWorkVolume refuses a set WorkVolume a deny cannot be written from.
func checkWorkVolume(v string) error {
	if v == "" {
		return nil
	}
	if !filepath.IsAbs(v) || filepath.Clean(v) != v || fmt.Sprintf("%q", v) != `"`+v+`"` {
		return fmt.Errorf("%w: %q", ErrInvalidWorkVolume, v)
	}
	return nil
}

// ErrInvalidDataRoot reports a set Posture.DataRoot that cannot hold its denies:
// the same refusals as ErrInvalidStatusRecordDir, plus a pods root at or under one
// of the denied directories, where the deny would swallow the runtime's own tree.
// An empty value is not this error (see Posture.DataRoot).
var ErrInvalidDataRoot = errors.New("sbpl: invalid data root")

// ErrInvalidStateDir reports a set Posture.StateDir that cannot hold its deny:
// the same refusals as ErrInvalidStatusRecordDir, plus a pods root at or under
// the state dir, where the deny would swallow the runtime's own tree, and a
// state dir at, under or above <WorkDir>/artifacts, where an artifact view
// allow emitted after the deny could re-open it. An empty value is not this
// error (see Posture.StateDir).
var ErrInvalidStateDir = errors.New("sbpl: invalid state dir")

// ErrInvalidArtifactView is returned by Generate when a
// GenerateOptions.ArtifactViewPaths entry is not exactly one view directory,
// <WorkDir>/artifacts/<manifest-hex>/<path-set-key>: never the views root, a
// manifest directory, or anything outside them.
var ErrInvalidArtifactView = errors.New("sbpl: invalid artifact view path")

// ErrInvalidMountPath is returned by Generate for a WritableMountPaths entry
// that is not strictly under the pod's data volume.
var ErrInvalidMountPath = errors.New("sbpl: invalid writable mount path")

// ErrInvalidExposePath is returned by Generate when a GenerateOptions.ExposePaths
// entry is not exactly one exposure leaf, <root>/<namespace>/<pod>/<volume>
// under an exposures root (exposeRoots): never the root, a namespace or pod
// directory, or anything outside them.
var ErrInvalidExposePath = errors.New("sbpl: invalid exposure path")

// ExposeSubdir is the exposures root under the data root (and under the work
// dir): <root>/expose/<namespace>/<pod>/<volume>. It mirrors
// k3sm.io/runtimed/pkg/hostshare ExposeSubdir, which this leaf package does not
// import. The root is denied read+write for every pod in the protected tier,
// and a pod's own leaves (GenerateOptions.ExposePaths) are re-allowed after
// it, as the pod's data volume is re-allowed under the denied pods root.
const ExposeSubdir = "expose"

// ErrWorkDirEscapesHome reports a Posture.WorkDir that, while well-formed, does
// not reside under the configured Posture.Home. In the unprivileged user-space
// posture the daemon's data area lives under its home; a work-dir outside it
// would let a pod's data-volume re-allow grant write access into another user's
// tree, so it is rejected.
var ErrWorkDirEscapesHome = errors.New("sbpl: work-dir escapes home")

// ErrInvalidDeniedPort reports a SandboxProfile.denied_local_ports entry outside
// the TCP port range 1..65535. The field is a repeated uint32 on the wire, so a 0
// or a 70000 arrives as a well-formed message; only this check can catch it.
//
// It fails closed — the profile is refused rather than generated with the bad
// entry dropped — because a silently-dropped entry is a silently-missing deny:
// the caller believes a loopback listener is unreachable from the pod while the
// emitted profile says nothing about it. A refused profile is one loud error at
// pod creation; a dropped entry is an unnoticed hole.
var ErrInvalidDeniedPort = errors.New("sbpl: denied_local_ports entry is not a TCP port")

// Posture is the NODE-level SBPL configuration: the runtimed work-dir the
// per-pod pods-root and protected-prefix denies are derived from, plus the
// cluster DNS resolver VIP and in-cluster API-server VIP the node advertises.
// Unlike the per-pod GenerateOptions it is the same for every pod on a node, so
// the caller builds it once from the runtime Config and passes it on each
// Generate. The zero value is usable: an empty WorkDir falls back to
// DefaultWorkDir and an empty ResolverVIP to DefaultResolverVIP.
//
// The VIP fields are PLUMBING-only: they render NO SBPL rule
// (per-IP network filters do not compile on macOS 26 — see the AllowNetwork
// stanza in Generate) and are carried for the DNS env/status plumbing.
type Posture struct {
	// WorkDir is the runtimed on-disk work-dir (== runtime Config.Root). The
	// per-pod pods-root is pinned at <WorkDir>/pods and the protected-prefix
	// denies track it. Empty defaults to DefaultWorkDir. A non-empty WorkDir
	// must be absolute and clean (ErrInvalidWorkDir otherwise) and — when Home
	// is set — must reside under Home (ErrWorkDirEscapesHome otherwise).
	WorkDir string
	// Home, when non-empty, is the directory WorkDir must reside under (the
	// _k3sm daemon user's home in the unprivileged user-space posture). It is the
	// containment check that keeps a misconfigured work-dir from pointing a pod's
	// writable re-allow outside the daemon's data area. Empty disables the check
	// (the legacy root posture, where WorkDir is the trusted /var/lib/k3sm).
	Home string
	// ResolverVIP is the cluster DNS Service VIP for this node. Empty defaults to
	// DefaultResolverVIP. PLUMBING-only: it renders NO SBPL rule (the macOS 26
	// Seatbelt grammar rejects per-IP network filters — an earlier VIP-scoped
	// egress allow failed sandbox_apply); it exists for the DNS env/status
	// plumbing that tells a pod where the resolver lives.
	ResolverVIP string
	// APIServerVIP is the in-cluster Kubernetes API Service VIP (the `kubernetes`
	// ClusterIP, e.g. 10.43.0.1). No default: empty means "not configured".
	// PLUMBING-only: like ResolverVIP it renders NO SBPL rule — an
	// allow_network pod has unfiltered egress (see Generate) — and is carried for
	// the env/status plumbing. The caller (k3sm) sets it from the service CIDR.
	APIServerVIP string
	// PodLogsDir is the node's container-log root (the kubelet's
	// --pod-logs-dir, /var/log/pods by default), threaded from the runtime
	// Config. Unlike the VIP fields it is NOT plumbing: Generate emits a
	// read+write deny for it in the protected tier, and validateExtraPaths
	// refuses any caller-supplied path under it.
	//
	// It has no default and is REQUIRED (ErrInvalidPodLogsDir). A hard-coded
	// literal in systemProtectedPrefixes could not do this job: the value is
	// configurable per node — `k3sm dev` puts it under an instance work dir —
	// and a deny on a path nobody writes protects nothing while looking like it
	// does. Every pod's output, from every namespace, lands under this one
	// tree; a pod that could read it reads the whole node's logs, and one that
	// could write it could forge or erase another pod's.
	PodLogsDir string
	// ShadowBinDir is the node's directory of re-signed shell copies (the
	// runtime's Config.ShadowBinDir, <InstallDir>/shadow). When set, Generate
	// emits an explicit (allow file-read* (subpath "<ShadowBinDir>")) beside
	// the /Library baseline read, so the copies stay readable and exec'able if
	// that baseline is ever narrowed. It must be absolute and clean
	// (ErrInvalidShadowBinDir). Empty emits nothing.
	ShadowBinDir string
	// WorkVolume is the mount point, as statfs spells it, of the volume WorkDir
	// is on. Generate denies <WorkVolume>/.TemporaryItems read+write in the
	// protected tier, in both firmlink forms, in addition to the
	// <WorkDir>/.TemporaryItems deny it always emits. Empty, the root volume, the
	// data volume and the work-dir itself in either firmlink spelling add
	// nothing, so a node whose work-dir is its volume's mount point renders the
	// same profile with or without it. A non-empty value must
	// be absolute and clean (ErrInvalidWorkVolume).
	WorkVolume string
	// StatusRecordDir is the node's status record directory where the control
	// plane really writes it: <data root>/status, which is not <WorkDir>/status on
	// a node started with a non-default pod root. Its write barrier is this
	// profile alone, because the records are owned by the uid pods run as.
	//
	// When set, Generate denies it read+write in the protected tier, in both
	// firmlink forms, and validateExtraPaths refuses any caller-supplied path at
	// or under it. That is IN ADDITION to the <WorkDir>/status deny, which is
	// emitted whatever this field holds, so no value can narrow the deny-set.
	//
	// Empty means the caller did not say where the records are: the profile
	// carries the <WorkDir>/status deny alone, byte for byte what it carried
	// before this field existed, and a record kept elsewhere has no deny. A value
	// equal to <WorkDir>/status also renders that same profile, so a node whose
	// data root is its work-dir sees no profile drift on re-attach.
	//
	// It must be absolute, clean, not "/", free of anything the profile's string
	// quoting would rewrite, and not at or under <WorkDir>/pods
	// (ErrInvalidStatusRecordDir). Generate refuses the whole profile rather than
	// drop the deny. libsandbox matches resolved paths, and only the /var, /tmp and
	// /etc firmlinks are rewritten here, so the caller passes a path with no other
	// symlink in it: a deny written through one would match nothing.
	StatusRecordDir string
	// DataRoot is the k3sm data root: the directory whose server and agent
	// children (DataRootDenySubdirs) hold the cluster CA keys, the kine database
	// and the node password. It is not <WorkDir> on a node started with a
	// non-default pod root, and then the <WorkDir>/server and <WorkDir>/agent denies
	// land on directories nothing writes.
	//
	// When set, Generate denies both children read+write in the protected tier, in
	// both firmlink forms, and validateExtraPaths refuses any caller-supplied path
	// at or under them. That is IN ADDITION to the <WorkDir> denies, which are
	// emitted whatever this field holds, and it does not include the data root
	// itself: only the children are named, as under <WorkDir>. An allow at or above
	// the data root stays permitted by validation and is re-denied by these lines.
	//
	// Empty adds nothing, and so does a value equal to <WorkDir>: both render the
	// profile the node had before this field existed, so a node whose data root is
	// its work-dir sees no profile drift on re-attach.
	//
	// It carries the StatusRecordDir requirements, and additionally the pods root
	// must not be at or under either child (ErrInvalidDataRoot). Generate refuses
	// the whole profile rather than drop a deny. The caller passes a path with no
	// symlink but the /var, /tmp and /etc firmlinks, in it or in either child.
	//
	// The keystore denies follow it too: every name beginning
	// keystorepaths.DataRootPrefix and the whole keystorepaths.RunDir and
	// keystorepaths.SockDir trees, under <WorkDir>
	// always and under this value when it is set and differs, are denied every
	// read, write and unix-socket connect or bind as the profile's last rule.
	// A pods root under such a name is refused (ErrInvalidDataRoot). An empty
	// value does not refuse the profile (the standalone daemon has no data root
	// to name): the keystore denies then stand under <WorkDir> alone, where the
	// default node keeps its data root; they are never skipped.
	DataRoot string
	// StateDir is the role's real state directory: the k3sm --work-dir itself,
	// which holds the CA keys, the kine database and the node password. The
	// DataRoot denies name only the fixed children server and agent, so a work dir
	// with any other leaf, <data root>/cp for example, keeps its secrets outside
	// every deny. This field names that tree.
	//
	// When set, Generate denies it read+write in the protected tier, in both
	// firmlink forms, and validateExtraPaths refuses any caller-supplied path at
	// or under it, IN ADDITION to every other deny. A value that renders exactly
	// the forms of a tree already denied (one of the <WorkDir> or DataRoot
	// children, the default server and agent leaves) adds no protected-tier
	// line. A value outside the data root is denied as its own tree all the
	// same.
	//
	// The keystore denies follow it too, as they follow DataRoot: every name
	// under it beginning keystorepaths.DataRootPrefix is denied read, stat,
	// existence test and write as the profile's last rule, so a keystore name
	// there answers EPERM whether or not it exists. The whole-tree deny alone
	// answers ENOENT for an absent name. A state dir that is one of the data
	// root's server or agent leaves (under the work-dir when DataRoot is
	// unset) adds no stanza line, since those leaves are keystore roots
	// already; any other value adds its own.
	//
	// The stanza hides keystore-named entries only. The other names in the
	// state dir (its token, tls, db and kubeconfig entries) meet only the
	// whole-tree deny, which answers EPERM (or OK, for the access(2) F_OK
	// test) for a present name and ENOENT for an absent one, so a pod can
	// still tell which of them exist. That gap is open.
	//
	// Empty adds nothing: the profile is the one the node had before this field
	// existed.
	//
	// It carries the StatusRecordDir requirements, and additionally the pods root
	// must not be at or under it (ErrInvalidStateDir), because the deny would then
	// swallow the runtime's own tree, and it must not overlap <WorkDir>/artifacts
	// at, under or above it, because the artifact view allows come after the
	// deny and would re-open it. These containment tests compare the /var, /tmp
	// and /etc spellings with their /private ones, so a resolved value is held to
	// the same bound as the work-dir's own spelling, and they ignore case, as the
	// default case-insensitive volume and the kernel's match do (on a
	// case-sensitive volume that only refuses more). Generate refuses the whole
	// profile rather than drop the deny. Beyond the firmlinks and case the check
	// is lexical: the caller passes a path with no other symlink in it, and
	// DataRootDenyTrees is the list it checks the resolved paths of.
	//
	// Known limit: Unicode normalization is not compared. APFS opens an NFD and
	// an NFC spelling of a name as the same entry, but the standard library has
	// no normaliser, so an NFD state dir is not seen as overlapping an NFC pods
	// or artifacts root, nor an NFD allow as under an NFC deny. The kernel's own
	// deny matched both spellings of the leaf under sandbox-exec (see
	// TestStateDirEnforcedAcrossCaseAndNormalization); the gap is in these
	// refusal checks only.
	StateDir string
}

// GenerateOptions carries the runtimed-internal SBPL inputs that are not part of
// the cross-repo SandboxProfile proto. They are computed during pod setup (by the
// volume materializer in pkg/mount and the persistent-volume binder in pkg/volume,
// and the node-level Posture from the runtime Config), not supplied by the
// provider over the wire.
type GenerateOptions struct {
	// Posture is the node-level configuration (work-dir, home, resolver +
	// API-server VIPs) the pods-root, the protected-prefix denies, and the DNS +
	// API-server egress derive from. The zero value uses the legacy defaults
	// (DefaultWorkDir, DefaultResolverVIP) and emits no API-server egress rule.
	Posture Posture
	// PodIP is the pod IP the network setup assigned. Plumbing-only:
	// it renders NO SBPL rule. An earlier (allow network-bind (local ip
	// "<PodIP>:*")) scoping does not compile on macOS 26 (Seatbelt network
	// filters accept only localhost/* hosts) and failed sandbox_apply for every
	// networked pod; bind-scoping a pod to its own lo0 /32 is not expressible.
	// The field is kept because pod setup computes it and the DNS env/status
	// plumbing consumes it. Not in the proto: it is computed during pod setup,
	// not supplied by the provider.
	PodIP string
	// ReadOnlyPaths get a read-only sub-scope: granted file-read* and explicitly
	// denied file-write*, emitted last so the write-deny wins even when the path
	// lies inside the writable data volume. These are the mounts a pod must
	// not write (mount.ScopeFor): every configMap, secret, downwardAPI
	// and projected mount, and every emptyDir all of the pod's containers
	// declare read_only.
	ReadOnlyPaths []string
	// WritableMountPaths are the pod's writable materialized mount roots, each
	// strictly under the data volume. One nested under a ReadOnlyPaths entry
	// (an emptyDir at /app/tmp under a configMap at /app) gets a write
	// re-allow after the read-only deny, so it stays writable; the rest are
	// writable through the data volume already and render nothing.
	WritableMountPaths []string
	// WritePaths get a read+write allow: the read-write persistent-volume mount
	// roots, each a claim's directory or, for a claim the pod mounts only through
	// subPaths, one of the subdirectories they select. The profile is the pod's,
	// so they are the union over its containers and confine none of them to its
	// own mounts. A PVC-backed dir lives outside the pod data volume on the APFS
	// storage root (so it survives pod teardown — ReclaimPolicy Retain), so unlike
	// the pod's own data volume it needs an explicit allow. Validated against the
	// protected deny-set exactly like the extra paths; a read-only PVC uses
	// ReadPaths instead. Each root's own directory entry stays in place: the pod
	// may not remove, rename or re-create it, only what is inside it.
	WritePaths []string
	// ReadPaths get a read-only allow (no write): the read_only persistent-volume
	// mount roots, chosen as WritePaths' are. Default-deny then blocks writes to
	// them.
	ReadPaths []string
	// WriteFiles and ReadFiles are WritePaths and ReadPaths for a claim subPath
	// that names a regular file: the same access and the same checks, on the
	// literal path alone, so neither opens anything beside or below it. A pod
	// can write a WriteFiles entry in place but not remove, rename or re-create
	// it, so it cannot replace the file by rename.
	WriteFiles []string
	ReadFiles  []string
	// ArtifactViewPaths are the read-only artifact view directories the pod's
	// image volumes link to, each exactly
	// <WorkDir>/artifacts/<manifest-hex>/<path-set-key>. They lie under the
	// denied views root, so Generate grants each one file-read* AFTER the
	// protected denies (last-match-wins), then denies process-exec* and
	// file-map-executable on it, then denies file-write* on it last. Only the
	// named views are granted: every other view and the blob cache stay denied.
	//
	// The exec and executable-map denies are hygiene for non-executable data,
	// not a capability boundary: the profile allows process-exec* elsewhere and
	// the data volume is writable, so a pod can copy a view file there and run
	// it. They stop the view itself being executed or mapped executable.
	ArtifactViewPaths []string
	// HostShares are the node-admitted host directories and sockets this pod
	// mounts at their own host paths (pkg/hostshare decides them from the
	// node's root-owned allowlist; the pod spec never does). Each is validated
	// against the posture here again, and rendered in the re-allow tier after
	// the protected denies, because a share under /Users is the one place the
	// /Users deny is narrowed. See hostShareStanza.
	HostShares []HostShare
	// ExposePaths are this pod's exposure leaves (pkg/volume PlanExposures),
	// each exactly <exposures root>/<namespace>/<pod>/<volume>. The exposures
	// root is denied for every pod in the protected tier, so each leaf is
	// re-allowed read+write AFTER the denies (last-match-wins), beside the
	// pod's data volume: a pod reaches its own leaves and no sibling's.
	ExposePaths []string
	// PodUID is the kube Pod UID (PodBox.pod_id). When set, Generate grants the
	// pod its own POSIX named semaphores, filtered to the prefix PosixSemPrefix
	// derives from it (posixsem.go); empty grants none. Not in the proto: the
	// pod id already is, and the prefix is derived from it here, never sent.
	PodUID string
	// UserDirs, with PodUID, grants the pod's per-pod Darwin user dir links
	// (userdirs.go): file-read-metadata on <Temp>/k3sm.<PodUID> and
	// <Cache>/k3sm.<PodUID>, literals only. Zero (or an empty PodUID) grants
	// nothing. Not in the proto: the runtime resolves it from its own uid.
	UserDirs UserDirs
}

// Generate renders a default-deny SBPL profile for one pod from sp and opts.
//
// The output always begins (version 1) / (deny default) / (import "system.sb"),
// then grants the minimal allow-list: read the OS (/System, /usr, /bin,
// /Library) and the system TLS configuration (/etc/ssl, read-only; its
// private/ subdirectory is denied in the protected tier) plus validated extra
// read paths, read+write the pod's own data
// volume and any read-write persistent-volume mount roots (opts.WritePaths, which
// live outside the data volume on the APFS storage root), read-only
// persistent-volume roots (opts.ReadPaths), and — when sp.AllowNetwork is set —
// unfiltered network-outbound and network-bind (plus the mach-lookup rules the
// DNS resolver path needs). Per-IP scoping (VIP egress, per-pod-IP bind) is not
// expressible in the macOS 26 Seatbelt grammar — see the AllowNetwork stanza.
//
// When sp.AllowGpu is set the allow tier additionally carries the Metal
// user-client opens (metal.go). It is a per-pod widening, never a capability
// claim: a host with no usable Metal device honours the flag by granting access
// that then finds no device, and GetRuntimeInfo's GPUFacts is where a caller
// learns what the host actually has.
//
// When opts.PodUID is set the allow tier also carries the pod's POSIX named
// semaphores, filtered to the per-pod name prefix PosixSemPrefix derives from
// the UID (posixsem.go). Never a bare (allow ipc-posix-sem): macOS has one
// host-wide semaphore namespace, and the prefix filter is the whole isolation.
//
// The pods-root and the protected-prefix deny-set are derived from opts.Posture
// (the node-level work-dir), so a user-space daemon whose work-dir lives under
// its home pins every per-pod path under that work-dir rather than the legacy
// /var/lib/k3sm. A work-dir that is malformed or escapes the configured home is
// rejected (ErrInvalidWorkDir / ErrWorkDirEscapesHome).
//
// Because the unprivileged posture runs pods at the same uid as the runtime
// client (no per-pod uid isolation), the Seatbelt default-deny is the only
// barrier keeping a pod off the privileged k3sm-netd helper socket: for each
// sp.DeniedUnixSocketPaths entry Generate emits an explicit
// (deny network-outbound (remote unix-socket (literal …))) on top of the
// default-deny, after the network allow so last-match-wins keeps it denied.
// (The path filter is `literal`, an exact-path match — macOS 26 libsandbox
// rejects the non-existent `path-equal` filter with "unbound variable".)
//
// sp.DeniedLocalPorts is that deny's AF_INET sibling, and is threaded as data for
// the same reason: the generator must not know what listens on a given port, only
// that the caller wants it unreachable. For a pod that requested network, each
// entry renders one
// (deny network-outbound (remote ip "localhost:<port>")) after the network
// stanza, so last-match-wins keeps the dial denied while the rest of the grant
// stands; for a pod that did not, nothing is emitted because (deny default)
// already covers it. Entries are deduped, sorted, and range-checked
// (ErrInvalidDeniedPort).
//
// The narrowing is PORT-ONLY, and the ceiling is the grammar's, not a design
// choice: macOS 26 Seatbelt accepts only `localhost` or `*` as the host in a
// network filter (see network.go), so `localhost:<port>` matches that port on
// every address the host owns — loopback, the lo0-aliased pod addresses, the LAN
// address alike. The reach is measured rather than assumed:
// TestLocalPortDenyBlocksLoopbackConnect proves it at 127.0.0.1 and ::1, and the
// integration-tagged TestLocalPortDenyBlocksLANConnect proves it at the host's own
// non-loopback IPv4 address, where a dial to the denied port is refused with
// EPERM while an undenied port on the same address still connects. A Service VIP
// that happens to listen on the same port number is therefore ALSO unreachable
// from a confined pod. This is a same-host defence-in-depth layer over a
// shared-uid process, not per-pod isolation.
//
// Rule order is security-critical because SBPL is last-match-wins. Generate emits
// (in increasing precedence): the OS/extra-path allows + the network allows; then
// the AF_UNIX helper-socket denies and the protected file denies (/Users,
// /private/var/db, /etc/ssl/private, the pods root, the podreap store, the control-plane/daemon
// work-dir trees, the dyld cryptex) so a
// caller's extra path can never override them; then the narrow re-allows the
// protected denies would
// otherwise clobber (the dyld closure-cache read, this pod's own data volume,
// which lives under the denied pods root, and the file-read-metadata grant on
// that volume's — and every PV root's — strict ancestors); and last the read-only
// credential sub-scope, whose file-write* deny therefore wins even inside the
// writable data volume; then the bundled-XPC-service deny
// (nativepolicy.DenyBundledServices) and, for an allow_gpu pod only, the one Metal
// compiler service re-allow after it (metalCompilerServiceAllow); and, closing
// every profile, the keystore denies (keystoreDenyStanza), which no allow anywhere
// can re-open. The exec-shim applies such a profile unchanged.
//
// The ancestor grant belongs to that narrow re-allow tier for the same reason the
// data volume does, and it would be inert anywhere earlier: the nodes it names
// are <podsRoot> and <podsRoot>/<id>, both inside the protected
// (deny file-read* file-write* (subpath <podsRoot>)), so an allow emitted before
// that deny loses to it. It grants file-read-metadata and nothing more — a
// process may stat those directories, which is what a chdir/realpath walk down to
// the data volume needs, and may neither list them nor read anything in them.
//
// The data volume itself IS bounded (see ErrDataVolumeUnbounded): it must be a
// proper descendant of <Posture.WorkDir>/pods. That bound is positive
// containment rather than a protected-prefix membership test because the most
// damaging values are ancestors of every protected prefix and are under none of
// them — `/`, `/var/lib`, or the work-dir itself would pass a deny-list check and
// then clobber pods/podreap/server/agent/run/blobs with the one re-allow below.
// One containment predicate forecloses all of them plus the pods root itself.
// The bound is applied before validateExtraPaths, whose data-volume carve-out
// inherits its entire safety from it: a check placed after would leave a window
// in which the extra-path validator is already disarmed.
//
// It is the value that is constrained, never the emission order: the data-volume
// re-allow must stay after the protected denies, because the pod's own volume
// lives under the denied pods root and would otherwise be unwritable.
//
// Generate returns ErrNoDataVolume if sp has no data volume,
// ErrDataVolumeUnbounded if that volume is not under the posture's pods root,
// ErrProtectedPath if any extra/credential path is under the protected deny-set,
// ErrXcodeToolchainDir if xcode_toolchain_dir is not a usable DEVELOPER_DIR,
// ErrInvalidStatusRecordDir for a set status record dir that cannot hold its deny,
// ErrInvalidDataRoot for a set data root that cannot hold its denies,
// ErrInvalidStateDir for a set state dir that cannot hold its deny,
// and the work-dir errors above for a bad Posture; otherwise the rendered profile
// is always well-formed and passes Validate.
func Generate(sp *runtimev1.SandboxProfile, opts GenerateOptions) (string, error) {
	if sp == nil {
		return "", ErrNoDataVolume
	}
	dataVol := filepath.Clean(sp.GetDataVolumePath())
	if dataVol == "" || dataVol == "." {
		return "", ErrNoDataVolume
	}

	// Derive the node-level deny-set from the configured work-dir, rejecting a
	// malformed or home-escaping work-dir before emitting anything (fail closed).
	podsRoot, workDirDenyRoots, protectedPrefixes, err := resolvePosture(opts.Posture)
	if err != nil {
		return "", err
	}

	// bound the data volume before anything consumes it — the re-allow below wins
	// over every protected deny (last-match-wins) and validateExtraPaths carves
	// every other path out against it, so an unbounded value defeats both at once.
	// strict containment: the pods root itself is refused, since re-allowing it
	// would hand the pod every sibling pod's materialized secrets.
	if !strictlyUnder(dataVol, podsRoot) {
		return "", fmt.Errorf("%w: %q is not a proper descendant of %q", ErrDataVolumeUnbounded, sp.GetDataVolumePath(), podsRoot)
	}

	// No caller-supplied path may name a keystore path, in any spelling or
	// case; the last-rule deny would override it, and a grant that does nothing
	// is refused rather than rendered.
	sharePaths := make([]string, 0, len(opts.HostShares))
	for _, sh := range opts.HostShares {
		sharePaths = append(sharePaths, sh.Path)
	}
	if err := validateKeystoreReach(keystoreRoots(filepath.Dir(podsRoot), opts.Posture.DataRoot, opts.Posture.StateDir),
		sp.GetExtraReadPaths(), sp.GetExtraWritePaths(), opts.ReadOnlyPaths, opts.WritePaths, opts.ReadPaths,
		opts.WriteFiles, opts.ReadFiles, sharePaths, opts.ExposePaths, opts.ArtifactViewPaths, []string{sp.GetXcodeToolchainDir()}); err != nil {
		return "", err
	}

	// Validate every caller-supplied path before emitting any allow: a path under
	// the protected deny-set is rejected outright (fail closed). The pod's own
	// data volume is carved out (it is re-allowed by design below).
	if err := validateExtraPaths(dataVol, protectedPrefixes, sp.GetExtraReadPaths(), sp.GetExtraWritePaths(), opts.ReadOnlyPaths, opts.WritePaths, opts.ReadPaths, opts.WriteFiles, opts.ReadFiles); err != nil {
		return "", err
	}
	// The read-only sub-scope is the one group above rendered AFTER the
	// protected denies, so it must not CONTAIN a protected tree either.
	if err := validateReadOnlyScope(dataVol, protectedPrefixes, opts.ReadOnlyPaths); err != nil {
		return "", err
	}
	// A writable mount root re-allows write after the read-only denies, so it
	// must lie strictly inside the pod's own data volume: anything else could
	// re-open a path the profile denies.
	for _, w := range opts.WritableMountPaths {
		if !filepath.IsAbs(w) || !strictlyUnder(w, dataVol) {
			return "", fmt.Errorf("%w: writable mount %q is not strictly under the data volume %q", ErrInvalidMountPath, w, dataVol)
		}
	}

	// The developer-toolchain read grant (xcode_toolchain_dir) is validated here,
	// against the same deny-set, so a bad value fails the whole profile before a
	// line is emitted rather than being silently dropped from it. Empty (the
	// default) yields "" and grants nothing. See xcode.go for the ablation.
	//
	// The same call the exported ValidateXcodeToolchainDir makes, over a
	// protected-prefix set from the same resolvePosture — so a caller that asks
	// before setting the field gets the answer this line will give.
	xcodeDir, err := validateXcodeToolchainDir(sp.GetXcodeToolchainDir(), protectedPrefixes)
	if err != nil {
		return "", err
	}

	// The artifact views are checked by shape, not against the deny-set: each
	// lies under the denied views root by design and is re-allowed after it.
	viewPaths, err := validateArtifactViews(filepath.Dir(podsRoot), opts.ArtifactViewPaths)
	if err != nil {
		return "", err
	}

	shares, err := validateHostShares(opts.HostShares, protectedPrefixes, dataVol)
	if err != nil {
		return "", err
	}

	// The exposure leaves, like the views, are checked by shape: each lies
	// under a denied exposures root by design and is re-allowed after it.
	exposePaths, err := validateExposePaths(exposeRoots(filepath.Dir(podsRoot), opts.Posture.DataRoot), opts.ExposePaths)
	if err != nil {
		return "", err
	}

	// Read scope: the OS baseline + extra read paths + every PV mount root (a
	// read-write PV must be readable too, so its dir joins the read allow).
	readExtra := append([]string{}, sp.GetExtraReadPaths()...)
	readExtra = append(readExtra, opts.ReadPaths...)
	readExtra = append(readExtra, opts.WritePaths...)
	// "/Library" is also what lets a pod read and exec the node's re-signed
	// shell copies (<InstallDir>/shadow, runtime Config.ShadowBinDir). That
	// dependency is made explicit by the Posture.ShadowBinDir allow below, so
	// narrowing this baseline cannot silently break every shell-wrapped pod.
	readPaths := dedupeSorted(append([]string{
		"/System",
		"/usr",
		"/bin",
		"/Library",
	}, readExtra...))
	// Write scope: extra write paths + the read-write PV mount roots.
	writePaths := dedupeSorted(append(append([]string{}, sp.GetExtraWritePaths()...), opts.WritePaths...))
	writeFiles := dedupeSorted(opts.WriteFiles)
	readFiles := dedupeSorted(append(append([]string{}, opts.ReadFiles...), opts.WriteFiles...))
	shadowDir := opts.Posture.ShadowBinDir
	if shadowDir != "" && (!filepath.IsAbs(shadowDir) || filepath.Clean(shadowDir) != shadowDir || shadowDir == "/") {
		return "", fmt.Errorf("%w: %q", ErrInvalidShadowBinDir, shadowDir)
	}
	credPaths := dedupeSorted(opts.ReadOnlyPaths)
	nestedWrite := nestedWritable(credPaths, opts.WritableMountPaths)
	roAncestors := readOnlyAncestors(dataVol, credPaths)
	deniedSockets := dedupeSorted(sp.GetDeniedUnixSocketPaths())
	// The semaphore prefix is derived and shape-checked before anything is
	// written, so a pod UID that yields no valid prefix fails the profile.
	semStanza := ""
	if opts.PodUID != "" {
		prefix, err := PosixSemPrefix(opts.PodUID)
		if err != nil {
			return "", err
		}
		if posixSemGrammarAccepted() {
			if semStanza, err = PosixSemStanza(prefix); err != nil {
				return "", err
			}
		}
	}
	processInfo, err := processInfoTier()
	if err != nil {
		return "", err
	}
	// Range-checked before anything is written, and unconditionally — a malformed
	// entry is the caller's bug whether or not this pod asked for network, and
	// reporting it only for networked pods would hide it until the first pod that
	// happens to set the flag.
	deniedPorts, err := DeniedLocalPorts(sp)
	if err != nil {
		return "", err
	}
	// The per-pod user dir links are validated with everything else, before a
	// line is written.
	userLinks, err := userDirLinks(opts.UserDirs, opts.PodUID)
	if err != nil {
		return "", err
	}
	if err := validateUserDirLinks(userLinks, protectedPrefixes); err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString(";; k3sm per-pod Seatbelt profile — GENERATED, do not edit.\n")
	b.WriteString(";; Default-deny; runs a native pod process at host paths (no chroot).\n")
	b.WriteString(";; Rule order is last-match-wins: OS/extra allows, THEN protected\n")
	b.WriteString(";; denies (so extra paths can't override them), THEN narrow re-allows.\n")
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	// system.sb supplies the dyld shared-cache mapping + mach bootstrap baseline.
	// critical: without it the process aborts (SIGABRT) during dynamic-linker init.
	b.WriteString("(import \"system.sb\")\n")

	b.WriteString("(allow process-exec*)\n")
	b.WriteString("(allow process-fork)\n")
	// Signals within the pod: a process may signal its own children and its own
	// process group, so a shell kills its job, a Python Pool terminates its
	// workers, and an in-pod supervisor stops what it started. Without these a
	// confined process can signal nothing but itself (measured: EPERM). Each pod
	// is its own session and process group (the supervisor spawns it with
	// POSIX_SPAWN_SETSID), so neither filter reaches another pod, the daemon or
	// a host process. The ceiling (measured on macOS 27): a direct child stays
	// reachable after it calls setsid or setpgid, and so does an orphan still in
	// the group, but a grandchild that left the group, including one orphaned
	// to launchd, is out of reach (EPERM). Pod teardown signals the group from
	// outside the sandbox and is unaffected. Never (target same-sandbox) and
	// never an unfiltered (allow signal): see shimSignal in shim.go and
	// TestNativeProfileAllowsSignalsWithinPod.
	b.WriteString(podSignal)
	b.WriteString(processInfo.rules())

	// --- allows (lowest precedence) ---------------------------------------
	b.WriteString(";; read: OS + frameworks + validated extra read paths.\n")
	b.WriteString("(allow file-read*\n")
	writeFirmlinkSubpaths(&b, readPaths)
	writeFirmlinkLiterals(&b, readFiles)
	b.WriteString("  (literal \"/dev/null\") (literal \"/dev/zero\")\n")
	b.WriteString("  (literal \"/dev/random\") (literal \"/dev/urandom\"))\n")
	if shadowDir != "" {
		b.WriteString(";; read: the node's re-signed shell copies (also under the /Library\n")
		b.WriteString(";; baseline above; explicit so narrowing that cannot break them).\n")
		b.WriteString(fmt.Sprintf("(allow file-read* (subpath %q))\n", shadowDir))
		// Apple's /bin/sh dispatcher readlinks /private/var/select/sh at
		// startup to choose the shell it re-execs, and prints "Error opening
		// /private/var/select/sh: Operation not permitted" into the pod's log
		// when the profile denies it (it then falls back and runs). With a
		// shadow set, every shell pod reaches the dispatcher somewhere (a
		// platform child, or an exec the interposer did not rewrite), so the
		// one metadata read readlink needs is granted, for that one literal
		// and nothing else under /private/var. Measured with sandbox-exec on
		// macOS 26: file-read-metadata on the link alone silences it.
		b.WriteString(";; metadata: the /bin/sh dispatcher's readlink of its selection link.\n")
		b.WriteString("(allow file-read-metadata (literal \"/private/var/select/sh\"))\n")
	}

	// System TLS configuration, read-only. LibreSSL (/usr/bin/curl and every
	// other client linked against the system libssl) opens its compiled-in
	// openssl.cnf at init and aborts the process ("Auto configuration failed")
	// when the profile denies it; the CA bundle (cert.pem) and certs/ sit beside
	// it. This is public system configuration that a Linux container image
	// carries in /etc/ssl anyway, and the files are world-readable, so the grant
	// adds no reach beyond the uid's Unix permissions. The paths are LibreSSL's
	// per-build compiled-in defaults on macOS 26, not an ABI —
	// TestPodProfileAllowsTheSystemTLSConfig is the canary. Both firmlink forms
	// are emitted because libsandbox matches the resolved /private/etc form.
	// The private-key subdirectory is denied in the protected tier below.
	b.WriteString(";; read: the system TLS configuration (openssl.cnf, the CA bundle,\n")
	b.WriteString(";; certs/) — public, world-readable; read-only.\n")
	b.WriteString("(allow file-read*\n")
	writeFirmlinkSubpaths(&b, []string{systemTLSConfigDir})
	b.WriteString("  )\n")

	// The /home lookup for a binary that does not load the path-rebase shim.
	// A pod whose HOME is a volume mount (/home/agent, linked in the data
	// volume to its PVC) reaches it through the shim, but git, xcrun and every
	// other platform or library-validated binary never load the shim (dyld
	// scrubs DYLD_*, or library validation refuses the dylib), so their
	// stat/access of $HOME/.gitconfig names the host /home. That is a symlink
	// to /System/Volumes/Data/home, and Seatbelt checks the link node itself
	// during the lookup: with no rule for it the answer was EPERM, which git
	// treats as fatal (exit 128), where ENOENT is a config it skips. Measured
	// with sandbox-exec on macOS 27. The grant is the one link node, metadata
	// only: no subpath, no data, and nothing under the target, which the
	// /System read already covers. /home is not a firmlink, so it has one
	// form. The binary still does not see the PVC at that path; see the
	// package doc for the GIT_CONFIG_GLOBAL advice.
	b.WriteString(";; metadata: the host /home link node, so a shimless binary's lookup of a\n")
	b.WriteString(";; mount-path HOME answers ENOENT, not EPERM. The link only, no subpath.\n")
	b.WriteString("(allow file-read-metadata (literal \"/home\"))\n")

	b.WriteString(";; write: validated extra write paths (+ /dev/null); the pod's own\n")
	b.WriteString(";; data volume is re-allowed below, after the protected denies.\n")
	b.WriteString("(allow file-write*\n")
	writeFirmlinkSubpaths(&b, writePaths)
	writeFirmlinkLiterals(&b, writeFiles)
	b.WriteString("  (literal \"/dev/null\"))\n")

	// Pseudo-terminals the pod allocates itself (podPTY): a TUI, an in-pod
	// terminal multiplexer or a session agent opens its own pair with
	// posix_openpt/openpty. Emitted in the allows tier; nothing later in the
	// profile names /dev, so tier order does not change its reach.
	b.WriteString(podPTY)

	if networkRequested(sp) {
		b.WriteString(networkStanza)
	} else {
		b.WriteString(";; network: default-deny (no allow-network).\n")
	}

	// GPU (allow_gpu): the Metal user-client opens, emitted in the allows tier like
	// every other grant, so the protected denies below still outrank it. See
	// metal.go for what the two class names are and why nothing else is granted.
	if sp.GetAllowGpu() {
		b.WriteString(metalStanza)
	}

	// Developer toolchain (xcode_toolchain_dir): read-only, emitted in the allows
	// tier right after the GPU stanza so the protected denies below still outrank
	// it. See xcode.go for what each path is for and what is deliberately not
	// granted.
	if xcodeDir != "" {
		b.WriteString(xcodeToolchainStanza(xcodeDir))
	}

	// POSIX named semaphores (opts.PodUID): this pod's own prefix only. Emitted
	// in the allows tier; nothing later in the profile names ipc operations, so
	// tier order does not change its reach. Left out when the host's libsandbox
	// does not compile it, which leaves semaphores denied. See posixsem.go.
	b.WriteString(semStanza)

	// --- AF_UNIX helper-socket denies (higher precedence than network allows) --
	// Pods share the runtime client's uid (the unprivileged _k3sm posture has no
	// per-pod uid isolation), so LOCAL_PEERCRED cannot keep a pod off the
	// privileged k3sm-netd helper socket — the Seatbelt deny is the only barrier.
	// Make it explicit: deny connect() to each helper socket path, after any
	// network allow so last-match-wins keeps it denied even for a networked pod.
	// Every container's resident shim socket lives under one static root
	// (ShimSubdir). A file deny does not stop connect(2), so the root gets its
	// own socket deny, a subpath in both firmlink forms: a pod reaches neither
	// its own shim nor a sibling pod's (cross-pod Exec/Signal).
	b.WriteString(";; AF_UNIX: deny connect() to every container's resident shim.\n")
	b.WriteString("(deny network-outbound\n")
	for _, form := range firmlinkForms(ShimRoot(filepath.Dir(podsRoot))) {
		b.WriteString(fmt.Sprintf("  (remote unix-socket (subpath %q))\n", form))
	}
	b.WriteString("  )\n")
	if len(deniedSockets) > 0 {
		b.WriteString(";; AF_UNIX: explicitly deny connect() to the privileged helper\n")
		b.WriteString(";; socket(s) — same-uid pods can't be kept off them any other way.\n")
		b.WriteString("(deny network-outbound\n")
		for _, p := range deniedSockets {
			for _, form := range firmlinkForms(p) {
				b.WriteString(fmt.Sprintf("  (remote unix-socket (literal %q))\n", form))
			}
		}
		b.WriteString("  )\n")
	}

	// --- loopback port denies (higher precedence than the network allows) -----
	// Only meaningful for a pod that was granted network: without the stanza above
	// (deny default) already refuses every dial, and emitting a redundant deny
	// would put a rule in the profile that nothing in it can be read against.
	// Emitted AFTER the stanza so last-match-wins keeps these ports denied while
	// the rest of the grant stands. Port-only by grammar, not by choice — see the
	// ceiling note on Generate and in network.go.
	if networkRequested(sp) && len(deniedPorts) > 0 {
		b.WriteString(";; loopback: deny outbound dials to the local listener port(s)\n")
		b.WriteString(";; the caller named — same-uid pods can't be kept off them\n")
		b.WriteString(";; any other way. `localhost` matches every host-owned address.\n")
		for _, port := range deniedPorts {
			b.WriteString(fmt.Sprintf("(deny network-outbound (remote ip \"localhost:%d\"))\n", port))
		}
	}

	// --- protected denies (higher precedence than the extra-path allows) --
	// Emitted after the allows so a caller's extra path can never override them.
	b.WriteString(";; PROTECTED: deny user homes, the secrets/state store, the shared\n")
	b.WriteString(";; pods root, the daemon-private reap stores and the control-plane\n")
	b.WriteString(";; and daemon-private trees (sibling dirs under the work-dir, named\n")
	b.WriteString(";; below) AND the node's container-log tree (every pod's output plus\n")
	b.WriteString(";; the symlink dir) — read+write, AFTER the allows so a caller's\n")
	b.WriteString(";; extra path (even an ancestor work-dir grant) can't win.\n")
	// Both name lists are RENDERED from the same slices resolvePosture denies
	// (ReapStoreSubdirs/DaemonTreeSubdirs) rather than written out here: a
	// hand-typed header is a second enumeration, and the day it drifts the
	// profile documents a protection it does not carry.
	writeCommentNameList(&b, "reap stores", ReapStoreSubdirs())
	writeCommentNameList(&b, "daemon trees", DaemonTreeSubdirs())
	writeCommentNameList(&b, "exposures root", []string{ExposeSubdir})
	writeCommentNameList(&b, "shared volume temp dir", []string{SharedVolumeTempSubdir})
	b.WriteString("(deny file-read* file-write*\n")
	b.WriteString("  (subpath \"/Users\"))\n")
	b.WriteString("(deny file-read* file-write*\n")
	b.WriteString("  (subpath \"/private/var/db\"))\n")
	// The conventional private-key location under the TLS configuration dir on
	// other systems; absent on stock macOS. Denied here, after every allow
	// (the TLS read grant and any caller ExtraReadPaths), so last-match-wins
	// keeps it unreachable whatever the allows tier names.
	b.WriteString(";; TLS private-key dir: never readable, whatever the allows name.\n")
	b.WriteString("(deny file-read* file-write*\n")
	writeFirmlinkSubpaths(&b, []string{systemTLSPrivateDir})
	b.WriteString("  )\n")
	b.WriteString("(deny file-read* file-write*\n")
	writeFirmlinkSubpaths(&b, workDirDenyRoots)
	b.WriteString("  )\n")
	// The dyld cryptex is denied write only: the dynamic linker must still read
	// the shared cache it holds, so denying read would SIGABRT every pod.
	b.WriteString(";; dyld cryptex: deny WRITE only (read is needed at link time).\n")
	b.WriteString("(deny file-write*\n")
	b.WriteString("  (subpath \"/System/Volumes/Preboot/Cryptexes\")\n")
	b.WriteString("  (subpath \"/System/Cryptexes\"))\n")

	// --- narrow re-allows (higher precedence than the protected denies) ---
	b.WriteString(";; re-allow the dyld closure cache read the /private/var/db deny clobbers.\n")
	b.WriteString("(allow file-read*\n")
	b.WriteString("  (subpath \"/private/var/db/dyld\"))\n")
	b.WriteString(";; re-allow THIS pod's own data volume (under the denied pods root).\n")
	b.WriteString("(allow file-read* file-write*\n")
	writeFirmlinkSubpaths(&b, []string{dataVol})
	b.WriteString("  )\n")
	if len(exposePaths) > 0 {
		b.WriteString(";; re-allow THIS pod's own exposure volumes (under the denied exposures root).\n")
		b.WriteString("(allow file-read* file-write*\n")
		writeFirmlinkSubpaths(&b, exposePaths)
		b.WriteString("  )\n")
		// The leaf directory itself is the grant boundary: runtimed set its
		// 0700 mode and the receiving account's ACL entry, and the pod runs as
		// the same uid as the directory's owner. Without this a pod could open
		// its leaf to every local account (chmod 0777) or re-add an entry a
		// revoke removed. Unlink and create are denied on the leaf node too: the
		// pod owns the 0711 <ns>/<pod> parent, so without them it could rmdir
		// the leaf and mkdir a fresh 0777 one with no ACL, or put a symlink in
		// its place. What the pod creates below the leaf stays its own.
		b.WriteString(";; keep THIS pod's exposure directories in place, with their own mode, ACL, flags and owner as runtimed set them.\n")
		b.WriteString("(deny file-write-unlink file-write-create file-write-mode file-write-acl file-write-flags file-write-owner\n")
		writeFirmlinkLiterals(&b, exposePaths)
		b.WriteString("  )\n")
	}
	shareFiles, shareSockets := hostShareStanza(shares)
	b.WriteString(shareFiles)
	b.WriteString(shareSockets)

	// The stat-walk grant for every subtree re-allowed above. A tool that
	// canonicalizes its working directory — swift-driver and swift-frontend do,
	// via chdir+realpath — stats each ancestor of the cwd in turn, and under the
	// protected denies those ancestors are <podsRoot> and <podsRoot>/<id>, which
	// sit INSIDE (deny file-read* file-write* (subpath <podsRoot>)). Without this
	// the pod's own volume is readable while nothing can descend to it: a confined
	// swiftc (Swift 6.3.x / Command Line Tools 27.0) aborted with "unable to set
	// working directory: <dataVol>" after a `deny file-read-metadata /private`,
	// and hand-patching exactly these literals into the rendered profile made the
	// same compile succeed.
	//
	// Two things separate it from the xcode stanza's otherwise identical ancestor
	// grant, and both are why it cannot simply be emitted there:
	//
	//   - TIER. The xcode grant sits in the allows, because nothing denies
	//     /Applications. These ancestors are under the protected denies, so the
	//     grant must be emitted AFTER them or last-match-wins erases it.
	//   - FIRMLINK DUAL-FORMING. A developer dir is never under /var,/tmp,/etc, so
	//     the xcode walk has one form per path. A pods root under /var/lib/k3sm has
	//     two, and only the /private one is what libsandbox matches — it is the
	//     form that yields the bare /private literal the denial named.
	//
	// Narrow by construction: file-read-metadata only (stat, never open or
	// readdir), and one (literal …) per node — never a (subpath …), which on
	// <podsRoot> would hand this pod every sibling pod's tree. The guard keeps an
	// empty set from rendering a filterless (allow file-read-metadata), which
	// would grant metadata on the whole filesystem.
	reallowed := append([]string{dataVol}, opts.WritePaths...)
	reallowed = append(reallowed, opts.ReadPaths...)
	reallowed = append(reallowed, readFiles...)
	reallowed = append(reallowed, viewPaths...)
	reallowed = append(reallowed, exposePaths...)
	for _, sh := range shares {
		reallowed = append(reallowed, sh.Path)
	}
	if ancestors := ancestorMetadataPaths(reallowed); len(ancestors) > 0 {
		b.WriteString(";; existence only: the strict ancestors of every re-allowed subtree, so a\n")
		b.WriteString(";; stat-walk (chdir/realpath canonicalization — swift-driver, swift-frontend)\n")
		b.WriteString(";; can descend to it. Metadata on directories, one literal per node: never a\n")
		b.WriteString(";; subpath (a subpath on the pods root would reach every sibling pod), never\n")
		b.WriteString(";; file-read-data (no listing).\n")
		b.WriteString("(allow file-read-metadata\n")
		for _, a := range ancestors {
			b.WriteString(fmt.Sprintf("  (literal %q)\n", a))
		}
		b.WriteString("  )\n")
	}

	// --- per-pod Darwin user dir links (metadata on two literals) ----------
	// After the protected denies, like the ancestors above; the links are
	// validated against the protected set, so this can re-open nothing.
	b.WriteString(userDirLinkStanza(userLinks))

	// --- credential read-only sub-scope (highest precedence) --------------
	// last, so this file-write* deny wins even though the credential lives inside
	// the writable data volume just re-allowed above: a pod can read its mounted
	// secret / SA-token but cannot overwrite it.
	if len(credPaths) > 0 {
		b.WriteString(";; credentials (secrets / SA-token): read-only sub-scope, emitted\n")
		b.WriteString(";; LAST so the write-deny wins inside the writable data volume.\n")
		b.WriteString("(allow file-read*\n")
		writeFirmlinkSubpaths(&b, credPaths)
		b.WriteString("  )\n")
		b.WriteString("(deny file-write*\n")
		writeFirmlinkSubpaths(&b, credPaths)
		b.WriteString("  )\n")
	}
	// A writable mount nested under a read-only one gets its write back after
	// the deny above (last match wins).
	if len(nestedWrite) > 0 {
		b.WriteString(";; writable mounts nested under a read-only mount: re-allowed after its deny.\n")
		b.WriteString("(allow file-write*\n")
		writeFirmlinkSubpaths(&b, nestedWrite)
		b.WriteString("  )\n")
	}
	// The directories between the data volume and a read-only mount: their own
	// entries may not be renamed or removed, or the pod could move the mount
	// aside and write its files at the new path. A literal covers the entry
	// alone, so the pod still creates siblings inside them.
	if len(roAncestors) > 0 {
		b.WriteString(";; ancestors of the read-only mounts: not renamed or removed.\n")
		b.WriteString("(deny file-write*\n")
		for _, a := range roAncestors {
			for _, form := range firmlinkForms(a) {
				b.WriteString(fmt.Sprintf("  (literal %q)\n", form))
			}
		}
		b.WriteString("  )\n")
	}

	// --- read-write volume roots: the entry stays in place -----------------
	// After every write allow above, so none of them re-opens it. The subpath
	// allow covers the root's own entry too, and the claim outlives the pod, so
	// the path must keep naming the same directory. A literal covers the entry
	// alone: everything inside stays writable, and so do the root's own mode,
	// owner, flags, ACL, xattrs and times, which workloads set on a volume root.
	// A rename is an unlink at its source and a create at its target, so these
	// two operations cover moving the root away and moving something onto it.
	if pvRoots := dedupeSorted(append(append([]string{}, opts.WritePaths...), opts.WriteFiles...)); len(pvRoots) > 0 {
		b.WriteString(";; read-write volume roots: the directory entry itself is not removed,\n")
		b.WriteString(";; renamed or re-created; everything inside it stays writable.\n")
		b.WriteString("(deny file-write-unlink file-write-create\n")
		writeFirmlinkLiterals(&b, pvRoots)
		b.WriteString("  )\n")
	}

	// --- artifact views: read one view, never write, exec or map it executable --
	// After the protected denies, so the read grant is not voided by the deny on
	// the views root; the write deny is the last file rule before the keystore denies
	// (only the bundled-service Mach rules, which name no path, sit between them).
	if len(viewPaths) > 0 {
		b.WriteString(";; artifact views (image volumes): read this pod's views only, emitted\n")
		b.WriteString(";; after the views-root deny; no exec, no executable mapping (hygiene\n")
		b.WriteString(";; for data, not a boundary), and the write deny LAST.\n")
		b.WriteString("(allow file-read*\n")
		writeFirmlinkSubpaths(&b, viewPaths)
		b.WriteString("  )\n")
		b.WriteString("(deny process-exec* file-map-executable\n")
		writeFirmlinkSubpaths(&b, viewPaths)
		b.WriteString("  )\n")
		b.WriteString("(deny file-write*\n")
		writeFirmlinkSubpaths(&b, viewPaths)
		b.WriteString("  )\n")
	}

	// --- bundled XPC services: deny the class system.sb allows, then re-allow the
	// one service a GPU pod's Metal compile needs (metal.go). The exec-shim applies a
	// profile carrying this deny unchanged (nativepolicy.ForApplication), so the
	// re-allow survives; neither rule names a path, so neither can re-open a file.
	b.WriteString(nativepolicy.DenyBundledServices)
	if sp.GetAllowGpu() {
		b.WriteString(metalCompilerServiceAllow)
	}

	// --- keystore denies (the last rule: nothing below can re-open them) ---
	b.WriteString(keystoreDenyStanza(keystoreRoots(filepath.Dir(podsRoot), opts.Posture.DataRoot, opts.Posture.StateDir)))

	out := b.String()
	// self-check the network grant against what sp asked for, before the profile
	// escapes: the emitted stanza is the one artifact ValidateNetworkScope pins, so
	// an edit that widens, narrows, or reorders it fails here — at generation, with
	// the pod named — rather than at sandbox_apply, where a non-compiling stanza
	// takes down every networked pod on the node one create at a time.
	//
	// The host-share socket stanza is AF_UNIX connects to literal node-admitted
	// paths, not IP networking, so it is checked on its own shape and left out
	// of the network-scope check, which would read it as an unrequested allow.
	if err := checkHostShareSocketStanza(shareSockets); err != nil {
		return "", err
	}
	if err := ValidateNetworkScope(sp, strings.Replace(out, shareSockets, "", 1)); err != nil {
		return "", err
	}
	return out, nil
}

// resolvePosture validates p.WorkDir and p.PodLogsDir and returns the pods root (<WorkDir>/pods —
// the bound Generate holds the data volume to), the work-dir-derived denied
// roots (that pods-root, the daemon-private reap stores named by
// ReapStoreSubdirs, and the control-plane and daemon-private trees named by
// DaemonTreeSubdirs — all read+write denied with firmlink forms by
// Generate) and the ordered protected-prefix
// deny-set (those roots plus the fixed system subtrees). The pods root is
// returned explicitly rather than read back out of the deny-root slice by index,
// so the data-volume bound and the deny it is carved out of cannot drift. An
// empty WorkDir
// falls back to DefaultWorkDir; a non-empty WorkDir must be absolute and clean
// (ErrInvalidWorkDir) and — when p.Home is set — must reside under Home
// (ErrWorkDirEscapesHome). The Posture VIP fields are not consumed here: since
// they render no SBPL (see the AllowNetwork stanza in Generate) and exist
// only for the DNS env/status plumbing.
func resolvePosture(p Posture) (podsRoot string, workDirDenyRoots []string, protectedPrefixes []string, err error) {
	workDir := p.WorkDir
	if workDir == "" {
		workDir = DefaultWorkDir
	} else {
		if !filepath.IsAbs(workDir) {
			return "", nil, nil, fmt.Errorf("%w: %q is not absolute", ErrInvalidWorkDir, workDir)
		}
		if workDir == "/" {
			return "", nil, nil, fmt.Errorf("%w: %q is the filesystem root", ErrInvalidWorkDir, workDir)
		}
		if filepath.Clean(workDir) != workDir {
			return "", nil, nil, fmt.Errorf("%w: %q is not a clean path", ErrInvalidWorkDir, workDir)
		}
	}
	if p.Home != "" {
		home := filepath.Clean(p.Home)
		if !isUnder(workDir, home) {
			return "", nil, nil, fmt.Errorf("%w: %q is not under %q", ErrWorkDirEscapesHome, workDir, home)
		}
	}
	podsRoot = filepath.Join(workDir, "pods")
	// The daemon-private reap stores: a record here drives a root-privileged kill
	// (podreap's kill(-pgid), vmreap's helper SIGKILL + the RemoveAll of the
	// record's run dir), so a confined pod must never be able to write — or read
	// — them. Single-sourced with pkg/runtime and the vm backend via
	// ReapStoreSubdirs.
	workDirDenyRoots = []string{podsRoot}
	for _, sub := range ReapStoreSubdirs() {
		workDirDenyRoots = append(workDirDenyRoots, filepath.Join(workDir, sub))
	}
	// The control-plane and daemon-private siblings. They go in
	// workDirDenyRoots — not in systemProtectedPrefixes — because the fixed list
	// holds absolute literals, so a /var/lib/k3sm entry there would guard nothing
	// on a daemon whose work-dir lives under its home.
	//
	// Be precise about the other list, because the difference decides where a
	// future prefix belongs: systemProtectedPrefixes members are emitted as
	// denies too — but each by a hand-written line in Generate, not by iterating
	// the slice. Only workDirDenyRoots is rendered by iteration
	// (writeFirmlinkSubpaths). So adding a member there gets validation plus an
	// emitted deny for free; adding one to the fixed list gets validation only
	// until you also write its emit line. (RunSubdir is the live example: it is
	// pinned in both forms — see systemProtectedPrefixes.)
	//
	// <WorkDir>/storage is deliberately not among them: it is the parent of every
	// pod's legitimate PVC dir and the denies are emitted after the PV allows, so
	// denying it would clobber every legitimate opts.WritePaths grant. The cost is
	// explicit — a caller-supplied extra path AT <WorkDir>/storage stays reachable,
	// which an emitted deny-list structurally cannot express.
	//
	// ProfileSubdir (<WorkDir>/sbpl) is in the same tier and is the sharpest of
	// them: it holds the per-pod Seatbelt profiles the exec-shim reads BEFORE it
	// applies the sandbox, so write access there is a sandbox-substitution
	// primitive — a pod able to rewrite a staged profile chooses the confinement
	// the next pod runs under. Single-sourced with the staging code and the
	// startup sweep via sandbox.ProfileSubdir.
	//
	// The membership of the set is DaemonTreeSubdirs' to state, not this
	// function's: the same list renders the ";; PROTECTED:" header comment in
	// Generate, so a tree can never be denied without being named or named
	// without being denied.
	for _, sub := range DaemonTreeSubdirs() {
		workDirDenyRoots = append(workDirDenyRoots, filepath.Join(workDir, sub))
	}
	// The shared replacement directory of the volume the pods live on.
	// /var/lib/k3sm is its own APFS volume on a node, and Foundation stages an
	// atomic write to a file on a volume other than the user temp dir's in
	// <volume root>/.TemporaryItems/folders.<uid>: one directory per uid, so
	// every pod of the node running as _k3sm would share it, a cross-pod
	// channel. It is denied outright, never granted per uid. The runtime points
	// the path-rebase shim at a path in the pod's own tree instead, where it
	// does not exist, and Foundation then stages beside the file. Without the
	// shim (a platform binary, an explicit DYLD_INSERT_LIBRARIES) the write
	// fails with EPERM: the deny is the enforcement, and it must stay so.
	//
	// <WorkDir>/.TemporaryItems is denied whatever the posture says, which is
	// the real directory when the work-dir is the volume's mount point (the
	// default node). WorkVolume names the mount point when it is not, so the
	// deny lands on the directory Foundation really uses. Here, rather than in
	// DaemonTreeSubdirs, because no daemon creates or owns it.
	workDirTemp := filepath.Join(workDir, SharedVolumeTempSubdir)
	workDirDenyRoots = append(workDirDenyRoots, workDirTemp)
	if err := checkWorkVolume(p.WorkVolume); err != nil {
		return "", nil, nil, err
	}
	// statfs spells the default node's mount point /private/var/lib/k3sm and the
	// work-dir is /var/lib/k3sm: the same directory, already denied in both
	// forms, so it adds nothing and the profile does not drift.
	if volTemp, ok := SharedVolumeTempDir(p.WorkVolume); ok && !rendersDenied(workDirDenyRoots, volTemp) {
		workDirDenyRoots = append(workDirDenyRoots, volTemp)
	}
	// The socket + key dir also in its absolute form, when the work-dir is not the
	// default. The wireguard mesh private key is written at a hard-coded absolute
	// path (the installer passes a fixed --mesh-key-dir under DefaultWorkDir/run),
	// so unlike everything else here it does not move with runtimed's work-dir: on
	// a daemon whose work-dir lives under its home, the relative form alone would
	// guard an empty sibling while the private key stayed grantable as a
	// caller-supplied extra path. Appending it here rather than to the fixed list
	// is what gets it both the validation and the emitted deny (see the note
	// above); the conditional keeps the default posture from emitting it twice.
	if absRun := DefaultWorkDir + "/" + RunSubdir; filepath.Join(workDir, RunSubdir) != absRun {
		workDirDenyRoots = append(workDirDenyRoots, absRun)
	}
	// The container-log tree, both halves. They join this slice rather than
	// systemProtectedPrefixes for the reason the paragraph above gives: only
	// this slice is RENDERED by iteration, so a member here gets its emitted
	// deny (in both firmlink forms — /var/log/pods resolves to
	// /private/var/log/pods, and a deny written only against the firmlink fails
	// OPEN) as well as its validation. PodLogsDir additionally could not live in
	// the fixed list at all: it is configured per node.
	podLogsDir, err := resolvePodLogsDir(p.PodLogsDir)
	if err != nil {
		return "", nil, nil, err
	}
	workDirDenyRoots = append(workDirDenyRoots, podLogsDir, ContainerLogSymlinkDir)
	// The status record's real location, when the caller named one. It adds to the
	// <WorkDir>/status deny above and never replaces it, and the same joined path
	// adds nothing, so a node whose data root is its work-dir keeps its profile
	// byte for byte (a changed profile refuses every re-attach as drift).
	statusDir, err := resolveStatusRecordDir(p.StatusRecordDir, podsRoot)
	if err != nil {
		return "", nil, nil, err
	}
	if statusDir != "" && statusDir != filepath.Join(workDir, StatusSubdir) {
		workDirDenyRoots = append(workDirDenyRoots, statusDir)
	}
	// The control-plane secrets' real location, under the same two rules: the
	// <WorkDir> denies above stay, and a tree already denied adds nothing. That
	// covers a data root equal to <WorkDir> and a state dir with a default leaf,
	// so both render the profile the node had before (a changed profile refuses
	// every re-attach as drift; the keystore stanza dedupes the same way, see
	// keystoreRoots). The list is DataRootDenyTrees, the one the caller's
	// resolved-path check walks.
	dataRoot, err := resolveDataRoot(p.DataRoot, podsRoot)
	if err != nil {
		return "", nil, nil, err
	}
	stateDir, err := resolveStateDir(p.StateDir, podsRoot)
	if err != nil {
		return "", nil, nil, err
	}
	var unrendered []string
	// The exposures roots join the DataRoot trees under the same rules: a
	// spelling already rendered adds no line. A pod's own leaves are re-allowed
	// after the protected denies (GenerateOptions.ExposePaths).
	trees := append(DataRootDenyTrees(dataRoot, stateDir), exposeRoots(workDir, dataRoot)...)
	for _, tree := range trees {
		if !rendersDenied(workDirDenyRoots, tree) {
			workDirDenyRoots = append(workDirDenyRoots, tree)
		} else if !slices.Contains(workDirDenyRoots, tree) {
			// Another spelling of a rendered tree (its /private form): no new
			// line, since the deny already matches it. It still joins the
			// protected set, which underAnyForm makes redundant but harmless.
			unrendered = append(unrendered, tree)
		}
	}
	// Pin every work-dir root into the protected deny-set so a caller's extra
	// path can never reach a sibling pod, the reap store, or a control-plane
	// tree, then keep the fixed system subtrees.
	protectedPrefixes = append(append(append([]string{}, workDirDenyRoots...), unrendered...), systemProtectedPrefixes...)
	return podsRoot, workDirDenyRoots, protectedPrefixes, nil
}

// ValidatePodLogsDir reports whether dir is a usable container-log root,
// returning it unchanged when it is. It is exported so the daemon can refuse a
// bad value ONCE at startup rather than once per pod at profile generation: the
// check is the same one Generate applies, asked early.
func ValidatePodLogsDir(dir string) (string, error) { return resolvePodLogsDir(dir) }

// resolvePodLogsDir validates the node's container-log root, defaulting an empty
// value to DefaultPodLogsDir exactly as the work-dir defaults — so the zero
// Posture stays usable, which is what its own doc promises and what every
// generator test relies on. The REQUIREMENT lives one tier up, in the daemon's
// own Config (runtime.New refuses an empty value), where refusing is meaningful:
// there the node knows where its logs are, and inheriting upstream's literal
// would emit a deny for a directory it does not use.
func resolvePodLogsDir(dir string) (string, error) {
	if dir == "" {
		return DefaultPodLogsDir, nil
	}
	switch {
	case !filepath.IsAbs(dir):
		return "", fmt.Errorf("%w: %q is not absolute", ErrInvalidPodLogsDir, dir)
	case dir == "/":
		return "", fmt.Errorf("%w: %q is the filesystem root", ErrInvalidPodLogsDir, dir)
	case filepath.Clean(dir) != dir:
		return "", fmt.Errorf("%w: %q is not a clean path", ErrInvalidPodLogsDir, dir)
	}
	return dir, nil
}

// ValidateStatusRecordDir reports whether dir can be a Posture.StatusRecordDir on
// a node with this runtime work-dir (empty workDir means DefaultWorkDir). It is
// exported so the daemon can refuse a bad value once at startup rather than once
// per pod: the check is the one Generate applies, asked early.
func ValidateStatusRecordDir(dir, workDir string) error {
	if workDir == "" {
		workDir = DefaultWorkDir
	}
	_, err := resolveStatusRecordDir(dir, filepath.Join(workDir, "pods"))
	return err
}

// DataRootDenySubdirs returns the data-root-relative trees Posture.DataRoot denies,
// so the check that the denies can match (k3sm's startup check) walks the same list
// the profile renders. The returned slice is freshly allocated, so a caller cannot
// mutate the deny-set by holding on to it.
func DataRootDenySubdirs() []string {
	return []string{ServerSubdir, AgentSubdir}
}

// DataRootDenyTrees returns the absolute trees Posture.DataRoot and
// Posture.StateDir deny: the DataRootDenySubdirs children of dataRoot, then
// stateDir unless it is one of them. Either argument may be empty, and adds
// nothing then. It is the list Generate denies for the two fields (a member whose
// firmlink forms are already rendered adds no line), so the caller's check that
// each deny can match (each path is its own resolved path) walks exactly what the
// profile denies. The values are joined
// lexically and not validated here: ValidateDataRoot and ValidateStateDir do
// that. The returned slice is freshly allocated.
func DataRootDenyTrees(dataRoot, stateDir string) []string {
	var trees []string
	if dataRoot != "" {
		for _, sub := range DataRootDenySubdirs() {
			trees = append(trees, filepath.Join(dataRoot, sub))
		}
	}
	if stateDir != "" && !slices.Contains(trees, stateDir) {
		trees = append(trees, stateDir)
	}
	return trees
}

// rendersDenied reports whether every firmlink form of p is already a form of a
// member of roots, so appending p would only repeat (subpath ...) lines.
func rendersDenied(roots []string, p string) bool {
	have := make(map[string]bool)
	for _, r := range roots {
		for _, form := range firmlinkForms(r) {
			have[form] = true
		}
	}
	for _, form := range firmlinkForms(p) {
		if !have[form] {
			return false
		}
	}
	return true
}

// ValidateStateDir reports whether dir can be a Posture.StateDir on a node with
// this runtime work-dir (empty workDir means DefaultWorkDir). It is exported so
// the daemon can refuse a bad value once at startup rather than once per pod: the
// check is the one Generate applies, asked early.
func ValidateStateDir(dir, workDir string) error {
	if workDir == "" {
		workDir = DefaultWorkDir
	}
	_, err := resolveStateDir(dir, filepath.Join(workDir, "pods"))
	return err
}

// resolveStateDir validates a Posture.StateDir. Empty is not an error and returns
// "": the field's documented unset state, which adds no deny. A pods root at or
// under the state dir is refused for the reason resolveDataRoot gives.
//
// Both containment tests compare every firmlink spelling of each side
// (underAnyForm), because the k3sm caller hands over a resolved /private path
// while the work-dir is often its /var spelling: lexically /private/var/lib is
// no ancestor of /var/lib/k3sm/pods, yet it is the same directory.
func resolveStateDir(dir, podsRoot string) (string, error) {
	if err := checkDenyDir(dir, podsRoot, ErrInvalidStateDir); err != nil {
		return "", err
	}
	if dir == "" {
		return "", nil
	}
	if underAnyForm(dir, podsRoot) {
		return "", fmt.Errorf("%w: %q is at or under the pods root %q", ErrInvalidStateDir, dir, podsRoot)
	}
	if underAnyForm(podsRoot, dir) {
		return "", fmt.Errorf("%w: the pods root %q is at or under %q", ErrInvalidStateDir, podsRoot, dir)
	}
	// The artifact view allows (validateArtifactViews: views directly under
	// <WorkDir>/artifacts) are emitted after the protected deny, and last match
	// wins, so a view at or under the state dir would re-open it, and a state
	// dir at or under the views root could be inside a view. Either overlap is
	// refused rather than left to the views a pod happens to be granted.
	views := filepath.Join(filepath.Dir(podsRoot), ArtifactViewsSubdir)
	if underAnyForm(dir, views) || underAnyForm(views, dir) {
		return "", fmt.Errorf("%w: %q overlaps the artifact views root %q", ErrInvalidStateDir, dir, views)
	}
	return dir, nil
}

// underAnyForm reports whether some spelling of path is at or under some
// spelling of prefix (comparisonForms), comparing path segments without regard
// to case (underFold). The answer then does not depend on which
// spelling of /var, /tmp or /etc either side was written in, nor on its case:
// the default macOS volume is case-insensitive APFS, and libsandbox matches a
// deny string against it case-insensitively too, so /opt/K3SM/pods is the
// /opt/k3sm/pods tree there. On a case-sensitive volume the fold only refuses
// more than it must, which is the fail-closed direction for every caller: each
// uses a true answer to refuse.
//
// Unicode normalization is not folded: the standard library has no normaliser,
// so an NFD spelling of an NFC prefix is not seen as under it. Both are assumed
// already filepath.Clean'd.
func underAnyForm(path, prefix string) bool {
	for _, p := range comparisonForms(path) {
		for _, pre := range comparisonForms(prefix) {
			if underFold(p, pre) {
				return true
			}
		}
	}
	return false
}

// comparisonForms returns the cleaned p and its other firmlink spelling, for
// comparison only: /VAR/lib gains /private/VAR/lib, and /PRIVATE/var/lib gains
// /var/lib. Unlike firmlinkForms it matches the /var, /tmp and /etc heads (and
// the /private head before them) case-insensitively on a segment boundary and
// maps in both directions, so underAnyForm pairs every spelling of either side.
// firmlinkForms stays byte-wise and one-way because it also renders the
// profile's (subpath ...) lines, and a node's rendered profile must not move.
func comparisonForms(p string) []string {
	p = filepath.Clean(p)
	for _, fl := range macOSFirmlinks {
		if underFold(p, fl) {
			return []string{p, "/private" + p}
		}
		if underFold(p, "/private"+fl) {
			// p is "/<private>/<head>[/rest]"; drop the first segment as written.
			return []string{p, p[strings.Index(p[1:], "/")+1:]}
		}
	}
	return []string{p}
}

// underFold is isUnder with each path segment compared by strings.EqualFold, so
// the prefix ends on a segment boundary: /opt/CPX is not under /opt/cp. Both are
// assumed already filepath.Clean'd.
func underFold(path, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	ps, pres := strings.Split(path, "/"), strings.Split(prefix, "/")
	if len(ps) < len(pres) {
		return false
	}
	for i, seg := range pres {
		if !strings.EqualFold(ps[i], seg) {
			return false
		}
	}
	return true
}

// ValidateDataRoot reports whether dir can be a Posture.DataRoot on a node with
// this runtime work-dir (empty workDir means DefaultWorkDir). It is exported so the
// daemon can refuse a bad value once at startup rather than once per pod: the check
// is the one Generate applies, asked early.
func ValidateDataRoot(dir, workDir string) error {
	if workDir == "" {
		workDir = DefaultWorkDir
	}
	_, err := resolveDataRoot(dir, filepath.Join(workDir, "pods"))
	return err
}

// resolveDataRoot validates a Posture.DataRoot. Empty is not an error and returns
// "": the field's documented unset state, which adds no deny.
//
// A pods root inside a denied child is refused because the deny would cover the
// runtime's own tree: the data volume is re-allowed after it, but every PV grant
// under the work-dir would fail validation, pod by pod, for a reason the node's
// configuration decided at startup.
func resolveDataRoot(dir, podsRoot string) (string, error) {
	if err := checkDenyDir(dir, podsRoot, ErrInvalidDataRoot); err != nil {
		return "", err
	}
	if dir == "" {
		return "", nil
	}
	for _, sub := range DataRootDenySubdirs() {
		if denied := filepath.Join(dir, sub); underAnyForm(podsRoot, denied) {
			return "", fmt.Errorf("%w: the pods root %q is at or under %q", ErrInvalidDataRoot, podsRoot, denied)
		}
	}
	// The keystore denies are the profile's last rule, so a pods root under a
	// keystore name would be denied to every pod, its own volume included.
	if underKeystoreName(podsRoot, dir) {
		return "", fmt.Errorf("%w: the pods root %q is under a %s name of %q", ErrInvalidDataRoot, podsRoot, keystorepaths.DataRootPrefix, dir)
	}
	return dir, nil
}

// resolveStatusRecordDir validates a Posture.StatusRecordDir. Empty is not an
// error and returns "": the field's documented unset state, which adds no deny.
func resolveStatusRecordDir(dir, podsRoot string) (string, error) {
	if err := checkDenyDir(dir, podsRoot, ErrInvalidStatusRecordDir); err != nil {
		return "", err
	}
	return dir, nil
}

// checkDenyDir refuses, with sentinel, a set directory a protected-tier deny cannot
// honestly be written from. An empty dir passes: each field documents its unset
// state.
//
// The quoting check is an identity test rather than a list of bad characters.
// Every path reaches the profile through %q, which rewrites a quote, a backslash,
// a control byte, a non-printable rune or invalid UTF-8 into a Go escape. SBPL's
// own string syntax does not promise to read those back as the same bytes, so a
// value %q would change is a deny on some other path, or no deny at all. Printable
// non-ASCII passes because %q leaves its bytes alone; the deny then matches those
// bytes, in the Unicode normalization form the caller wrote them in.
//
// The pods-root bound exists because the pod's data volume, which lives under
// that root, is re-allowed after the protected denies and last match wins. A
// directory there could be re-opened by a pod whose volume contains it. It
// compares every firmlink spelling and case (underAnyForm).
func checkDenyDir(dir, podsRoot string, sentinel error) error {
	switch {
	case dir == "":
		return nil
	case strconv.Quote(dir) != `"`+dir+`"`:
		return fmt.Errorf("%w: %q cannot be carried in a profile string unchanged", sentinel, dir)
	case !filepath.IsAbs(dir):
		return fmt.Errorf("%w: %q is not absolute", sentinel, dir)
	case dir == "/":
		return fmt.Errorf("%w: %q is the filesystem root", sentinel, dir)
	case filepath.Clean(dir) != dir:
		return fmt.Errorf("%w: %q is not a clean path", sentinel, dir)
	case underAnyForm(dir, podsRoot):
		return fmt.Errorf("%w: %q is at or under the pods root %q", sentinel, dir, podsRoot)
	}
	return nil
}

// validateArtifactViews returns views sorted and de-duplicated, refusing any
// entry that is not exactly <workDir>/<ArtifactViewsSubdir>/<hex64>/<hex64>
// (absolute and clean, compared lexically) with ErrInvalidArtifactView.
func validateArtifactViews(workDir string, views []string) ([]string, error) {
	root := filepath.Join(workDir, ArtifactViewsSubdir)
	for _, v := range views {
		if !filepath.IsAbs(v) || filepath.Clean(v) != v || !strictlyUnder(v, root) {
			return nil, fmt.Errorf("%w: %q is not under %q", ErrInvalidArtifactView, v, root)
		}
		parts := strings.Split(strings.TrimPrefix(v, root+string(filepath.Separator)), string(filepath.Separator))
		if len(parts) != 2 || !isHex64(parts[0]) || !isHex64(parts[1]) {
			return nil, fmt.Errorf("%w: %q is not %s/<manifest>/<paths>", ErrInvalidArtifactView, v, root)
		}
	}
	return dedupeSorted(views), nil
}

// exposeRoots returns the exposures roots a profile denies: <workDir>/expose,
// and <dataRoot>/expose when a data root is set and differs from workDir. The
// runtime keeps exposures under the data root when it has one, else under its
// work dir; denying both keeps the deny right whichever it is.
func exposeRoots(workDir, dataRoot string) []string {
	roots := []string{filepath.Join(workDir, ExposeSubdir)}
	if dataRoot != "" && dataRoot != workDir {
		roots = append(roots, filepath.Join(dataRoot, ExposeSubdir))
	}
	return roots
}

// validateExposePaths returns leaves sorted and de-duplicated, refusing any
// entry that is not absolute, clean, carried by a profile string unchanged and
// exactly three components below one of roots (ErrInvalidExposePath).
func validateExposePaths(roots, leaves []string) ([]string, error) {
	for _, p := range leaves {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || strconv.Quote(p) != `"`+p+`"` {
			return nil, fmt.Errorf("%w: %q is not an absolute, clean path", ErrInvalidExposePath, p)
		}
		ok := false
		for _, root := range roots {
			if !strictlyUnder(p, root) {
				continue
			}
			parts := strings.Split(strings.TrimPrefix(p, root+string(filepath.Separator)), string(filepath.Separator))
			ok = len(parts) == 3
			break
		}
		if !ok {
			return nil, fmt.Errorf("%w: %q is not <exposures root>/<namespace>/<pod>/<volume> under %q", ErrInvalidExposePath, p, roots)
		}
	}
	return dedupeSorted(leaves), nil
}

// isHex64 reports whether s is 64 lowercase hex digits (a hex sha256).
func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validateExtraPaths rejects any path in groups that is at or under a protected
// prefix, returning ErrProtectedPath. The pod's own data volume (dataVol) is
// always permitted (it is re-allowed by Generate). Non-absolute paths and "/" are
// rejected — a relative or whole-filesystem grant is never intended.
//
// The protected test is underAnyForm, so an allow spelled in the other firmlink
// form or another case cannot slip under a deny it names the same directory as;
// the allows emitted after the protected denies (the credential scope, the
// artifact views) would otherwise re-open it. The data-volume carve-out stays a
// byte match on purpose: widening it by case would let a case-sensitive volume
// grant another pod's tree, so another spelling of the pod's own volume is
// refused instead (fail closed).
func validateExtraPaths(dataVol string, protectedPrefixes []string, groups ...[]string) error {
	cleanData := filepath.Clean(dataVol)
	for _, g := range groups {
		for _, raw := range g {
			p := filepath.Clean(raw)
			if p == "" || p == "." {
				continue
			}
			if !filepath.IsAbs(p) {
				return fmt.Errorf("%w: %q is not absolute", ErrProtectedPath, raw)
			}
			if p == "/" {
				return fmt.Errorf("%w: %q grants the entire filesystem", ErrProtectedPath, raw)
			}
			if isUnder(p, cleanData) {
				continue // the pod's own dir is always allowed
			}
			for _, pre := range protectedPrefixes {
				if underAnyForm(p, pre) {
					return fmt.Errorf("%w: %q is under protected %q; relocate the runtime root off this prefix with the k3sm server --pod-root flag", ErrProtectedPath, raw, pre)
				}
			}
		}
	}
	return nil
}

// validateReadOnlyScope refuses a read-only sub-scope path that contains a
// protected tree. validateExtraPaths refuses a path UNDER a protected prefix,
// which is enough for the groups Generate renders before the protected denies:
// an ancestor of a protected tree (the work-dir, /var/lib) is harmless there,
// because the denies come later and win. The read-only sub-scope is rendered
// after them (so its write deny wins inside the data volume), and its
// (allow file-read*) on such an ancestor would be the last match for every
// pod's dir, the reap stores and the control-plane trees. The runtime only ever
// passes mounts inside the pod's own data volume here (mount.ScopeFor); this is
// the sink that holds if a caller ever does not. Found by
// TestNoProfileNamesAnotherPodsDir.
func validateReadOnlyScope(dataVol string, protectedPrefixes, paths []string) error {
	cleanData := filepath.Clean(dataVol)
	for _, raw := range paths {
		p := filepath.Clean(raw)
		if p == "" || p == "." || isUnder(p, cleanData) {
			continue
		}
		for _, pre := range protectedPrefixes {
			if underAnyForm(pre, p) {
				return fmt.Errorf("%w: read-only mount %q contains protected %q, and its read grant is rendered after that deny", ErrProtectedPath, raw, pre)
			}
		}
	}
	return nil
}

// isUnder reports whether path is prefix itself or a descendant of it. Both are
// assumed already filepath.Clean'd.
func isUnder(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// strictlyUnder reports whether path is a proper descendant of prefix — the same
// test as isUnder minus the equality case. A relative path never satisfies it
// against an absolute prefix, which is what makes it reject a relative data
// volume.
//
// Unlike isUnder it cleans its own operands rather than documenting the
// precondition. That is deliberate: this is the sink tier, whose stated job is to
// hold when the primary guard is bypassed or when a future caller reaches the
// exported Generate some other way — and a sink whose correctness is inherited
// from the caller it exists to distrust is a primary in disguise. Uncleaned,
// "<prefix>/../../../etc" satisfies a raw prefix test. The live path is already
// safe (Generate cleans first), so this costs nothing and removes the residual.
//
// The one-word difference from isUnder is the whole point, so it is pinned by
// test (TestDataVolumePathRejectsProtectedTree/predicate) rather than asserted
// here: equality-inclusive vs strict is exactly the difference between accepting
// and rejecting the pods root itself as a data volume, and re-allowing the pods
// root read+write after the protected denies would hand one pod every sibling
// pod's materialized secrets and projected SA-token.
//
// It is a third strict variant in this repo, alongside mount.IsStrictlyUnder and
// pkg/supervisor's local one, and that duplication is deliberate rather than
// laziness: pkg/sandbox must not import pkg/mount (the same layering rule that
// makes sandbox.VMVolumePlan plain data — see the mapper note in
// pkg/runtime/pod.go), and the supervisor variant is unexported and deliberately
// stricter (absolute operands only, since a relative base would resolve against
// the process working directory). Importing either would invert layering to save
// one line.
func strictlyUnder(path, prefix string) bool {
	path, prefix = filepath.Clean(path), filepath.Clean(prefix)
	if prefix == string(filepath.Separator) {
		return path != prefix && filepath.IsAbs(path)
	}
	return path != prefix && isUnder(path, prefix)
}

// strictAncestors returns the strict ancestors of p, root-first, excluding "/"
// and p itself: for /Applications/Xcode.app/Contents/Developer it is
// /Applications, /Applications/Xcode.app, /Applications/Xcode.app/Contents; for
// /private/var/lib/k3sm/pods/p1/rootfs it is /private, /private/var, and so on
// down to /private/var/lib/k3sm/pods/p1. These are the directories a stat-walk
// traverses on the way to p, and the metadata-only tier is the whole grant they
// get — a directory a process may stat but neither list nor open.
//
// It lives here rather than beside its first caller (the xcode toolchain stanza)
// because the ancestor walk is not an Xcode fact: Generate uses the same helper
// for every re-allowed subtree, and two copies of a path walk that a grant is
// derived from would be one copy too many.
func strictAncestors(p string) []string {
	var out []string
	for cur := filepath.Dir(p); cur != "/" && cur != "." && cur != p; cur = filepath.Dir(cur) {
		out = append(out, cur)
	}
	// reverse into root-first order, which is how the stat-walk reads.
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ancestorMetadataPaths returns every directory a process must be able to stat to
// reach one of roots: for each root, for each of its firmlink forms, that form's
// strict ancestors — deduped, first-seen order (root-first within a form), so the
// rendered stanza is deterministic and carries no duplicate line.
//
// Both forms matter and neither is redundant. libsandbox matches the
// symlink-resolved path, so the /private form is the one a stat of
// /var/lib/k3sm/pods/<id>/rootfs actually tests; the raw form is what a rule
// written against a path the kernel does not rebase (a work-dir already under
// /private, or off the firmlinked trees entirely) needs. Emitting both is how the
// bare /private grant — the first node of the resolved walk, and the denial that was
// observed — comes to exist at all.
func ancestorMetadataPaths(roots []string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, r := range roots {
		if r == "" {
			continue
		}
		for _, form := range firmlinkForms(r) {
			for _, anc := range strictAncestors(form) {
				if _, ok := seen[anc]; ok {
					continue
				}
				seen[anc] = struct{}{}
				out = append(out, anc)
			}
		}
	}
	return out
}

// macOSFirmlinks are the synthetic APFS firmlinks the macOS boot volume presents:
// /var, /tmp, /etc resolve to /private/var, /private/tmp, /private/etc.
var macOSFirmlinks = []string{"/var", "/tmp", "/etc"}

// firmlinkForms returns the SBPL literal path form(s) a unix-socket deny must cover
// so it holds regardless of which alias a pod connect()s through. libsandbox matches
// a connect() target against the symlink-resolved path, so a deny filter written
// against a macOS firmlink (e.g. /var/lib/k3sm/run/netd.sock) fails open — the pod's
// resolved target is /private/var/…, which the /var literal never matches (verified
// on macOS 26). This returns the cleaned path plus, when it sits under a firmlink,
// the /private-resolved form. It is deterministic (no filesystem stat), so it works
// at profile-generation time whether or not the socket exists yet.
func firmlinkForms(p string) []string {
	p = filepath.Clean(p)
	forms := []string{p}
	for _, fl := range macOSFirmlinks {
		if isUnder(p, fl) {
			forms = append(forms, "/private"+p)
			break
		}
	}
	return forms
}

// writeFirmlinkSubpaths writes a `(subpath …)` line for every firmlink form of each
// path (firmlinkForms). libsandbox matches a file path against its symlink-resolved
// form, so a rule written only against the /var,/tmp,/etc firmlink silently
// misfires — an allow fails closed (the pod cannot read its own rebased volume
// under /var/lib/k3sm/pods/…, which resolves to /private/var/…), a deny fails open.
// Emitting both forms makes the rule hold regardless of which alias is addressed.
func writeFirmlinkSubpaths(b *strings.Builder, paths []string) {
	for _, p := range paths {
		for _, form := range firmlinkForms(p) {
			b.WriteString(fmt.Sprintf("  (subpath %q)\n", form))
		}
	}
}

// commentWrapCols is the column the generated comment lists wrap at. It is the
// conventional 72 rather than a terminal width: a rendered profile is read in
// diffs and in `sandbox_apply` error output, both of which are line-oriented.
const commentWrapCols = 72

// writeCommentNameList writes names as an SBPL comment block — `;;   <label>:
// a, b, c` — wrapping at commentWrapCols with a continuation indent, so the
// rendered profile carries the deny-set's membership in readable form.
//
// It takes the names as a slice rather than a pre-joined string because its
// whole purpose is that the header is GENERATED from the same lists
// resolvePosture iterates (ReapStoreSubdirs, DaemonTreeSubdirs): a caller that
// had to spell the names to call it would reintroduce the second enumeration
// this exists to remove. An empty list writes nothing rather than an empty
// label, so a future list that legitimately becomes empty leaves no dangling
// line in the golden.
func writeCommentNameList(b *strings.Builder, label string, names []string) {
	if len(names) == 0 {
		return
	}
	const prefix = ";;   "
	const contPrefix = ";;     "
	line := prefix + label + ":"
	for i, n := range names {
		frag := " " + n
		if i < len(names)-1 {
			frag += ","
		}
		if len(line)+len(frag) > commentWrapCols {
			b.WriteString(line + "\n")
			line = contPrefix + strings.TrimPrefix(frag, " ")
			continue
		}
		line += frag
	}
	b.WriteString(line + "\n")
}

// Validate checks that a rendered SBPL profile is fail-closed: it must contain
// (deny default) and (import "system.sb"). It returns ErrMissingDenyDefault or
// ErrMissingSystemImport otherwise. The generator's output always passes; this
// guards a Backend against ever applying a hand-supplied profile that is
// fail-open or that would SIGABRT during dyld init.
func Validate(profile string) error {
	if !containsDirective(profile, "(deny default)") {
		return ErrMissingDenyDefault
	}
	if !containsDirective(profile, `(import "system.sb")`) {
		return ErrMissingSystemImport
	}
	return nil
}

// containsDirective reports whether profile has dir as a directive, ignoring
// comment lines (;; ...) and surrounding whitespace.
func containsDirective(profile, dir string) bool {
	for _, line := range strings.Split(profile, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.Contains(line, dir) {
			return true
		}
	}
	return false
}

// nestedWritable returns, deduped and sorted, the writable mount roots that
// lie strictly under one of the read-only paths.
func nestedWritable(readOnly, writable []string) []string {
	var out []string
	for _, w := range writable {
		for _, ro := range readOnly {
			if strictlyUnder(w, ro) {
				out = append(out, filepath.Clean(w))
				break
			}
		}
	}
	return dedupeSorted(out)
}

// readOnlyAncestors returns, deduped and sorted, every directory strictly
// between dataVol and a read-only path under it. A read-only path outside the
// data volume has none: nothing above it is the pod's to rename.
func readOnlyAncestors(dataVol string, readOnly []string) []string {
	var out []string
	for _, ro := range readOnly {
		if !strictlyUnder(ro, dataVol) {
			continue
		}
		for d := filepath.Dir(filepath.Clean(ro)); strictlyUnder(d, dataVol); d = filepath.Dir(d) {
			out = append(out, d)
		}
	}
	return dedupeSorted(out)
}

// dedupeSorted returns the unique, non-empty, lexically sorted elements of in so
// the generated profile is deterministic regardless of input order (golden-test
// stable).
func dedupeSorted(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// DeniedLocalPorts returns the local TCP ports sp keeps its pod off, unique and
// ascending. It is the one reading of SandboxProfile.denied_local_ports: Generate
// renders the pod's port denies from it, and a daemon path that dials on the
// pod's behalf asks it too, so both use the same list. An empty list is a
// profile that denies no port. A nil profile, or an entry outside 1..65535
// (ErrInvalidDeniedPort), is an error the caller must treat as a refusal.
func DeniedLocalPorts(sp *runtimev1.SandboxProfile) ([]uint32, error) {
	if sp == nil {
		return nil, errors.New("sbpl: no sandbox profile to read denied_local_ports from")
	}
	return dedupeSortedPorts(sp.GetDeniedLocalPorts())
}

// dedupeSortedPorts returns the unique, ascending TCP ports in in, so the
// generated profile is deterministic regardless of input order (golden-test
// stable), and rejects any entry outside 1..65535 with ErrInvalidDeniedPort.
//
// Unlike dedupeSorted, which drops the empty string, this drops nothing: there is
// no "absent" value in the uint32 range that a caller could have meant, so 0 is an
// error rather than a skip. See ErrInvalidDeniedPort for why the whole profile is
// refused instead.
func dedupeSortedPorts(in []uint32) ([]uint32, error) {
	seen := make(map[uint32]struct{}, len(in))
	out := make([]uint32, 0, len(in))
	for _, p := range in {
		if p == 0 || p > 65535 {
			return nil, fmt.Errorf("%w: %d is outside 1..65535", ErrInvalidDeniedPort, p)
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

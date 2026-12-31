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

package volume

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/pathsafe"

	runtimev1 "k3sm.io/apis/runtime/v1"
	storagev1 "k3sm.io/apis/storage/v1"
)

// TemplateResolver reports the seed-template source directory for a PVC, if one is
// configured on its StorageClass. It is a consumer-side seam (like
// mount.Resolver): runtimed never reads the apiserver, so the provider — which
// holds the StorageClass — wires one, and tests fake it. A nil TemplateResolver,
// or an ok==false result, means empty-CREATE (the default-class hot path, no
// clonefile). The returned dir is a host path cloned (CoW) into the fresh PVC dir
// exactly once, on first create.
type TemplateResolver interface {
	// Template returns the seed-source dir for namespace/claimName, or ok=false
	// when the claim's class has no template (empty-create).
	Template(ctx context.Context, namespace, claimName string) (dir string, ok bool, err error)
}

// Binder materializes a pod's PVC-backed volumes as stable, lifecycle-decoupled
// dirs on the APFS storage root and links them into the pod rootfs. It holds the
// local-path class (its BasePath is the storage root), a Cloner used only to seed
// from a template, an optional TemplateResolver, and a logger.
//
// A Binder is safe for concurrent use: os.MkdirAll is idempotent, distinct claims
// bind distinct dirs, and seedMu serializes template seeds, because two pods
// sharing one (ns,claim) RWX volume share the dir by design and must not seed it
// twice. seedMu is in-process only; a dir created outside it during a seed is
// handled at seed's final rename, which never replaces what it finds.
type Binder struct {
	class    storagev1.LocalPathClass
	cloner   image.Cloner
	template TemplateResolver
	log      *slog.Logger
	seedMu   sync.Mutex

	// copyTree copies a seed template into the staging dir. It is
	// image.MaterializeTree; a test wraps it to act in the middle of a seed.
	copyTree func(c image.Cloner, src, dst string) (int, error)
}

// Binding is one PVC bound for a pod.
type Binding struct {
	// VolumeName is the PodBox Volume.name the binding satisfies.
	VolumeName string
	// ClaimName is the PersistentVolumeClaim name (in the pod's namespace).
	ClaimName string
	// DataDir is the stable on-APFS dir (storagev1 DataDir) the claim resolves to.
	// It lives outside the pod tree and SURVIVES pod teardown (Retain).
	DataDir string
	// GrantDirs are the dirs the caller adds to the pod's SBPL scope for this
	// volume: DataDir, or, when every mount of the claim in the pod has a
	// subPath, only the subdirectories this volume's mounts select. They are the
	// union over the pod's containers, not one container's reach (planGrants).
	GrantDirs []string
	// GrantFiles are the subPaths among them that name a regular file, each to be
	// granted by its literal path. Bind and Inspect move them here; Plan, which
	// reads no disk, leaves them in GrantDirs.
	GrantFiles []string
	// ReadOnly is the claim's read-only intent: the grants get a read-only SBPL scope
	// (no write allow) rather than read+write.
	ReadOnly bool
	// Seeded is true iff this call seeded the dir from a template (first create);
	// false on empty-create and on every reuse (seed-once).
	Seeded bool
	// Links are the symlink paths created inside the pod rootfs (one per container
	// mount of the volume) that point at DataDir, or at the mount's subPath in it,
	// so the confined pod reaches the persistent dir at its mount path.
	Links []string
}

// ErrInvalid reports a PVC binding that cannot be materialized (a mount path that
// escapes the pod rootfs, a missing claim name, or a non-PVC path conflict). Wrap
// it with %w; test for it with errors.Is.
var ErrInvalid = errors.New("volume: invalid persistent-volume binding")

// ErrClaimDirNotPlain reports that a claim's data dir, or the namespace dir that
// holds it, exists as something other than a plain directory (a symlink, dangling
// or not, or a file), so the claim path does not name the claim's own data. An
// error that wraps it also wraps ErrInvalid.
var ErrClaimDirNotPlain = errors.New("claim directory is not a plain directory")

// NewBinder constructs a Binder. class carries the APFS storage root (BasePath);
// it is defaulted via WithDefaults so a zero-value BasePath falls back to
// storagev1.DefaultBasePath. cloner CoW-seeds from a template (image.APFSCloner in
// production); a nil cloner defaults to image.APFSCloner. template resolves the
// optional per-claim seed source (nil = empty-create only, the default hot path). log
// may be nil (a discard logger is used).
func NewBinder(class storagev1.LocalPathClass, cloner image.Cloner, template TemplateResolver, log *slog.Logger) *Binder {
	if cloner == nil {
		cloner = image.APFSCloner{}
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Binder{
		class:    class.WithDefaults(),
		cloner:   cloner,
		template: template,
		log:      log,
		copyTree: func(c image.Cloner, src, dst string) (int, error) {
			return image.MaterializeTree(c, src, dst)
		},
	}
}

// Class returns the binder's resolved local-path class (BasePath defaulted).
func (b *Binder) Class() storagev1.LocalPathClass { return b.class }

// Provision ensures every PVC-backed volume in box has its stable per-claim dir on
// the APFS storage root — empty-created, or SEEDED-once from a template — and
// returns one Binding per PVC volume, with no Links. A box with no PVC volumes
// returns nil.
//
// It is the half of Bind that both pod spines need, and it is separate from the
// linking half because the two spines reach a claim by different mechanisms. The
// host-process spine has no mount namespace, so a confined process reaches the
// claim through a SYMLINK planted in its rootfs (Bind, below). A vm pod reaches
// the same claim through its own virtiofs share device: the share plan already
// roots a k3sm.pvc<i> device at exactly this DataDir, so the guest mounts it
// directly. Planting a symlink for a vm pod would be worse than useless — it would
// land inside <podDir>/rootfs, which is exported to the guest READ-ONLY as the
// image's lower layer, so it would appear in the container's filesystem pointing at
// a host path that does not exist in the guest's namespace.
//
// So the vm spine calls Provision and the host-process spine calls Bind. Neither
// re-derives a claim path: DataDir stays the class's, here, in its one home.
//
// Provision never deletes and never re-seeds. A PV dir is lifecycle-decoupled from
// the pod (ReclaimPolicy Retain), so an existing claim dir is returned untouched
// with its contents intact — which is the whole point of a persistent volume, and
// is asserted rather than assumed (see materialize's reuse branch).
func (b *Binder) Provision(ctx context.Context, box *runtimev1.PodBox) ([]Binding, error) {
	bindings, _, err := b.provision(ctx, box)
	return bindings, err
}

// Plan returns one Binding per PVC-backed volume in box — VolumeName,
// ClaimName, DataDir, GrantDirs and ReadOnly, without touching the filesystem: no dir is
// created, stat'ed or seeded, and Seeded and Links are always zero. A box with
// no PVC volumes returns nil.
//
// It is the pure half of Provision and Bind, which call it and then do the I/O,
// so the DataDir a caller derives from the spec alone (a daemon re-deriving a
// pod's SBPL read/write scope after a restart) is the one the bind produced, by
// construction. A claim name the class cannot map to a dir is ErrInvalid, and so
// is a claim mount whose subPath is absolute or has a ".." segment.
func (b *Binder) Plan(box *runtimev1.PodBox) ([]Binding, error) {
	var bindings []Binding
	for _, v := range box.GetVolumes() {
		pvc := v.GetPersistentVolumeClaim()
		if pvc == nil {
			continue
		}
		dataDir, err := b.class.DataDir(box.GetNamespace(), pvc.GetClaimName())
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		bindings = append(bindings, Binding{
			VolumeName: v.GetName(),
			ClaimName:  pvc.GetClaimName(),
			DataDir:    dataDir,
			ReadOnly:   pvc.GetReadOnly(),
		})
	}
	if err := planGrants(box, bindings); err != nil {
		return nil, err
	}
	return bindings, nil
}

// Inspect is Plan followed by the one question the spec cannot answer: which
// subPaths name a regular file in their claim. It creates and changes nothing.
// Bind asks the same question the same way, so a daemon that re-derives a pod's
// SBPL scope after a restart gets the scope the create compiled, as long as each
// of those files is still a file.
func (b *Binder) Inspect(box *runtimev1.PodBox) ([]Binding, error) {
	bindings, err := b.Plan(box)
	if err != nil {
		return nil, err
	}
	if err := splitFileGrants(bindings); err != nil {
		return nil, err
	}
	return bindings, nil
}

// provision materializes each PVC volume's dir once, even when several containers
// mount it, and returns the bindings plus a volume-name index into them. The
// bindings are Plan's; this adds only the I/O.
func (b *Binder) provision(ctx context.Context, box *runtimev1.PodBox) ([]Binding, map[string]int, error) {
	bindings, err := b.Plan(box)
	if err != nil {
		return nil, nil, err
	}
	if len(bindings) == 0 {
		return nil, nil, nil
	}
	byName := make(map[string]int, len(bindings)) // volume name → index into bindings
	for i := range bindings {
		seeded, err := b.materialize(ctx, box.GetNamespace(), bindings[i].ClaimName, bindings[i].DataDir)
		if err != nil {
			return nil, nil, err
		}
		bindings[i].Seeded = seeded
		byName[bindings[i].VolumeName] = i
	}
	return bindings, byName, nil
}

// Bind is Provision plus the host-process spine's linking half: it symlinks each
// container mount of a bound volume into rootfs so the confined pod reaches the
// persistent dir at its mount path. The returned bindings' GrantDirs and
// GrantFiles are the SBPL read/write scope the caller widens the profile with.
//
// A mount with a subPath is linked, at its mount path, to that subdirectory or
// regular file of the claim. A missing one is created as a directory, unless
// the claim or every mount of it is read-only (ensureSubPath). Two mounts at one
// path with different targets are CheckNesting's to refuse: here the last link
// wins.
//
// Bind never deletes anything: a PV dir is lifecycle-decoupled from the pod
// (ReclaimPolicy Retain), so a pod restart / delete leaves it intact and the next
// pod that mounts the same claim reuses it. A box with no PVC volumes returns nil.
//
// The vm spine calls Provision instead; see its doc for why a symlink is the wrong
// mechanism there.
func (b *Binder) Bind(ctx context.Context, box *runtimev1.PodBox, rootfs string) ([]Binding, error) {
	rootfs = filepath.Clean(rootfs)

	bindings, byName, err := b.provision(ctx, box)
	if err != nil {
		return nil, err
	}
	if len(bindings) == 0 {
		return nil, nil
	}

	containers := make([]*runtimev1.Container, 0, len(box.GetInitContainers())+len(box.GetContainers()))
	containers = append(containers, box.GetInitContainers()...)
	containers = append(containers, box.GetContainers()...)
	type boundMount struct {
		mount    *runtimev1.VolumeMount
		binding  *Binding
		sub      string
		writable bool
	}
	var mounts []boundMount
	for _, c := range containers {
		for _, vm := range c.GetVolumeMounts() {
			idx, ok := byName[vm.GetName()]
			if !ok {
				continue // not a PVC mount (configMap/secret/etc. handled by pkg/mount)
			}
			sub, err := claimSubPath(vm)
			if err != nil {
				return nil, err
			}
			if err := checkSubPathPrintable(vm); err != nil {
				return nil, err
			}
			mounts = append(mounts, boundMount{
				mount: vm, binding: &bindings[idx], sub: sub,
				writable: !bindings[idx].ReadOnly && !vm.GetReadOnly(),
			})
		}
	}

	// The subPaths, before any link. Only a writable mount creates a missing
	// one. Those go first, so that a read-only mount of what another container
	// may create does not depend on the order of the containers.
	for _, writable := range []bool{true, false} {
		for _, m := range mounts {
			if m.sub == "" || m.writable != writable {
				continue
			}
			if _, err := ensureSubPath(m.binding.DataDir, m.sub, writable); err != nil {
				return nil, fmt.Errorf("prepare pvc %q: %w", m.mount.GetName(), err)
			}
		}
	}

	// Link each container mount of a bound volume into the pod rootfs.
	for _, m := range mounts {
		link, err := linkInto(rootfs, m.mount.GetMountPath(), filepath.Join(m.binding.DataDir, m.sub))
		if err != nil {
			if m.sub != "" && errors.Is(err, ErrInvalid) && !errors.Is(err, ErrMountPathNotPlain) {
				err = fmt.Errorf("%w: %w", ErrMountPathConflict, err)
			}
			return nil, fmt.Errorf("link pvc %q into pod: %w", m.mount.GetName(), err)
		}
		m.binding.Links = append(m.binding.Links, link)
	}
	if err := splitFileGrants(bindings); err != nil {
		return nil, err
	}
	return bindings, nil
}

// materialize ensures the stable dir Plan resolved for (namespace, claimName)
// exists: a reuse (dir already present) is left untouched (seed-once); a fresh
// claim is SEEDED-once from a template when one is configured, else
// empty-created (never a clonefile on the empty hot path).
//
// The namespace dir and the claim dir must be plain directories when they exist
// (ErrClaimDirNotPlain otherwise): os.Stat and os.MkdirAll follow a link, and so
// does whatever is handed the path next. This is a check of the path as it is
// now, not a held handle; the pod profile keeps the claim dir's entry in place
// afterwards (sandbox.GenerateOptions.WritePaths). The storage root above them is
// the daemon's own configuration, so a linked root stays allowed.
func (b *Binder) materialize(ctx context.Context, namespace, claimName, dataDir string) (seeded bool, err error) {
	if err := pathsafe.RefuseSymlinkedPath(filepath.Dir(dataDir), dataDir); err != nil {
		if errors.Is(err, pathsafe.ErrSymlinkedPath) {
			return false, fmt.Errorf("%w: %w: %w", ErrInvalid, ErrClaimDirNotPlain, err)
		}
		return false, fmt.Errorf("check pv dir: %w", err)
	}

	if _, statErr := os.Stat(dataDir); statErr == nil {
		return false, nil // reuse: NEVER re-seed (durable, lifecycle-decoupled)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return false, fmt.Errorf("stat pv dir %s: %w", dataDir, statErr)
	}

	// Fresh claim. Seed-once from a template if one is configured; the clonefile
	// path is reached only here, never on the empty-PVC hot path.
	if b.template != nil {
		src, ok, terr := b.template.Template(ctx, namespace, claimName)
		if terr != nil {
			return false, fmt.Errorf("resolve seed template for %s/%s: %w", namespace, claimName, terr)
		}
		if ok {
			return b.seed(namespace, claimName, src, dataDir)
		}
	}

	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return false, fmt.Errorf("create pv dir %s: %w", dataDir, err)
	}
	b.log.Info("created empty persistent volume", "namespace", namespace, "claim", claimName, "dir", dataDir)
	return false, nil
}

// stagingRemoveBounds bounds the removal of a staging dir. Unlock is set because
// a clone carries its source's mode and file flags, so a template may hold
// directories and files that are read-only or immutable.
var stagingRemoveBounds = pathsafe.TreeBounds{Depth: 1024, Unlock: true}

// seed creates dataDir as a whole copy of the template src, or not at all. src
// must be a directory; anything else, a link to one included, is ErrInvalid.
//
// A tree copy is not all-or-nothing, and a dataDir that exists is reused without
// re-seeding, so a copy straight into dataDir that failed partway would be
// reported as a bound volume on the retry. The tree is copied into a staging dir
// beside dataDir instead, and renamed onto it only once complete. The staging
// name is fixed per claim: one left by a crash is removed before the copy.
//
// A dataDir that another creator makes during the copy is reused (seeded is
// false) and left untouched, even when it is empty: a pod may already hold it.
//
// The staging dir is removed, created and renamed relative to a descriptor for
// dataDir's parent (openClaimParent), never through a link. The copy itself
// addresses the staging dir by path. That is safe because no pod can write the
// parent: a pod is granted its claim's dataDir, never a directory above it.
func (b *Binder) seed(namespace, claimName, src, dataDir string) (seeded bool, err error) {
	b.seedMu.Lock()
	defer b.seedMu.Unlock()

	parent, err := b.openClaimParent(dataDir)
	if err != nil {
		return false, fmt.Errorf("open parent of pv dir %s: %w", dataDir, err)
	}
	defer unix.Close(parent)

	leaf := filepath.Base(dataDir)
	exists, err := claimDirAt(parent, leaf)
	if err != nil {
		return false, fmt.Errorf("inspect pv dir %s: %w", dataDir, err)
	}
	if exists {
		return false, nil // a concurrent bind of the same claim created it first
	}

	name := stagingName(leaf)
	staging := filepath.Join(filepath.Dir(dataDir), name)
	if err := pathsafe.RemoveTreeAt(parent, name, stagingRemoveBounds); err != nil {
		return false, fmt.Errorf("remove stale pv staging dir %s: %w", staging, err)
	}
	if err := checkTemplateRoot(src); err != nil {
		return false, fmt.Errorf("seed pv %s/%s: %w", namespace, claimName, err)
	}
	if err := unix.Mkdirat(parent, name, 0o755); err != nil {
		return false, fmt.Errorf("create pv staging dir %s: %w", staging, err)
	}
	defer func() {
		if seeded {
			return // renamed into place
		}
		rmErr := pathsafe.RemoveTreeAt(parent, name, stagingRemoveBounds)
		if rmErr == nil {
			return
		}
		if err != nil {
			err = errors.Join(err, fmt.Errorf("remove pv staging dir %s: %w", staging, rmErr))
			return
		}
		// Another creator's dir is being reused, so the bind must not fail.
		b.log.Warn("remove leftover pv staging dir", "dir", staging, "error", rmErr)
	}()

	if _, err := b.copyTree(b.cloner, src, staging); err != nil {
		return false, fmt.Errorf("seed pv %s/%s from %s: %w", namespace, claimName, src, err)
	}
	if err := renameExclusive(parent, name, leaf); err != nil {
		exists, serr := claimDirAt(parent, leaf)
		if exists {
			return false, nil // another creator won: reuse its dir, never re-seed
		}
		return false, fmt.Errorf("move seeded pv into place at %s: %w", dataDir, errors.Join(err, serr))
	}
	b.log.Info("seeded persistent volume from template",
		"namespace", namespace, "claim", claimName, "template", src, "dir", dataDir)
	return true, nil
}

// checkTemplateRoot returns ErrInvalid unless src is a directory itself, not a
// link to one: a seeded volume is never re-seeded, so a template the copy cannot
// walk must fail the bind rather than leave an empty volume behind.
func checkTemplateRoot(src string) error {
	if src == "" {
		return fmt.Errorf("%w: empty seed template path", ErrInvalid)
	}
	// Clean drops a trailing slash, which would make lstat follow a link.
	info, err := os.Lstat(filepath.Clean(src))
	if err != nil {
		return fmt.Errorf("%w: seed template: %w", ErrInvalid, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: seed template %s is not a directory (%s)", ErrInvalid, src, info.Mode().Type())
	}
	return nil
}

// openClaimParent opens the directory that holds dataDir, creating it when it is
// missing, and returns its descriptor for the caller to close. The storage root
// is the daemon's own configuration and is opened by path; every component below
// it is opened relative to the one above and refused when it is a link.
func (b *Binder) openClaimParent(dataDir string) (int, error) {
	base := b.class.BasePath
	rel, err := filepath.Rel(base, filepath.Dir(dataDir))
	if err != nil {
		return -1, err
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return -1, err
	}
	root, err := os.Open(base)
	if err != nil {
		return -1, err
	}
	defer root.Close()
	return pathsafe.OpenDirFrom(int(root.Fd()), base, rel, true, 0o755)
}

// claimDirAt reports whether name in the open directory dirfd is a directory. A
// missing name is false; anything else there, a link included, is ErrInvalid.
func claimDirAt(dirfd int, name string) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		return false, fmt.Errorf("%w: %q exists and is not a directory", ErrInvalid, name)
	}
	return true, nil
}

// stagingName is the name, beside the claim dir leaf, that a fresh volume is
// seeded under. The leading dot keeps it apart from every claim (a claim name
// starts with an alphanumeric), and the digest keeps it within the file name
// limit, which a suffix on the longest claim name would pass.
func stagingName(leaf string) string {
	sum := sha256.Sum256([]byte(leaf))
	return ".seeding-" + hex.EncodeToString(sum[:16])
}

// linkInto creates a symlink at the pod's (rebased) mount path that points to
// target and returns the link's path. Because k3sm has no mount namespace, an
// absolute mountPath is interpreted relative to the pod rootfs (mirroring
// pkg/mount); a path that would escape the rootfs is rejected. The link is placed
// by placeLink, which follows no link below rootfs and says what an existing
// entry at the path means.
func linkInto(rootfs, mountPath, target string) (string, error) {
	if strings.TrimSpace(mountPath) == "" {
		return "", fmt.Errorf("%w: empty mount path", ErrInvalid)
	}
	link := filepath.Join(rootfs, mountPath)
	if !isUnder(link, rootfs) {
		return "", fmt.Errorf("%w: mount path %q escapes the pod rootfs", ErrInvalid, filepath.Clean(mountPath))
	}
	rel, err := filepath.Rel(rootfs, link)
	if err != nil {
		return "", fmt.Errorf("%w: mount path %q: %w", ErrInvalid, filepath.Clean(mountPath), err)
	}
	if err := placeLink(rootfs, rel, target); err != nil {
		return "", err
	}
	return link, nil
}

// isUnder reports whether path is base or a descendant of it (both cleaned).
func isUnder(path, base string) bool {
	path = filepath.Clean(path)
	base = filepath.Clean(base)
	return path == base || strings.HasPrefix(path, base+string(filepath.Separator))
}

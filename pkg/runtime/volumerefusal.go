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
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"k3sm.io/runtimed/pkg/hostshare"
	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/pathsafe"
	"k3sm.io/runtimed/pkg/volume"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The refusals of a pod's volumes its owner fixes in the spec, or by creating
// the object the spec names. pkg/mount's own errors also name host paths, so a
// client never reads them; it reads one of these texts (clientSafeCauses). Each
// is a constant: it names no volume, key, object or path.
var (
	errConfigMapNotFound = errors.New("volume: a ConfigMap the pod requires does not exist")
	errSecretNotFound    = errors.New("volume: a Secret the pod requires does not exist")
	errSourceKeyNotFound = errors.New("volume: a key the pod selects is not in its ConfigMap or Secret")
	errVolumeUndefined   = errors.New("volume: a volume mount names a volume the pod does not define")
	errMountPathConflict = errors.New("volume: two volume mounts use the same mount path")
	errSubPathInvalid    = errors.New("volume: a volume mount has a subPath that is not a clean relative path")
	errSubPathNotFound   = errors.New("volume: a volume mount has a subPath that is not in its volume")
)

// sourceRecord is the mount.Resolver one materialization reads through. It
// passes every answer on, marks a missing object with its sentinel, and
// remembers which keys each object had, never their values, so mark can tell a
// refusal of the spec from a fault of the host.
type sourceRecord struct {
	inner mount.Resolver
	// keys is the key set of each object fetched, by sourceID. An object that
	// does not exist has an empty set.
	keys map[string]map[string]bool
	// failed is set when a fetch failed for any reason but a missing object.
	failed bool
}

// recordSources returns the resolver to materialize with and the record it
// fills. A nil r stays nil, so pkg/mount still refuses a source nothing serves.
// The record is for one materialization, which fetches from one goroutine.
func recordSources(r mount.Resolver) (mount.Resolver, *sourceRecord) {
	rec := &sourceRecord{inner: r, keys: map[string]map[string]bool{}}
	if r == nil {
		return nil, rec
	}
	return rec, rec
}

// ConfigMap implements mount.Resolver.
func (s *sourceRecord) ConfigMap(ctx context.Context, namespace, name string) (mount.SourceData, error) {
	d, err := s.inner.ConfigMap(ctx, namespace, name)
	return d, s.note(sourceID("configMap", name), d, err, errConfigMapNotFound)
}

// Secret implements mount.Resolver.
func (s *sourceRecord) Secret(ctx context.Context, namespace, name string) (mount.SourceData, error) {
	d, err := s.inner.Secret(ctx, namespace, name)
	return d, s.note(sourceID("secret", name), d, err, errSecretNotFound)
}

// ServiceAccountToken implements mount.Resolver.
func (s *sourceRecord) ServiceAccountToken(ctx context.Context, namespace, audience string, expirationSeconds int64) (string, error) {
	tok, err := s.inner.ServiceAccountToken(ctx, namespace, audience, expirationSeconds)
	if err != nil {
		s.failed = true
	}
	return tok, err
}

// note records one fetch and returns its error, joined to missing when the
// object does not exist. The joined error still matches fs.ErrNotExist, which
// is what lets pkg/mount skip an optional source.
func (s *sourceRecord) note(id string, d mount.SourceData, err, missing error) error {
	if err != nil && (!errors.Is(err, fs.ErrNotExist) || isHostFault(err)) {
		s.failed = true
		return err
	}
	keys := make(map[string]bool, len(d.Data))
	s.keys[id] = keys
	if err != nil {
		return fmt.Errorf("%w: %w", missing, err)
	}
	for k := range d.Data {
		keys[k] = true
	}
	return nil
}

// mark returns err, the failure to materialize box's volumes, joined to the
// refusal of the spec behind it. It fails closed: when the host is at fault,
// whatever the spec says, or the spec and the record show no refusal, a client
// reads the fixed sentence alone. vm selects the rules of the vm share plan over
// those of the host-process spine.
func (s *sourceRecord) mark(box *runtimev1.PodBox, err error, vm bool) error {
	if s.failed || isHostFault(err) {
		return &hostFaultError{err: err}
	}
	if listedCause(err) != nil {
		return err
	}
	cause := volumePlanRefusal(box, vm)
	if cause == nil {
		cause = s.contentRefusal(box, vm)
	}
	return withRefusal(cause, err)
}

// contentRefusal returns the refusal of a mounted volume whose source lacks what
// the spec selects from it, or nil. A volume with a source that was never
// fetched is not judged. A vm pod's subPath is applied in the guest, so it is
// not judged for one.
func (s *sourceRecord) contentRefusal(box *runtimev1.PodBox, vm bool) error {
	volumes := volumesByName(box)
	for _, c := range mountingContainers(box) {
	mounts:
		for _, m := range c.GetVolumeMounts() {
			v := volumes[m.GetName()]
			files := fieldFiles(v)
			sources := keyedSources(v)
			for _, src := range sources {
				keys, fetched := s.keys[src.id]
				if !fetched {
					continue mounts
				}
				if len(src.items) == 0 {
					for k := range keys {
						files = append(files, k)
					}
				}
				for _, item := range src.items {
					if keys[item.GetKey()] {
						files = append(files, item.GetPath())
					} else if !src.optional {
						return errSourceKeyNotFound
					}
				}
			}
			rendered := len(sources) > 0 || v.GetDownwardApi() != nil || v.GetProjected() != nil
			if !vm && rendered && m.GetSubPath() != "" && !holdsSubPath(files, m.GetSubPath()) {
				return errSubPathNotFound
			}
		}
	}
	return nil
}

// volumePlanRefusal returns the refusal box's volume mounts earn from the spec
// alone, or nil. It restates the rules pkg/mount refuses by, and is asked only
// after pkg/mount refused, to name the refusal: it admits nothing.
//
// The host-process spine has one tree for the whole pod, so two different
// selections at one path conflict across containers; a claim, an exposure and a
// host path are placed by other code. A vm container has its own mounts, so a
// path conflicts only when that container repeats it.
func volumePlanRefusal(box *runtimev1.PodBox, vm bool) error {
	type selection struct{ volume, subPath string }
	volumes := volumesByName(box)
	seen := map[string]selection{}
	for _, c := range mountingContainers(box) {
		if vm {
			seen = map[string]selection{}
		}
		for _, m := range c.GetVolumeMounts() {
			v, ok := volumes[m.GetName()]
			if !ok {
				return errVolumeUndefined
			}
			dest := m.GetMountPath()
			if vm {
				if sp := m.GetSubPath(); sp != "" && (!filepath.IsLocal(sp) || filepath.Clean(sp) != sp) {
					return errSubPathInvalid
				}
			} else {
				if v.GetPersistentVolumeClaim() != nil || v.GetHostPath() != nil || v.GetExpose() != nil {
					continue
				}
				dest = filepath.Join("/", dest)
			}
			sel := selection{volume: m.GetName(), subPath: m.GetSubPath()}
			if prev, dup := seen[dest]; dup && (vm || prev != sel) {
				return errMountPathConflict
			}
			seen[dest] = sel
		}
	}
	return nil
}

// withRefusal joins err to the refusal cause; a nil cause leaves err as it is.
func withRefusal(cause, err error) error {
	if cause == nil {
		return err
	}
	return fmt.Errorf("%w: %w", cause, err)
}

// isHostFault reports whether err carries a file or system call error: the
// host failed, whatever the spec says.
func isHostFault(err error) bool {
	var pe *fs.PathError
	var errno syscall.Errno
	return errors.As(err, &pe) || errors.As(err, &errno)
}

// hostFaultError marks a failure of the host. No listed cause in its chain is
// published (listedCause), so a client reads the fixed sentence alone. Error and
// Unwrap keep the whole chain for the daemon log and for errors.Is.
type hostFaultError struct {
	err error
}

func (e *hostFaultError) Error() string { return e.err.Error() }
func (e *hostFaultError) Unwrap() error { return e.err }

// markClaimBind returns err, a volume.Binder.Bind failure for box, marked as a
// host fault unless the spec earned it. Every claim is provisioned before the
// first is linked, so a claim with no directory means the links were not
// reached.
func (r *Runtime) markClaimBind(box *runtimev1.PodBox, rootfs string, err error) error {
	return markBind(err, func() bool {
		bindings, perr := r.binder.Plan(box)
		if perr != nil {
			return true // a namespace or claim name no directory can have
		}
		bound := map[string]bool{}
		for _, b := range bindings {
			if !isPlainDir(b.DataDir) {
				return false
			}
			bound[b.VolumeName] = true
		}
		return linkRefused(box, rootfs, bound)
	})
}

// markClaimProvision is markClaimBind for a volume.Binder.Provision failure,
// which links nothing: only a claim the plan refuses is the spec's.
func (r *Runtime) markClaimProvision(box *runtimev1.PodBox, err error) error {
	return markBind(err, func() bool {
		_, perr := r.binder.Plan(box)
		return perr != nil
	})
}

// exposureBindFailure returns the create failure for err, a bindExposures
// failure for box. A refusal of the spec is errInvalidPodBox, whose marking as
// tenant text would publish the whole chain, host paths included, so it carries
// a fixed sentence and the refusal's constant text instead. A host fault
// carries neither. Error keeps the whole chain for the daemon log.
func exposureBindFailure(box *runtimev1.PodBox, rootfs string, exps []hostshare.Exposure, err error) (runtimev1.FailureReason, error) {
	err = markExposureBind(box, rootfs, exps, err)
	var fault *hostFaultError
	if errors.As(err, &fault) || (!errors.Is(err, volume.ErrInvalid) && !errors.Is(err, hostshare.ErrNotExposed)) {
		return runtimev1.FailureReason_FAILURE_REASON_ROOTFS_SETUP,
			fmt.Errorf("bind exposures for pod %s: %w", box.GetPodId(), err)
	}
	message := errInvalidPodBox.Error() + ": the pod's exposures could not be bound; the daemon log has the cause"
	if listedCause(err) == nil {
		// A listed cause is added to the sentence where it is published
		// (quoteSentence); hostshare.ErrNotExposed is not on that list.
		message += ": " + hostshare.ErrNotExposed.Error()
	}
	return runtimev1.FailureReason_FAILURE_REASON_INVALID_POD_BOX,
		withClientMessage(message, fmt.Errorf("%w: bind exposures for pod %s: %w", errInvalidPodBox, box.GetPodId(), err))
}

// markExposureBind is markClaimBind for a volume.BindExposures failure. An
// exposure is linked as soon as its own directory is made, so only those with a
// directory are judged. A directory an earlier pod of the same name left says
// nothing when the directories above it are at fault: the bind stopped there.
func markExposureBind(box *runtimev1.PodBox, rootfs string, exps []hostshare.Exposure, err error) error {
	return markBind(err, func() bool {
		bound := map[string]bool{}
		for _, x := range exps {
			if !exposureParentsUsable(x.Dir, os.Geteuid()) {
				return false
			}
			if isPlainDir(x.Dir) {
				bound[x.Volume] = true
			}
		}
		return linkRefused(box, rootfs, bound)
	})
}

// markBind marks err as a host fault unless it is a refusal the pod's owner can
// act on. pkg/volume returns volume.ErrInvalid for both, at times with no system
// call error behind it, so a refusal must be recognized: by its own sentinel, or
// by refused, which looks for one in the spec. Anything else fails closed.
func markBind(err error, refused func() bool) error {
	// The errno behind this pair only says what stands on the way to the mount
	// path, inside the pod's own rootfs, or on the way to a subPath, inside its
	// claim. Any other in the chain is the host's.
	inPodTree := (errors.Is(err, volume.ErrMountPathNotPlain) || errors.Is(err, volume.ErrSubPathNotPlain)) &&
		errors.Is(err, pathsafe.ErrSymlinkedPath) && !holdsOtherHostFault(err)
	switch {
	case inPodTree:
		return err
	case isHostFault(err):
		return &hostFaultError{err: err}
	case errors.Is(err, volume.ErrClaimDirNotPlain), errors.Is(err, volume.ErrSubPathMissing),
		errors.Is(err, volume.ErrSubPathSpelling), errors.Is(err, volume.ErrSubPathDirTooLarge),
		errors.Is(err, hostshare.ErrNotExposed), refused():
		return err
	}
	return &hostFaultError{err: err}
}

// holdsOtherHostFault reports whether err's chain holds a file error, or a system
// call error other than the two pathsafe.ErrSymlinkedPath wraps for a link and
// for a file in a directory's place.
func holdsOtherHostFault(err error) bool {
	switch e := err.(type) {
	case *fs.PathError:
		return true
	case syscall.Errno:
		return e != syscall.ELOOP && e != syscall.ENOTDIR
	case interface{ Unwrap() error }:
		return holdsOtherHostFault(e.Unwrap())
	case interface{ Unwrap() []error }:
		return slices.ContainsFunc(e.Unwrap(), holdsOtherHostFault)
	}
	return false
}

// linkRefused reports whether a mount of one of the volumes in bound cannot be
// linked into rootfs: its mount path is empty, or holds something other than a
// link. It restates the rules pkg/volume links by, and is asked only after
// pkg/volume refused.
func linkRefused(box *runtimev1.PodBox, rootfs string, bound map[string]bool) bool {
	for _, c := range mountingContainers(box) {
		for _, m := range c.GetVolumeMounts() {
			if !bound[m.GetName()] {
				continue
			}
			if strings.TrimSpace(m.GetMountPath()) == "" {
				return true
			}
			target := filepath.Join(rootfs, m.GetMountPath())
			if fi, err := os.Lstat(target); err == nil && fi.Mode()&fs.ModeSymlink == 0 {
				return true
			}
		}
	}
	return false
}

// exposureParentsUsable reports whether the directories above the exposure
// directory leaf (hostshare.ExposeDir) are ones pkg/volume binds through: the
// exposures root a plain directory, the namespace's and the pod's plain
// directories uid owns. pkg/volume refuses any other with volume.ErrInvalid and
// no system call error, so the error alone does not show the host's fault.
func exposureParentsUsable(leaf string, uid int) bool {
	podDir := filepath.Dir(leaf)
	nsDir := filepath.Dir(podDir)
	if !isPlainDir(filepath.Dir(nsDir)) {
		return false
	}
	for _, dir := range []string{nsDir, podDir} {
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != uid {
			return false
		}
	}
	return true
}

// isPlainDir reports whether path is a directory and not a link to one.
func isPlainDir(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.IsDir()
}

// keyedSource is one ConfigMap or Secret a volume reads.
type keyedSource struct {
	id       string
	items    []*runtimev1.KeyToPath
	optional bool
}

// sourceID keys sourceRecord.keys: an object of the pod's namespace.
func sourceID(kind, name string) string { return kind + "/" + name }

// keyedSources returns the ConfigMaps and Secrets v reads, projected or not.
func keyedSources(v *runtimev1.Volume) []keyedSource {
	var out []keyedSource
	if cm := v.GetConfigMap(); cm != nil {
		out = append(out, keyedSource{sourceID("configMap", cm.GetName()), cm.GetItems(), cm.GetOptional()})
	}
	if sec := v.GetSecret(); sec != nil {
		out = append(out, keyedSource{sourceID("secret", sec.GetSecretName()), sec.GetItems(), sec.GetOptional()})
	}
	for _, p := range v.GetProjected().GetSources() {
		if cm := p.GetConfigMap(); cm != nil {
			out = append(out, keyedSource{sourceID("configMap", cm.GetName()), cm.GetItems(), cm.GetOptional()})
		}
		if sec := p.GetSecret(); sec != nil {
			out = append(out, keyedSource{sourceID("secret", sec.GetName()), sec.GetItems(), sec.GetOptional()})
		}
	}
	return out
}

// fieldFiles returns the files v holds whatever its ConfigMaps and Secrets
// have: its downward API fields and service account tokens.
func fieldFiles(v *runtimev1.Volume) []string {
	var files []string
	for _, item := range v.GetDownwardApi().GetItems() {
		files = append(files, item.GetPath())
	}
	for _, p := range v.GetProjected().GetSources() {
		for _, item := range p.GetDownwardApi().GetItems() {
			files = append(files, item.GetPath())
		}
		if tok := p.GetServiceAccountToken(); tok != nil {
			files = append(files, tok.GetPath())
		}
	}
	return files
}

// holdsSubPath reports whether subPath is one of files, a directory above one,
// or the volume itself. Case is ignored, as the default APFS volume does.
func holdsSubPath(files []string, subPath string) bool {
	want := strings.ToLower(filepath.Clean(subPath))
	if want == "." {
		return true
	}
	for _, f := range files {
		f = strings.ToLower(filepath.Clean(f))
		if f == want || strings.HasPrefix(f, want+"/") {
			return true
		}
	}
	return false
}

// volumesByName indexes box's volumes.
func volumesByName(box *runtimev1.PodBox) map[string]*runtimev1.Volume {
	volumes := make(map[string]*runtimev1.Volume, len(box.GetVolumes()))
	for _, v := range box.GetVolumes() {
		volumes[v.GetName()] = v
	}
	return volumes
}

// mountingContainers returns the containers whose mounts are planned at create,
// init containers first.
func mountingContainers(box *runtimev1.PodBox) []*runtimev1.Container {
	return append(append([]*runtimev1.Container(nil), box.GetInitContainers()...), box.GetContainers()...)
}

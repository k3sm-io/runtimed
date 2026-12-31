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

package image

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/pathsafe"
)

// PodReferencesName is the per-pod reachability record the daemon writes inside
// each pod dir: <root>/pods/<podID>/images.json.
//
// It is DAEMON-AUTHORED, and that is the whole point. Reachability roots may
// never be derived from registry-supplied bytes — a manifest the registry served
// can contribute edges, never a root, or a hostile (or merely mutable) image
// would get to decide what survives a prune. The daemon writes this file from
// what it itself resolved for a pod it itself created, so the root set is
// authored by the only party entitled to author it.
const PodReferencesName = "images.json"

// ErrRootsIncomplete reports that the reachability root set could NOT be
// enumerated in full, so no deletion decision may be made from it.
//
// This is the load-bearing fail-closed sentinel of the image GC. A prune deletes
// exactly what no root names, so an INCOMPLETE root set does not degrade the
// answer — it inverts it: every blob belonging to the pod whose record could not
// be read looks unreferenced, and the GC would unlink the layers of a live pod.
// So an unreadable, absent, malformed, or unexpected node anywhere under the
// pods tree aborts the whole prune with this error and deletes nothing.
var ErrRootsIncomplete = errors.New("image: reachability root set is incomplete")

// ErrPodReferencesInvalid reports that a pod dir already holds an entry at
// PodReferencesName that is not a usable record: not a regular file (a
// directory, a symlink, a device), larger than maxPodReferencesBytes, or not
// decodable as the record (a document with no images list included).
// EnsurePodReferences refuses it rather than accept it as "already there",
// because Roots would then fail closed for the whole node.
// The ensure step leaves the entry untouched; the failed create's pod-dir
// cleanup is what clears it. writePodReferences returns it too, for a record it
// is asked to write that names a digest the readers would refuse. Its text names
// no host path, so it is safe in an RPC response.
var ErrPodReferencesInvalid = errors.New("image: pod reachability record is not a valid record")

// ErrPodReferencesTooLarge reports that a pod reachability record would
// serialize to more than maxPodReferencesBytes or list more than
// maxRecordImages images. writePodReferences refuses to write it, because every
// reader refuses a record that large and Roots would then fail closed for the
// whole node; the pod's existing record is left as it was. Its text names no host path and no registry-supplied text, so it is safe
// in an RPC response.
var ErrPodReferencesTooLarge = errors.New("image: pod reachability record is too large")

// maxPodReferencesBytes bounds every read of a pod reachability record, and its
// writer. A record holds one ImageRoot per image the pod pulled, each a
// reference and a handful of digests, so this is orders of magnitude above any
// real record while keeping a planted file from being read whole.
const maxPodReferencesBytes = 8 << 20

// maxRecordImages bounds how many images one pod or operator reachability
// record may list, at its writer and at every read. It is far above any real
// record, and like the byte caps it is enforced at the writer so no write can
// leave a record the readers refuse.
const maxRecordImages = 16384

// ImageRoot is one daemon-authored reachability root: the blobs one pod
// resolved for one image reference.
//
// It names the CONFIG and LAYER digests only, because those are the only things
// the content-addressed store holds — the pull path writes config + layers and
// never the manifest itself (Puller.Pull). There is deliberately no manifest
// digest, no media type and no size here: every one of those would be a second
// spelling of a fact the store already holds, and a root that carried content
// metadata would invite the GC to start reasoning about content rather than
// about who referenced it.
type ImageRoot struct {
	// Reference is the pull reference this root was recorded for. It is
	// informational — identity for an audit or a listing, never an input to
	// reachability.
	Reference string `json:"reference"`
	// Config is the image config blob's digest ("<algo>:<hex>").
	Config string `json:"config"`
	// Layers are the layer blobs' digests, in apply order.
	Layers []string `json:"layers"`
}

// Digests returns every blob digest this root makes reachable.
func (r ImageRoot) Digests() []string {
	out := make([]string, 0, len(r.Layers)+1)
	if r.Config != "" {
		out = append(out, r.Config)
	}
	out = append(out, r.Layers...)
	return out
}

// podReferences is the on-disk shape of PodReferencesName. It is a struct rather
// than a bare array so a future field (a schema version, a recorded-at stamp)
// does not have to break the file's top-level JSON type.
type podReferences struct {
	Images []ImageRoot `json:"images"`
}

// EnsurePodReferences creates an EMPTY reachability record for podID if none
// exists, and is a no-op if a valid one does. An existing entry that is not a
// regular file holding a decodable record whose every digest parses is refused with
// ErrPodReferencesInvalid and left untouched: accepting it would let the create
// succeed and then fail Roots for the whole node. A pod dir that is a symlink is
// refused the same way, so nothing is read or written through it.
//
// Every pod dir must carry a record from the moment it exists, including a pod
// that pulls nothing (a native host-binary pod, a vm pod). Absence is what
// Roots reads as "this pod's references are unknown", and an unknown pod aborts
// the prune — so a pod dir with no record is an outage of the GC, not of the
// pod. Creating the empty record at pod-dir creation is what keeps absence rare
// enough to be treated as the anomaly it is.
func (c *Cache) EnsurePodReferences(podID PodID) error {
	// An existing entry counts as "already there" only if Roots would accept
	// it. Anything else is refused and left exactly as found.
	err := c.checkPodReferences(podID)
	if errors.Is(err, fs.ErrNotExist) {
		return c.writePodReferences(podID, nil)
	}
	if err != nil {
		return fmt.Errorf("%w: pod %s: %v", ErrPodReferencesInvalid, podID, err)
	}
	return nil
}

// recordOpenFlags is the one way this package opens a record it is about to
// trust: never through a final symlink (O_NOFOLLOW), and O_NONBLOCK so a FIFO
// planted (or swapped in after a caller's Lstat) cannot block the open waiting
// for a writer; readCheckedRecord then refuses it on the descriptor. A regular
// file ignores O_NONBLOCK, so its read is unaffected.
const recordOpenFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC

// maxIndexEntryBytes bounds the read of one image index entry. It must admit every entry FileIndex.Record accepts, or a single large
// entry makes List fail for the whole node. An entry carries the manifest
// twice: Raw, capped at maxIndexManifestBytes (4 MiB) and base64-encoded by
// encoding/json, so at most 4/3 x 4 MiB (about 5.4 MiB); and the protojson copy
// of the same manifest, which the writer does NOT cap, so no tighter bound is
// provable from the code. 64 MiB is sixteen times the manifest ceiling, room for
// the base64 copy plus a protojson copy many times the manifest's size (JSON
// escaping at worst sixfold a byte), plus the small fixed envelope.
//
// Tree records do not share it: they have their own cap, maxTreeRecordBytes
// (unpack.go), enforced at their writer and both readers.
const maxIndexEntryBytes = 64 << 20

// readCheckedRecord re-checks on the open descriptor f that it is a regular
// file (a check made before the open can race a swap) and reads it bounded by
// limit: a record past the bound is refused, never read whole. Its errors name
// only name, never a path, and each refusal says which it is.
func readCheckedRecord(f *os.File, name string, limit int64) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat %s: %v", name, unwrapPath(err))
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (mode %v)", name, fi.Mode().Type())
	}
	buf, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %v", name, unwrapPath(err))
	}
	if int64(len(buf)) > limit {
		return nil, &recordTooLargeError{name: name, limit: limit}
	}
	return buf, nil
}

// recordTooLargeError is readCheckedRecord's refusal of a record past its bound,
// a type so a caller with a recovery to offer can tell it from other failures.
type recordTooLargeError struct {
	name  string
	limit int64
}

// Error names the record and its bound, never a host path.
func (e *recordTooLargeError) Error() string {
	return fmt.Sprintf("%s exceeds %d bytes", e.name, e.limit)
}

// readPodRecord reads podID's record through readAnchored below the pods root,
// so neither the pod dir nor the record is ever followed as a symlink, the open
// cannot block, and the read is bounded by maxPodReferencesBytes. Its errors
// name no host path; an absent record or pod dir satisfies fs.ErrNotExist.
func (c *Cache) readPodRecord(podID PodID) ([]byte, error) {
	root, err := os.OpenRoot(c.PodsRoot())
	if err != nil {
		return nil, fmt.Errorf("open pods root: %w", unwrapPath(err))
	}
	defer root.Close()
	buf, err := readAnchored(root, filepath.Join(podID.String(), PodReferencesName), maxPodReferencesBytes)
	if err != nil {
		return nil, unwrapPath(err)
	}
	return buf, nil
}

// checkPodReferences reads podID's record (readPodRecord), decodes it
// (decodePodReferences), and parses every digest it names. Its errors name no
// host path; an absent record satisfies fs.ErrNotExist.
func (c *Cache) checkPodReferences(podID PodID) error {
	buf, err := c.readPodRecord(podID)
	if err != nil {
		return fmt.Errorf("read %s: %w", PodReferencesName, err)
	}
	rec, err := decodePodReferences(buf)
	if err != nil {
		return fmt.Errorf("decode %s: %w", PodReferencesName, err)
	}
	// The same digest check Roots applies: a record that decodes but names a
	// digest this store cannot map to a path would fail Roots just the same.
	if perr := validateRecordDigests(rec); perr != nil {
		// Already bounded at the source (see validateRecordDigests).
		return fmt.Errorf("%s records unusable digest: %v", PodReferencesName, perr)
	}
	return nil
}

// decodePodReferences is the one decoder of a pod reachability record. It
// refuses a document with no images list (null, {}, only fields it does not
// know, or a null list): writePodReferences always writes the list, so its
// absence means an unrecognised shape, and reading that as "no images" would
// make the pod's blobs collectable. It also refuses more than maxRecordImages
// images. A field it does not know beside the list is ignored (see
// podReferences). The caller has bounded buf; the errors are bounded too.
func decodePodReferences(buf []byte) (podReferences, error) {
	var rec podReferences
	if err := json.Unmarshal(buf, &rec); err != nil {
		// Bounded as DATA: encoding/json echoes the offending bytes, and the
		// record's fields were filled from registry-supplied text.
		return podReferences{}, boundErr(err)
	}
	if rec.Images == nil {
		return podReferences{}, errors.New("the record has no images list")
	}
	if len(rec.Images) > maxRecordImages {
		return podReferences{}, fmt.Errorf("the record lists %d images, over the limit of %d", len(rec.Images), maxRecordImages)
	}
	return rec, nil
}

// validateRecordDigests parses every digest rec names and returns the first
// parse failure unwrapped, so each caller adds its own context. The error is
// ALREADY BOUNDED AT THE SOURCE, so callers apply no second boundErr: it is
// this package's own error, and parseBlobDigest caps both halves of it —
// quoteBounded on the registry-supplied digest, boundErr on ggcr's parser
// message. Wrapping again would only re-quote a quoted string.
func validateRecordDigests(rec podReferences) error {
	for _, r := range rec.Images {
		for _, d := range r.Digests() {
			if _, err := parseBlobDigest(d); err != nil {
				return err
			}
		}
	}
	return nil
}

// unwrapPath strips the host path an *fs.PathError carries, keeping its
// operation-independent cause, so an error built from it is path-free.
func unwrapPath(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// RecordPodImage records that podID references root's blobs, unioning it into
// the pod's existing record.
//
// The union is keyed on Reference, so a re-pull of the same reference REPLACES
// its entry rather than accumulating a second one, and a pod with two containers
// from different images keeps both. It is called AFTER a successful pull and
// BEFORE the pull's lease is released, so the blob is covered by one or the
// other at every instant.
func (c *Cache) RecordPodImage(podID PodID, root ImageRoot) error {
	existing, err := c.PodImageRoots(podID)
	if err != nil {
		return err
	}
	replaced := false
	for i := range existing {
		if existing[i].Reference == root.Reference {
			existing[i] = root
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, root)
	}
	return c.writePodReferences(podID, existing)
}

// writePodReferences writes the pod's record atomically (temp + rename inside
// the pod dir), so a crashed write can never leave a TRUNCATED record — which
// would read back as "this pod references fewer blobs than it does", the one
// corruption that loses data instead of merely refusing to reclaim it.
//
// It refuses, before touching disk, a record its readers would refuse: one
// naming a digest the store cannot parse, one over maxPodReferencesBytes, or one
// over maxRecordImages.
//
// A failed file operation keeps its host path in the error, because the daemon
// log is where the operator reads it. The caller that replies to a client words
// its own message and never publishes this text.
func (c *Cache) writePodReferences(podID PodID, roots []ImageRoot) error {
	if perr := validateRecordDigests(podReferences{Images: roots}); perr != nil {
		// Already bounded at the source (see validateRecordDigests).
		return fmt.Errorf("write pod references %s: %w: unusable digest: %v", podID, ErrPodReferencesInvalid, perr)
	}
	if len(roots) > maxRecordImages {
		return fmt.Errorf("write pod references %s: %w: %d images exceeds the limit of %d",
			podID, ErrPodReferencesTooLarge, len(roots), maxRecordImages)
	}
	dir := c.PodDir(podID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create pod dir %s: %w", dir, err)
	}
	if roots == nil {
		roots = []ImageRoot{}
	}
	buf, err := json.Marshal(podReferences{Images: roots})
	if err != nil {
		return fmt.Errorf("encode pod references %s: %w", podID, err)
	}
	// Refuse a record every reader would refuse, before anything is written:
	// on disk it would make Roots fail closed for the whole node.
	if len(buf) > maxPodReferencesBytes {
		return fmt.Errorf("write pod references %s: %w: %d bytes exceeds the %d-byte limit",
			podID, ErrPodReferencesTooLarge, len(buf), maxPodReferencesBytes)
	}
	tmp, err := os.CreateTemp(dir, ".images-*")
	if err != nil {
		return fmt.Errorf("temp pod references %s: %w", podID, err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(buf); err != nil {
		tmp.Close()
		return fmt.Errorf("write pod references %s: %w", podID, err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync pod references %s: %w", podID, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close pod references %s: %w", podID, err)
	}
	if err := os.Rename(tmpName, filepath.Join(dir, PodReferencesName)); err != nil {
		return fmt.Errorf("commit pod references %s: %w", podID, err)
	}
	return nil
}

// PodImageRoots returns the roots recorded for podID. An absent record is an
// empty slice with no error — the caller that is WRITING a record must be able
// to read the absent one first; it is Roots, the GC's enumerator, that treats
// absence as fatal.
//
// The record is read as Roots reads it (readPodRecord, decodePodReferences): a
// pod dir or record that is a symlink is refused, a FIFO planted at the name is
// refused on its descriptor rather than blocking the caller, a record past
// maxPodReferencesBytes is refused rather than read whole, and one with no
// images list is refused rather than read as empty.
func (c *Cache) PodImageRoots(podID PodID) ([]ImageRoot, error) {
	buf, err := c.readPodRecord(podID)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		// Path-free: a container restart publishes this error in its reply.
		return nil, fmt.Errorf("read pod references %s: %w", podID, err)
	}
	rec, err := decodePodReferences(buf)
	if err != nil {
		return nil, fmt.Errorf("decode pod references %s: %w", podID, err)
	}
	return rec.Images, nil
}

// Roots enumerates the COMPLETE reachability root set for this store: every
// image every pod dir records, PLUS every image an operator named (the operator
// record — see OperatorImageRoot), PLUS the blobs of every artifact record in
// the index's artifact namespace (see FileIndex.PutArtifactRecord), PLUS the
// blobs of every manifest a pod's artifact hold names (ArtifactHold).
//
// The kinds are unioned here and nowhere else, so there is exactly one
// answer to "what is reachable" and a prune cannot be written against half of
// it. They stay distinct on disk because they are removed by different parties:
// a pod's roots go when its dir goes, an operator's go only when the operator
// untags the name. That asymmetry is the whole reason RemoveImage refuses and
// UntagImage does not.
//
// It fails closed and it fails LOUDLY. The pods tree is walked through an
// os.Root anchored at the pods dir, so no symlink can redirect the walk out of
// it, and every one of these conditions returns ErrRootsIncomplete with NO
// roots at all rather than a partial set:
//
//   - a node under the pods tree that is not a directory (a stray file, a
//     symlink planted where a pod dir belongs);
//   - a pod dir with no reachability record — the pod's blobs would look
//     unreferenced (a reclaim pass may skip one the daemon proves untracked;
//     see roots);
//   - a record that cannot be read or decoded, or that has no images list;
//   - a record naming a digest this store's closed algorithm allowlist cannot
//     parse, since a root the store cannot map to a path cannot protect one.
//
// An ABSENT pods dir is not incomplete: a node with no pods tree has no pods,
// so the empty root set is the true answer and reclaim may proceed. The same
// holds for an absent operator record.
//
// The one carve-out is a DOT-entry at the top of the pods tree, which is skipped
// rather than judged — see the loop below for why that is total and not a
// loosening.
//
// A refusal's text reaches clients through the image RPCs, so it names what is
// wrong relative to the store and never the store's host path. The daemon log
// carries that path beside it (ReclaimUnderPressure).
func (c *Cache) Roots() ([]ImageRoot, error) {
	roots, _, err := c.roots(nil)
	return roots, err
}

// UntrackedPodFunc reports whether the daemon PROVABLY holds nothing for a pod:
// no sandbox, no in-flight create, no durable process record, no running vm
// helper. It is the daemon's answer, never the store's: the store cannot see
// which pods are live.
type UntrackedPodFunc func(PodID) bool

// roots is Roots with one narrowing, for a pod dir that has NO reachability
// record at all: when untracked reports that pod as one the daemon holds
// nothing for, the dir is skipped and named in the returned list instead of
// aborting the whole set.
//
// That skip removes no protection. A pod the daemon is not running has no
// process that needs its blobs, and a pull in flight holds a lease until its
// record is written (RecordPodImage), so no blob depends on a record that does
// not exist. Every other condition stays fatal: a record that exists but cannot
// be read or decoded, a non-directory node, a name that is not a pod id, and an
// absent record for any pod untracked does not clear, including every pod when
// untracked is nil. Such dirs are what an interrupted pod-dir removal leaves
// behind (the RemoveAll took images.json and failed on rootfs/).
func (c *Cache) roots(untracked UntrackedPodFunc) ([]ImageRoot, []string, error) {
	// Operator roots FIRST, and their read failure is fatal for the same reason a
	// pod record's is: a prune deletes what no root names, so a root set that is
	// silently short does not degrade the answer, it inverts it.
	operator, err := c.OperatorImageRoots()
	if err != nil {
		return nil, nil, err
	}
	// Artifact records, for the same reason and with the same fatality.
	artifacts, err := c.artifactRoots()
	if err != nil {
		return nil, nil, err
	}
	// Pods' artifact holds, with the same fatality: a held manifest whose
	// record a moved tag replaced is rooted by nothing else.
	held, err := c.artifactHoldRoots()
	if err != nil {
		return nil, nil, err
	}
	shared := append(append(operatorRootSet(operator), artifacts...), held...)
	podsRoot := c.PodsRoot()
	entries, err := os.ReadDir(podsRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return shared, nil, nil
	}
	if err != nil {
		// LOCAL-ONLY, no boundErr (this one and the OpenRoot below): stdlib os
		// errors over the daemon's OWN store root, stripped to their errno, so
		// none of the foreign, unbounded content boundErr exists to cap can reach
		// them.
		return nil, nil, fmt.Errorf("%w: read the pods root: %v", ErrRootsIncomplete, unwrapPath(err))
	}
	root, err := os.OpenRoot(podsRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: open the pods root: %v", ErrRootsIncomplete, unwrapPath(err))
	}
	defer root.Close()

	var out []ImageRoot
	var skipped []string
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		// Volume FURNITURE, not a pod record. The pods root is a dedicated APFS
		// volume, and macOS plants ".Spotlight-V100", ".fseventsd" and ".Trashes"
		// at a volume's root — owned by the indexer, refusing an open even to root
		// under SIP, and never anything this daemon created. A live prune aborted
		// on exactly that: openat .Spotlight-V100/images.json returned EPERM and
		// the whole root set was declared incomplete.
		//
		// The skip is on the NAME, before any stat, and that is deliberate on two
		// counts. It is TOTAL: ParsePodID refuses any id beginning with a dot
		// (podid.go), so a dot-entry cannot be a pod dir under any spelling and
		// skipping one can never drop a real root. And it is narrow: an unreadable
		// or unexpected NON-dot entry stays fatal, because a pod dir the daemon
		// cannot read is precisely the state that would make a live pod's layers
		// look unreferenced.
		if strings.HasPrefix(name, ".") {
			continue
		}
		// Lstat through the anchored root: a symlink is judged on ITSELF, so a
		// link named like a pod dir is an unexpected node, not a followed path.
		fi, err := root.Lstat(name)
		if err != nil {
			// LOCAL-ONLY, no boundErr: an fs.PathError naming a pod directory this
			// daemon created. It reads no record, so no stored content is in it.
			return nil, nil, fmt.Errorf("%w: stat pod dir %q: %v", ErrRootsIncomplete, name, err)
		}
		if !fi.IsDir() {
			return nil, nil, fmt.Errorf("%w: %q in the pods root is not a pod directory (mode %v)",
				ErrRootsIncomplete, name, fi.Mode().Type())
		}
		buf, err := readAnchored(root, filepath.Join(name, PodReferencesName), maxPodReferencesBytes)
		if errors.Is(err, fs.ErrNotExist) && untracked != nil {
			if id, perr := ParsePodID(name); perr == nil && untracked(id) {
				skipped = append(skipped, name)
				continue
			}
		}
		if err != nil {
			// LOCAL-ONLY, no boundErr: readAnchored fails with an fs.PathError (or
			// its own not-a-regular-file or over-the-bound message) naming a daemon-composed path. The
			// record's CONTENT reaches a message only at the decode below — which is
			// bounded, because that is where foreign bytes actually arrive.
			return nil, nil, fmt.Errorf("%w: pod %q: %v", ErrRootsIncomplete, name, err)
		}
		rec, err := decodePodReferences(buf)
		if err != nil {
			// Already bounded at the source (see decodePodReferences).
			return nil, nil, fmt.Errorf("%w: pod %q: decode %s: %v", ErrRootsIncomplete, name, PodReferencesName, err)
		}
		if perr := validateRecordDigests(rec); perr != nil {
			// Already bounded at the source (see validateRecordDigests). Fail-closed:
			// one unusable digest makes the whole set incomplete.
			return nil, nil, fmt.Errorf("%w: pod %q records unusable digest: %v", ErrRootsIncomplete, name, perr)
		}
		out = append(out, rec.Images...)
	}
	return append(out, shared...), skipped, nil
}

// artifactRoots returns one root per artifact record in the index's artifact
// namespace (see FileIndex.PutArtifactRecord). A record is a root while it
// exists; removing it (FileIndex.RemoveArtifactRecord) is what makes its blobs
// collectable. Any record that cannot be listed, read or decoded, and an
// artifact namespace that fails the index's ownership checks, make the whole
// set ErrRootsIncomplete, naming the record's file so the refusal the GC logs
// says which one to look at. An absent index or namespace has no records.
func (c *Cache) artifactRoots() ([]ImageRoot, error) {
	x := &FileIndex{dir: c.IndexRoot()}
	records, err := x.artifactRecords()
	if err != nil {
		// LOCAL-ONLY, no second boundErr: ArtifactRecords renders paths this
		// package composed plus errnos, and DecodeArtifactRoot bounds the foreign
		// text it echoes.
		return nil, fmt.Errorf("%w: artifact records: %s", ErrRootsIncomplete, c.storeRelative(err))
	}
	out := make([]ImageRoot, 0, len(records))
	for _, rec := range records {
		r, err := DecodeArtifactRoot(rec.buf)
		if err != nil {
			return nil, fmt.Errorf("%w: artifact record %q: %v", ErrRootsIncomplete, rec.name, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// storeRelative renders err with every path under the store root made relative
// to it. It serves the index readers' errors, which name absolute paths for
// their other callers.
func (c *Cache) storeRelative(err error) string {
	return strings.ReplaceAll(err.Error(), filepath.Clean(c.root)+string(filepath.Separator), "")
}

// operatorRootSet flattens the operator record to the ImageRoot shape the prune
// planner consumes. The (reference x platform) key is dropped here on purpose:
// reachability is about which DIGESTS are named, and the planner has no business
// reasoning about who named them.
func operatorRootSet(roots []OperatorImageRoot) []ImageRoot {
	if len(roots) == 0 {
		return nil
	}
	out := make([]ImageRoot, 0, len(roots))
	for _, r := range roots {
		out = append(out, r.Root)
	}
	return out
}

// readAnchored reads rel through root with this package's checked open and
// bound: its directory is opened below root one component at a time (pathsafe.OpenDirFrom), each only if it is a real
// directory, its final component is opened with recordOpenFlags (no symlink
// followed, no block on a FIFO), and readCheckedRecord refuses anything that is
// not a regular file or exceeds limit, which each caller sizes to its record
// kind (maxPodReferencesBytes, maxOperatorReferencesBytes,
// MaxArtifactRecordBytes, MaxArtifactHoldBytes, maxIndexEntryBytes for index entries, treeRecordLimit (maxTreeRecordBytes)
// for tree records). It exists so the "absent" and "not a regular file" cases
// both surface as errors here rather than as an empty record at the call site;
// an absent file or directory keeps its fs.ErrNotExist identity.
//
// The directory is not opened through root itself: os.Root refuses a link that
// leaves the root but follows one that stays inside it, whatever flags it is
// given, so one pod's directory or record could stand in for another's.
func readAnchored(root *os.Root, rel string, limit int64) ([]byte, error) {
	top, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	defer top.Close()
	dirfd, err := pathsafe.OpenDirFrom(int(top.Fd()), ".", filepath.Dir(rel), false, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)
	base := filepath.Base(rel)
	var fd int
	for {
		fd, err = unix.Openat(dirfd, base, recordOpenFlags, 0)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil {
		return nil, &fs.PathError{Op: "openat", Path: rel, Err: err}
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	return readCheckedRecord(f, rel, limit)
}

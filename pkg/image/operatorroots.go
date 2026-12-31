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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// OperatorSubdir is the cache-root-relative directory the OPERATOR reachability
// record lives in: <root>/operator, a sibling of blobs/, pods/ and index/.
//
// It is a sibling of pods/ rather than a pod dir inside it, and that separation
// is the point. Cache.Roots walks pods/ and treats every node there as a pod
// whose record it must be able to read; a pseudo-pod holding operator roots
// would be deleted by the ordinary pod-dir teardown, would collide with a real
// pod that happened to take the name, and would make "which roots are pod-owned"
// unanswerable — the exact question RemoveImage's refusal turns on.
const OperatorSubdir = "operator"

// OperatorReferencesName is the operator record's file name inside
// OperatorSubdir. One file, not one per reference: the record is small (a
// handful of entries on a real node), and a single atomically-rewritten file
// cannot be left half-enumerated by a crash the way a directory of files can.
const OperatorReferencesName = "images.json"

// operatorSchema is the on-disk format version of the operator record. As with
// the index, a record written under a version this binary does not know is an
// ERROR and never an empty root set — an unreadable root set that reported
// "nothing is rooted" would let a prune delete every operator-pinned image.
const operatorSchema = 1

// maxOperatorReferencesBytes bounds the operator record, at its writer and its
// reader. An entry is a reference, a platform and a handful of digests, so this
// is orders of magnitude above any real record.
//
// A record an older daemon wrote had no bound, so one over this size, over
// maxRecordImages images or with an image over MaxManifestLayers layers can
// already be on disk. It fails Roots, so nothing is reclaimed until it is dealt
// with, and there are two ways to do that:
//
//   - Move operator/images.json out of the image store. An absent record is an
//     empty one, so the next prune runs. This drops every pin the record lists:
//     an image no pod uses becomes reclaimable, and is pulled again when it is
//     next needed. An image a pod uses stays protected by the pod's own record.
//   - Drop the pins no longer wanted with the UntagImage RPC
//     (RemoveOperatorImage), which works on a record up to operatorRepairLimits
//     and keeps every other pin.
//
// The daemon never shortens the record by itself: choosing which pins to drop
// is choosing which images may be deleted.
const maxOperatorReferencesBytes = 8 << 20

// operatorRecordLimits bounds one read or write of the operator record.
type operatorRecordLimits struct {
	bytes  int64
	images int
	// layers bounds one image's layers on a read. A write is always held to
	// MaxManifestLayers.
	layers int
}

var (
	// operatorLimits are the limits of every read and write except a repair.
	operatorLimits = operatorRecordLimits{bytes: maxOperatorReferencesBytes, images: maxRecordImages, layers: MaxManifestLayers}

	// operatorRepairLimits are the limits RemoveOperatorImage falls back to for
	// a record over operatorLimits. They are eight times as large: room for a
	// record written before the limits existed, and still a bound.
	operatorRepairLimits = operatorRecordLimits{bytes: 8 * maxOperatorReferencesBytes, images: 8 * maxRecordImages, layers: 8 * MaxManifestLayers}
)

// ErrOperatorReferencesTooLarge reports that the operator record is, or would
// serialize to, more than maxOperatorReferencesBytes, lists more than
// maxRecordImages images, or gives one image more than MaxManifestLayers layers,
// the most any pull accepts. writeOperatorRecord refuses to write one, because the
// reader refuses a record that large and Roots then fails closed for the whole
// node; the existing record is left as it was. A read that finds one returns
// this beside ErrRootsIncomplete (see maxOperatorReferencesBytes for the way
// out). Its text names no host path.
var ErrOperatorReferencesTooLarge = errors.New("image: operator reachability record is too large")

// ErrOperatorReferencesUnreadable reports that the operator record is there and
// cannot be read, or is in a shape writeOperatorRecord never produces. A read
// returns it beside ErrRootsIncomplete, so a caller that must not publish what
// the record holds can tell this refusal from one about a pod's record.
var ErrOperatorReferencesUnreadable = errors.New("image: operator reachability record is unreadable")

// ErrOperatorImageAmbiguous reports a removal that named no platform for a
// reference pinned for more than one. Nothing was removed.
var ErrOperatorImageAmbiguous = errors.New("image: the reference has operator pins for more than one platform")

// OperatorImageRoot is one operator-owned reachability root: the blobs one
// (reference x platform) index entry names, pinned because an OPERATOR asked
// for that image by name.
//
// It is the provenance model's operator root: edges are monotone, roots are
// digest-pinned, and root removal is
// AUTHORIZED and LOCAL. A pull driven by `k3sm image pull` and a tag driven by
// `k3sm image tag` each record one; UntagImage is the only thing that removes
// one, because it is the only verb in which an operator names exactly the entry
// they own.
//
// It is keyed by the PAIR, matching the index, so untagging one platform of a
// multi-platform reference unpins only that platform's blobs.
type OperatorImageRoot struct {
	// Reference is the pull reference the operator named.
	Reference string
	// Platform is the platform half of the (reference x platform) key.
	Platform Platform
	// Root is the config + layer digests this entry makes reachable.
	Root ImageRoot
}

// operatorRecord is the on-disk shape of OperatorReferencesName.
type operatorRecord struct {
	// Schema is the envelope version (operatorSchema).
	Schema int `json:"schema"`
	// Images are the operator-owned roots.
	Images []operatorRootEntry `json:"images"`
}

// operatorRootEntry is one root in its on-disk form. Platform is spelled through
// indexPlatform so the operator record and the index agree on how a key's
// platform is written down.
type operatorRootEntry struct {
	Reference string        `json:"reference"`
	Platform  indexPlatform `json:"platform"`
	Config    string        `json:"config"`
	Layers    []string      `json:"layers"`
}

// OperatorRootDir returns the directory the operator reachability record lives
// under (<root>/operator). Like PodsRoot and IndexRoot, it exists so a caller
// that must bound an operation to that tree asks this package where it is
// instead of re-spelling the component.
func (c *Cache) OperatorRootDir() string {
	return filepath.Join(c.root, OperatorSubdir)
}

// operatorRecordPath is the record file itself.
func (c *Cache) operatorRecordPath() string {
	return filepath.Join(c.OperatorRootDir(), OperatorReferencesName)
}

// RecordOperatorImage records that an operator named (ref x platform), pinning
// root's blobs against the image GC until the name is removed.
//
// The union is keyed on the PAIR, so re-recording the same key REPLACES its
// entry rather than accumulating a second one — which is what makes a repeated
// `k3sm image pull` of a moving tag pin the new digest and stop pinning the old.
//
// Ordering, at the caller: this is called AFTER the pull or the index write has
// succeeded and BEFORE that path's lease is released, so the blobs are covered
// by one or the other at every instant. Recording a root for content that is not
// yet committed would pin digests the store does not have, which a prune reads
// as an ordinary miss but which makes the record a lie.
func (c *Cache) RecordOperatorImage(ref string, platform Platform, root ImageRoot) error {
	if ref == "" {
		return errors.New("record operator image root: reference is required")
	}
	p := platform.Normalize()
	if p.OS == "" || p.Architecture == "" {
		return fmt.Errorf("record operator image root %q: incomplete platform %s", ref, p)
	}
	c.operatorMu.Lock()
	defer c.operatorMu.Unlock()
	existing, err := c.readOperatorRecord(operatorLimits)
	if err != nil {
		return err
	}
	entry := operatorRootEntry{
		Reference: ref,
		Platform:  toIndexPlatform(p),
		Config:    root.Config,
		Layers:    root.Layers,
	}
	replaced := false
	for i := range existing {
		if existing[i].Reference == ref && existing[i].Platform == entry.Platform {
			existing[i] = entry
			replaced = true
			break
		}
	}
	if !replaced {
		existing = append(existing, entry)
	}
	return c.writeOperatorRecord(existing, operatorLimits)
}

// RemoveOperatorImage removes the operator root for (ref x platform), reporting
// whether one was there to remove.
//
// The match is the exact reference and the whole normalized platform. A record
// this package wrote holds one entry for that key. In one that holds several,
// they are all the same pin and are removed together, whatever content each
// names: one left behind would keep the name pinned.
//
// It removes a ROOT, never a blob: content is reclaimed only by a prune, which
// re-derives reachability first. An absent root is false with no error — at this
// layer the removal simply had nothing to do, and it is the RPC layer that
// decides whether the caller's request was nonetheless a NOT_FOUND.
//
// The zero platform selects the reference's single root, and is
// ErrOperatorImageAmbiguous when the reference has roots for several platforms:
// a removal never guesses which one the operator meant.
//
// It also works on a record over operatorLimits, up to operatorRepairLimits, so
// such a record can be shrunk one pin at a time. Until it is back within
// operatorLimits every other reader still refuses it. The record it writes back
// never holds an image over MaxManifestLayers layers, so such an image can only
// be the one removed.
func (c *Cache) RemoveOperatorImage(ref string, platform Platform) (bool, error) {
	if ref == "" {
		return false, errors.New("remove operator image root: reference is required")
	}
	want := platform.Normalize()
	c.operatorMu.Lock()
	defer c.operatorMu.Unlock()
	limits := operatorLimits
	existing, err := c.readOperatorRecord(limits)
	if errors.Is(err, ErrOperatorReferencesTooLarge) {
		limits = operatorRepairLimits
		existing, err = c.readOperatorRecord(limits)
	}
	if err != nil {
		return false, err
	}
	if want == (Platform{}) {
		found := false
		for _, e := range existing {
			if e.Reference != ref {
				continue
			}
			p := e.Platform.platform()
			if found && p != want {
				return false, ErrOperatorImageAmbiguous
			}
			want, found = p, true
		}
		if !found {
			return false, nil
		}
	}
	out := make([]operatorRootEntry, 0, len(existing))
	removed := false
	for _, e := range existing {
		if e.Reference == ref && e.Platform.platform() == want {
			removed = true
			continue
		}
		out = append(out, e)
	}
	if !removed {
		return false, nil
	}
	if err := c.writeOperatorRecord(out, limits); err != nil {
		return false, err
	}
	return true, nil
}

// OperatorImageRoots returns every operator-owned root, sorted by reference then
// platform.
//
// An ABSENT record is an empty set with no error: a node on which no operator
// has ever named an image has no operator roots, and that is the true answer. An
// UNREADABLE one is ErrRootsIncomplete — see Cache.Roots for why the incomplete
// case inverts a prune's answer rather than degrading it.
func (c *Cache) OperatorImageRoots() ([]OperatorImageRoot, error) {
	c.operatorMu.Lock()
	entries, err := c.readOperatorRecord(operatorLimits)
	c.operatorMu.Unlock()
	if err != nil {
		return nil, err
	}
	out := make([]OperatorImageRoot, 0, len(entries))
	for _, e := range entries {
		out = append(out, OperatorImageRoot{
			Reference: e.Reference,
			Platform:  e.Platform.platform(),
			Root:      ImageRoot{Reference: e.Reference, Config: e.Config, Layers: e.Layers},
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Reference != out[j].Reference {
			return out[i].Reference < out[j].Reference
		}
		return out[i].Platform.String() < out[j].Platform.String()
	})
	return out, nil
}

// readOperatorRecord reads the record within limits, failing CLOSED on anything
// it cannot believe. It reads through readAnchored below the cache root, so
// neither the operator dir nor the record is followed as a symlink, a FIFO
// cannot block it, and a record past limits is refused rather than read whole.
// Its errors name no host path but can quote the record, so an RPC publishes a
// fixed sentence in their place: every one is ErrOperatorReferencesTooLarge or
// ErrOperatorReferencesUnreadable. The caller holds operatorMu.
func (c *Cache) readOperatorRecord(limits operatorRecordLimits) ([]operatorRootEntry, error) {
	buf, err := c.readOperatorRecordBytes(limits.bytes)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var tooLarge *recordTooLargeError
	if errors.As(err, &tooLarge) {
		return nil, operatorRecordTooLarge(err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w: read operator image roots: %v",
			ErrOperatorReferencesUnreadable, ErrRootsIncomplete, unwrapPath(err))
	}
	images, err := decodeOperatorRecord(buf, limits)
	if err != nil && !errors.Is(err, ErrOperatorReferencesTooLarge) {
		return nil, fmt.Errorf("%w: %w", ErrOperatorReferencesUnreadable, err)
	}
	return images, err
}

// operatorRecordTooLarge is the refusal of a record over a limit. It carries the
// recovery documented at maxOperatorReferencesBytes, because the record stops
// every prune until someone acts on it.
func operatorRecordTooLarge(cause error) error {
	return fmt.Errorf("%w: %w: %v; to recover, move %s out of the image store, which drops every operator image pin it lists",
		ErrRootsIncomplete, ErrOperatorReferencesTooLarge, cause, filepath.Join(OperatorSubdir, OperatorReferencesName))
}

// decodeOperatorRecord is the one decoder of the operator record. It accepts
// only the shape writeOperatorRecord produces: the known schema, a list under
// images, and in every object each required key exactly once, spelled exactly,
// and no other key. encoding/json alone would take a missing key, a repeated
// one (the last wins), a null and a key in another case, and each of those can
// make a record that lists a pin read as one that does not, which would leave
// the pinned blobs collectable.
//
// Images and layers are counted as they are decoded, so a record over a limit
// is refused before the rest of it is held in memory. The caller has bounded
// buf by limits.bytes. Every error is ErrRootsIncomplete, and the text it echoes
// is bounded.
func decodeOperatorRecord(buf []byte, limits operatorRecordLimits) ([]operatorRootEntry, error) {
	// The schema comes first, whatever the field order, so a record of another
	// version is reported as that. This pass also proves buf is one JSON value.
	var envelope struct {
		Schema int `json:"schema"`
	}
	if err := json.Unmarshal(buf, &envelope); err != nil {
		return nil, undecodableOperatorRecord(err)
	}
	if envelope.Schema != operatorSchema {
		return nil, fmt.Errorf("%w: operator image roots were written under schema %d, this daemon speaks %d",
			ErrRootsIncomplete, envelope.Schema, operatorSchema)
	}

	dec := json.NewDecoder(bytes.NewReader(buf))
	var images []operatorRootEntry // nil until the images list is seen
	err := decodeStrictObject(dec, nil, func(key string) (err error) {
		switch key {
		case "schema":
			var schema int // checked above
			return dec.Decode(&schema)
		case "images":
			images, err = decodeOperatorImages(dec, limits)
			return err
		}
		return unknownFieldError(key)
	})
	if err == nil && images == nil {
		err = errNoOperatorImages
	}
	if errors.Is(err, ErrOperatorReferencesTooLarge) {
		return nil, err // operatorRecordTooLarge, complete as it is
	}
	if err != nil {
		return nil, undecodableOperatorRecord(err)
	}
	for _, e := range images {
		for _, d := range (ImageRoot{Config: e.Config, Layers: e.Layers}).Digests() {
			if _, perr := parseBlobDigest(d); perr != nil {
				// ALREADY BOUNDED AT THE SOURCE, as in Cache.Roots: parseBlobDigest
				// caps both halves of its own error.
				return nil, fmt.Errorf("%w: operator root %s records unusable digest: %v",
					ErrRootsIncomplete, quoteBounded(e.Reference, maxDigestLen), perr)
			}
		}
	}
	return images, nil
}

// decodeStrictObject decodes the object dec is positioned at, calling field to
// decode the value of each key. It refuses any other value, a repeated key, and
// an object without every key in required.
func decodeStrictObject(dec *json.Decoder, required []string, field func(key string) error) error {
	open, err := dec.Token()
	if err != nil {
		return err
	}
	if open != json.Delim('{') {
		return errors.New("a value that must be an object is not an object")
	}
	seen := make(map[string]bool)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errors.New("an object key is not a string")
		}
		if seen[key] {
			return fmt.Errorf("repeated field %q", key)
		}
		// field refuses every key it does not know, which bounds seen.
		if err := field(key); err != nil {
			return err
		}
		seen[key] = true
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return err
	}
	for _, key := range required {
		if !seen[key] {
			return fmt.Errorf("missing field %q", key)
		}
	}
	return nil
}

// unknownFieldError is a decodeStrictObject field's refusal of a key it does
// not know, a known key spelled in another case included.
func unknownFieldError(key string) error {
	return fmt.Errorf("unknown field %q", key)
}

// decodeStrictString decodes the string dec is positioned at into dst, refusing
// any other value, null included.
func decodeStrictString(dec *json.Decoder, dst *string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	s, ok := tok.(string)
	if !ok {
		return errors.New("a value that must be a string is not a string")
	}
	*dst = s
	return nil
}

// decodeOperatorImages decodes the value of the images key, which dec is
// positioned at, refusing anything but a list of at most limits.images entries.
// The list it returns is never nil.
func decodeOperatorImages(dec *json.Decoder, limits operatorRecordLimits) ([]operatorRootEntry, error) {
	open, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if open != json.Delim('[') {
		return nil, errNoOperatorImages
	}
	images := []operatorRootEntry{}
	for dec.More() {
		if len(images) == limits.images {
			return nil, operatorRecordTooLarge(fmt.Errorf("the record is over the limit of %d images", limits.images))
		}
		e, err := decodeOperatorEntry(dec, limits.layers)
		if err != nil {
			return nil, err
		}
		images = append(images, e)
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return nil, err
	}
	return images, nil
}

// decodeOperatorEntry decodes one image of the record, with at most maxLayers
// layers. The writer always emits all four fields, so an entry without one of
// them is refused.
func decodeOperatorEntry(dec *json.Decoder, maxLayers int) (operatorRootEntry, error) {
	var e operatorRootEntry
	err := decodeStrictObject(dec, []string{"reference", "platform", "config", "layers"}, func(key string) (err error) {
		switch key {
		case "reference":
			return decodeStrictString(dec, &e.Reference)
		case "platform":
			return decodeStrictObject(dec, []string{"os", "architecture"}, func(key string) error {
				switch key {
				case "os":
					return decodeStrictString(dec, &e.Platform.OS)
				case "architecture":
					return decodeStrictString(dec, &e.Platform.Architecture)
				case "variant":
					return decodeStrictString(dec, &e.Platform.Variant)
				case "osVersion":
					return decodeStrictString(dec, &e.Platform.OSVersion)
				}
				return unknownFieldError(key)
			})
		case "config":
			return decodeStrictString(dec, &e.Config)
		case "layers":
			e.Layers, err = decodeOperatorLayers(dec, maxLayers)
			if errors.Is(err, errOperatorLayerCount) {
				// The writer puts the reference and the platform first, so
				// they are known here and the log says which pin to act on.
				return operatorRecordTooLarge(fmt.Errorf("image %s (%s) in the record is over the limit of %d layers",
					quoteBounded(e.Reference, maxDigestLen), e.Platform.platform(), maxLayers))
			}
			return err
		}
		return unknownFieldError(key)
	})
	return e, err
}

// errOperatorLayerCount is decodeOperatorLayers' refusal of a list over its
// limit. decodeOperatorEntry, which knows the image, reports it.
var errOperatorLayerCount = errors.New("too many layers")

// decodeOperatorLayers decodes one image's layers, at most maxLayers of
// them. Null is the empty list: it is how the writer spells an image recorded
// with no layers.
func decodeOperatorLayers(dec *json.Decoder, maxLayers int) ([]string, error) {
	open, err := dec.Token()
	if err != nil || open == nil {
		return nil, err
	}
	if open != json.Delim('[') {
		return nil, errors.New("an image's layers are not a list")
	}
	layers := []string{}
	for dec.More() {
		if len(layers) == maxLayers {
			return nil, errOperatorLayerCount
		}
		var layer string
		if err := decodeStrictString(dec, &layer); err != nil {
			return nil, err
		}
		layers = append(layers, layer)
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return nil, err
	}
	return layers, nil
}

// errNoOperatorImages reports a record with no images key, or one whose value is
// not a list.
var errNoOperatorImages = errors.New("the record has no images list")

// undecodableOperatorRecord is the refusal of a record in a shape the writer
// never produces. Its cause is bounded as DATA: the record's fields were filled
// from registry-supplied references and digests, and encoding/json echoes the
// offending bytes.
func undecodableOperatorRecord(cause error) error {
	return fmt.Errorf("%w: decode operator image roots: %v", ErrRootsIncomplete, boundErr(cause))
}

// readOperatorRecordBytes reads the record file, refusing one over limit bytes.
// An absent cache root, operator dir or record satisfies fs.ErrNotExist.
func (c *Cache) readOperatorRecordBytes(limit int64) ([]byte, error) {
	root, err := os.OpenRoot(c.root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readAnchored(root, filepath.Join(OperatorSubdir, OperatorReferencesName), limit)
}

// writeOperatorRecord writes the record atomically (temp + fsync + rename), so a
// crashed write leaves either the previous record or none — never a TRUNCATED
// one, which would read back as "fewer images are pinned than are", the
// corruption that loses data instead of merely refusing to reclaim it. It
// refuses, before touching disk, a record over limits or with an image over
// MaxManifestLayers layers, which every read but a removal's refuses
// (ErrOperatorReferencesTooLarge). Only a removal from a record already over
// operatorLimits passes anything larger than those: what is left after one pin is
// written back under operatorRepairLimits even when it is still over
// operatorLimits, so a record many pins over can be shrunk step by step. Every
// other reader goes on refusing it until it is within operatorLimits. The caller
// holds operatorMu.
func (c *Cache) writeOperatorRecord(entries []operatorRootEntry, limits operatorRecordLimits) error {
	if len(entries) > limits.images {
		return fmt.Errorf("write operator image roots: %w: %d images exceeds the limit of %d",
			ErrOperatorReferencesTooLarge, len(entries), limits.images)
	}
	for _, e := range entries {
		if len(e.Layers) > MaxManifestLayers {
			return fmt.Errorf("write operator image roots: %w: an image of %d layers exceeds the limit of %d",
				ErrOperatorReferencesTooLarge, len(e.Layers), MaxManifestLayers)
		}
	}
	if entries == nil {
		entries = []operatorRootEntry{}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Reference != entries[j].Reference {
			return entries[i].Reference < entries[j].Reference
		}
		return entries[i].Platform.platform().String() < entries[j].Platform.platform().String()
	})
	buf, err := json.Marshal(operatorRecord{Schema: operatorSchema, Images: entries})
	if err != nil {
		return fmt.Errorf("encode operator image roots: %w", err)
	}
	if int64(len(buf)) > limits.bytes {
		return fmt.Errorf("write operator image roots: %w: %d bytes exceeds the %d-byte limit",
			ErrOperatorReferencesTooLarge, len(buf), limits.bytes)
	}
	dir := c.OperatorRootDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create operator root dir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".images-*")
	if err != nil {
		return fmt.Errorf("temp operator image roots: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(buf); err != nil {
		tmp.Close()
		return fmt.Errorf("write operator image roots: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync operator image roots: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close operator image roots: %w", err)
	}
	if err := os.Rename(tmpName, c.operatorRecordPath()); err != nil {
		return fmt.Errorf("commit operator image roots: %w", err)
	}
	return nil
}

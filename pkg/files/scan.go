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

package files

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"

	"golang.org/x/sys/unix"

	storagev1 "k3sm.io/apis/storage/v1"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/sandbox"
)

// Class is what a piece of the data root is for.
type Class string

// The classes a scan reports, in the order Classes returns them.
const (
	// ClassPodRoot is the pods root: one directory per pod (rootfs, tmp, home,
	// emptyDir, configMap and secret volumes).
	ClassPodRoot Class = "pod-root"
	// ClassImages is the image store: blobs, unpacked layers, snapshots, the
	// index, ingest and partial downloads, and the artifact views and indexes.
	ClassImages Class = "images"
	// ClassStorage is local-path PV data.
	ClassStorage Class = "storage"
	// ClassLogs is the container-log tree (Options.LogsDir).
	ClassLogs Class = "logs"
	// ClassVM is the VM runtime's own trees: guest artifacts, VM reap records
	// and boot-failure consoles.
	ClassVM Class = "vm"
	// ClassOther is everything else under the data root.
	ClassOther Class = "other"
)

// Classes returns every class in report order.
func Classes() []Class {
	return []Class{ClassPodRoot, ClassImages, ClassStorage, ClassLogs, ClassVM, ClassOther}
}

// topLevel maps a name directly under the data root to its class. A name not
// here is ClassOther. Every entry is the owning package's constant, so a
// renamed tree moves its class with it.
var topLevel = map[string]Class{
	image.PodsSubdir: ClassPodRoot,

	sandbox.BlobsSubdir:               ClassImages,
	image.UnpackedSubdir:              ClassImages,
	image.SnapshotsSubdir:             ClassImages,
	image.IndexSubdir:                 ClassImages,
	image.IngestSubdir:                ClassImages,
	image.PartialSubdir:               ClassImages,
	image.OperatorSubdir:              ClassImages,
	image.ArtifactIndexSubdir:         ClassImages,
	image.ArtifactHoldIndexSubdir:     ClassImages,
	image.ArtifactReleasedIndexSubdir: ClassImages,
	sandbox.ArtifactViewsSubdir:       ClassImages,
	sandbox.ArtifactPartialSubdir:     ClassImages,

	filepath.Base(storagev1.DefaultBasePath): ClassStorage,

	sandbox.GuestArtifactsSubdir: ClassVM,
	sandbox.VMReapSubdir:         ClassVM,
	sandbox.VMBootFailureSubdir:  ClassVM,
}

// Defaults for the walk bounds.
const (
	// DefaultMaxEntries bounds the entries one scan visits.
	DefaultMaxEntries = 5_000_000
	// DefaultMaxDuration bounds how long one scan walks.
	DefaultMaxDuration = 10 * time.Minute
	// maxDepth bounds directory nesting: each level holds one descriptor
	// open, so a deeper tree is counted as truncated instead of exhausting
	// the process's descriptors.
	maxDepth = 128
	// readBatch is how many directory entries are read at a time, so a
	// directory with millions of entries is never held in memory whole.
	readBatch = 256
)

// Options bounds and extends a scan. The zero value uses the defaults.
type Options struct {
	// MaxEntries is the most entries the scan visits; zero means
	// DefaultMaxEntries. A scan that reaches it stops and reports Truncated.
	MaxEntries int64
	// MaxDuration is how long the scan may walk; zero means
	// DefaultMaxDuration. A scan that reaches it stops and reports Truncated.
	MaxDuration time.Duration
	// LogsDir is the container-log root, walked as ClassLogs on its own
	// device. Empty leaves logs at zero; a missing directory is not an error.
	LogsDir string
	// Now is the clock the time bound reads; nil means time.Now.
	Now func() time.Time
}

// Usage is one class's totals.
type Usage struct {
	Class Class `json:"class"`
	// Bytes is the logical size: the sum of regular files' sizes. A file
	// with several links is counted once per link; clones are counted in
	// full, so the total can exceed the space the volume really uses.
	Bytes int64 `json:"bytes"`
	// Entries counts files, directories, symlinks and anything else seen.
	Entries int64 `json:"entries"`
}

// PodRoot is one directory under the pods root whose name is a valid pod ID.
type PodRoot struct {
	// UID is the directory name, validated by image.ParsePodID.
	UID string `json:"uid"`
	// Changed is the kernel status-change time. Setting mtime also advances it.
	Changed time.Time `json:"-"`
	// Device and Inode identify the directory across the listing and removal.
	Device uint64 `json:"-"`
	Inode  uint64 `json:"-"`
	// ModTime is the pod directory's own modification time.
	ModTime time.Time `json:"modTime"`
	// Bytes and Entries are the logical totals of the pod's tree.
	Bytes   int64 `json:"bytes"`
	Entries int64 `json:"entries"`
	// HasImagesJSON reports whether the pod's image reference record
	// (image.PodReferencesName) is present as a regular file. A pod
	// directory without it was most likely partly removed.
	HasImagesJSON bool `json:"hasImagesJSON"`
	// Complete is false when the scan stopped before this pod's tree was
	// fully measured, so Bytes and Entries are lower bounds.
	Complete bool `json:"complete"`
}

// Report is what a scan found.
type Report struct {
	// Root is the data root that was scanned.
	Root string `json:"root"`
	// Classes holds every class in Classes order, zero ones included.
	Classes []Usage `json:"classes"`
	// PodRoots are the valid pod directories, sorted by UID.
	PodRoots []PodRoot `json:"podRoots"`
	// Skipped counts names under the pods root that are not a pod
	// directory with a valid ID: dot-entries, other names, symlinks, files.
	Skipped int `json:"skipped"`
	// CrossDevice counts directories on another device, which are not
	// entered.
	CrossDevice int `json:"crossDevice"`
	// Unreadable counts entries that could not be examined or opened.
	Unreadable int `json:"unreadable"`
	// PodRootsNotExamined is set, with the reason, when the pods root exists
	// but could not be listed: it is on another device, it is not a
	// directory, or it could not be opened or read. PodRoots is then empty
	// because nothing was looked at, not because there are no pod roots, and
	// a caller must not read it as a count. Empty means the pods root was
	// listed, or does not exist.
	PodRootsNotExamined string `json:"podRootsNotExamined,omitempty"`
	// Truncated says the walk stopped early or skipped too-deep trees, so
	// every total is a lower bound. TruncatedReason says which bound hit.
	Truncated       bool   `json:"truncated"`
	TruncatedReason string `json:"truncatedReason,omitempty"`
}

// Usage returns the totals for class c.
func (r Report) Usage(c Class) Usage {
	for _, u := range r.Classes {
		if u.Class == c {
			return u
		}
	}
	return Usage{Class: c}
}

// ErrNotDirectory is returned when the root (or the logs directory) is not a
// directory, a symlink included.
var ErrNotDirectory = errors.New("files: not a directory")

// tally accumulates one subtree's totals.
type tally struct {
	bytes   int64
	entries int64
}

// walker carries the bounds and counters across one scan.
type walker struct {
	maxEntries int64
	deadline   time.Time
	now        func() time.Time

	entries     int64
	checks      int64
	stopped     bool
	reason      string
	tooDeep     bool
	crossDevice int
	unreadable  int
}

// stop reports whether the walk must end, latching the first bound hit.
func (w *walker) stop() bool {
	if w.stopped {
		return true
	}
	if w.entries >= w.maxEntries {
		w.stopped, w.reason = true, "entry limit"
		return true
	}
	w.checks++
	if w.checks%readBatch == 0 && !w.now().Before(w.deadline) {
		w.stopped, w.reason = true, "time limit"
		return true
	}
	return false
}

// Scan walks the data root at root and reports its classes and pod roots.
// It fails only when root itself cannot be examined; everything below it
// that cannot be read is counted in Unreadable.
func Scan(root string, opts Options) (Report, error) {
	if root == "" {
		return Report{}, errors.New("files: empty data root")
	}
	w := &walker{maxEntries: opts.MaxEntries, now: opts.Now}
	if w.maxEntries <= 0 {
		w.maxEntries = DefaultMaxEntries
	}
	if w.now == nil {
		w.now = time.Now
	}
	maxDur := opts.MaxDuration
	if maxDur <= 0 {
		maxDur = DefaultMaxDuration
	}
	w.deadline = w.now().Add(maxDur)

	rfd, rst, err := openDirNoFollow(root)
	if err != nil {
		return Report{}, err
	}
	rootFile := os.NewFile(uintptr(rfd), root)
	defer rootFile.Close()
	dev := uint64(rst.Dev)

	tallies := map[Class]*tally{}
	for _, c := range Classes() {
		tallies[c] = &tally{}
	}
	rep := Report{Root: root}

	// The pods root first: its records are the scan's main output, so they
	// get the budget before anything else does.
	var pst unix.Stat_t
	if err := unix.Fstatat(rfd, image.PodsSubdir, &pst, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		rep.PodRoots, rep.Skipped, rep.PodRootsNotExamined = w.scanPods(rfd, &pst, dev, tallies[ClassPodRoot])
	} else if !errors.Is(err, unix.ENOENT) {
		w.unreadable++
		rep.PodRootsNotExamined = "the pods root could not be examined"
	}

	// Then every other name under the root, by class.
	w.eachEntry(rfd, rootFile, func(name string, st *unix.Stat_t) {
		if name == image.PodsSubdir {
			return
		}
		c, ok := topLevel[name]
		if !ok {
			c = ClassOther
		}
		w.account(rfd, name, st, dev, tallies[c], 1)
	})

	if opts.LogsDir != "" {
		w.scanLogs(opts.LogsDir, tallies[ClassLogs])
	}

	for _, c := range Classes() {
		t := tallies[c]
		rep.Classes = append(rep.Classes, Usage{Class: c, Bytes: t.bytes, Entries: t.entries})
	}
	rep.CrossDevice = w.crossDevice
	rep.Unreadable = w.unreadable
	switch {
	case w.stopped:
		rep.Truncated, rep.TruncatedReason = true, w.reason
	case w.tooDeep:
		rep.Truncated, rep.TruncatedReason = true, "depth limit"
	}
	return rep, nil
}

// scanPods lists the pods root (pst, the entry named image.PodsSubdir in
// rfd) and measures each valid pod directory. Every name is read before any
// pod is measured, so a scan that runs out of budget still lists every pod
// root it saw, with Complete false. The third result is the reason the pods
// root was not listed, or empty when it was.
func (w *walker) scanPods(rfd int, pst *unix.Stat_t, dev uint64, class *tally) ([]PodRoot, int, string) {
	w.entries++
	class.entries++
	if pst.Mode&unix.S_IFMT != unix.S_IFDIR {
		// A symlink or a file where the pods root belongs.
		return nil, 0, "the pods root is not a directory"
	}
	if uint64(pst.Dev) != dev {
		w.crossDevice++
		return nil, 0, "the pods root is on another device"
	}
	pfd, ok := w.openChild(rfd, image.PodsSubdir, pst)
	if !ok {
		return nil, 0, "the pods root could not be opened"
	}
	podsFile := os.NewFile(uintptr(pfd), image.PodsSubdir)
	defer podsFile.Close()

	type candidate struct {
		name string
		st   unix.Stat_t
	}
	var (
		valid   []candidate
		skipped int
	)
	readOK := w.eachEntry(pfd, podsFile, func(name string, st *unix.Stat_t) {
		_, perr := image.ParsePodID(name)
		if perr != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			// A dot-entry, a name that is no pod ID, a symlink or a
			// file. It is counted in the class (a symlink as an entry
			// only, its target never) and never named in the report.
			skipped++
			w.account(pfd, name, st, dev, class, 2)
			return
		}
		w.entries++
		valid = append(valid, candidate{name: name, st: *st})
	})

	if !readOK {
		// A listing that broke off part way names only some pod roots, so
		// it is not a listing of the pods root.
		return nil, skipped, "the pods root could not be read to its end"
	}

	sort.Slice(valid, func(i, j int) bool { return valid[i].name < valid[j].name })
	out := make([]PodRoot, 0, len(valid))
	for _, c := range valid {
		rec := podRoot(c.name, &c.st)
		t := tally{entries: 1}
		if uint64(c.st.Dev) != dev {
			w.crossDevice++
		} else if !w.stop() {
			if cfd, ok := w.openChild(pfd, c.name, &c.st); ok {
				rec.HasImagesJSON = hasRegularFile(cfd, image.PodReferencesName)
				unreadable, crossDevice := w.unreadable, w.crossDevice
				w.walkDir(cfd, dev, &t, 3)
				rec.Complete = !w.stopped && w.unreadable == unreadable && w.crossDevice == crossDevice
			}
		}
		rec.Bytes, rec.Entries = t.bytes, t.entries
		class.bytes = addSat(class.bytes, t.bytes)
		class.entries += t.entries
		out = append(out, rec)
	}
	return out, skipped, ""
}

// scanLogs walks the container-log root as ClassLogs, bounded to its own
// device.
func (w *walker) scanLogs(dir string, class *tally) {
	lfd, lst, err := openDirNoFollow(dir)
	if err != nil {
		if !errors.Is(err, unix.ENOENT) {
			w.unreadable++
		}
		return
	}
	class.entries++
	w.entries++
	w.walkDir(lfd, uint64(lst.Dev), class, 1)
}

// account adds the entry name in dirfd (already examined as st) to t, and
// descends into it when it is a directory on device dev.
func (w *walker) account(dirfd int, name string, st *unix.Stat_t, dev uint64, t *tally, depth int) {
	w.entries++
	t.entries++
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		t.bytes = addSat(t.bytes, st.Size)
	case unix.S_IFDIR:
		if uint64(st.Dev) != dev {
			w.crossDevice++
			return
		}
		if depth >= maxDepth {
			w.tooDeep = true
			return
		}
		if w.stop() {
			return
		}
		if cfd, ok := w.openChild(dirfd, name, st); ok {
			w.walkDir(cfd, dev, t, depth+1)
		}
	default:
		// A symlink, socket, FIFO or device: counted, never followed or
		// opened.
	}
}

// walkDir accounts every entry of the directory open at fd, and closes fd.
func (w *walker) walkDir(fd int, dev uint64, t *tally, depth int) {
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	w.eachEntry(fd, f, func(name string, st *unix.Stat_t) {
		w.account(fd, name, st, dev, t, depth)
	})
}

// eachEntry calls fn for every entry of the directory f (whose descriptor is
// fd), examined with fstatat and AT_SYMLINK_NOFOLLOW, until the walk stops.
// It returns false when reading the directory itself failed; a walk stopped
// by a bound is not a failure (Report.Truncated says so).
func (w *walker) eachEntry(fd int, f *os.File, fn func(name string, st *unix.Stat_t)) bool {
	for !w.stop() {
		ents, err := f.ReadDir(readBatch)
		for _, e := range ents {
			if w.stop() {
				return true
			}
			var st unix.Stat_t
			if serr := unix.Fstatat(fd, e.Name(), &st, unix.AT_SYMLINK_NOFOLLOW); serr != nil {
				if !errors.Is(serr, unix.ENOENT) {
					w.unreadable++
				}
				continue
			}
			fn(e.Name(), &st)
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				w.unreadable++
				return false
			}
			return true
		}
		if len(ents) == 0 {
			return true
		}
	}
	return true
}

// addSat adds two byte counts, saturating at math.MaxInt64 instead of
// wrapping: a pod can create sparse files whose sizes sum past 2^63, and a
// wrapped total would read as negative or small. A negative operand (which
// no regular file has) counts as zero.
func addSat(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// openChild opens the directory name in dirfd read-only without following a
// symlink, and checks that it is still the directory st described. A swap
// between the examination and the open is counted as unreadable.
func (w *walker) openChild(dirfd int, name string, st *unix.Stat_t) (int, bool) {
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		w.unreadable++
		return -1, false
	}
	var got unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil || got.Dev != st.Dev || got.Ino != st.Ino {
		_ = unix.Close(fd) // read-only descriptor; nothing to flush
		w.unreadable++
		return -1, false
	}
	return fd, true
}

// openDirNoFollow opens path read-only as a directory, refusing a symlink at
// its last component, and returns the descriptor with its stat.
func openDirNoFollow(path string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return -1, st, fmt.Errorf("files: examine %s: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return -1, st, fmt.Errorf("%w: %s", ErrNotDirectory, path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, st, fmt.Errorf("files: open %s: %w", path, err)
	}
	var got unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil || got.Dev != st.Dev || got.Ino != st.Ino {
		_ = unix.Close(fd) // read-only descriptor; nothing to flush
		return -1, st, fmt.Errorf("files: %s changed while it was opened", path)
	}
	return fd, st, nil
}

// hasRegularFile reports whether name in dirfd is a regular file, without
// following a symlink.
func hasRegularFile(dirfd int, name string) bool {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return false
	}
	return st.Mode&unix.S_IFMT == unix.S_IFREG
}

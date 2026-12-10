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
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// resolveFixture applies specs into a fresh native tree and returns the tree
// path and a NEW applier over it, whose lookup bounds a test may lower before
// calling resolvedDepth or Apply.
func resolveFixture(t *testing.T, specs []tarSpec) (string, *LayerApplier) {
	t.Helper()
	tree, _, err := applyInto(t, ApplyLimits{}, specs)
	if err != nil {
		t.Fatalf("Apply fixture: %v", err)
	}
	root, err := os.OpenRoot(tree)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	a, err := NewLayerApplier(root, NativeUnpackPolicy(), ApplyLimits{})
	if err != nil {
		t.Fatal(err)
	}
	return tree, a
}

// abcSpecs is a real chain a/b/c plus a root link l -> a.
var abcSpecs = []tarSpec{
	{name: "a", typ: tar.TypeDir, mode: 0o755},
	{name: "a/b", typ: tar.TypeDir, mode: 0o755},
	{name: "a/b/c", typ: tar.TypeDir, mode: 0o755},
	{name: "l", typ: tar.TypeSymlink, link: "a"},
}

// TestResolvedDepthLookupCap pins that every filesystem call the parent walk
// makes counts toward the per-entry cap, not only the named components: an
// existing directory costs an Lstat and an OpenRoot, a link an Lstat and a
// Readlink. Each row resolves at exactly its cost and is refused one below it.
func TestResolvedDepthLookupCap(t *testing.T) {
	cases := []struct {
		dir   string
		cost  int
		depth int
	}{
		{"a/b/c", 6, 3},       // 3 x (Lstat + OpenRoot)
		{"l/b", 6, 2},         // Lstat l + Readlink l, then 2 x (Lstat + OpenRoot)
		{"a/b/c/x/y/z", 7, 6}, // x is absent: one Lstat, nothing below it is looked up
	}
	for _, tc := range cases {
		t.Run(strings.ReplaceAll(tc.dir, "/", "_"), func(t *testing.T) {
			_, a := resolveFixture(t, abcSpecs)
			a.resolveLookupCap = tc.cost
			if depth, err := a.resolvedDepth(tc.dir); err != nil || depth != tc.depth {
				t.Fatalf("cap %d: resolvedDepth(%s) = %d, %v; want %d, nil", tc.cost, tc.dir, depth, err, tc.depth)
			}
			a.resolveLookupCap = tc.cost - 1
			_, err := a.resolvedDepth(tc.dir)
			if !errors.Is(err, ErrLayerEscapes) {
				t.Fatalf("cap %d: resolvedDepth(%s) error = %v, want ErrLayerEscapes", tc.cost-1, tc.dir, err)
			}
			if !strings.Contains(err.Error(), "lookups to resolve") {
				t.Fatalf("cap %d: resolvedDepth(%s) error = %v, want the lookup cap's refusal", tc.cost-1, tc.dir, err)
			}
		})
	}

	t.Run("refused_through_Apply", func(t *testing.T) {
		tree, a := resolveFixture(t, abcSpecs)
		a.resolveLookupCap = 5
		err := a.Apply(context.Background(), bytes.NewReader(buildTar(t, []tarSpec{
			{name: "a/b/c/s", typ: tar.TypeSymlink, link: "../x"},
		})))
		if !errors.Is(err, ErrLayerEscapes) {
			t.Fatalf("Apply error = %v, want ErrLayerEscapes", err)
		}
		if _, err := os.Lstat(filepath.Join(tree, "a", "b", "c", "s")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Lstat(a/b/c/s) error = %v, want not-exist: a refused entry created something", err)
		}
	})
}

// TestLayerResolveBudget pins the per-layer lookup budget: the walks of one
// layer's symlink entries draw on one budget, its exhaustion is
// ErrUnpackTooLarge, and the next layer starts with the whole budget again.
func TestLayerResolveBudget(t *testing.T) {
	// Each entry's parent a/b/c costs 6 lookups, so three cost 18.
	layer := buildTar(t, []tarSpec{
		{name: "a/b/c/s0", typ: tar.TypeSymlink, link: "../x"},
		{name: "a/b/c/s1", typ: tar.TypeSymlink, link: "../x"},
		{name: "a/b/c/s2", typ: tar.TypeSymlink, link: "../x"},
	})

	t.Run("exhausted_within_a_layer", func(t *testing.T) {
		tree, a := resolveFixture(t, abcSpecs)
		a.layerResolveBudget = 17
		err := a.Apply(context.Background(), bytes.NewReader(layer))
		if !errors.Is(err, ErrUnpackTooLarge) {
			t.Fatalf("Apply error = %v, want ErrUnpackTooLarge", err)
		}
		if errors.Is(err, ErrLayerEscapes) {
			t.Fatalf("Apply error = %v: a resource refusal must not read as an escape", err)
		}
		if _, err := os.Lstat(filepath.Join(tree, "a", "b", "c", "s2")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Lstat(a/b/c/s2) error = %v, want not-exist", err)
		}
	})

	t.Run("reset_per_layer", func(t *testing.T) {
		_, a := resolveFixture(t, abcSpecs)
		a.layerResolveBudget = 18
		for i := range 2 {
			if err := a.Apply(context.Background(), bytes.NewReader(layer)); err != nil {
				t.Fatalf("Apply layer %d: %v", i, err)
			}
		}
	})

	t.Run("default_is_the_constant", func(t *testing.T) {
		_, a := resolveFixture(t, nil)
		if a.layerResolveBudget != maxLayerResolveLookups || a.resolveLookupCap != maxResolveLookups {
			t.Fatalf("bounds = %d/%d, want %d/%d", a.resolveLookupCap, a.layerResolveBudget,
				maxResolveLookups, maxLayerResolveLookups)
		}
	})
}

// TestResolvedDepthClosesItsRoots pins that the walk's stack of opened
// directories is released on every return path. It counts this process's open
// descriptors around many walks that each hold several directories open when
// they return, on success and on each kind of refusal; a leak would grow the
// count by at least one per walk. The margin absorbs descriptors other
// goroutines in the test binary may open meanwhile.
func TestResolvedDepthClosesItsRoots(t *testing.T) {
	_, a := resolveFixture(t, append(abcSpecs,
		tarSpec{name: "a/b/c/f", data: "x"},
		tarSpec{name: "a/b/c/up", typ: tar.TypeSymlink, link: "../../../l"},
	))
	fdDir := "/dev/fd"
	if _, err := os.Stat("/proc/self/fd"); err == nil {
		fdDir = "/proc/self/fd"
	}
	count := func() int {
		ents, err := os.ReadDir(fdDir)
		if err != nil {
			t.Skipf("cannot count open descriptors via %s: %v", fdDir, err)
		}
		return len(ents)
	}
	const walks = 200
	before := count()
	for range walks {
		_, _ = a.resolvedDepth("a/b/c/up/b/c")      // success through a climbing link
		_, _ = a.resolvedDepth("a/b/c/f/x")         // descent into a file
		_, _ = a.resolvedDepth("a/b/c/../../../..") // climb above the tree
		a.resolveLookupCap = 7
		_, _ = a.resolvedDepth("a/b/c/up/b/c") // the cap, with three roots open
		a.resolveLookupCap = maxResolveLookups
	}
	if after := count(); after-before >= walks/4 {
		t.Fatalf("open descriptors grew from %d to %d over %d walks: the walk leaks roots", before, after, walks)
	}
}

// TestResolvedDepthRefusals pins each remaining refusal of the parent walk
// through a whole Apply: the entry is refused with the named sentinel and
// nothing is created for it.
func TestResolvedDepthRefusals(t *testing.T) {
	sym := func(name, link string) tarSpec { return tarSpec{name: name, typ: tar.TypeSymlink, link: link} }

	t.Run("descent_into_a_non_directory", func(t *testing.T) {
		tree, _, err := applyInto(t, ApplyLimits{}, []tarSpec{
			{name: "f", data: "x"},
			sym("f/x/l", "y"),
		})
		if !errors.Is(err, ErrLayerEscapes) || !strings.Contains(err.Error(), "which is not a directory") {
			t.Fatalf("Apply error = %v, want ErrLayerEscapes for the descent into f", err)
		}
		if fi, err := os.Lstat(filepath.Join(tree, "f")); err != nil || !fi.Mode().IsRegular() {
			t.Fatalf("Lstat(f) = %v, %v; want the regular file untouched", fi, err)
		}
	})

	t.Run("absolute_link_in_the_parent", func(t *testing.T) {
		// A native layer cannot create an absolute link, so it is planted on
		// disk, as a tree carried over from elsewhere would hold it.
		tree, a := resolveFixture(t, nil)
		if err := os.Symlink("/", filepath.Join(tree, "abs")); err != nil {
			t.Fatal(err)
		}
		err := a.Apply(context.Background(), bytes.NewReader(buildTar(t, []tarSpec{sym("abs/x/l", "y")})))
		if !errors.Is(err, ErrLayerEscapes) || !strings.Contains(err.Error(), "crosses the absolute link") {
			t.Fatalf("Apply error = %v, want ErrLayerEscapes for the absolute link", err)
		}
	})

	t.Run("link_target_over_the_path_limit", func(t *testing.T) {
		long := strings.Repeat("t/", maxLayerEntryPathLen/2) + "x"
		// As an entry, the target is refused before the parent walk runs.
		tree, _, err := applyInto(t, ApplyLimits{}, []tarSpec{sym("l", long)})
		if !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("Apply error = %v, want ErrLayerMalformed", err)
		}
		if _, err := os.Lstat(filepath.Join(tree, "l")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Lstat(l) error = %v, want not-exist", err)
		}
		// On disk, the walk refuses such a link itself. APFS and Linux both
		// cap a stored target below this length, so where the filesystem
		// refuses to store one the check is unreachable defence in depth.
		tree, a := resolveFixture(t, nil)
		if err := os.Symlink(long, filepath.Join(tree, "long")); err != nil {
			t.Skipf("this filesystem cannot store a %d-byte link target (%v)", len(long), err)
		}
		_, err = a.resolvedDepth("long")
		if !errors.Is(err, ErrLayerEscapes) || !strings.Contains(err.Error(), "whose target is over") {
			t.Fatalf("resolvedDepth(long) error = %v, want ErrLayerEscapes for the target length", err)
		}
	})

	t.Run("resolved_path_over_the_path_limit", func(t *testing.T) {
		// The link's target (803 bytes) and the spelled name below it (3377
		// bytes) are each under maxLayerEntryPathLen; the path they resolve to
		// together is not. Every component stays under NAME_MAX.
		comp := func(c byte, n int) string { return strings.Repeat(string(c), n) }
		target := strings.Join([]string{comp('a', 200), comp('b', 200), comp('c', 200), comp('d', 200)}, "/")
		below := make([]string, 14)
		for i := range below {
			below[i] = comp(byte('e'+i), 240)
		}
		name := "l/" + strings.Join(below, "/") + "/s"
		if len(name) > maxLayerEntryPathLen || len(target)+len(name) <= maxLayerEntryPathLen {
			t.Fatalf("fixture sizes: name %d, target %d", len(name), len(target))
		}
		tree, _, err := applyInto(t, ApplyLimits{}, []tarSpec{sym("l", target), sym(name, "y")})
		if !errors.Is(err, ErrLayerEscapes) || !strings.Contains(err.Error(), "resolves to more than") {
			t.Fatalf("Apply error = %v, want ErrLayerEscapes for the resolved length", err)
		}
		if _, err := os.Lstat(filepath.Join(tree, comp('a', 200))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("Lstat(%.8s...) error = %v, want not-exist: a refused entry created something", comp('a', 200), err)
		}
	})
}

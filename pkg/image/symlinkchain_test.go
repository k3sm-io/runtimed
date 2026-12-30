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
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// TestSymlinkChainCannotEscapeTree is the gate for chained-link containment: a
// link's target is judged against the tree the kernel will walk, not against
// the string. Each row is one native-dialect layer whose last entry must be
// refused with ErrLayerEscapes, and each row passed before the fix.
func TestSymlinkChainCannotEscapeTree(t *testing.T) {
	sym := func(name, link string) tarSpec { return tarSpec{name: name, typ: tar.TypeSymlink, link: link} }
	cases := []struct {
		name  string
		specs []tarSpec
	}{
		{"dotdot_after_link", []tarSpec{
			{name: "a", typ: tar.TypeDir, mode: 0o755},
			{name: "a/b", typ: tar.TypeDir, mode: 0o755},
			{name: "x", typ: tar.TypeDir, mode: 0o755},
			sym("a/b/l", "../.."),
			sym("x/e", "../a/b/l/../.."),
		}},
		{"dotdot_before_link_exists", []tarSpec{
			{name: "a", typ: tar.TypeDir, mode: 0o755},
			{name: "a/b", typ: tar.TypeDir, mode: 0o755},
			{name: "x", typ: tar.TypeDir, mode: 0o755},
			sym("x/e", "../a/b/l/../.."),
			sym("a/b/l", "../.."),
		}},
		{"parent_through_link", []tarSpec{
			{name: "a", typ: tar.TypeDir, mode: 0o755},
			{name: "a/b", typ: tar.TypeDir, mode: 0o755},
			sym("a/b/l", "../.."),
			sym("a/b/l/x/y", "../../../.."),
		}},
		{"parent_through_link_shallow", []tarSpec{
			{name: "a", typ: tar.TypeDir, mode: 0o755},
			{name: "a/b", typ: tar.TypeDir, mode: 0o755},
			sym("a/b/l", "../.."),
			sym("a/b/l/y", "../z"),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, _, err := applyInto(t, ApplyLimits{}, tc.specs)
			if !errors.Is(err, ErrLayerEscapes) {
				t.Fatalf("Apply error = %v, want ErrLayerEscapes", err)
			}
			assertLinksInside(t, tree)
		})
	}
}

// TestApplyLayerAcceptsContainedChains keeps the legitimate shapes working: a
// usr-merge link, a link written through it, and a chain that descends.
func TestApplyLayerAcceptsContainedChains(t *testing.T) {
	tree, _, err := applyInto(t, ApplyLimits{}, []tarSpec{
		{name: "usr", typ: tar.TypeDir, mode: 0o755},
		{name: "usr/bin", typ: tar.TypeDir, mode: 0o755},
		{name: "usr/bin/busybox", mode: 0o755, data: "B"},
		{name: "bin", typ: tar.TypeSymlink, link: "usr/bin"},
		{name: "bin/sh", typ: tar.TypeSymlink, link: "busybox"},
		{name: "usr/lib", typ: tar.TypeDir, mode: 0o755},
		{name: "usr/lib/up", typ: tar.TypeSymlink, link: "../bin/busybox"},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	assertLinksInside(t, tree)
}

func TestSymlinkTargetContainedDotDotAfterName(t *testing.T) {
	if err := symlinkTargetContained("x/e", "../a/b/l/../..", false); !errors.Is(err, ErrLayerEscapes) {
		t.Fatalf("native error = %v, want ErrLayerEscapes", err)
	}
	if err := symlinkTargetContained("x/e", "../a/b/l/../..", true); err != nil {
		t.Fatalf("linux dialect changed: %v", err)
	}
}

// assertLinksInside fails if any symlink under tree that resolves at all
// resolves outside it. A dangling link has no resolution to check.
func assertLinksInside(t *testing.T, tree string) {
	t.Helper()
	real, err := filepath.EvalSymlinks(tree)
	if err != nil {
		t.Fatal(err)
	}
	_ = filepath.WalkDir(tree, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		got, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil
		}
		if got != real && !strings.HasPrefix(got, real+string(filepath.Separator)) {
			t.Errorf("link %s resolves to %s, outside %s", p, got, real)
		}
		return nil
	})
}

func FuzzSymlinkTargetContained(f *testing.F) {
	f.Add("a/b/l", "../..")
	f.Add("x/e", "../a/b/l/../..")
	f.Add("usr/bin/sh", "busybox")
	f.Add("l", "../outside")
	f.Fuzz(func(t *testing.T, name, target string) {
		if symlinkTargetContained(name, target, false) != nil {
			return
		}
		if target == "" || path.IsAbs(target) || strings.ContainsRune(target, 0) {
			t.Fatalf("accepted %q -> %q", name, target)
		}
		named := false
		for _, c := range strings.Split(target, "/") {
			if c == ".." && named {
				t.Fatalf("accepted %q -> %q with .. after a name", name, target)
			}
			if c != "" && c != "." && c != ".." {
				named = true
			}
		}
		if r := path.Join(path.Dir(name), target); r == ".." || strings.HasPrefix(r, "../") {
			t.Fatalf("accepted %q -> %q resolving to %q", name, target, r)
		}
	})
}

// FuzzApplyLayer builds a native layer from "name|op" lines and asserts that
// every link the applier accepted resolves inside the tree, and that a canary
// beside the tree ("../outside/canary" from its root) is untouched. A refused
// entry ends the layer; what was applied before it is still checked. The op is:
//
//	""         a directory
//	"=target"  a hard link to target
//	"+data"    a regular file holding data
//	otherwise  a symlink to op
func FuzzApplyLayer(f *testing.F) {
	f.Add("a|\na/b|\na/b/l|../..\nx|\nx/e|../a/b/l/../..")
	f.Add("a|\na/b|\nx|\nx/e|../a/b/l/../..\na/b/l|../..")
	f.Add("a|\na/b|\na/b/l|../..\na/b/l/x/y|../../../..")
	f.Add("usr|\nusr/bin|\nbin|usr/bin\nbin/sh|busybox")
	f.Add("d|\nd/f|+in\nl|d\nhl|=l/f\nl/g|=hl\nhl|+new\nl/sub|")
	f.Add("up|.\nh|=up/../outside/canary\nh|+x")
	f.Add("h|=../outside/canary\nh|+x")
	f.Add("out|../outside\nh|=out/canary\nout/canary|+x")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 4096 {
			return
		}
		var specs []tarSpec
		for _, line := range strings.Split(data, "\n") {
			name, op, ok := strings.Cut(line, "|")
			if !ok {
				continue
			}
			if _, err := layerEntryPath(name); err != nil {
				continue
			}
			if data, ok := strings.CutPrefix(op, "+"); ok {
				// archive/tar cannot encode a regular file whose name ends
				// in a slash, so such a line cannot reach the applier.
				if !strings.HasSuffix(name, "/") {
					specs = append(specs, tarSpec{name: name, mode: 0o644, data: data})
				}
				continue
			}
			// archive/tar cannot encode a NUL in a link target, so such a
			// line cannot reach the applier; FuzzSymlinkTargetContained
			// covers the applier's own NUL refusal.
			if strings.ContainsRune(op, 0) {
				continue
			}
			if op == "" {
				specs = append(specs, tarSpec{name: name, typ: tar.TypeDir, mode: 0o755})
			} else if target, ok := strings.CutPrefix(op, "="); ok {
				specs = append(specs, tarSpec{name: name, typ: tar.TypeLink, link: target})
			} else {
				specs = append(specs, tarSpec{name: name, typ: tar.TypeSymlink, link: op})
			}
		}
		c := newOutsideCanary(t)
		_ = c.applyNative(t, specs) // a refusal is a valid outcome; the tree is checked either way
		assertLinksInside(t, c.tree)
		c.assertIntact(t)
	})
}

// TestLayerEntryNameLengthIsBounded pins the byte cap on an entry name and on a
// symlink target: one byte over maxLayerEntryPathLen is ErrLayerMalformed
// before anything reaches the filesystem, and a name exactly at it still
// applies.
//
// The name at the limit is 32 components of 127-128 bytes rather than 2048
// one-byte ones: each component stays under NAME_MAX, and the tree stays
// cheap enough to create and remove in a unit test.
func TestLayerEntryNameLengthIsBounded(t *testing.T) {
	atLimit := strings.Repeat(strings.Repeat("d", 127)+"/", 31) + strings.Repeat("l", 128)
	if len(atLimit) != maxLayerEntryPathLen {
		t.Fatalf("test name is %d bytes, want %d", len(atLimit), maxLayerEntryPathLen)
	}

	t.Run("name_over_the_limit_is_refused", func(t *testing.T) {
		over := atLimit + "x"
		if _, err := layerEntryPath(over); !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("layerEntryPath(%d bytes) error = %v, want ErrLayerMalformed", len(over), err)
		}
		_, _, err := applyInto(t, ApplyLimits{}, []tarSpec{{name: over, typ: tar.TypeSymlink, link: ".."}})
		if !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("Apply error = %v, want ErrLayerMalformed", err)
		}
	})

	t.Run("target_over_the_limit_is_refused", func(t *testing.T) {
		over := strings.Repeat("t/", maxLayerEntryPathLen/2) + "x"
		if err := symlinkTargetContained("l", over, false); !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("native: symlinkTargetContained(%d-byte target) error = %v, want ErrLayerMalformed", len(over), err)
		}
		if err := symlinkTargetContained("l", over, true); !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("linux: symlinkTargetContained(%d-byte target) error = %v, want ErrLayerMalformed", len(over), err)
		}
	})

	t.Run("deep_name_at_the_limit_applies", func(t *testing.T) {
		parent := path.Dir(atLimit)
		tree, _, err := applyInto(t, ApplyLimits{}, []tarSpec{
			{name: parent, typ: tar.TypeDir, mode: 0o755},
			{name: atLimit, typ: tar.TypeSymlink, link: ".."},
		})
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		assertReadlink(t, tree, atLimit, "..")
	})
}

// TestLayerEntryDepthIsBounded pins the component-count cap: a name one
// component over maxLayerEntryDepth is refused before it reaches the
// filesystem, and a name exactly at it applies a climbing symlink whose every
// ancestor already exists, the case where the parent walk visits the whole
// name.
func TestLayerEntryDepthIsBounded(t *testing.T) {
	atLimit := strings.Repeat("d/", maxLayerEntryDepth-1) + "l"

	t.Run("one_over_the_limit_is_refused", func(t *testing.T) {
		over := "d/" + atLimit
		if _, err := layerEntryPath(over); !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("layerEntryPath(%d components) error = %v, want ErrLayerMalformed",
				maxLayerEntryDepth+1, err)
		}
		_, _, err := applyInto(t, ApplyLimits{}, []tarSpec{{name: over, typ: tar.TypeSymlink, link: ".."}})
		if !errors.Is(err, ErrLayerMalformed) {
			t.Fatalf("Apply error = %v, want ErrLayerMalformed", err)
		}
	})

	t.Run("at_the_limit_applies", func(t *testing.T) {
		if _, err := layerEntryPath(atLimit); err != nil {
			t.Fatalf("layerEntryPath(%d components): %v", maxLayerEntryDepth, err)
		}
		tree, _, err := applyInto(t, ApplyLimits{}, []tarSpec{
			{name: path.Dir(atLimit), typ: tar.TypeDir, mode: 0o755},
			{name: atLimit, typ: tar.TypeSymlink, link: ".."},
		})
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		assertReadlink(t, tree, atLimit, "..")
	})
}

// TestClimbingLinksInADeepChainApply is the most expensive layer the caps
// admit for the parent walk: 200 climbing symlinks at the bottom of one real
// chain at the maxLayerEntryDepth limit, so each link's walk visits 127
// existing directories. Every link must be accepted and created; the walk's
// cost is bounded by construction (resolvedDepth's doc), and the repo forbids a
// wall-clock assertion, so this pins the accept semantics only.
func TestClimbingLinksInADeepChainApply(t *testing.T) {
	const links = 200
	chain := strings.Repeat("d/", maxLayerEntryDepth-1)
	specs := make([]tarSpec, 0, links)
	for i := range links {
		specs = append(specs, tarSpec{name: fmt.Sprintf("%sl%d", chain, i), typ: tar.TypeSymlink, link: "../x"})
	}
	tree, stats, err := applyInto(t, ApplyLimits{}, specs)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if stats.Symlinks != links {
		t.Fatalf("Symlinks = %d, want %d", stats.Symlinks, links)
	}
	for _, i := range []int{0, links - 1} {
		assertReadlink(t, tree, fmt.Sprintf("%sl%d", chain, i), "../x")
	}
}

// TestSymlinkHopCapRefusesALongChain pins maxSymlinkHops: a parent path that
// crosses one link more than the cap is refused with ErrLayerEscapes by the
// parent walk itself, before anything is created, and a parent at the cap
// applies.
//
// The 9-40 rows are the band between os.Root's own link limit and Linux
// MAXSYMLINKS. Before the cap matched os.Root's, the parent walk admitted them
// and ensureParent then failed with a bare ELOOP mkdir error; each must now be
// the parent walk's ErrLayerEscapes.
func TestSymlinkHopCapRefusesALongChain(t *testing.T) {
	// chain returns links p0 -> p1 -> ... -> p<n-1> -> d, all at the root.
	chain := func(prefix string, n int) []tarSpec {
		specs := []tarSpec{{name: "d", typ: tar.TypeDir, mode: 0o755}}
		for i := n - 1; i >= 0; i-- {
			next := fmt.Sprintf("%s%d", prefix, i+1)
			if i == n-1 {
				next = "d"
			}
			specs = append(specs, tarSpec{name: fmt.Sprintf("%s%d", prefix, i), typ: tar.TypeSymlink, link: next})
		}
		return specs
	}

	for _, n := range []int{maxSymlinkHops + 1, 20, 40, 41} {
		t.Run(fmt.Sprintf("%d_hops_refused", n), func(t *testing.T) {
			specs := append(chain("l", n), tarSpec{name: "l0/x", typ: tar.TypeSymlink, link: "y"})
			tree, _, err := applyInto(t, ApplyLimits{}, specs)
			if !errors.Is(err, ErrLayerEscapes) {
				t.Fatalf("Apply error = %v, want ErrLayerEscapes", err)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("crosses more than %d symlinks", maxSymlinkHops)) {
				t.Fatalf("Apply error = %v, want the hop cap's refusal", err)
			}
			if _, err := os.Lstat(filepath.Join(tree, "d", "x")); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("Lstat(d/x) error = %v, want not-exist: a refused entry created something", err)
			}
			assertLinksInside(t, tree)
		})
	}

	t.Run("at_the_cap_applies", func(t *testing.T) {
		specs := append(chain("l", maxSymlinkHops), tarSpec{name: "l0/x", typ: tar.TypeSymlink, link: "y"})
		tree, _, err := applyInto(t, ApplyLimits{}, specs)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		assertReadlink(t, tree, "d/x", "y")
		root, err := os.OpenRoot(tree)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		a, err := NewLayerApplier(root, NativeUnpackPolicy(), ApplyLimits{})
		if err != nil {
			t.Fatal(err)
		}
		depth, err := a.resolvedDepth("l0")
		if err != nil || depth != 1 {
			t.Fatalf("resolvedDepth(l0) = %d, %v; want 1, nil", depth, err)
		}
	})
}

// TestUnpackDiscardsATreeARefusedLayerLeftPartial is the fail-closed contract
// at the applier's only production caller (Unpacker.applyStaged, reached
// through Unpack and MaterializeTree). The first layer applies and the second
// is refused mid-layer, after one of its entries already landed, so the staging
// tree is genuinely partial when the refusal returns. Nothing usable may
// remain: no committed tree, no staging directory in either store, and
// MaterializeTree must not create the pod rootfs a later step would clone,
// sign or inventory. The native row is refused by the parent walk (its parent
// crosses a link to the root); the Linux row by the lexical check.
func TestUnpackDiscardsATreeARefusedLayerLeftPartial(t *testing.T) {
	lower := []tarSpec{
		{name: "a", typ: tar.TypeDir, mode: 0o755},
		{name: "a/b", typ: tar.TypeDir, mode: 0o755},
		{name: "a/b/l", typ: tar.TypeSymlink, link: "../.."},
		{name: "ok", mode: 0o644, data: "ok"},
	}
	for _, tc := range []struct {
		name   string
		policy UnpackPolicy
		linux  bool
		upper  []tarSpec
	}{
		{"native", NativeUnpackPolicy(), false, []tarSpec{
			{name: "partial", mode: 0o644, data: "written before the refusal"},
			{name: "a/b/l/y", typ: tar.TypeSymlink, link: "../z"},
		}},
		{"linux", LinuxUnpackPolicy(), true, []tarSpec{
			{name: "partial", mode: 0o644, data: "written before the refusal"},
			{name: "a/y", typ: tar.TypeSymlink, link: "../../z"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, u := newTestUnpacker(t)
			img := imageFrom(t, layerFrom(t, lower), layerFrom(t, tc.upper))
			if tc.linux {
				img = linuxImageFrom(t, layerFrom(t, lower), layerFrom(t, tc.upper))
			}
			mfst := commitImage(t, c, img)

			if _, err := u.Unpack(context.Background(), mfst, tc.policy); !errors.Is(err, ErrLayerEscapes) {
				t.Fatalf("Unpack error = %v, want ErrLayerEscapes", err)
			}
			assertStoresEmpty(t, c)

			dst := filepath.Join(t.TempDir(), "pod", "rootfs")
			if _, err := u.MaterializeTree(context.Background(), mfst, tc.policy, dst); !errors.Is(err, ErrLayerEscapes) {
				t.Fatalf("MaterializeTree error = %v, want ErrLayerEscapes", err)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("MaterializeTree created the pod rootfs %s (err %v) for a refused image", dst, err)
			}
			assertStoresEmpty(t, c)
		})
	}
}

// assertStoresEmpty fails if either tree store holds any entry: a committed
// tree or a leftover ".tree-*" staging directory.
func assertStoresEmpty(t *testing.T, c *Cache) {
	t.Helper()
	for _, store := range []string{c.UnpackedRoot(), c.SnapshotsRoot()} {
		entries, err := os.ReadDir(store)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatalf("read store %s: %v", store, err)
		}
		for _, e := range entries {
			t.Errorf("store %s holds %q after a refused layer", store, e.Name())
		}
	}
}

// assertReadlink fails unless name under tree is a symlink to want.
func assertReadlink(t *testing.T, tree, name, want string) {
	t.Helper()
	root, err := os.OpenRoot(tree)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if got, err := root.Readlink(name); err != nil || got != want {
		t.Fatalf("Readlink(%s) = %q, %v; want %q", quoteBounded(name, 64), got, err, want)
	}
}

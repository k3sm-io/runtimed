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
	"errors"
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

// FuzzApplyLayer builds a native layer from "name|target" lines (an empty target
// makes a directory) and asserts that every link the applier accepted resolves
// inside the tree.
func FuzzApplyLayer(f *testing.F) {
	f.Add("a|\na/b|\na/b/l|../..\nx|\nx/e|../a/b/l/../..")
	f.Add("a|\na/b|\nx|\nx/e|../a/b/l/../..\na/b/l|../..")
	f.Add("a|\na/b|\na/b/l|../..\na/b/l/x/y|../../../..")
	f.Add("usr|\nusr/bin|\nbin|usr/bin\nbin/sh|busybox")
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 4096 {
			return
		}
		var specs []tarSpec
		for _, line := range strings.Split(data, "\n") {
			name, target, ok := strings.Cut(line, "|")
			if !ok {
				continue
			}
			if _, err := layerEntryPath(name); err != nil {
				continue
			}
			if target == "" {
				specs = append(specs, tarSpec{name: name, typ: tar.TypeDir, mode: 0o755})
			} else {
				specs = append(specs, tarSpec{name: name, typ: tar.TypeSymlink, link: target})
			}
		}
		tree, _, _ := applyInto(t, ApplyLimits{}, specs)
		if _, err := os.Lstat(tree); err != nil {
			return
		}
		assertLinksInside(t, tree)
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

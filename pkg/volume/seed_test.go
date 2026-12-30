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
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"k3sm.io/runtimed/pkg/image"
	"k3sm.io/runtimed/pkg/pathsafe"
)

// seedFixture is one claim whose class seeds from a two-file template.
type seedFixture struct {
	root, src, dataDir string
	binder             *Binder
}

func newSeedFixture(t *testing.T, claim string) seedFixture {
	t.Helper()
	root := t.TempDir()
	class := testClass(root)
	src := filepath.Join(root, "template")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"a.sql", "b.sql"} {
		if err := os.WriteFile(filepath.Join(src, n), []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dataDir, err := class.DataDir("prod", claim)
	if err != nil {
		t.Fatal(err)
	}
	return seedFixture{
		root:    root,
		src:     src,
		dataDir: dataDir,
		binder:  NewBinder(class, image.ByteCopier{}, fakeTemplate{dir: src, present: true}, nil),
	}
}

// provision binds the fixture's claim and returns its one binding.
func (f seedFixture) provision(claim string) (Binding, error) {
	bindings, err := f.binder.Provision(context.Background(), pvcBox("prod", "data", claim, "/seed", false))
	if err != nil {
		return Binding{}, err
	}
	return bindings[0], nil
}

// duringSeed makes the binder run hook after the template is copied and before
// the staging dir is renamed into place.
func (f seedFixture) duringSeed(hook func() error) {
	copyTree := f.binder.copyTree
	f.binder.copyTree = func(c image.Cloner, src, dst string) (int, error) {
		n, err := copyTree(c, src, dst)
		if err != nil {
			return n, err
		}
		return n, hook()
	}
}

// wantEntries asserts dir holds exactly the names want, dot files included.
func wantEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Errorf("%s holds %q, want %q", dir, got, want)
	}
}

// TestSeedFailureLeavesNoHalfSeededVolume proves seeding is all-or-nothing: a
// seed that fails leaves neither a data dir nor a staging dir, so the retry
// seeds the whole template instead of reusing a half-filled dir. The retry also
// discards a staging dir left by a crash.
func TestSeedFailureLeavesNoHalfSeededVolume(t *testing.T) {
	tests := []struct {
		name          string
		breakTemplate func(t *testing.T, src string)
		fixTemplate   func(t *testing.T, src string)
	}{
		{
			name: "second file unreadable",
			breakTemplate: func(t *testing.T, src string) {
				if os.Geteuid() == 0 {
					t.Skip("root can read a mode 000 file")
				}
				if err := os.Chmod(filepath.Join(src, "b.sql"), 0); err != nil {
					t.Fatal(err)
				}
			},
			fixTemplate: func(t *testing.T, src string) {
				if err := os.Chmod(filepath.Join(src, "b.sql"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "template missing",
			breakTemplate: func(t *testing.T, src string) {
				if err := os.Rename(src, src+".away"); err != nil {
					t.Fatal(err)
				}
			},
			fixTemplate: func(t *testing.T, src string) {
				if err := os.Rename(src+".away", src); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newSeedFixture(t, "seeded")
			tc.breakTemplate(t, f.src)
			if _, err := f.provision("seeded"); err == nil {
				t.Fatal("Provision succeeded with a broken template")
			}
			wantEntries(t, filepath.Dir(f.dataDir))

			stale := filepath.Join(filepath.Dir(f.dataDir), stagingName("seeded"))
			if err := os.MkdirAll(filepath.Join(stale, "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stale, "sub", "junk"), []byte("stale"), 0o444); err != nil {
				t.Fatal(err)
			}

			tc.fixTemplate(t, f.src)
			got, err := f.provision("seeded")
			if err != nil {
				t.Fatalf("Provision (retry): %v", err)
			}
			if !got.Seeded {
				t.Error("the retry did not report Seeded")
			}
			wantEntries(t, f.dataDir, "a.sql", "b.sql")
			wantEntries(t, filepath.Dir(f.dataDir), "seeded")
		})
	}
}

// TestSeedRefusesTemplateRootThatIsNotADirectory proves a template root that is
// a link or a file fails the bind with ErrInvalid instead of publishing an empty
// volume: nothing is left at the claim path, so the claim still seeds whole once
// the template is a directory.
func TestSeedRefusesTemplateRootThatIsNotADirectory(t *testing.T) {
	linkRoot := func(t *testing.T, moved, src string) {
		if err := os.Symlink(moved, src); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		name string
		// plant puts the bad root at src; moved is the original template directory.
		plant  func(t *testing.T, moved, src string)
		suffix string // appended to the path the resolver returns
	}{
		{name: "symlink root", plant: linkRoot},
		{name: "symlink root with trailing slash", plant: linkRoot, suffix: "/"},
		{
			name: "regular file root",
			plant: func(t *testing.T, _, src string) {
				if err := os.WriteFile(src, []byte("not a tree"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newSeedFixture(t, "seeded")
			moved := f.src + ".moved"
			if err := os.Rename(f.src, moved); err != nil {
				t.Fatal(err)
			}
			tc.plant(t, moved, f.src)
			f.binder.template = fakeTemplate{dir: f.src + tc.suffix, present: true}

			seeded, err := f.binder.materialize(context.Background(), "prod", "seeded", f.dataDir)
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("materialize: err = %v, want ErrInvalid", err)
			}
			if seeded {
				t.Error("the volume was reported as seeded")
			}
			wantEntries(t, filepath.Dir(f.dataDir))

			if err := os.Remove(f.src); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(moved, f.src); err != nil {
				t.Fatal(err)
			}
			got, err := f.provision("seeded")
			if err != nil {
				t.Fatalf("Provision (template fixed): %v", err)
			}
			if !got.Seeded {
				t.Error("the bind after the fix did not report Seeded")
			}
			wantEntries(t, f.dataDir, "a.sql", "b.sql")
		})
	}
}

// TestSeedReusesDataDirCreatedDuringSeed proves a data dir that appears while
// the seed runs is reused untouched rather than failing the bind.
func TestSeedReusesDataDirCreatedDuringSeed(t *testing.T) {
	f := newSeedFixture(t, "seeded")
	f.duringSeed(func() error {
		if err := os.Mkdir(f.dataDir, 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(f.dataDir, "foreign"), []byte("F"), 0o644)
	})
	got, err := f.provision("seeded")
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if got.Seeded {
		t.Error("Seeded = true for a dir another creator made")
	}
	wantEntries(t, f.dataDir, "foreign")
	wantEntries(t, filepath.Dir(f.dataDir), "seeded")
}

// TestSeedReusesEmptyDataDirCreatedDuringSeed proves the final rename does not
// replace even an empty data dir: a pod may already hold that directory.
func TestSeedReusesEmptyDataDirCreatedDuringSeed(t *testing.T) {
	f := newSeedFixture(t, "seeded")
	var made os.FileInfo
	f.duringSeed(func() error {
		if err := os.Mkdir(f.dataDir, 0o755); err != nil {
			return err
		}
		var err error
		made, err = os.Lstat(f.dataDir)
		return err
	})
	got, err := f.provision("seeded")
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if got.Seeded {
		t.Error("Seeded = true for a dir another creator made")
	}
	now, err := os.Lstat(f.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(made, now) {
		t.Error("the other creator's data dir was replaced")
	}
	wantEntries(t, f.dataDir)
	wantEntries(t, filepath.Dir(f.dataDir), "seeded")
}

// TestSeedFailsWhenDataPathIsFileDuringSeed proves a regular file that appears
// at the data path fails the bind and is left as it was.
func TestSeedFailsWhenDataPathIsFileDuringSeed(t *testing.T) {
	f := newSeedFixture(t, "seeded")
	f.duringSeed(func() error { return os.WriteFile(f.dataDir, []byte("F"), 0o644) })
	if _, err := f.provision("seeded"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Provision over a regular file: err = %v, want ErrInvalid", err)
	}
	if b, err := os.ReadFile(f.dataDir); err != nil || string(b) != "F" {
		t.Errorf("data path = %q, %v; want the file untouched", b, err)
	}
	wantEntries(t, filepath.Dir(f.dataDir), "seeded")
}

// TestSeedRefusesLinkedNamespaceDir proves a seed never writes through a link
// that stands where the claim's namespace directory belongs.
func TestSeedRefusesLinkedNamespaceDir(t *testing.T) {
	f := newSeedFixture(t, "seeded")
	outside := filepath.Join(f.root, "outside")
	nsDir := filepath.Dir(f.dataDir)
	for _, d := range []string{outside, filepath.Dir(nsDir)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, nsDir); err != nil {
		t.Fatal(err)
	}
	if _, err := f.provision("seeded"); !errors.Is(err, pathsafe.ErrSymlinkedPath) {
		t.Errorf("Provision through a linked namespace dir: err = %v, want ErrSymlinkedPath", err)
	}
	wantEntries(t, outside)
}

// TestConcurrentSeedsOfOneClaimSeedOnce proves binds sharing one fresh claim
// seed it exactly once and all find it whole.
func TestConcurrentSeedsOfOneClaimSeedOnce(t *testing.T) {
	f := newSeedFixture(t, "seeded")
	const binds = 8
	got := make([]Binding, binds)
	errs := make([]error, binds)
	var wg sync.WaitGroup
	for i := range binds {
		wg.Go(func() { got[i], errs[i] = f.provision("seeded") })
	}
	wg.Wait()
	seeded := 0
	for i := range binds {
		if errs[i] != nil {
			t.Errorf("bind %d: %v", i, errs[i])
		}
		if got[i].Seeded {
			seeded++
		}
	}
	if seeded != 1 {
		t.Errorf("%d binds reported Seeded, want 1", seeded)
	}
	wantEntries(t, f.dataDir, "a.sql", "b.sql")
	wantEntries(t, filepath.Dir(f.dataDir), "seeded")
}

// TestSeedLongestClaimName proves the staging name fits beside a claim whose
// name is as long as Kubernetes allows (253 bytes; a file name holds 255).
func TestSeedLongestClaimName(t *testing.T) {
	label := strings.Repeat("a", 63)
	claim := strings.Join([]string{label, label, label, strings.Repeat("a", 61)}, ".")
	f := newSeedFixture(t, claim)
	got, err := f.provision(claim)
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if !got.Seeded {
		t.Error("a fresh claim with a template did not report Seeded")
	}
	wantEntries(t, f.dataDir, "a.sql", "b.sql")
}

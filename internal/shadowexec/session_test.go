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

package shadowexec

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"k3sm.io/runtimed/pkg/shadowset"
)

// rootOwned reports a root-owned directory for dir and a root-owned file for
// anything else, so a test need not be root to have a trusted copy.
func rootOwned(dir string) func(string) (Stat, error) {
	return func(p string) (Stat, error) {
		if p == dir {
			return Stat{Mode: unix.S_IFDIR | 0o755}, nil
		}
		return Stat{Mode: unix.S_IFREG | 0o755}, nil
	}
}

// TestSessionExec pins what the first exec of a session becomes, given the
// environment the runtime writes: the re-signed copy of a host shell or tool
// with argv kept, a mounted file at its place in the rootfs, and the command as
// sent when the environment configures nothing or no copy is trusted.
func TestSessionExec(t *testing.T) {
	const dir = "/node/shadow"
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "vol"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "vol", "run.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	full := map[string]string{DirEnv: dir, rootfsEnv: root, mountsEnv: "/vol:/etc/app/"}
	untrusted := func(string) (Stat, error) { return Stat{UID: 501, Mode: unix.S_IFREG | 0o755}, nil }
	for _, tc := range []struct {
		name     string
		env      map[string]string
		lstat    func(string) (Stat, error)
		argv     []string
		wantPath string
		wantArgv []string
	}{
		{"shell", full, rootOwned(dir), []string{"/bin/sh", "-c", "x"}, dir + "/bash", []string{"/bin/sh", "-c", "x"}},
		{"shell without mounts", map[string]string{DirEnv: dir}, rootOwned(dir), []string{"/bin/sh"}, dir + "/bash", []string{"/bin/sh"}},
		{"tool", full, rootOwned(dir), []string{"/usr/bin/tar", "xf", "-"}, dir + "/tar", []string{"/usr/bin/tar", "xf", "-"}},
		{"mounted script", full, rootOwned(dir), []string{"/vol/run.sh", "a"}, dir + "/bash", []string{"/bin/sh", script, "a"}},
		{"mounted binary", full, rootOwned(dir), []string{"/etc/app/bin"}, root + "/etc/app/bin", []string{"/etc/app/bin"}},
		{"path out of the mount", full, rootOwned(dir), []string{"/vol/../opt/x"}, "/opt/x", nil},
		{"path in the rootfs", map[string]string{DirEnv: dir, rootfsEnv: root, mountsEnv: "/"}, rootOwned(dir), []string{root + "/bin/app"}, root + "/bin/app", []string{root + "/bin/app"}},
		{"nothing configured", nil, rootOwned(dir), []string{"/bin/sh"}, "/bin/sh", []string{"/bin/sh"}},
		{"relative copy dir", map[string]string{DirEnv: "shadow"}, rootOwned("shadow"), []string{"/bin/sh"}, "/bin/sh", []string{"/bin/sh"}},
		{"untrusted copy", full, untrusted, []string{"/bin/sh"}, "/bin/sh", []string{"/bin/sh"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := ForSession(func(n string) string { return tc.env[n] })
			s.lstat = tc.lstat
			if tc.wantArgv == nil { // left as sent
				tc.wantPath, tc.wantArgv = tc.argv[0], tc.argv
			}
			path, argv, err := s.Exec(tc.argv[0], tc.argv)
			if err != nil || path != tc.wantPath || !slices.Equal(argv, tc.wantArgv) {
				t.Errorf("Exec = %q %q %v, want %q %q", path, argv, err, tc.wantPath, tc.wantArgv)
			}
		})
	}
	t.Run("required copy missing", func(t *testing.T) {
		var host string
		for _, e := range shadowset.Entries() {
			if e.Required {
				host = e.Hosts[0]
			}
		}
		s := ForSession(func(n string) string { return full[n] })
		s.lstat = untrusted
		if _, _, err := s.Exec(host, []string{host}); !errors.Is(err, ErrNoCopy) {
			t.Errorf("Exec(%s) = %v, want ErrNoCopy", host, err)
		}
	})
}

// TestSessionStat pins that a PATH search of a session looks under a mount where
// the mount is.
func TestSessionStat(t *testing.T) {
	s := ForSession(func(n string) string {
		return map[string]string{rootfsEnv: "/pod/rootfs", mountsEnv: "/vol"}[n]
	})
	var asked []string
	stat := s.Stat(func(p string) (fs.FileInfo, error) { asked = append(asked, p); return nil, fs.ErrNotExist })
	_, _ = stat("/vol/bin/x")
	_, _ = stat("/usr/bin/x")
	if want := []string{"/pod/rootfs/vol/bin/x", "/usr/bin/x"}; !slices.Equal(asked, want) {
		t.Errorf("stat asked %q, want %q", asked, want)
	}
}

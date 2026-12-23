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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"k3sm.io/runtimed/pkg/mount"
	"k3sm.io/runtimed/pkg/sandbox"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// TestSeatbeltCredentialScope applies two containers' profiles with
// sandbox-exec to a data volume mount.Materialize rendered with a secret one of
// them mounts, at two paths. The container that mounts it reads it at both. For
// the other every access at either path fails, its parent directory cannot be
// renamed, and the rest of the volume stays usable.
func TestSeatbeltCredentialScope(t *testing.T) {
	if _, err := os.Stat("/usr/bin/sandbox-exec"); err != nil {
		t.Fatalf("sandbox-exec is missing, so nothing can be measured: %v", err)
	}
	base := filepath.Join("/private/tmp", "k3sm-credscope-"+strconv.Itoa(os.Getpid()))
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	work := filepath.Join(base, "work")
	dataVol := filepath.Join(work, "pods", "p1", "rootfs")

	scratch := &runtimev1.VolumeMount{Name: "work", MountPath: "/work"}
	box := &runtimev1.PodBox{
		PodId: "pod-1", Namespace: "default", Name: "demo",
		Volumes: []*runtimev1.Volume{
			{Name: "key", Secret: &runtimev1.SecretVolumeSource{SecretName: "sec"}},
			{Name: "work", EmptyDir: &runtimev1.EmptyDirVolumeSource{}},
		},
		InitContainers: []*runtimev1.Container{{Name: "init", VolumeMounts: []*runtimev1.VolumeMount{{Name: "key", MountPath: "/etc/key"}}}},
		Containers: []*runtimev1.Container{
			{Name: "main", VolumeMounts: []*runtimev1.VolumeMount{{Name: "key", MountPath: "/srv/key"}, scratch}},
			{Name: "side", VolumeMounts: []*runtimev1.VolumeMount{scratch}},
		},
	}
	layout, err := mount.Materialize(context.Background(), box, dataVol, "", aliasResolver{})
	if err != nil {
		t.Fatalf("Materialize: %v", err)
	}
	sc := layout.Scope()
	pod, err := sandbox.Generate(&runtimev1.SandboxProfile{DataVolumePath: dataVol}, sandbox.GenerateOptions{
		Posture:            sandbox.Posture{WorkDir: work},
		ReadOnlyPaths:      sc.ReadOnly,
		WritableMountPaths: sc.Writable,
	})
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	runAs := func(c *runtimev1.Container) func(string) (string, error) {
		unmounted, err := mount.UnmountedCredentials(box, dataVol, c)
		if err != nil {
			t.Fatal(err)
		}
		prof, err := sandbox.ContainerProfile(pod, unmounted)
		if err != nil {
			t.Fatal(err)
		}
		sb := filepath.Join(base, c.GetName()+".sb")
		if err := os.WriteFile(sb, []byte(prof), 0o644); err != nil {
			t.Fatal(err)
		}
		return func(script string) (string, error) {
			cmd := exec.Command("/usr/bin/sandbox-exec", "-f", sb, "/bin/bash", "-c", script)
			cmd.Dir = dataVol
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
	}
	main, side := runAs(box.Containers[0]), runAs(box.Containers[1])

	for _, p := range []string{"etc/key/k", "srv/key/k"} {
		if out, err := main("cat " + p); err != nil || out != "secret" {
			t.Errorf("main reads %s = %q, %v; want the secret", p, out, err)
		}
	}
	const eperm = "Operation not permitted"
	for _, script := range []string{
		"cat etc/key/k", "cat srv/key/k", "cat etc/key/..data/k", "ls etc/key", "ls srv/key/", "stat etc/key/k",
		"ln etc/key/..data/k work/k", "cp -R etc work/etc", "mv etc work/etc2",
	} {
		if out, err := side(script); err == nil || !strings.Contains(out, eperm) || strings.Contains(out, "secret") {
			t.Errorf("side: %q = %q, %v; want EPERM", script, out, err)
		}
	}
	// The deny holds for the mount path in another letter case, where the volume
	// resolves one.
	if _, err := os.Stat(filepath.Join(dataVol, "ETC", "KEY", "k")); err == nil {
		if out, err := side("cat ETC/KEY/k"); err == nil || !strings.Contains(out, eperm) || strings.Contains(out, "secret") {
			t.Errorf("side reads the path in another case = %q, %v; want EPERM", out, err)
		}
	}
	if out, err := side("echo ok > work/f && cat work/f && ls etc"); err != nil || !strings.HasPrefix(out, "ok") {
		t.Errorf("side uses the rest of the volume = %q, %v", out, err)
	}
}

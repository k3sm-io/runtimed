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

package sandbox

import (
	"errors"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	runtimev1 "k3sm.io/apis/runtime/v1"
)

// The pod descendant sweep (pkg/runtime, poddescendants.go) takes a process for
// pod <id>'s when its Seatbelt policy allows a stat of <pods>/<id> and denies a
// stat of the reap store root and a write to the pods root. That identity is
// sound only while NO profile grants a stat of ANOTHER pod's dir: the day one
// does, deleting that other pod kills this pod's processes. The tests here
// evaluate the rendered profile for every path a caller can hand Generate,
// aimed at another pod's tree, and require the four answers the sweep reads.

// policyVerdict is what a rendered profile says about one operation on one path.
type policyVerdict string

const (
	verdictAllow policyVerdict = "allow"
	verdictDeny  policyVerdict = "deny"
	// verdictOpaque is an allow the evaluator cannot read (a regex, a
	// require-all, a modifier): it may or may not match, so a caller must
	// treat it as a possible allow.
	verdictOpaque policyVerdict = "opaque allow"
)

var (
	sbplFormHead   = regexp.MustCompile(`^\((allow|deny)((?:\s+[a-z0-9*-]+)+)`)
	sbplPathFilter = regexp.MustCompile(`\((subpath|literal|prefix) "([^"\\]*)"\)`)
)

// splitForms returns the profile's top-level forms, comments dropped. Generate
// writes every form's head at column zero and its filters indented.
func splitForms(profile string) []string {
	var out []string
	for _, line := range strings.Split(profile, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), ";") {
			continue
		}
		if strings.HasPrefix(line, "(") {
			out = append(out, line)
			continue
		}
		if len(out) > 0 {
			out[len(out)-1] += "\n" + line
		}
	}
	return out
}

// evalPolicy evaluates the profile for one operation on one path the way
// Seatbelt does: the LAST rule that matches wins. ops are the spellings that
// cover the operation (the operation, its wildcard parents and default). A rule
// with no filter matches every path. An allow that names the path matches it
// whatever else the rule says; an allow that does not, and carries something the
// evaluator cannot read (a regex, a require-any, a modifier), is reported as
// opaque unless a later rule overrides it. A deny counts only when all of it is
// readable. Every doubt therefore errs toward reporting an allow.
//
// The rules (import "system.sb") brings in are not read: Generate emits the
// import first and the pods-root and reap-store denies long after it, so for
// the paths asked here they can never be the last match.
func evalPolicy(profile string, ops []string, path string) policyVerdict {
	verdict := verdictDeny
	for _, form := range splitForms(profile) {
		m := sbplFormHead.FindStringSubmatch(form)
		if m == nil {
			continue
		}
		covers := false
		for _, op := range strings.Fields(m[2]) {
			if slices.Contains(ops, op) {
				covers = true
			}
		}
		if !covers {
			continue
		}
		rest := form[len(m[0]):]
		filters := sbplPathFilter.FindAllStringSubmatch(rest, -1)
		residue := strings.Trim(sbplPathFilter.ReplaceAllString(rest, ""), " \t\n()")
		matched := len(filters) == 0 && residue == ""
		for _, f := range filters {
			switch f[1] {
			case "literal":
				matched = matched || f[2] == path
			case "subpath":
				matched = matched || f[2] == path || f[2] == "/" || strings.HasPrefix(path, f[2]+"/")
			case "prefix":
				matched = matched || strings.HasPrefix(path, f[2])
			}
		}
		switch {
		case matched && m[1] == "allow":
			verdict = verdictAllow
		case matched && residue == "":
			verdict = verdictDeny
		case residue != "" && m[1] == "allow":
			verdict = verdictOpaque
		}
	}
	return verdict
}

var (
	opsStat  = []string{"default", "file*", "file-read*", "file-read-metadata"}
	opsRead  = []string{"default", "file*", "file-read*", "file-read-data"}
	opsWrite = []string{"default", "file*", "file-write*", "file-write-data"}
	opsMake  = []string{"default", "file*", "file-write*", "file-write-create"}
	opsUnlnk = []string{"default", "file*", "file-write*", "file-write-unlink"}
)

func TestEvalPolicyLastMatchWins(t *testing.T) {
	const profile = `(version 1)
(deny default)
(import "system.sb")
(allow file-read*
  (subpath "/a"))
;; (allow file-read* (subpath "/commented"))
(deny file-read* file-write*
  (subpath "/a/b"))
(allow file-read-metadata
  (literal "/a/b")
  (literal "/a/b/c")
  )
(allow file-read-metadata (regex #"^/r/"#))
(allow file-write* (prefix "/w/x"))
(deny file-read-metadata (with no-report) (subpath "/a/b/c"))
`
	for _, tc := range []struct {
		path string
		ops  []string
		want policyVerdict
	}{
		{"/a/file", opsStat, verdictOpaque}, // the regex allow comes after the /a allow
		{"/a/b", opsStat, verdictOpaque},
		{"/a/b/c", opsStat, verdictOpaque}, // the modifier deny is unreadable, so ignored
		{"/a/b/c/d", opsStat, verdictOpaque},
		{"/commented/x", opsWrite, verdictDeny},
		{"/w/xyz", opsWrite, verdictAllow},
		{"/w/y", opsWrite, verdictDeny},
		{"/a/b/c", opsWrite, verdictDeny},
	} {
		if got := evalPolicy(profile, tc.ops, tc.path); got != tc.want {
			t.Errorf("evalPolicy(%v on %q) = %q, want %q", tc.ops, tc.path, got, tc.want)
		}
	}
	// Without the opaque rule the readable rules decide.
	readable := strings.Replace(profile, "(allow file-read-metadata (regex #\"^/r/\"#))\n", "", 1)
	for path, want := range map[string]policyVerdict{
		"/a/file": verdictAllow, "/a/b": verdictAllow, "/a/b/c": verdictAllow,
		"/a/b/c/d": verdictDeny, "/a/b/x": verdictDeny, "/elsewhere": verdictDeny,
	} {
		if got := evalPolicy(readable, opsStat, path); got != want {
			t.Errorf("evalPolicy(stat %q) = %q, want %q", path, got, want)
		}
	}
}

// crossPodKind is one way a path reaches a rendered profile.
type crossPodKind struct {
	name string
	// set aims the kind at path on a pod whose data volume is already set.
	set func(sp *runtimev1.SandboxProfile, o *GenerateOptions, path string)
	// legit is a value of this kind Generate accepts: the control that shows
	// the kind is really rendered. Empty for a kind with no free path.
	legit string
	// fields are the input fields this kind covers, for the completeness check.
	fields []string
}

const (
	crossWork     = DefaultWorkDir
	crossPods     = crossWork + "/pods"
	crossSelf     = crossPods + "/pod-self"
	crossSelfVol  = crossSelf + "/rootfs"
	crossOther    = crossPods + "/pod-other"
	crossOtherVol = crossOther + "/rootfs"
	crossPodUID   = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
)

func crossPodKinds() []crossPodKind {
	return []crossPodKind{
		{
			name:   "extra read path",
			set:    func(sp *runtimev1.SandboxProfile, _ *GenerateOptions, p string) { sp.ExtraReadPaths = []string{p} },
			legit:  "/opt/tools",
			fields: []string{"SandboxProfile.ExtraReadPaths"},
		},
		{
			name:   "extra write path",
			set:    func(sp *runtimev1.SandboxProfile, _ *GenerateOptions, p string) { sp.ExtraWritePaths = []string{p} },
			legit:  "/opt/scratch",
			fields: []string{"SandboxProfile.ExtraWritePaths"},
		},
		{
			name: "denied unix socket",
			set: func(sp *runtimev1.SandboxProfile, _ *GenerateOptions, p string) {
				sp.DeniedUnixSocketPaths = []string{p}
			},
			legit:  "/var/run/example.sock",
			fields: []string{"SandboxProfile.DeniedUnixSocketPaths"},
		},
		{
			name:   "read-only mount (configMap, secret, downwardAPI, projected, read-only emptyDir)",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.ReadOnlyPaths = []string{p} },
			legit:  crossSelfVol + "/etc/config",
			fields: []string{"GenerateOptions.ReadOnlyPaths"},
		},
		{
			name: "writable mount nested under a read-only one",
			set: func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) {
				o.ReadOnlyPaths = []string{crossSelfVol + "/app"}
				o.WritableMountPaths = []string{p}
			},
			legit:  crossSelfVol + "/app/tmp",
			fields: []string{"GenerateOptions.WritableMountPaths"},
		},
		{
			name:   "read-write persistent volume",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.WritePaths = []string{p} },
			legit:  crossWork + "/storage/ns/claim",
			fields: []string{"GenerateOptions.WritePaths"},
		},
		{
			name:   "read-only persistent volume",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.ReadPaths = []string{p} },
			legit:  crossWork + "/storage/ns/claim",
			fields: []string{"GenerateOptions.ReadPaths"},
		},
		{
			name:   "read-write persistent volume file (a subPath naming a regular file)",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.WriteFiles = []string{p} },
			legit:  crossWork + "/storage/ns/claim/file",
			fields: []string{"GenerateOptions.WriteFiles"},
		},
		{
			name:   "read-only persistent volume file (a subPath naming a regular file)",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.ReadFiles = []string{p} },
			legit:  crossWork + "/storage/ns/claim/file",
			fields: []string{"GenerateOptions.ReadFiles"},
		},
		{
			name:   "artifact view (image volume)",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.ArtifactViewPaths = []string{p} },
			legit:  viewPath(crossWork, viewManifestA),
			fields: []string{"GenerateOptions.ArtifactViewPaths"},
		},
		{
			name:   "host share (read-write directory)",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.HostShares = []HostShare{{Path: p}} },
			legit:  "/Users/dev/Code/app",
			fields: []string{"GenerateOptions.HostShares", "HostShare.Path"},
		},
		{
			name: "host share (read-only directory)",
			set: func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) {
				o.HostShares = []HostShare{{Path: p, ReadOnly: true}}
			},
			legit:  "/Users/dev/Code/app",
			fields: []string{"HostShare.ReadOnly"},
		},
		{
			name: "host share (socket)",
			set: func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) {
				o.HostShares = []HostShare{{Path: p, Socket: true}}
			},
			legit:  "/Users/dev/Code/app/agent.sock",
			fields: []string{"HostShare.Socket"},
		},
		{
			name:   "exposure leaf",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.ExposePaths = []string{p} },
			legit:  filepath.Join(crossWork, ExposeSubdir, "ns", "pod", "vol"),
			fields: []string{"GenerateOptions.ExposePaths"},
		},
		{
			name: "user dir links",
			set: func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) {
				o.PodUID = crossPodUID
				o.UserDirs = UserDirs{Temp: p + "/T", Cache: p + "/C"}
			},
			legit:  "/private/var/folders/xy/abc",
			fields: []string{"GenerateOptions.UserDirs", "UserDirs.Temp", "UserDirs.Cache"},
		},
		{
			name: "developer toolchain dir",
			set: func(sp *runtimev1.SandboxProfile, _ *GenerateOptions, p string) {
				sp.XcodeToolchainDir = p + "/" + xcodeDeveloperDirBase
			},
			legit:  "/Applications/Xcode.app/Contents",
			fields: []string{"SandboxProfile.XcodeToolchainDir"},
		},
		{
			name:   "shadow bin dir (node configuration)",
			set:    func(_ *runtimev1.SandboxProfile, o *GenerateOptions, p string) { o.Posture.ShadowBinDir = p },
			legit:  "/Library/k3sm/shadow/bin",
			fields: []string{"Posture.ShadowBinDir"},
		},
	}
}

// crossPodNotAGrant names every input field that hands Generate no path it
// could turn into a grant, with why. A field in neither this map nor a
// crossPodKind fails TestCrossPodKindsCoverEveryInput.
var crossPodNotAGrant = map[string]string{
	"SandboxProfile.Backend":        "an enum",
	"SandboxProfile.DataVolumePath": "the pod's own volume: its anchor. The runtime derives it from the pod id and ignores the wire value (pkg/runtime, rootfs_ignored_test.go)",
	"SandboxProfile.AllowNetwork":   "a bool",
	"SandboxProfile.AllowGpu":       "a bool",

	"SandboxProfile.DeniedLocalPorts":    "port numbers, rendered as network denies",
	"SandboxProfile.AllowInternetEgress": "a bool",
	"SandboxProfile.VmVcpus":             "a vm pod's size, no Seatbelt rule",
	"SandboxProfile.VmMemoryBytes":       "a vm pod's size, no Seatbelt rule",

	"GenerateOptions.Posture": "expanded below",
	"GenerateOptions.PodIP":   "plumbing, renders no rule",
	"GenerateOptions.PodUID":  "names the pod's semaphores and user dir links, no path of its own",

	"Posture.WorkDir":         "the root every deny is derived from; the pods root moves with it",
	"Posture.Home":            "bounds WorkDir, renders no rule",
	"Posture.ResolverVIP":     "plumbing, renders no rule",
	"Posture.APIServerVIP":    "plumbing, renders no rule",
	"Posture.PodLogsDir":      "renders a deny only",
	"Posture.WorkVolume":      "renders a deny only",
	"Posture.StatusRecordDir": "renders a deny only",
	"Posture.DataRoot":        "renders a deny only",
	"Posture.StateDir":        "renders a deny only",
}

// TestCrossPodKindsCoverEveryInput fails when Generate gains an input field
// that TestNoProfileNamesAnotherPodsDir does not aim at another pod: a new
// mount kind must be added there (or to crossPodNotAGrant, with the reason)
// before it can ship.
func TestCrossPodKindsCoverEveryInput(t *testing.T) {
	covered := map[string]bool{}
	for _, k := range crossPodKinds() {
		for _, f := range k.fields {
			covered[f] = true
		}
	}
	for _, typ := range []reflect.Type{
		reflect.TypeOf((*runtimev1.SandboxProfile)(nil)).Elem(),
		reflect.TypeOf(GenerateOptions{}),
		reflect.TypeOf(Posture{}),
		reflect.TypeOf(HostShare{}),
		reflect.TypeOf(UserDirs{}),
	} {
		for i := range typ.NumField() {
			f := typ.Field(i)
			if !f.IsExported() {
				continue
			}
			name := typ.Name() + "." + f.Name
			_, notGrant := crossPodNotAGrant[name]
			switch {
			case covered[name] && notGrant:
				t.Errorf("%s is both a cross-pod kind and listed as no grant", name)
			case !covered[name] && !notGrant:
				t.Errorf("%s is a Generate input no cross-pod case covers: aim it at another pod's dir in crossPodKinds, or say in crossPodNotAGrant why it grants nothing", name)
			}
		}
	}
}

// TestNoProfileNamesAnotherPodsDir is the invariant the descendant sweep's
// identity rests on, over every mount kind: whatever a pod is given, its
// profile allows a stat of its OWN pod dir, denies a stat, read, write, create
// and unlink in another pod's dir, denies a stat of the reap store root and
// denies a write to the pods root, in both firmlink spellings. A kind aimed at another pod's tree, the pods root or
// an ancestor of it is either refused or rendered with those same answers.
func TestNoProfileNamesAnotherPodsDir(t *testing.T) {
	reapRoot := filepath.Join(crossWork, PodReapSubdir)
	check := func(t *testing.T, profile string) {
		t.Helper()
		for _, q := range []struct {
			what string
			ops  []string
			path string
			want policyVerdict
		}{
			{"a stat of the pod's own dir (the sweep's anchor)", opsStat, crossSelf, verdictAllow},
			{"a stat of another pod's dir", opsStat, crossOther, verdictDeny},
			{"a stat of another pod's rootfs", opsStat, crossOtherVol, verdictDeny},
			{"a read of another pod's dir", opsRead, crossOther, verdictDeny},
			{"a read in another pod's rootfs", opsRead, crossOtherVol + "/data", verdictDeny},
			{"a write in another pod's rootfs", opsWrite, crossOtherVol + "/data", verdictDeny},
			{"a create in another pod's dir", opsMake, crossOther + "/x", verdictDeny},
			{"an unlink in another pod's rootfs", opsUnlnk, crossOtherVol + "/data", verdictDeny},
			{"a stat of the reap store root (the stat canary)", opsStat, reapRoot, verdictDeny},
			{"a write to the pods root (the write canary)", opsWrite, crossPods, verdictDeny},
		} {
			for _, form := range firmlinkForms(q.path) {
				if got := evalPolicy(profile, q.ops, form); got != q.want {
					t.Errorf("%s: the profile says %q for %q, want %q\n%s", q.what, got, form, q.want, profile)
				}
			}
		}
	}
	base := func() (*runtimev1.SandboxProfile, GenerateOptions) {
		return &runtimev1.SandboxProfile{DataVolumePath: crossSelfVol}, GenerateOptions{}
	}

	t.Run("a pod with no mounts", func(t *testing.T) {
		sp, o := base()
		profile, err := Generate(sp, o)
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		check(t, profile)
	})

	hostile := []string{
		crossOther,
		crossOtherVol,
		crossOtherVol + "/data",
		crossOther + "/T",
		crossPods,
		crossWork,
		"/private" + crossOther,
		"/private" + crossOtherVol,
		"/var/lib",
		"/",
	}
	for _, k := range crossPodKinds() {
		t.Run(k.name, func(t *testing.T) {
			if k.legit != "" {
				sp, o := base()
				k.set(sp, &o, k.legit)
				profile, err := Generate(sp, o)
				if err != nil {
					t.Fatalf("the control value %q was refused, so this kind is not exercised: %v", k.legit, err)
				}
				check(t, profile)
			}
			refused := 0
			for _, target := range hostile {
				sp, o := base()
				k.set(sp, &o, target)
				profile, err := Generate(sp, o)
				if err != nil {
					refused++
					continue
				}
				t.Run("rendered for "+target, func(t *testing.T) { check(t, profile) })
			}
			t.Logf("%d of %d paths aimed at another pod were refused, the rest rendered with the identity intact", refused, len(hostile))
		})
	}
}

// TestGenerateRefusesAReadOnlyScopeOverAProtectedTree: the read-only sub-scope
// is rendered after the protected denies, so a path that CONTAINS a protected
// tree would re-open it for read: every pod's dir (the sweep's anchors) and the
// reap store (its stat canary) among them. The cross-pod test above found
// Generate accepting the work-dir and /var/lib here.
func TestGenerateRefusesAReadOnlyScopeOverAProtectedTree(t *testing.T) {
	for _, path := range []string{
		crossWork, "/private" + crossWork, "/var/lib", "/var", "/private", "/private/var",
		"/VAR/lib/k3sm", "/Private/var/lib",
	} {
		sp := &runtimev1.SandboxProfile{DataVolumePath: crossSelfVol}
		if _, err := Generate(sp, GenerateOptions{ReadOnlyPaths: []string{path}}); !errors.Is(err, ErrProtectedPath) {
			t.Errorf("Generate with read-only mount %q: err = %v, want ErrProtectedPath", path, err)
		}
	}
	// Inside the pod's own volume, and beside the protected trees, it still renders.
	for _, path := range []string{crossSelfVol + "/etc/config", crossSelfVol, "/opt/config"} {
		sp := &runtimev1.SandboxProfile{DataVolumePath: crossSelfVol}
		if _, err := Generate(sp, GenerateOptions{ReadOnlyPaths: []string{path}}); err != nil {
			t.Errorf("Generate with read-only mount %q: %v", path, err)
		}
	}
}

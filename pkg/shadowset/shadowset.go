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

package shadowset

// XcodeDeveloperBin is the default Xcode install's developer-tool directory,
// where every Relink entry's source lives.
const XcodeDeveloperBin = "/Applications/Xcode.app/Contents/Developer/usr/bin"

// XcodebuildSource is the xcodebuild the node copies: the one inside the
// default Xcode install.
const XcodebuildSource = XcodeDeveloperBin + "/xcodebuild"

// The asset-catalog and Interface Builder compilers the node copies (actool
// and ibtool are launchers that exec ibtoold, which does the work).
const (
	ActoolSource  = XcodeDeveloperBin + "/actool"
	IbtoolSource  = XcodeDeveloperBin + "/ibtool"
	IbtooldSource = XcodeDeveloperBin + "/ibtoold"
)

// Entry is one re-signed copy and the exec paths it stands in for.
type Entry struct {
	// Copy is the copy's file name in the node's shadow directory.
	Copy string
	// Source is the real file the installer copies from. It is never a
	// symlink (/usr/bin/tar is one, so tar's Source is /usr/bin/bsdtar).
	Source string
	// Hosts are the exec paths swapped for the copy. A binary that
	// dispatches on argv[0] (gunzip/zcat) lists every name that
	// reaches the same file; the swap keeps argv[0], so the copy dispatches
	// exactly as the host binary would. macOS 27 split test/[ and grep/egrep
	// into separate files, and 27.2 links zgrep with egrep rather than
	// grep, so each of those names has its own entry.
	Hosts []string
	// Shell marks the shell entries. The runtime keys its shell-only rules on
	// it (a direct exec of a host-shell script interpreter, and its policy
	// gate); the plain swap applies to every entry.
	Shell bool
	// Relink marks a copy cloned out of an application bundle: the installer
	// rewrites each of its @executable_path LC_RPATH entries to the absolute
	// path it resolves to from Source, before re-signing, so the copy still
	// finds the bundle's frameworks from the shadow directory.
	Relink bool
	// Entitled marks a copy made because the source carries Apple-private
	// entitlements, not because it is SF_RESTRICTED: dyld and dirhelper treat
	// such a process as restricted (no DYLD_* and no per-pod user dirs), and
	// the ad-hoc re-sign drops the entitlements, so the copy is not.
	Entitled bool
	// LibraryValidated marks a copy made because the source is signed with
	// library validation (CodeDirectory flag 0x2000) and no entitlement:
	// dyld then refuses the ad-hoc signed path-rebase shim, so a Foundation
	// atomic write misses the shim's redirect and fails in the pod. The ad-hoc
	// re-sign drops the flag, so the copy loads the shim.
	LibraryValidated bool
	// Required marks a copy without which the host binary cannot work in a
	// pod at all (it hangs or fails in ways that do not name the cause). The
	// path-rebase shim refuses an exec of a Host whose copy is missing or not
	// trusted, with a message naming sudo k3sm install, instead of running the
	// host binary.
	Required bool
	// AppendArgs are arguments the exec swap appends to argv when it runs
	// the copy (AppendFor).
	AppendArgs []AppendArg
}

// AppendArg is one argument the swap appends to a copy's argv.
type AppendArg struct {
	// Arg is the argument appended, such as "SWIFTC_DISABLE_SANDBOX=YES".
	Arg string
	// Key suppresses the append when argv[1:] already carries it, as the
	// argument itself or as Key=<value>: the caller's own value wins.
	Key string
	// UnlessAny suppresses the append when argv[1:] carries any of these
	// arguments (a tool mode of the copy that would reject Arg).
	UnlessAny []string
}

// AppendFor returns argv with copy's AppendArgs appended, each unless argv
// already carries its Key or one of its UnlessAny arguments. argv itself is
// never modified; with nothing to append the result equals argv.
func AppendFor(copy string, argv []string) []string {
	out := append([]string{}, argv...)
	for _, e := range entries {
		if e.Copy != copy {
			continue
		}
		for _, a := range e.AppendArgs {
			if argvHasKey(argv, a.Key) || argvHasAny(argv, a.UnlessAny) {
				continue
			}
			out = append(out, a.Arg)
		}
	}
	return out
}

func argvHasKey(argv []string, key string) bool {
	for i := 1; i < len(argv); i++ {
		if argv[i] == key || (len(argv[i]) > len(key) && argv[i][:len(key)+1] == key+"=") {
			return true
		}
	}
	return false
}

func argvHasAny(argv []string, any []string) bool {
	for i := 1; i < len(argv); i++ {
		for _, a := range any {
			if argv[i] == a {
				return true
			}
		}
	}
	return false
}

// IsRequired reports whether host is an exec path of a Required entry.
func IsRequired(host string) bool {
	i, ok := byHost[host]
	return ok && entries[i].Required
}

// MaxAppendArgs is the most arguments AppendFor adds for any one copy, which
// sizes the interposer's rewritten argv.
func MaxAppendArgs() int {
	n := 0
	for _, e := range entries {
		n = max(n, len(e.AppendArgs))
	}
	return n
}

// xcodebuildToolModes are the xcodebuild modes that load no project and
// reject a build setting on the command line.
var xcodebuildToolModes = []string{
	"-create-xcframework", "-exportArchive", "-exportLocalizations",
	"-importLocalizations", "-exportNotarizedApp",
}

// xcodebuildAppendArgs turn off the three nested sandboxes an xcodebuild build
// starts, each of which macOS refuses inside the pod's own Seatbelt sandbox:
// SwiftPM's manifest evaluation and its package plug-ins (sandbox-exec:
// "sandbox_apply: Operation not permitted", so no package dependency
// resolves), and the Swift compiler's macro plug-in server ("swift-plugin-server
// produced malformed response"). The first two are user defaults that only the
// argument domain reaches, because a pod has no preference access (a name
// look-up is not access): defaults write and a Preferences plist were both
// measured to have no effect. The third is a build setting, which xcodebuild
// does not take from the environment. Turning them off runs the manifest,
// the plug-ins and the macros in the pod's own sandbox, the same confinement
// swift build --disable-sandbox gives (the documented SwiftPM setting for a
// pod).
var xcodebuildAppendArgs = []AppendArg{
	{Arg: "-IDEPackageSupportDisableManifestSandbox=YES", Key: "-IDEPackageSupportDisableManifestSandbox"},
	{Arg: "-IDEPackageSupportDisablePluginExecutionSandbox=YES", Key: "-IDEPackageSupportDisablePluginExecutionSandbox"},
	{Arg: "SWIFTC_DISABLE_SANDBOX=YES", Key: "SWIFTC_DISABLE_SANDBOX", UnlessAny: xcodebuildToolModes},
}

// entries is the list. /bin/sh maps to the bash copy: /bin/sh is Apple's
// dispatcher, which re-execs /private/var/select/sh, so a copy of it would
// only hand off to the platform shell again; bash run under the basename "sh"
// enters POSIX mode, which is what /bin/sh resolves to by default.
var entries = []Entry{
	// The shells.
	{Copy: "bash", Source: "/bin/bash", Hosts: []string{"/bin/sh", "/bin/bash"}, Shell: true},
	{Copy: "zsh", Source: "/bin/zsh", Hosts: []string{"/bin/zsh"}, Shell: true},
	{Copy: "dash", Source: "/bin/dash", Hosts: []string{"/bin/dash"}, Shell: true},
	{Copy: "env", Source: "/usr/bin/env", Hosts: []string{"/usr/bin/env"}, Shell: true},

	// tar (what kubectl cp runs) and the common coreutils a pod's scripts use.
	{Copy: "tar", Source: "/usr/bin/bsdtar", Hosts: []string{"/usr/bin/tar", "/usr/bin/bsdtar"}},
	{Copy: "cat", Source: "/bin/cat", Hosts: []string{"/bin/cat"}},
	{Copy: "cp", Source: "/bin/cp", Hosts: []string{"/bin/cp"}},
	{Copy: "mv", Source: "/bin/mv", Hosts: []string{"/bin/mv"}},
	{Copy: "ls", Source: "/bin/ls", Hosts: []string{"/bin/ls"}},
	{Copy: "mkdir", Source: "/bin/mkdir", Hosts: []string{"/bin/mkdir"}},
	{Copy: "rmdir", Source: "/bin/rmdir", Hosts: []string{"/bin/rmdir"}},
	{Copy: "rm", Source: "/bin/rm", Hosts: []string{"/bin/rm"}},
	{Copy: "chmod", Source: "/bin/chmod", Hosts: []string{"/bin/chmod"}},
	{Copy: "ln", Source: "/bin/ln", Hosts: []string{"/bin/ln"}},
	{Copy: "echo", Source: "/bin/echo", Hosts: []string{"/bin/echo"}},
	{Copy: "test", Source: "/bin/test", Hosts: []string{"/bin/test"}},
	{Copy: "[", Source: "/bin/[", Hosts: []string{"/bin/["}},
	{Copy: "sleep", Source: "/bin/sleep", Hosts: []string{"/bin/sleep"}},
	{Copy: "date", Source: "/bin/date", Hosts: []string{"/bin/date"}},
	{Copy: "sed", Source: "/usr/bin/sed", Hosts: []string{"/usr/bin/sed"}},
	{Copy: "grep", Source: "/usr/bin/grep", Hosts: []string{"/usr/bin/grep"}},
	{Copy: "egrep", Source: "/usr/bin/egrep", Hosts: []string{"/usr/bin/egrep"}},
	{Copy: "fgrep", Source: "/usr/bin/fgrep", Hosts: []string{"/usr/bin/fgrep"}},
	{Copy: "zgrep", Source: "/usr/bin/zgrep", Hosts: []string{"/usr/bin/zgrep"}},
	{Copy: "awk", Source: "/usr/bin/awk", Hosts: []string{"/usr/bin/awk"}},
	{Copy: "tee", Source: "/usr/bin/tee", Hosts: []string{"/usr/bin/tee"}},
	{Copy: "head", Source: "/usr/bin/head", Hosts: []string{"/usr/bin/head"}},
	{Copy: "tail", Source: "/usr/bin/tail", Hosts: []string{"/usr/bin/tail"}},
	{Copy: "wc", Source: "/usr/bin/wc", Hosts: []string{"/usr/bin/wc"}},
	{Copy: "sort", Source: "/usr/bin/sort", Hosts: []string{"/usr/bin/sort"}},
	{Copy: "basename", Source: "/usr/bin/basename", Hosts: []string{"/usr/bin/basename"}},
	{Copy: "dirname", Source: "/usr/bin/dirname", Hosts: []string{"/usr/bin/dirname"}},
	{Copy: "find", Source: "/usr/bin/find", Hosts: []string{"/usr/bin/find"}},
	{Copy: "xargs", Source: "/usr/bin/xargs", Hosts: []string{"/usr/bin/xargs"}},
	// time and timeout run another program: without a copy, a build started
	// under either loses the shim from there down. An older macOS has no
	// timeout; the installer makes no copy of a source that is absent.
	{Copy: "time", Source: "/usr/bin/time", Hosts: []string{"/usr/bin/time"}},
	{Copy: "timeout", Source: "/usr/bin/timeout", Hosts: []string{"/usr/bin/timeout"}},
	// The other launchers, for the same reason. /usr/bin/arch is left out: it
	// chooses the CPU slice of the program it runs and looks up its own exec
	// path, so a copy under another path is not known to behave as it does.
	{Copy: "nice", Source: "/usr/bin/nice", Hosts: []string{"/usr/bin/nice"}},
	{Copy: "nohup", Source: "/usr/bin/nohup", Hosts: []string{"/usr/bin/nohup"}},
	{Copy: "script", Source: "/usr/bin/script", Hosts: []string{"/usr/bin/script"}},
	{Copy: "stdbuf", Source: "/usr/bin/stdbuf", Hosts: []string{"/usr/bin/stdbuf"}},
	{Copy: "caffeinate", Source: "/usr/bin/caffeinate", Hosts: []string{"/usr/bin/caffeinate"}},
	{Copy: "cut", Source: "/usr/bin/cut", Hosts: []string{"/usr/bin/cut"}},
	{Copy: "tr", Source: "/usr/bin/tr", Hosts: []string{"/usr/bin/tr"}},
	{Copy: "touch", Source: "/usr/bin/touch", Hosts: []string{"/usr/bin/touch"}},
	// stat and readlink are one binary dispatching on argv[0]; each name gets
	// its own copy, and the swap keeps argv[0].
	{Copy: "stat", Source: "/usr/bin/stat", Hosts: []string{"/usr/bin/stat"}},
	{Copy: "readlink", Source: "/usr/bin/readlink", Hosts: []string{"/usr/bin/readlink"}},
	{Copy: "gzip", Source: "/usr/bin/gzip", Hosts: []string{"/usr/bin/gzip"}},
	{Copy: "gunzip", Source: "/usr/bin/gunzip", Hosts: []string{"/usr/bin/gunzip", "/usr/bin/zcat"}},
	{Copy: "base64", Source: "/usr/bin/base64", Hosts: []string{"/usr/bin/base64"}},

	// The Xcode front ends. xcrun is a platform binary: without a copy
	// it cannot use the pod's per-pod temp dir, so it never caches a lookup and
	// spawns xcodebuild for every one. xcodebuild carries Apple-private
	// entitlements: without a copy it loses the path-rebase shim (so Foundation
	// atomic saves and the per-pod user dirs miss it) and writes the shared
	// /var/folders trees of the daemon user. The xcodebuild copy is rooted at the
	// default Xcode location; a node whose Xcode lives elsewhere gets no copy
	// and its pods keep the host binary, as before. The libxcselect trampoline
	// /usr/bin/xcodebuild is NOT mapped: it resolves the developer dir from the
	// pod's DEVELOPER_DIR, which may name another Xcode than the copy's, so a
	// pod reaches the copy through $DEVELOPER_DIR/usr/bin or xcrun instead.
	{Copy: "xcrun", Source: "/usr/bin/xcrun", Hosts: []string{"/usr/bin/xcrun"}},
	{Copy: "xcodebuild", Source: XcodebuildSource,
		Hosts:  []string{XcodebuildSource},
		Relink: true, Entitled: true, Required: true, AppendArgs: xcodebuildAppendArgs},

	// The asset-catalog compilers (Xcode 27.1). actool,
	// ibtool and ibtoold are signed with library validation, so none of them
	// loads the path-rebase shim, and ibtoold's atomic write of AppIcon.icns
	// stages in the volume's .TemporaryItems, which the profile denies:
	// "You don't have permission to save the file AppIcon.icns". actool and
	// ibtool look for ibtoold beside themselves first, so the three copies
	// sit together in the shadow directory and the launcher copies exec the
	// ibtoold copy. Rooted at the default Xcode location, like xcodebuild.
	{Copy: "actool", Source: ActoolSource, Hosts: []string{ActoolSource},
		Relink: true, LibraryValidated: true, Required: true},
	{Copy: "ibtool", Source: IbtoolSource, Hosts: []string{IbtoolSource},
		Relink: true, LibraryValidated: true, Required: true},
	{Copy: "ibtoold", Source: IbtooldSource, Hosts: []string{IbtooldSource},
		Relink: true, LibraryValidated: true, Required: true},
}

// byHost indexes entries by exec path.
var byHost = func() map[string]int {
	m := make(map[string]int)
	for i, e := range entries {
		for _, h := range e.Hosts {
			m[h] = i
		}
	}
	return m
}()

// Entries returns a copy of the list, in declaration order.
func Entries() []Entry {
	out := make([]Entry, len(entries))
	for i, e := range entries {
		e.Hosts = append([]string(nil), e.Hosts...)
		e.AppendArgs = append([]AppendArg(nil), e.AppendArgs...)
		for j := range e.AppendArgs {
			e.AppendArgs[j].UnlessAny = append([]string(nil), e.AppendArgs[j].UnlessAny...)
		}
		out[i] = e
	}
	return out
}

// CopyFor returns the copy name that stands in for the exec path host, and
// whether there is one. host is compared as given (no cleaning, no symlink
// resolution), as the kernel would be handed it.
func CopyFor(host string) (string, bool) {
	i, ok := byHost[host]
	if !ok {
		return "", false
	}
	return entries[i].Copy, true
}

// IsShell reports whether host is an exec path of a shell entry.
func IsShell(host string) bool {
	i, ok := byHost[host]
	return ok && entries[i].Shell
}

<!-- readme-header:start -->
<p align="center">
  <img src="./brand/readme/hero.svg" width="100%" alt="k3sm runtimed: Seatbelt &amp; APFS pods. Opt-in Linux micro-VMs."/>
</p>

<p align="center">
  <a href="#where-this-repo-sits"><img src="./brand/readme/nav-repo-position.svg" alt="Repo Position"/></a>&nbsp;
  <a href="#repository-layout"><img src="./brand/readme/nav-layout.svg" alt="Layout"/></a>&nbsp;
  <a href="https://github.com/k3sm-io/apis"><img src="./brand/readme/nav-apis.svg" alt="apis"/></a>&nbsp;
  <a href="https://github.com/k3sm-io/linux-guest"><img src="./brand/readme/nav-linux-guest.svg" alt="linux-guest"/></a>
</p>

<p align="center">
  <a href="#repository-layout"><img src="./brand/readme/card-image-mount-supervision.svg" width="48.8%" alt="Image, Mount &amp; Supervision"/></a>&nbsp;
  <a href="#where-this-repo-sits"><img src="./brand/readme/card-per-pod-linux-arm64-micro-vm.svg" width="48.8%" alt="Per-Pod linux/arm64 Micro-VM"/></a>
</p>

---
<!-- readme-header:end -->

# runtimed

`runtimed` is the native container runtime for [k3sm](https://github.com/k3sm-io/k3sm), a
Kubernetes distribution for Apple Silicon Macs. It plays the role that containerd plays in a
Linux distribution: it is the component that actually turns a Pod spec into running processes.
Where it differs from containerd is the target. macOS has no container primitives (no
namespaces, no cgroups, no OverlayFS), so `runtimed` runs each Pod as a **native Darwin
process** at its real host paths, confined by a generated Seatbelt (sandbox) profile instead of
a Linux-style mount namespace. It pulls OCI images, unpacks them with APFS `clonefile`
copy-on-write, ad-hoc signs the resulting binaries so they pass Apple's code-signing checks, and
supervises each Pod's processes with `posix_spawn` and `kqueue`. For Pods that need an actual
Linux environment, `runtimed` also hosts a per-Pod Linux micro-VM (the `vm` RuntimeClass, for
`linux/arm64` images; `linux/amd64` is test-only, not a supported platform) on top of the Virtualization framework, described below. A `wasm`
RuntimeClass seam exists in `pkg/wasmhost`; the `k3sm-wasmhost` helper binary is not in this
repository, so nothing here runs WebAssembly.

## Where this repo sits

k3sm is split across four repositories, built in this order:

```
apis  →  runtimed, darwin-net  →  k3sm
```

[`apis`](https://github.com/k3sm-io/apis) holds the shared gRPC and CRD contracts that every
other repository imports and depends on nothing else. `runtimed` and
[`darwin-net`](https://github.com/k3sm-io/darwin-net) build on `apis` independently of each
other: `runtimed` owns process execution and sandboxing, `darwin-net` owns Pod networking and
DNS. [`k3sm`](https://github.com/k3sm-io/k3sm) is the distribution itself: it assembles a
Virtual Kubelet node, a control plane, and a CLI around `runtimed` and `darwin-net`, and ships as
one signed binary. `runtimed` is dialed by that binary over a gRPC contract defined in `apis`; it
never talks to the control plane directly.

## Repository layout

### `pkg/`

- **`image`**: pulls OCI image artifacts into a content-addressed cache and materializes them
  into a Pod's root filesystem as native files at host paths. Handles multi-platform manifest
  selection, APFS `clonefile` copy-on-write materialization with a byte-copy fallback, and
  ad-hoc code signing gated by a signature policy.
- **`mount`**: materializes a Pod's volume sources (ConfigMap, Secret, emptyDir, downward API,
  projected volumes, and `subPath` selection) into the Pod's on-disk directory. Because there is
  no mount namespace, a "mount" here is real files written under the Pod's writable data volume.
  A volume mounted at several paths is one directory, and each extra path is a symlink to it.
  A mount nested under such a path, under an image, PVC or exposure mount, or under a Secret
  or other credential volume is refused when the Pod is created.
  A Secret, or a projected volume carrying a Secret or a ServiceAccount token, is visible only to
  the containers that mount it, `kubectl exec` sessions and ephemeral containers included.
  ConfigMap, Secret, downward API and projected volumes are always read-only, as under the
  kubelet. An emptyDir is read-only when mounted `readOnly: true`; a Pod has one sandbox profile
  for all its containers, so that is enforced per volume (and `subPath`): when one container mounts
  an emptyDir read-only and another mounts it read-write, it stays writable for every container,
  and the runtime logs a warning naming the volume. Only an emptyDir that every container mounts
  read-only is protected: the common pattern of an init container populating an emptyDir that
  later containers mount read-only leaves it writable. Ephemeral containers are added after the
  profile is built and are not counted; they run under whatever the Pod's profile already says.
  A PersistentVolumeClaim mounted with a `subPath` shows that subdirectory or regular file of the
  claim at the mount path; a missing one is created as a directory, or refused when the claim or the
  mount is read-only. When every mount of the claim in
  the Pod has a `subPath`, the sandbox profile grants only those subPaths. The grant is per Pod, so
  each container can still reach what the other containers mount. Use separate claims and separate
  Pods to keep data apart.
  Limitation: a `subPath` that crosses a symlink in the claim is refused, even when the symlink stays
  inside the claim. So is one with a character that is not printable, or one that differs from the
  name on disk in letter case or Unicode form. One below a directory of the claim with more than
  65536 entries can be refused, because the spelling check stops there.
  Limitation: a single-file `subPath` is granted by path, so the Pod can write the file in place but
  cannot replace it by rename; if a writer outside the Pod replaces it, the Pod's next open gets the
  new file, unlike a kubelet bind mount.
  Limitation: two containers of a Pod cannot mount different `subPath`s of claims, or a `subPath` and
  a whole claim, at one mount path, which Kubernetes allows; use the same `subPath`, or different
  mount paths.
  Pods that share one claim are one trust domain. A `subPath` is checked when the Pod is created and
  at every container start and re-attach, but a Pod with write access to the claim can still change
  what another Pod's `subPath` names between those checks. It can also stop another Pod's restart or
  re-attach that way. A refused restart leaves that container stopped until the cause is removed.
  Upgrade: earlier versions showed the root of the claim at `<mountPath>/<subPath>`. Nothing is moved
  automatically. What a Pod wrote below `<mountPath>/<subPath>` is in the root of the claim, not in
  the subdirectory: move it there by hand. What it wrote elsewhere below `<mountPath>` is in the
  Pod's own directory, not in the claim. A Pod whose directory holds such files is not created again:
  copy out what you need, then delete the Pod, which deletes its directory. A refusal for how a Pod
  mounts a claim, or because its `subPath` is not usable or cannot be looked up, also keeps the
  directory an earlier run left. A later create that fails for another reason, such as an image pull,
  another host fault or a cancelled request, still removes that directory, so copy the files out
  first.
- **`runtime`**: the in-process runtime server that implements the `apis` runtime gRPC contract.
  It wires together `image`, `sandbox`, and `supervisor` behind the Pod-level API a caller
  actually talks to.
- **`sandbox`**: generates default-deny Seatbelt profiles from a Pod's declared security
  requirements and applies them through a swappable backend interface. Also owns the Linux
  micro-VM backend: composing a guest machine description, driving `k3sm-vmhost`, and bridging
  exec/log/stats calls to the in-guest agent.
- **`supervisor`**: spawns and reaps native Pod processes. Each Pod is a process group:
  containers are `posix_spawn`ed into their own session, stdout and stderr are captured over
  separate pipes (the CRI log keeps the two labels apart), and `kqueue(EVFILT_PROC)` is the single
  reaper so process exit status is never read twice.
- **`volume`**: materializes APFS-backed persistent volumes for a Pod. Unlike `mount`, a
  persistent volume lives at a stable path outside the Pod's own directory tree and survives Pod
  restarts and deletion.
- **`vmhost`**: the library used by the `k3sm-vmhost` helper process: turns a machine
  description into a running Virtualization-framework guest, proxies one control socket to it,
  and stops it. It makes no policy decisions of its own; every choice arrives already made in the
  machine description it is handed.
- **`guestagent`**: the in-guest half of the micro-VM boundary: a small gRPC-like service,
  reachable only over a virtio-vsock socket, that answers health, exec, log, and stats requests
  for the one Pod its guest booted.
- **`execsession`**: runs one `kubectl exec` session: wires a started command's stdio to an exec
  stream, carries stdin and terminal resizes the other way, and reports the exit as the stream's
  last frame.
- **`crilog`**: writes a container's output to disk in the CRI log format, the on-disk contract
  between a container runtime and the kubelet.
- **`guestartifacts`**: composes the boot artifacts a vm-backend Pod's micro-VM is started from,
  byte-deterministically.
- **`shadowset`**: the one declared list of host binaries a node keeps an ad-hoc re-signed
  "shadow" copy of, and the exec paths each copy stands in for.
- **`artifact`**: fetches platform-less OCI artifacts (a model, a wasm module) from the cluster
  registry into the node's content-addressed cache, as a second entry point beside `image`
  rather than a relaxation of it.
- **`hostshare`**: the node's allowlist of host paths a native pod may mount with a `hostPath`
  volume, and the one decision over it; the allowlist is node configuration, never read from the
  pod spec.
- **`keystorepaths`**: the one spelling of the keystore's path names under the data root, shared
  by the server that creates them and the pod profile that denies them.
- **`registryfetch`**: the resumable blob download from an OCI registry: the ranged blob GET and
  the on-disk partial file a transfer resumes from.
- **`sysvipc`**: lists, inspects and removes the host's System V IPC objects (shared memory,
  semaphores, message queues); the OS seam of the runtime's SysV sweeper, with no policy of its
  own.
- **`xcodecache`**: the per-node Xcode build cache: one DerivedData and SwiftPM snapshot per
  namespace, key and Xcode build, checked out into a pod as an APFS clone.
- **`pathsafe`**: path checks that must not follow symlinks, for the trees the daemon creates,
  stamps and deletes by string.
- **`wasmhost`**: the seam between the daemon and the host process for a `wasm` RuntimeClass
  Pod: the launch-spec builder and parser, and the engine interface. The `k3sm-wasmhost` helper
  binary is not in this repository yet, so nothing runs WebAssembly today.
- **`guestinit`**: pure, unit-tested logic that turns a guest specification into the ordered
  steps a Linux guest's PID 1 must execute (mounts, hostname, container start order, the
  reap-and-stop state machine). It performs no syscalls itself; a small Linux-only executor
  applies the steps it produces.

### `cmd/`

- **`k3sm-runtimed`**: the runtime daemon. It hosts the runtime server behind a gRPC endpoint on a
  Unix domain socket that the k3sm node provider dials.
- **`k3sm-execshim`**: a small, ad-hoc-signed helper that the supervisor `posix_spawn`s in place
  of a container's own binary. It drops privileges to the container's declared identity, applies
  the generated Seatbelt profile to itself, and then `execve`s the real container binary.
- **`k3sm-vmhost`**: the one k3sm binary that carries the Virtualization entitlement. It builds
  and runs a single Pod's Linux micro-VM and is spawned by the daemon as a separate,
  narrowly-scoped process rather than linked into it.
- **`k3sm-guest-init`**: PID 1 inside the micro-VM guest, built for Linux. It is a thin executor
  over the plans `pkg/guestinit` produces; the boot policy lives there.
- **`guest-initramfs`**: composes the micro-VM guest's initramfs from a cross-compiled
  `k3sm-guest-init` binary.

### `internal/` and `shim/`

- **`internal/execshim`**: the core of the `k3sm-execshim` helper's modes.
- **`internal/nativepolicy`**: the bundled-service restriction every native Seatbelt profile
  carries when it is applied: the deny on bundled XPC services, the one Metal compiler service
  re-allow for GPU pods, and the check that appends the deny to a profile stored by an older
  daemon.
- **`internal/spicanary`**: the symbol canary for the private Darwin interfaces.
- **`internal/wasmcanary`**: the decision core of a build-time canary over the wasmtime archive
  the wasm host will link.
- **`internal/testwire`**: wire-level `PodBox` fixtures for tests.
- **`shim/`**: the C path-rebase shim, with its shadow table header.

## Isolation model

A Pod under the native process path runs as a real Darwin process at its real filesystem paths:
there is no chroot and no mount namespace, both of which macOS's integrity protections make
impractical to use here. Confinement instead comes from a per-Pod Seatbelt profile: a
default-deny sandbox policy that denies filesystem and network access outside what the Pod
declares. This gives strong filesystem and network confinement, but it does not isolate at the
kernel level the way Linux containers do: **there is no per-Pod uid isolation**, and processes
running under different Pods' profiles still share the same kernel. Workloads that need stronger
isolation, or that need an actual Linux environment, run instead in the per-Pod Linux micro-VM
backend described above. It is a separate kernel per Pod, so it is the isolation to use for
untrusted tenancy.

Volume mounts at absolute container paths (a PVC at `/home/agent`, say) are symlinks inside the
Pod's data volume, reached through the path-rebase shim. Platform and library-validated
binaries, `git` and `xcrun` among them, never load that shim, so they do not see the mount at its
container path: with `HOME=/home/agent`, `git` finds no global config (a lookup there answers
"not found", not "permission denied") and ignores a `.gitconfig` kept on the PVC. Set
`GIT_CONFIG_GLOBAL` to the file's path inside the Pod's data volume, or use a `HOME` that is not a
volume mount. `xcrun` keeps its lookup cache in the Pod's own temp directory through the
`xcrun_db` variable, which the runtime sets unless the Pod does.

## Building and testing

CGO is required. `runtimed` isolates its use of private and deprecated Darwin interfaces,
`libsandbox` for Seatbelt, `memorystatus` for memory pressure, `clonefile` for copy-on-write,
behind `*_darwin.go` files and plain Go interfaces, and a symbol canary test
(`internal/spicanary`) fails the build loudly if one of those symbols stops resolving on a given
macOS release. The repository targets darwin/arm64 on macOS 26 and later, and Go 1.26.

```sh
gofmt -l .                  # must print nothing
go vet ./...
CGO_ENABLED=1 go build ./...
CGO_ENABLED=1 go test ./...
go mod tidy
hack/verify-boilerplate.sh  # every .go file carries the license header
```

`hack/ci.sh` runs the full commit gate above in one command. It also cross-builds
`k3sm-guest-init` for `linux/arm64` and `linux/amd64` (the amd64 build exercises the guest-side amd64/Rosetta support in `pkg/guestinit` and `pkg/guestagent`, while amd64 pod pulls stay test-only; that
binary never builds as part of the main darwin build, since it ships inside a guest's own initramfs), runs the pinned
`staticcheck` (`-tests=false`) and `govulncheck`, and runs `hack/verify-deps.sh`, which checks the
module graph against `hack/deps.lock` and needs network access. Some tests require hardware
this environment may not have (a Rosetta-capable Mac, an entitled build for the Virtualization
framework, a discrete GPU) and use `t.Skip` to fail open when that hardware or entitlement is
absent rather than failing the whole suite.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the contribution workflow and commit conventions,
[LICENSE](LICENSE) for licensing terms (Apache License 2.0), and [DCO](DCO) for the Developer
Certificate of Origin every commit must be signed off against. [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md),
[GOVERNANCE.md](GOVERNANCE.md), [MAINTAINERS.md](MAINTAINERS.md), and [SECURITY.md](SECURITY.md)
round out the project's governance documents.

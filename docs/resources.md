# runtimed resource accounting & limits

How runtimed meters pod memory, enforces a memory limit (OOMKilled), applies
explicit rlimits and the best-effort QoS band, and what it does — and
deliberately does **not** — promise for CPU. This is the design note the
memory-sampler code points back to; the code at the call sites
(`pkg/supervisor` `PhysFootprinter` / `MemorySampler` / `RunLaunchSequence`,
`pkg/runtime` `PodMetrics` / `resolveRlimitPlan` / `resolveBgQoS`) references it.

## Memory: `ri_phys_footprint`, NOT RSS

The sampler reads **`ri_phys_footprint`** from `proc_pid_rusage(pid,
RUSAGE_INFO_V2, …)` (`pkg/supervisor/rusage_darwin.go`), at ~1 Hz per pod.

**Every pod is metered.** A memory limit selects OOM **enforcement**, not
metering: a pod with no limit still runs the sampler (meter-only, `limitBytes ==
0`, which can never fire the breach callback), so it appears in the Summary API
and in `kubectl top`. Metering only limited pods would have hidden most of a
real cluster — a memory limit is optional in Kubernetes and commonly unset.

`ri_phys_footprint` is the kernel's **phys_footprint ledger** for the task. It is
**not** RSS (`ri_resident_size`). It counts, in bytes:

- resident (uncompressed) anonymous + IOKit/graphics-mapped memory,
- **compressed** memory the VM compressor holds for the task (memory that has been
  squeezed but is still *charged* to the process — RSS does not count this), and
- wired memory attributed to the task.

It is the **same figure `jetsam`/`memorystatus` compares against a task's memory
limit**, which is exactly why it is the right number to gate an OOM kill on: it is
the number the OS itself would use to decide memory pressure. A process can have a
modest RSS but a large phys_footprint (lots of compressed pages), and it is the
phys_footprint that matters for "is this pod over its limit".

**Consequences a reader must keep straight:**

- The pod memory **limit is compared in phys_footprint units** — so a limit set
  from a Kubernetes `resources.limits.memory` is interpreted as a phys_footprint
  ceiling, not an RSS ceiling. These differ; phys_footprint is the conservative
  (larger) one.
- The **`kubectl top` / Summary-API "working set"** runtimed surfaces
  (`runtime.PodMetrics.WorkingSetBytes`) is phys_footprint, not the cgroup
  `working_set_bytes` a Linux node reports. The number is honest but is a
  *different* measurement than Linux; do not compare them 1:1.
- runtimed samples the **tracked container PID's** footprint (summed across a
  multi-container pod). Children a container forks are separate tasks and are **not**
  summed — full process-group accounting (`proc_listpids` over the pgid) is not built.
  A fork-heavy workload therefore under-reports, and the under-count is large:
  measured against a deliberately forking process, a leader holding 200 MB with two
  300 MB children reported **207 MB against a true group working set of 817 MB**
  (3.9×, growing with the worker count). The limit catches the common
  single-process-tree case, which is what k3sm's shipped workload images use — the
  GPU inference image pins a **single-process** engine, so the leader's footprint is
  the pod's. Adopting a forking engine makes group accounting **required**, not an
  optimization.
- **RSS is not a substitute, and the gap is not small.** A process holding 24 GiB of
  GPU (Metal) buffers reports `ri_phys_footprint` ≈ 24 593 MB and
  `ri_resident_size` ≈ **31 MB** — RSS does not move at all across the ramp, because
  it is blind to the unified-memory working set. Only file-backed (mmap'd) pages
  appear in both.

## OOMKilled

When a metered pod's summed phys_footprint exceeds its limit for
**`supervisor.DefaultBreachSamples` consecutive samples** (3, i.e. ~3 s at the
default 1 Hz), the sampler fires once: the runtime SIGKILLs every container process
group and sets the terminated reason to **`OOMKilled`** (`pkg/runtime/pod.go`
`oomKill` + `watchContainerExit`). The kqueue reaper stays the sole reaper — the
sampler only triggers the signal; it never `wait4`s.

**Reading a kill in the daemon log.** Only a container's main process is metered;
the children it starts are not. For each container it kills, the line
`pod exceeded memory limit; OOMKilling` shows the pod (`pod` is its uid, with
`namespace` and `name`), the pod's summed `footprint_bytes` and its `limit_bytes`,
the `container`, the `pid` of its main process, and that process's last 10 samples
at most, oldest first (`sample_times`, `sample_bytes`). When no live container
remains at the kill, there is one line for the pod, with no container, pid or
samples.

**Why a run of samples and not the first one.** A GPU inference workload's footprint
oscillates as its allocator returns and re-takes buffers: measured transient peaks
run ~60–130 MB above a ~2 GB steady state (~6%) on a healthy pod. Killing on a
single sample would OOMKill it for behaving normally, and `OOMKilled` is not a soft
signal upstream (restart, and a count against a Job's `backoffLimit`). One
under-limit sample resets the run, so spikes never accumulate into a kill. The cost
is that a genuinely over-limit pod is killed up to ~3 s later — affordable because
**this sampler is the only killer in the range k3sm operates in**: the Metal wired
limit is a residency *hint* (allocation 8× past it succeeded with no eviction) and
jetsam did not engage even at 24 GiB on a 64 GiB host.

The memory limit is read from the typed **`PodBox.memory_limit_bytes`** field
(allocated from the reserved `100..199` band) — the provider converts
the pod's `resources.limits.memory`. `podMemoryLimitBytes` (`pkg/runtime/metrics.go`)
prefers that typed field and falls back to the legacy
`k3sm.io/memory-limit-bytes` annotation **only** when it is unset, so OOM
enforcement holds in either land order while the provider switches to writing the
typed field; the annotation fallback is transitional and removable once every
provider writes the typed field. `0` means no limit: the pod is still
metered, and never killed for its memory.

## CPU: usage IS accounted; the LIMIT is best-effort QoS, NOT CFS millicores

Two different things live under "CPU", and conflating them is the mistake this
section exists to prevent.

**CPU *limits* are best-effort QoS.** k3sm has **no CFS / cgroup CPU
controller** — pods are native Darwin processes. Any CPU shaping is
*deprioritization* under contention; it **cannot** enforce a hard "500m = half a
core" guarantee the way Linux CFS quotas do. runtimed therefore does **not**
claim a CPU limit is honored as millicores. **The CPU limit is best-effort,
memory is enforced (in phys_footprint units).**

**CPU *usage* is accounted, exactly.** `ri_user_time` + `ri_system_time` come out
of the **same `rusage_info_v2` struct** the memory footprint does, so a
container's CPU and memory are one kernel sample at no extra syscall cost
(`supervisor.PhysFootprinter.RUsage`). The cumulative nanosecond total is
surfaced as `PodStats.cpu.usage_core_nano_seconds` per container and per pod, and
the k3sm provider transcodes it to `container_cpu_usage_seconds_total` on
`/metrics/resource` — so `kubectl top` and HPA-on-CPU work against an
operator-installed metrics-server. Being usage, not entitlement, a pod can and
will exceed any `limits.cpu` it declares.

Two accounting details that are load-bearing:

- **The raw fields are MACH ABSOLUTE TIME UNITS, not nanoseconds.** XNU copies
  them out of the task's thread timers, which tick at the mach timebase. On
  x86_64 the timebase is 1/1, so an unscaled read is accidentally correct; on
  Apple Silicon it is 125/3, so an unscaled read **undercounts CPU by ~41.67x**.
  The scaling lives in `supervisor.MachTimebase` and is unit-tested against a
  faked ratio precisely because the bug is invisible on Intel.
- **The counter is carried across container restarts.** A restarted container is
  a new pid whose counter restarts at zero; `runtime.cpuAccumulator` folds the
  retired process's last reading into a per-container total so the value stays
  MONOTONE, which the consumer requires (metrics-server derives a rate from two
  cumulative samples and rejects a decreasing pair).

### QoS application: BestEffort → the darwin background band

The launch sequence *applies* **`PodBox.qos_class`** (the apis enum
mirroring corev1 `PodQOSClass`), pre-exec in the exec-shim
(`supervisor.RunLaunchSequence` `StepSetpriority`, before the sandbox is
applied so a default-deny SBPL cannot block it and every descendant inherits
it):

- **`BestEffort` (and an unspecified class) →
  `setpriority(PRIO_DARWIN_PROCESS, 0, PRIO_DARWIN_BG)`.** This is the
  **deliberate contention policy**: a BestEffort pod yields to everything else
  on the node.
- **`Guaranteed` and `Burstable` → untouched.** No `setpriority` call is made
  at all — the policy is **downward-only**; the default band is the *absence*
  of the call, never an explicit reset-to-0.

**Honesty notes a reader must keep straight:**

- **Darwin BG is a COUPLED band, unlike Linux `cpu.shares`.** `PRIO_DARWIN_BG`
  throttles CPU scheduling **and** moves the process's disk I/O to the
  throttled tier **and** marks its network traffic background class, together.
  A BestEffort pod is deprioritized on all three axes at once; there is no
  per-axis knob here.
- **It is COOPERATIVE, not enforcement.** `setpriority(2)` is public API, and
  the pod process can **self-revert** the band with its own
  `setpriority(PRIO_DARWIN_PROCESS, 0, 0)` call. This is best-effort QoS by
  construction — a malicious/greedy pod is not contained by it (untrusted
  tenancy routes to the vm backend, as everywhere else in the privilege
  model).
- **BG'd pods legitimately report LOW CPU** now that usage accounting is live: a
  throttled pod's low usage is the policy working, not an accounting bug. Do
  not "fix" it by unthrottling.
- **jetsam/memorystatus interaction is future work.** Darwin couples the BG
  band with jetsam/memorystatus behavior; how the band shifts a pod's
  memory-pressure treatment (and whether it fights the memory sampler) is
  explicitly **not** decided here — that interaction wants a lab measurement
  of the band's effect before/after BG.

## Explicit rlimits: applied, with darwin caveats

**`PodBox.rlimits`** (OCI-style `setrlimit(2)` caps) are applied: the daemon
resolves the EXPLICIT entries to a numeric plan
(`runtime.resolveRlimitPlan` — nothing is ever synthesized from
`memory_limit_bytes` or a cpu quota), threads it through the one
`sandbox.Backend.WrapCommand` choke-point (container starts AND `kubectl exec`
sessions — an exec gets the **pod's** limits, one code path), and the exec-shim
applies it FIRST in the launch sequence, before the privilege drop. The
argv codec and its fail-closed decode contract are documented on
`cmd/k3sm-execshim` and `supervisor.EncodeRlimits`/`ParseRlimits`.

**Provider↔runtimed gRPC skew window:** `PodBox.rlimits`/`qos_class` are
additive proto fields, so an OLD runtimed that predates this feature, handed
them by a newer provider, **silently drops them** — annotated pods launch
unconstrained (and un-backgrounded) during a rolling restart; the deploy order
is **restart-runtimed-first**, then the provider.

**Darwin-specific behavior at the apply site
(`supervisor.setrlimitClamped`):**

- **`RLIMIT_NOFILE`**: darwin `setrlimit(2)` returns **EINVAL** — it does NOT
  clamp — for `rlim_cur = RLIM_INFINITY` on `RLIMIT_NOFILE` (man-page
  COMPATIBILITY section), so an infinite/oversized soft limit is pre-clamped
  to `min(OPEN_MAX 10240, hard)`; and a too-tight soft limit is **floored up
  to 256** (`minNOFILESoft`) with a warning, because a starved descriptor
  budget breaks `sandbox_compile`'s profile read and the exec'd image's dyld
  (+ the DYLD-inserted DNS shim) AFTER confinement, with misleading errors.
  The lab leg confirms the floor's sufficiency on hardware.
- **`RLIMIT_NPROC` counts per-UID, not per-pod.** In the no-drop posture every
  pod runs as the shared `_k3sm` uid, so a pod-level nproc limit **measures
  the whole node's `_k3sm` process count, not the pod** — one pod's fork load
  can trip another pod's limit. It is honored verbatim because it is explicit,
  but treat it as a node-wide brake unless the pod uses a per-pod uid drop.
- **`RLIMIT_AS` / `RLIMIT_DATA` are accepted but effectively INERT on
  darwin.** Mach VM allocations bypass the BSD data/address-space ledgers, so
  these caps do not bound a real workload's memory. **Memory enforcement
  remains the phys_footprint sampler + OOMKilled** (above); do not expect an
  AS/DATA cap to fire first.
- **EPERM hard-raise clamps are logged, not surfaced.** In the unprivileged
  posture a hard-limit raise above the inherited ceiling is clamped down with
  a `slog` warning; surfacing that clamp to `PodStatus`/events is
  **DEFERRED** — today the operator sees it only in the
  daemon log.

## The resident shim's footprint

Every host-process container runs beside its own resident shim: the
`k3sm-execshim` helper in serve mode, the pod group's leader and the
container's parent, which holds its stdio, writes its CRI log, reaps it and
serves its exec (so all of that survives a restart of the node daemon). It is
one extra process per container, and it is **not** part of the pod's
metering: the sampler, the OOM threshold and the CPU counters read the
container itself (`supervisor.Process.ChildPID`), never the shim.

- **Measured:** about **9.4 MiB** `ri_phys_footprint` per shim on macOS 26
  arm64, idle with a container logging every 100 ms (the integration test
  `TestResidentShimSurvivesTheDaemon` logs the figure on every run).
- **Ceiling: 32 MiB per shim**, asserted by that test. Beyond its baseline a
  shim holds at most 1 MiB of unwritten output per stream (two streams) when
  the log writer falls behind; past that it drops the oldest bytes and says
  so in the log, rather than block the container's writes.
- **Per node:** a node running N host-process containers carries N shims, so
  budget roughly 10 MiB per container of node overhead (32 MiB at the
  ceiling) outside every pod's limit.

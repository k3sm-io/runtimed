# Recovering a leaked pod process group (keep-and-warn)

What to do when the daemon logs an "orphaned pod process group leaked" warning
at startup and keeps warning on every subsequent restart. This is the
**keep-and-warn** outcome of the startup pod reap (`pkg/runtime/podreap.go`) —
a deliberate, bounded-safety trade, not a bug, and not something the daemon
will resolve on its own.

## How you got here

Every pod's container process group is spawned `POSIX_SPAWN_SETSID` (a session
leader) and durably recorded under `<root>/podreap/<podID>/<pgid>.json`
**before** the spawn is acknowledged. If the daemon dies without teardown — a
crash, `launchctl kickstart -k` — a still-running group reparents to launchd
instead of exiting, and its record survives on disk. Before serving the next
`CreatePod`, the new daemon instance reaps every record it finds against the
live process table.

The reap identifies a recorded group **only** by an exact-instance match: it
re-probes the group by pgid, and requires the group's **leader** member
(`Pid == pgid`) to report a kernel start time identical to the one recorded at
spawn. Three outcomes follow from that:

- leader present, start time matches → the group is provably ours → killed;
- leader present, start time differs (the kernel recycled the pgid to an
  unrelated process) → dropped, never signalled;
- **leader absent, but the group is non-empty (a grandchild keeps it alive)**
  → **keep-and-warn**.

The third case is what you're looking at. With the leader gone there is no
start time left to compare, so the reap can no longer *prove* the surviving
group is the one it recorded. It refuses to guess in either direction: it will
not kill (a recycled pgid can belong to an unrelated leader's children — that
would be a wrong-target root `SIGKILL`), and it will not drop the record
either (the leak is real and dropping the record would make it untraceable).
It keeps the record and warns instead.

## What the daemon did — and did not do

- **Kept** the on-disk record file. It is not removed.
- **Logged one line** the moment the decision was made, and will log the same
  line again on every future daemon start for as long as the record and the
  live group both persist:

  ```
  orphaned pod process group leaked: leader gone but group still alive via a descendant (kept, not killed; will re-warn each start)
  ```

  with structured fields `pod`, `container`, `pgid` identifying the record.
- **Did not signal the group.** No `SIGTERM`, no `SIGKILL`, nothing. The
  processes keep running exactly as they were.
- **Did not remove anything.** Whatever the surviving descendant(s) hold —
  memory, open ports, `lo0` bindings — stays held until someone acts.
- **Refuses `CreatePod` for that pod id** with the error "a recorded process
  group of the pod is still alive". The error names only the pod; the details
  are in the daemon log. The same refusal can appear after a delete left
  survivors, and when the pod's records cannot be read. A duplicate create in
  flight is refused separately ("another create of the pod is in flight") and
  clears when the first create finishes. See "If a create is refused" below.

## Triage

**1. Get the pgid, pod, and container from the log line**, or read the record
directly:

```
cat /var/lib/k3sm/podreap/<podID>/<pgid>.json
```

The record is `{"podId": "...", "container": "...", "pgid": N,
"startUnixNano": N}`. `startUnixNano` is the leader's kernel start time
recorded at spawn — convert it to a readable timestamp for the next step:

```
date -r $(( startUnixNano / 1000000000 ))
```

**2. List the live group** by pgid:

```
sudo ps -g <pgid> -o pid,ppid,pgid,lstart,state,command
```

- **Empty output** — the group is already gone; there's nothing left to kill.
  Skip to recovery branch (b) below and just clear the record.
- **A member with `PID == PGID`** is present — the group now has a leader
  again. This is no longer the keep-and-warn case: either it's a genuinely new
  process that reused the pgid (its `lstart` will not match the record's
  converted timestamp), or the daemon simply hasn't reaped since the group
  changed. Either way, do not act by hand here — restart the daemon and let
  the reap's exact-identity check make the call (it will kill on a match, or
  silently drop the stale record on a mismatch).
- **No `PID == PGID` member** (the expected keep-and-warn shape) — every
  surviving process is a descendant of the original leader, which has exited.
  This is the group you're deciding about below.

**3. Distinguish a real leak from pgid reuse.** A pgid is a small, reused
kernel identifier — after the original leader exits, nothing stops some
unrelated later process from being assigned the same number as *its own*
session leader, at which point `ps -g <pgid>` would show a plausible-looking
but entirely unrelated process tree. This is exactly why the reap itself
refuses to guess. Cross-check by hand:

- Does the `command` column look like the container's actual entrypoint /
  image, or like something unrelated (a shell, an editor, a completely
  different tool)?
- Does the group's `lstart` (or, better, the record's own `startUnixNano`
  converted per step 1, compared against how long ago the pod was created)
  line up with when this pod would plausibly still be running, or does it
  look freshly started — i.e. after the daemon's last restart, which a real
  leaked leftover cannot be?
- Does `<root>/pods/<podID>/` still exist? Pod teardown (`DeletePod`) removes
  a pod's reap records **after** signalling its groups, so a record that
  outlived its pod directory strongly suggests the group was never cleanly
  torn down — a real leak, not a coincidence.

If any of these disagree with "this is the pod's own leftover work," treat it
as pgid reuse and use recovery branch (b).

## If a create is refused

The error names only the pod, because it can end up in the pod's status. The
details are in the daemon log, in a warning with the same `pod` value:

- `not creating a pod while a recorded process group of it is still alive (not signalled)`
  carries `container`, `pgid`, `survivors`, `why` and `recordDir`.
- `not creating a pod whose process-group records cannot be read: a recorded group may still be alive`
  carries `recordDir` and `err`.

The daemon checks once per create and never retries by itself. When the
processes are gone, the pod is created only if its creator asks again. If the
pod stays uncreated after that, delete it so that its controller makes a new
one, or restart the daemon.

If the processes are not gone, go by the reason in the log:

- **`recorded survivors alive`**: the group itself may be empty, but a process
  of the pod that outlived its container is still running. The record's
  `survivors` list gives each one's `pid` and `startUnixNano`. Look at it with
  `ps -o pid,lstart,command -p <pid>`. The next daemon start kills each one
  that still matches its record. Do not remove the record while one is alive.
- **The records cannot be read** (`err` gives the file error):
  - *Permission denied*: restore what the daemon sets. `recordDir` and the
    files in it are owned by the user the daemon runs as, the directory with
    mode `0700` and each `<pgid>.json` with mode `0600`. Never make them
    readable or writable by anyone else: these records decide which process
    groups the daemon kills.
  - *A symbolic link, not a regular file, or too large*: the daemon does not
    normally write such an entry. Find out where it came from. The group to check with the
    triage above is the number in its name. Once that group is dealt with,
    remove only that one entry.
- **Any other reason**: run `sudo ps -g <pgid>` with the `pgid` from the log.
  If it prints members, follow the triage above. Remove the record only when
  the triage says the group is not the pod's (recovery branch (b)). If it
  prints nothing, the group is gone and the pod can be created again.

When a step says to remove the record, remove the single file
`<recordDir>/<pgid>.json`, never the directory: the other files in it are the
records of the pod's other process groups, which may be alive.

Never remove a record while its group or a survivor is still the pod's. See
"What NOT to do" below for why.

## Recovery

### (a) It IS a leaked pod — kill the group, then clear the record

```
sudo kill -KILL -<pgid>
```

The leading `-` is required — it signals the **process group**, not a single
pid. Killing only the descendant's pid (see "What not to do" below) leaves
the rest of the group running.

Then remove the now-stale record so the daemon stops re-warning about a group
that no longer exists:

```
sudo rm /var/lib/k3sm/podreap/<podID>/<pgid>.json
```

If the record's parent directory (`<root>/podreap/<podID>/`) is now empty,
you may remove it too, but this is cosmetic — an empty directory does not
produce further warnings.

On the next daemon start, `ps -g <pgid>` will find nothing, the record is
already gone, and there is nothing left to reap for that pgid.

### (b) It is NOT a pod — pgid reuse, nothing to kill

Do not signal anything — the live process(es) at that pgid belong to
something else entirely, and a group signal would kill an unrelated
workload. Remove only the stale record:

```
sudo rm /var/lib/k3sm/podreap/<podID>/<pgid>.json
```

The daemon will stop warning about this pgid on its next start. If it should
be reaping something at that pgid, the reaper's own exact-identity check
already decided it is not the same instance — that is `drop`, not
keep-and-warn, and needs no manual help.

## What NOT to do

- **`kill -9 <pid>` on a single descendant pid, instead of `kill -KILL
  -<pgid>` on the whole group.** This kills one process and leaves the rest
  of the group (and anything it forked) running — you'll be back here on the
  next restart with the same warning, possibly against a different
  descendant.
- **Deleting a reap record for a group that is still genuinely live and still
  the daemon's own pod.** The record is the only durable trace of that group;
  removing it while the group is real just makes the leak untraceable instead
  of fixing it. Confirm with the triage steps above before removing anything.
- **Running the daemon as root, or otherwise trying to make the reap "just
  kill it," to force past keep-and-warn.** The refusal is not a privilege
  problem — the reap has the privilege to signal the group already. It
  refuses because it cannot *prove* the group is still the one it recorded,
  and a recycled pgid can belong to an unrelated process tree. Loosening the
  exact-identity check to make this case auto-resolve reopens the wrong-target
  kill this design exists to prevent.

## A different warning: the pod descendant sweep

A pod process that called `setsid` and lost its parent is in no recorded
group, so nothing above applies to it. The daemon finds such a process by the
Seatbelt policy it inherited from its pod (`pkg/runtime/poddescendants.go`) and
stops it on pod delete and at daemon start. That sweep has three warnings of
its own.

- **`pod descendant sweep is blind`**: the policy probe (`sandbox_check`) gave
  no usable answer over the whole process table. The `why` field says which:
  every query failed, no process reads as sandboxed, or every process does. A
  healthy Mac always has both kinds, so this means the probe changed, most
  likely after a macOS update. Until it is fixed, a `setsid` descendant of a
  deleted pod is not found. Run `go test ./pkg/sandbox -run 'ProbePolicy|StackASandbox'`
  on that macOS version: those tests compare the probe with what the kernel
  enforces and say which assumption broke.
- **`processes that still hold a deleted pod's Seatbelt policy are recorded
  for the next startup reap`**: the sweep sent `SIGKILL` and a process was
  still there. Its pid, start time and session are now in the pod's reap
  record (`survivors`), and the next daemon start kills exactly that instance
  if it is still alive. Nothing to do unless it comes back on every start;
  then find the pid in `<root>/podreap/<podID>/*.json` and look at why it
  cannot die (`ps -o pid,stat,command -p <pid>`).
- **`pod descendant sweep stopped: the pod dir or a reap store went away`**:
  a directory the probe names was removed while the sweep ran. The sweep
  stops at once, because the probe reads a missing path as "denied" and could
  then take another process for the pod's. Nothing was signalled after that
  point. If the pod's processes are still running, the next daemon start
  finds them only when the pod dir still exists.

One case needs no handling. A process inside a pod cannot put a second
sandbox on itself to hide from the probe: macOS refuses it (`sandbox_apply:
Operation not permitted`, measured on macOS 27.2.1). A tool that wraps its
commands in `sandbox-exec` does not run them inside a pod at all.

## Beyond this runbook

Automatically reclaiming a genuinely leaked group on daemon restart —
re-adopting it into the running pod set instead of leaving it to either this
manual procedure or an eventual kill — is tracked follow-up work, not
something the current daemon does. Until it ships, keep-and-warn plus this
runbook is the complete recovery path.

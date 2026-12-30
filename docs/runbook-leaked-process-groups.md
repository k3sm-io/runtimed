# Recovering a leaked pod process group (keep-and-warn)

What to do when the daemon logs an "orphaned pod process group leaked" warning
at startup and keeps warning on every subsequent restart. This is the
**keep-and-warn** outcome of the startup pod reap (`pkg/runtime/podreap.go`):
a deliberate, bounded-safety trade, not a bug, and not something the daemon
will resolve on its own.

## How you got here

Every pod's container process group is spawned `POSIX_SPAWN_SETSID` (a session
leader) and durably recorded under `<root>/podreap/<podID>/<pgid>.json`
**before** the spawn is acknowledged. If the daemon dies without teardown (a
crash, `launchctl kickstart -k`), a still-running group reparents to launchd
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
not kill (a recycled pgid can belong to an unrelated leader's children, and that
would be a wrong-target root `SIGKILL`), and it will not drop the record
either (the leak is real and dropping the record would make it untraceable).
It keeps the record and warns instead.

## What the daemon did, and did not do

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
- **Did not remove anything.** Whatever the surviving descendant(s) hold
  (memory, open ports, `lo0` bindings) stays held until someone acts.
- **Refuses `CreatePod` for that pod id** with the error "a recorded process
  group of the pod is still alive". The error names only the pod; the details
  are in the daemon log. The same refusal can appear after a delete left
  survivors, and when the pod's records cannot be read. A duplicate create in
  flight is refused separately ("another create of the pod is in flight") and
  clears when the first create finishes. See "If a create is refused" below.

## Triage

> **Never signal a pgid of 0 or 1, or a pgid that is not a number greater than
> 1.** As root, a group signal to 1 reaches every process on the machine, and
> one to 0 reaches your own shell's group. A record with such a pgid is a
> damaged record, whatever else it says. It names no group, so there is nothing
> to kill: go to recovery branch (c), which only removes the file.

Every command below that takes a value from a record or the log checks it first
and prints `refused` when it is not usable. Replace only the text between the
last pair of single quotes, keep the quotes, and never retype a command without
its check. `refused` means stop, not try another way. When a pgid is refused, use
branch (c). When a file is refused, see "If the records themselves are refused"
below.

The paths use the default data root, `/var/lib/k3sm`, written `<root>` in the
text. If your daemon uses another, change it in each command.

**1. List the pod's record directory, then read the record.** The log line
gives the pod, container and pgid.

```
sudo /bin/ls -la '/var/lib/k3sm/podreap/<podID>'
```

Give the path without a trailing slash, so that a symbolic link is shown as
itself. Each record should be a regular file (the line starts with `-`) named
`<pgid>.json` and a few hundred bytes long. A regular file named
`<pgid>.json.tmp` is left from an interrupted write and is harmless. Do not read
an entry that is
anything else, or one larger than 1048576 bytes: see "If the records themselves
are refused" below. To read a record, with `<file>` being its name in the
listing:

```
sudo /bin/sh -c 'if [ -f "$1" ] && [ ! -L "$1" ]; then /bin/cat -v "$1"; else echo "refused, not a regular file: $1" >&2; exit 1; fi' sh '/var/lib/k3sm/podreap/<podID>/<file>'
```

The record is `{"podId": "...", "container": "...", "pgid": N,
"startUnixNano": N}`, sometimes with more fields. Before you go on, check that:

- `pgid` is a number greater than 1. If it is not, **do not signal anything**;
  go to branch (c).
- `pgid` is the number in the file name, and `podId` is the name of the
  directory. If not, see "If the records themselves are refused" below.

`startUnixNano` is the leader's kernel start time recorded at spawn. Convert it
to a readable timestamp for step 3 (`0` means that no start was recorded, and is
refused here):

```
/bin/sh -c 'case "$1" in ""|0*|*[!0123456789]*|????????????????????*) echo "refused, not a start time: $1" >&2; exit 1;; esac; /bin/date -r "$(( $1 / 1000000000 ))"' sh '<startUnixNano>'
```

**2. List the live group** by pgid:

```
sudo /bin/sh -c 'case "$1" in ""|0*|1|*[!0123456789]*|??????????*) echo "refused, not a number above 1: $1" >&2; exit 1;; esac; /bin/ps -g "$1" -o pid,ppid,pgid,lstart,state,command' sh '<pgid>'
```

- **No process listed** (only the header line): the group is already gone and
  there is nothing left to kill. Skip to recovery branch (b) below and just
  clear the record.
- **A member with `PID == PGID`** is present: the group has a leader. What to
  do depends on `startUnixNano` in the record:
  - *Not `0`*: do not act by hand. Restart the daemon and let the reap's
    exact-identity check make the call. It kills the group if the leader's
    start time matches the record, and drops the stale record if it does not.
  - *`0`* (logged as `leader alive, no recorded leader identity`): do **not**
    restart the daemon yet. The record has no start time to compare, so the
    next daemon start drops it without signalling the group, and a create for
    the pod then runs beside a group that may be the pod's. Inspect the group
    with the command above first and decide with step 3 whether it is the
    pod's. If it is, use recovery branch (a). If it is not, use branch (b).
- **No `PID == PGID` member** (the expected keep-and-warn shape): every
  surviving process is a descendant of the original leader, which has exited.
  This is the group you're deciding about below.

**3. Distinguish a real leak from pgid reuse.** A pgid is a small, reused
kernel identifier: after the original leader exits, nothing stops some
unrelated later process from being assigned the same number as *its own*
session leader, at which point the listing in step 2 would show a
plausible-looking but entirely unrelated process tree. This is exactly why the
reap itself refuses to guess. Cross-check by hand:

- Does the `command` column look like the container's actual entrypoint /
  image, or like something unrelated (a shell, an editor, a completely
  different tool)?
- Does the group's `lstart` (or, better, the record's own `startUnixNano`
  converted per step 1, compared against how long ago the pod was created)
  line up with when this pod would plausibly still be running, or does it
  look freshly started, that is, after the daemon's last restart, which a real
  leaked leftover cannot be?
- Does `<root>/pods/<podID>/` still exist? Pod teardown (`DeletePod`) removes
  a pod's reap records **after** signalling its groups, so a record that
  outlived its pod directory strongly suggests the group was never cleanly
  torn down: a real leak, not a coincidence.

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
  the command below. The next daemon start kills each one that still matches
  its record, so do not signal it by hand. Do not remove the record while one
  is alive.

  ```
  /bin/sh -c 'case "$1" in ""|0*|1|*[!0123456789]*|??????????*) echo "refused, not a number above 1: $1" >&2; exit 1;; esac; /bin/ps -p "$1" -o pid,lstart,command' sh '<pid>'
  ```

- **The records cannot be read** (`err` says why): see "If the records
  themselves are refused" below.
- **Any other reason**: list the group with the command in triage step 2 and the
  `pgid` from the log. If it lists a process, follow the triage above. Remove
  the record only when the triage says the group is not the pod's (recovery
  branch (b)). If it lists none, the group is gone and the pod can be created
  again.

When a step says to remove the record, remove that single file, never the
directory: the other files in it are the records of the pod's other process
groups, which may be alive.

Never remove a record while its group or a survivor is still the pod's. See
"What NOT to do" below for why.

## If the records themselves are refused

The daemon refuses the create because it cannot tell which group to check. List
the directory with the command in triage step 1 before anything else. Check for
live processes of the pod **before** you restart the daemon or remove anything:
a start that removes a damaged record signals nothing for it, and the pod can
then be created beside processes nobody checked.

Where this section sends you to steps 2 and 3 of the triage, decide by hand with
step 3 and then use recovery branch (a) or (b), also when the group has a leader.
A daemon start cannot make that decision from a record it refuses.

**Cleared by the next daemon start:**

- *A record that does not parse* (`parse reap record`), an empty one included.
- *A record whose `pgid` is 1 or less, or missing* (`names process group`
  with `1`, `0` or a negative number). **Never signal that number.**

Use recovery branch (c) for both. It says what to check first, and how to remove
the file without waiting for a restart.

**Never cleared by a daemon start:**

- *A record whose `pgid` differs from its file name* (`names process group N`),
  or whose `podId` is not the directory's name (`names another pod`). A start
  acts on the group named *inside* the file and leaves the file where it is.
  Do steps 2 and 3 of the triage for the number in the file name and for the
  `pgid` in the file, skipping either one that is not greater than 1. When
  neither group is the pod's any more, remove the file with the command in
  branch (b).
- *An entry with an unknown name* (`unrecognised entry`). Find out where it came
  from. If its name or content gives a number greater than 1, do steps 2 and 3
  of the triage for it. Then remove that one entry with the command for its type
  below.
- *A record directory that is not a directory* (`open reap record dir`). The
  daemon only makes a real one, so a symbolic link or a file there came from
  something else. Find out what put it there, then remove it with the
  `rm -i` command below, giving the path without the last `/<entry>`.

**Do not count on a daemon start to clear these:**

- *A symbolic link, a pipe or another special file, a directory, or a record
  that is too large.* The daemon does not write such an entry. Find out where it
  came from, and do steps 2 and 3 of the triage for the number in its name if
  that is greater than 1. Remove the entry **before** you restart the daemon:
  the startup reap does not apply these limits, so it follows a link and can
  hang on a pipe.
- *Permission denied.* Restore what the daemon sets. The directory and the files
  in it are owned by the user the daemon runs as, the directory with mode `0700`
  and each `<pgid>.json` with mode `0600`. Never make them readable or writable
  by anyone else: these records decide which process groups the daemon kills.
- *More than 256 entries.* The daemon checks no record in a directory that
  large. Do the triage for each `<pgid>.json` **before** you restart the daemon.
  The next start removes the records of groups that are gone and the damaged
  records, but not the entries it never clears (above). It also **drops a record
  whose `startUnixNano` is `0` even when the group is alive, without signalling
  the group**, and nothing names that group afterwards. Deal with those groups
  by hand first, as in triage step 2.

Remove one entry by its type, the first character of its line in the listing.
Write a single quote in a name as `'\''`.

- `-`, a regular file: the command in branch (b).
- `l`, `p`, `s` or another special file. This removes a link, not what it points
  to, asks first, and refuses a directory:

  ```
  sudo /bin/rm -i -- '/var/lib/k3sm/podreap/<podID>/<entry>'
  ```

- `d`, a directory. This refuses one that is not empty. Look at what is in it
  before you go further, and never remove it recursively:

  ```
  sudo /bin/rmdir -- '/var/lib/k3sm/podreap/<podID>/<entry>'
  ```

## Recovery

### (a) It IS a leaked pod: kill the group, then clear the record

**Never signal a pgid of 0 or 1, or a pgid that is not a number greater than 1.**
Such a record is damaged and names no group: use branch (c). As root, a group
signal to 1 kills every process on the machine.

List the group once more with the command in triage step 2. Go on only if it
still shows the processes you identified as the pod's. Then run this command as
it is, with the pgid between the last quotes:

```
sudo /bin/sh -c 'case "$1" in ""|0*|1|*[!0123456789]*|??????????*) echo "refused, not a number above 1: $1" >&2; exit 1;; esac; /bin/kill -KILL "-$1"' sh '<pgid>'
```

It signals the **process group**, not a single pid, and it signals nothing when
the value is not a number greater than 1. If it prints `refused`, stop and use
branch (c). Do not type the `kill` by hand instead: the check is what keeps a
damaged value from reaching every process on the machine.

List the group again. When no process is listed, remove the now-stale record, so
the daemon stops re-warning about a group that no longer exists. `<file>` is its
name in the listing from triage step 1:

```
sudo /bin/sh -c 'if [ -f "$1" ] && [ ! -L "$1" ]; then /bin/rm -- "$1"; else echo "refused, nothing removed, not a regular file: $1" >&2; exit 1; fi' sh '/var/lib/k3sm/podreap/<podID>/<file>'
```

If the record's parent directory (`<root>/podreap/<podID>/`) is now empty, you
may leave it: an empty directory does not produce further warnings, and the next
daemon start removes it.

### (b) It is NOT a pod: pgid reuse, nothing to kill

Do not signal anything. The live process(es) at that pgid belong to something
else entirely, and a group signal would kill an unrelated workload. Remove only
the stale record, with `<file>` being its name in the listing:

```
sudo /bin/sh -c 'if [ -f "$1" ] && [ ! -L "$1" ]; then /bin/rm -- "$1"; else echo "refused, nothing removed, not a regular file: $1" >&2; exit 1; fi' sh '/var/lib/k3sm/podreap/<podID>/<file>'
```

The daemon will stop warning about this pgid on its next start. If it should
be reaping something at that pgid, the reaper's own exact-identity check
already decided it is not the same instance. That is `drop`, not
keep-and-warn, and needs no manual help.

### (c) The record is damaged: signal nothing, remove the file

For a record that does not parse, or whose `pgid` is missing, 0, 1, negative or
anything else that is not a number greater than 1. **Never signal the pgid it
gives.** The record cannot say which processes were the pod's, so look for them
yourself:

1. If the number in the file name is greater than 1, list that group with the
   command in triage step 2.
2. List every process:

   ```
   sudo /bin/ps -axww -o user,pid,ppid,pgid,lstart,command
   ```

   Look for `/var/lib/k3sm/pods/<podID>/` in the `COMMAND` column, and for the
   commands of the pod's containers as its spec gives them. A container that
   runs a program of the host does not show the pod's path, so a search for the
   pod id alone is not enough.

If a process of the pod remains, keep the record and do not restart the daemon.
Take the group from the `PGID` column of the listing, never from the damaged
record, and go on from triage step 3 with it.

When no process of the pod remains, remove the damaged record. The command
refuses anything but a regular file:

```
sudo /bin/sh -c 'if [ -f "$1" ] && [ ! -L "$1" ]; then /bin/rm -- "$1"; else echo "refused, nothing removed, not a regular file: $1" >&2; exit 1; fi' sh '/var/lib/k3sm/podreap/<podID>/<file>'
```

The next daemon start would remove it too.

## What NOT to do

- **Signalling a pgid of 0 or 1, or typing a group kill by hand.** As root, a
  group signal to 1 kills every process on the machine. Use only the command in
  recovery branch (a), which refuses such a value.
- **Killing a single descendant pid instead of the whole group.** This kills one
  process and leaves the rest of the group (and anything it forked) running.
  You'll be back here on the next restart with the same warning, possibly against
  a different descendant.
- **Deleting a reap record for a group that is still genuinely live and still
  the daemon's own pod.** The record is the only durable trace of that group;
  removing it while the group is real just makes the leak untraceable instead
  of fixing it. Confirm with the triage steps above before removing anything.
- **Running the daemon as root, or otherwise trying to make the reap "just
  kill it," to force past keep-and-warn.** The refusal is not a privilege
  problem: the reap has the privilege to signal the group already. It
  refuses because it cannot *prove* the group is still the one it recorded,
  and a recycled pgid can belong to an unrelated process tree. Loosening the
  exact-identity check to make this case auto-resolve reopens the wrong-target
  kill this design exists to prevent.

## Beyond this runbook

Automatically reclaiming a genuinely leaked group on daemon restart,
re-adopting it into the running pod set instead of leaving it to either this
manual procedure or an eventual kill, is tracked follow-up work, not
something the current daemon does. Until it ships, keep-and-warn plus this
runbook is the complete recovery path.

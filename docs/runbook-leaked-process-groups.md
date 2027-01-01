# Recovering a leaked pod process group (keep-and-warn)

What to do when the daemon logs an "orphaned pod process group leaked" warning
at startup and repeats it on later restarts. This is the
**keep-and-warn** outcome of the startup pod reap (`pkg/runtime/podreap.go`):
a deliberate, bounded-safety trade, not a bug. The daemon resolves it on its own
in two cases only: the group is gone, or the daemon can prove that no process in
it is the pod's (see "When the daemon drops the record by itself" below). It
never kills the group.

## How you got here

Every pod's container process group is spawned `POSIX_SPAWN_SETSID` (a session
leader) and durably recorded under `<root>/podreap/<podID>/<pgid>.json`
**before** the spawn is acknowledged. If the daemon dies without teardown (a
crash, `launchctl kickstart -k`), a still-running group reparents to launchd
instead of exiting, and its record survives on disk. Before serving the next
`CreatePod`, the new daemon instance reaps every record it finds against the
live process table. It takes the pod and the pgid from the record's place on
disk, `<podID>/<pgid>.json`, and acts on nothing whose content disagrees with
that or that it cannot read safely (see "If the records themselves are refused").

The reap identifies a recorded group **only** by an exact-instance match: it
re-probes the group by pgid, and requires the group's **leader** member
(`Pid == pgid`) to report a kernel start time identical to the one recorded at
spawn. Three outcomes follow from that:

- leader present, start time matches → the group is provably ours → killed;
- leader present, start time differs (the kernel recycled the pgid to an
  unrelated process) → dropped, never signalled;
- **leader absent, but the group is non-empty (a grandchild keeps it alive)**
  → **keep-and-warn**, unless every member is proven not to be the pod's.

The third case is what you're looking at. With the leader gone there is no
start time left to compare, so the reap can no longer *prove* the surviving
group is the one it recorded. It will not kill (a recycled pgid can belong to an
unrelated leader's children, and that would be a wrong-target root `SIGKILL`).
It drops the record only on proof that the group is not the pod's. Without that
proof the leak may be real, and dropping the record would make it untraceable,
so it keeps the record and warns instead. The one exception to the kill rule is
a container that ran under a resident shim: when that container is still alive
under its own recorded start time, the group is proven to be the pod's and is
killed.

### When the daemon drops the record by itself

Every process of a pod runs under a sandbox policy that it cannot drop. A group
with no leader is therefore not the pod's when none of its members is sandboxed:
the kernel gave the number to something else. The daemon accepts this only when
all of these hold:

- it could ask about every member, and none is sandboxed;
- no member is a zombie, and a second listing of the group shows exactly the
  same processes;
- a container that ran under a resident shim was recorded, and is not a member.

The next daemon start then removes the record, unless a recorded survivor of the
pod is still alive outside the group. **Nothing is signalled**: the processes
belong to something else and keep running. The start logs one line:

```
startup pod reap: dropping a record whose process group is not the pod's (nothing signalled)
```

with `pod`, `container`, `pgid`, `reason`, `members` (at most 16 pids) and
`memberCount`. A record that disappeared with this line in the log was not
tampered with. Before that start, a create for the pod is no longer refused over
such a group. Each create that is let through logs one line for each such
record, with the same fields and `recordDir`, and leaves the record in place:

```
creating a pod beside a recorded process group that is not the pod's (not signalled)
```

So a group that is still warned about has at least one member that is sandboxed
or could not be checked, or a shim's container that was not recorded, or it
changed while it was checked. A sandboxed member is not always the pod's: many
applications of the host are sandboxed too, and so are other pods.

## What the daemon did, and did not do

This is what happened when you see the warning, not when the record was dropped
as above.

- **Kept** the on-disk record file.
- **Logged one line** the moment the decision was made, and will log the same
  line again on every future daemon start until the group is gone, or is proven
  not to be the pod's:

  ```
  orphaned pod process group leaked: leader gone but group still alive via a descendant (kept, not killed; will re-warn each start)
  ```

  with structured fields `pod`, `container`, `pgid` identifying the record.
- **Did not signal the group.** No `SIGTERM`, no `SIGKILL`, nothing. The
  processes keep running exactly as they were.
- **Did not remove anything.** Whatever the surviving descendant(s) hold
  (memory, open ports, `lo0` bindings) stays held until they exit or someone
  acts.
- **Refuses `CreatePod` for that pod id**, until the group is gone or is proven
  not to be the pod's, with the error "a recorded process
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

Every command below that takes a value from a record, a listing or the log checks
it before it does anything else, and prints `refused` when it is not usable.
Replace only the text between the single quotes after `sh`, keep the quotes, and
never retype a command without its check. `refused` means stop, not try another
way. When a pgid is refused, use branch (c). When a pod id, a file or an entry is
refused, see "If the records themselves are refused" below.

**Look at a value before you paste it.** A single quote in it ends the quoting,
and your shell runs the rest before any check can see it. Never paste a value
that holds a single quote, and do not try to escape it. The values are:

- `<podID>`, a directory name in the listing of `/var/lib/k3sm/podreap`: lowercase
  letters, digits, `.`, `_` and `-`, starting with a letter or a digit. Take it
  from that listing, not from the content of a record.
- `<file>` and `<entry>`, one name in the listing of that directory: letters,
  digits, `.`, `_` and `-`, not starting with `-`. The checks also refuse a slash
  and `..` in any of the three.

The paths use the default data root, `/var/lib/k3sm`, written `<root>` in the
text. If your daemon uses another, change it in each command.

**1. List the pod's record directory, then read the record.** The log line
gives the pod, container and pgid. Find the pod's directory in the store first:

```
sudo /bin/ls -la '/var/lib/k3sm/podreap'
```

Its line must start with `d`. Then list it:

```
/bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; sudo /bin/ls -la "/var/lib/k3sm/podreap/$1"' sh '<podID>'
```

A symbolic link is shown as itself. Each record should be a regular file (the
line starts with `-`) named `<pgid>.json` and a few hundred bytes long. A regular
file named `<pgid>.json.tmp` is left from an interrupted write and is harmless.
Do not read an entry that is anything else, or one larger than 1048576 bytes: see
"If the records themselves are refused" below. To read a record, with `<file>` being its name in the
listing:

```
/bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; case "$2" in ""|.|-*|*..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a plain entry name" >&2; exit 1;; esac; d="/var/lib/k3sm/podreap/$1"; if sudo /bin/test -d "$d" -a ! -L "$d" -a -f "$d/$2" -a ! -L "$d/$2"; then sudo /bin/cat -v "$d/$2"; else echo "refused, not a regular file in a real directory" >&2; exit 1; fi' sh '<podID>' '<file>'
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
- **No `PID == PGID` member** (the expected keep-and-warn shape): the group's
  leader has exited. The processes are descendants of the pod's leader, or of an
  unrelated one that was given the same number later. The daemon could not prove
  the second. This is the group you're deciding about below.

**3. Distinguish a real leak from pgid reuse.** A pgid is a small, reused
kernel identifier: after the original leader exits, nothing stops some
unrelated later process from being assigned the same number as *its own*
session leader, at which point the listing in step 2 would show a
plausible-looking but entirely unrelated process tree. This is exactly why the
reap itself refuses to guess. It has already ruled out a group in which it could
see that no process is sandboxed, so expect a sandboxed member here, the pod's or
another program's. Cross-check by hand:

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
- `not creating a pod: the process table could not be read when its processes were last looked for and still cannot, so an old process of it may be alive`
  carries `recordDir`. No group is known to be alive. See "A different warning"
  below.
- `not creating a pod: the policy probe gave no usable answer when its processes were looked for again, so an old process of it may be alive`
  is the same refusal with the other cause, and carries the same.

The daemon checks once per create and never retries by itself. When the
processes are gone, the pod is created only if its creator asks again. If the
pod stays uncreated after that, delete it so that its controller makes a new
one, or restart the daemon.

If the processes are not gone, go by the reason in the log:

- **`recorded survivors alive`**: the group itself may be empty, or may now hold
  only processes that are not the pod's, but a process
  of the pod that outlived its container is still running. The record's
  `survivors` list gives each one's `pid` and `startUnixNano`. Look at it with
  the command below. The next daemon start kills each one that still matches
  its record, so do not signal it by hand. One that has moved to another session
  since does not match, and is not signalled. While the group has members but no
  leader, the record is kept for it. Do not remove the record while one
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

A daemon start refuses the same entries, and for the same reasons. It then acts
on nothing they name: it signals nothing, removes nothing, and logs one of these
for each on every start, with the reason in `err`:

- `startup pod reap: refusing a reap record entry (kept, not acted on)` carries
  `pod` and `path`.
- `startup pod reap: refusing a reap record directory (kept, no record in it is acted on)`
  carries `dir`. No record of that pod is used, not even a good one.
- `startup pod reap: refusing to signal a recorded process group that is out of range or the daemon's own (record kept)`
  carries `pod`, `container` and `pgid`. **Never signal that group by hand**: it
  is the daemon's own.
- `startup pod reap skipped: reap store root unreadable ...`, an error, carries
  `root`. The store itself could not be read, or is not a real directory, so the
  start reaped nothing for any pod. See "The startup reap was skipped" at the end
  of "A different warning" below.

**A refused entry has no age limit.** No daemon start ever clears it, so the
warning and the refusal of the pod id last until someone removes the entry by
hand. The one exception is a pod the daemon runs or has re-attached: deleting that
pod also clears its record directory. The two kinds of damaged
record listed first below are not refused by a start. It removes them, with the
warning `removing malformed reap record`.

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
  signals neither group and leaves the file where it is. Do steps 2 and 3 of the
  triage for the number in the file name and for the `pgid` in the file, skipping
  either one that is not greater than 1. When neither group is the pod's any more,
  remove the file with the command in branch (b).
- *An entry with an unknown name* (`unrecognised entry`). Find out where it came
  from. If its name or content gives a number greater than 1, do steps 2 and 3
  of the triage for it. Then remove that one entry with the command for its type
  below.
- *A record directory that is not a directory* (`open reap record dir`, or
  `not a directory` at a start). The daemon only makes a real one, so a symbolic
  link or a file there came from something else. Find out what put it there, then
  remove it by its inode number (below).
- *A symbolic link, a pipe or another special file, a directory, or a record
  that is too large.* The daemon does not write such an entry. It neither follows
  the link nor waits on the pipe. Find out where the entry came from, and do steps
  2 and 3 of the triage for the number in its name if that is greater than 1. Then
  remove it with the command for its type below.

**Cleared once the cause is gone:**

- *More than 256 entries.* A create for the pod is refused, and the pod is not
  re-attached. Each daemon start reads 256 of the entries, in no particular order,
  and handles them as in any other directory: it kills the groups it can prove are
  the pod's and removes the records it is done with. It also ends every process
  that still runs under the pod's sandbox policy. It keeps the entries it did not
  read, and logs once:

  ```
  startup pod reap: a reap record directory holds more entries than the limit (the rest was not read, and is kept)
  ```

  So more starts can clear such a directory, except for the entries never cleared
  above and for groups that are kept and warned about. A start **drops a record
  whose `startUnixNano` is `0` even when the group is alive, without signalling
  the group**, and nothing names that group afterwards. Deal with those records by
  hand before a restart, as in triage step 2.
- *Permission denied.* Restore what the daemon sets. The directory and the files
  in it are owned by the user the daemon runs as, the directory with mode `0700`
  and each `<pgid>.json` with mode `0600`. Never make them readable or writable
  by anyone else: these records decide which process groups the daemon kills.

Remove one entry by its type, the first character of its line in the listing.

- `-`, a regular file: the command in branch (b).
- `l`, `p`, `s` or another special file. This removes a link, not what it points
  to, asks first, and refuses a directory:

  ```
  /bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; case "$2" in ""|.|-*|*..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a plain entry name" >&2; exit 1;; esac; d="/var/lib/k3sm/podreap/$1"; if sudo /bin/test -d "$d" -a ! -L "$d"; then sudo /bin/rm -i -- "$d/$2"; else echo "refused, nothing removed, the record directory is not a real directory" >&2; exit 1; fi' sh '<podID>' '<entry>'
  ```

- `d`, a directory. This refuses one that is not empty. Look at what is in it
  before you go further, and never remove it recursively:

  ```
  /bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; case "$2" in ""|.|-*|*..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a plain entry name" >&2; exit 1;; esac; d="/var/lib/k3sm/podreap/$1"; if sudo /bin/test -d "$d" -a ! -L "$d"; then sudo /bin/rmdir -- "$d/$2"; else echo "refused, nothing removed, the record directory is not a real directory" >&2; exit 1; fi' sh '<podID>' '<entry>'
  ```

- An entry whose name a command refuses, such as one with a quote or a leading
  `-`, or something that is not a directory in place of a record directory. Do
  not type its name at all. List the store with inode numbers, the first number
  of each line:

  ```
  sudo /bin/ls -laiR '/var/lib/k3sm/podreap'
  ```

  Then give the number of that one entry. This does not follow a link, refuses a
  directory that is not empty, and asks before it removes: answer `y` only when
  the path it shows is the entry you mean:

  ```
  /bin/sh -c 'case "$1" in ""|0*|*[!0123456789]*|????????????????????*) echo "refused, not an inode number" >&2; exit 1;; esac; sudo /usr/bin/find /var/lib/k3sm/podreap -depth -mindepth 1 -maxdepth 2 -inum "$1" -ok /bin/rm -d -- {} \;' sh '<inode>'
  ```

A directory in the store whose name is not a pod id is never used either. The
daemon does not make one. Find out where it came from; it harms nothing where it
is.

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
/bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; case "$2" in ""|.|-*|*..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a plain entry name" >&2; exit 1;; esac; d="/var/lib/k3sm/podreap/$1"; if sudo /bin/test -d "$d" -a ! -L "$d" -a -f "$d/$2" -a ! -L "$d/$2"; then sudo /bin/rm -- "$d/$2"; else echo "refused, nothing removed, not a regular file in a real directory" >&2; exit 1; fi' sh '<podID>' '<file>'
```

If the record's parent directory (`<root>/podreap/<podID>/`) is now empty, you
may leave it: an empty directory does not produce further warnings, and the next
daemon start removes it.

### (b) It is NOT a pod: pgid reuse, nothing to kill

Do not signal anything. The live process(es) at that pgid belong to something
else entirely, and a group signal would kill an unrelated workload. Remove only
the stale record, with `<file>` being its name in the listing:

```
/bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; case "$2" in ""|.|-*|*..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a plain entry name" >&2; exit 1;; esac; d="/var/lib/k3sm/podreap/$1"; if sudo /bin/test -d "$d" -a ! -L "$d" -a -f "$d/$2" -a ! -L "$d/$2"; then sudo /bin/rm -- "$d/$2"; else echo "refused, nothing removed, not a regular file in a real directory" >&2; exit 1; fi' sh '<podID>' '<file>'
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
/bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz0123456789]*|*..*|*[!abcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a pod id" >&2; exit 1;; esac; case "$2" in ""|.|-*|*..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) echo "refused, not a plain entry name" >&2; exit 1;; esac; d="/var/lib/k3sm/podreap/$1"; if sudo /bin/test -d "$d" -a ! -L "$d" -a -f "$d/$2" -a ! -L "$d/$2"; then sudo /bin/rm -- "$d/$2"; else echo "refused, nothing removed, not a regular file in a real directory" >&2; exit 1; fi' sh '<podID>' '<file>'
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
  and a recycled pgid can belong to an unrelated process tree. What the daemon
  does resolve by itself is the record of a group proven not to be the pod's,
  and it signals nothing when it does. Loosening the
  exact-identity check so that a start kills such a group reopens the
  wrong-target kill this design exists to prevent.

## A different warning: the pod descendant sweep

A pod process that called `setsid` and lost its parent is in no recorded
group, so nothing above applies to it. The daemon finds such a process by the
Seatbelt policy it inherited from its pod (`pkg/runtime/poddescendants.go`) and
stops it on pod delete and at daemon start. That sweep has warnings of its own.
The last entry is about a start that did not sweep at all.

- **`pod descendant sweep is blind`**: the policy probe (`sandbox_check`) gave
  no usable answer. The `why` field says which: every query failed, no process
  reads as sandboxed, every process that answered does, a query failed for a
  process that may be the pod's, or the query failed for some running
  processes. The line gives the numbers: `examined` processes were asked,
  `sandboxed` of them answered as sandboxed, and `failed` gave no answer. When
  `sandboxed` equals `examined` minus `failed`, every answer was the same. A
  healthy Mac always has both sandboxed and unsandboxed processes, so the first
  three mean the probe changed, most likely after a macOS update. Until it is
  fixed, a `setsid` descendant of a deleted pod is not found. In the last two
  cases one may have been missed. `failedLate` counts the processes of the fourth
  case: the policy allowed the pod's dir, and a later query failed at every try.
  Such a process need not be the pod's. Many of macOS's own sandbox profiles allow
  reading the metadata of any path, so an unrelated process can be counted too.
  The daemon then reports a doubt that is not there, and never a clean result
  that is wrong. How often this happens on a healthy Mac is not measured yet. Run `go test ./pkg/sandbox -run 'ProbePolicy|StackASandbox'`
  on that macOS version: those tests compare the probe with what the kernel
  enforces and say which assumption broke. In all cases but the last the daemon
  also treats the pod as it does when the process table cannot be read (next
  entry): a delete reports a possible survivor, a record is kept, and a
  create of a marked pod is refused. In the last case it only warns, except in a
  delete of a marked pod that it does not hold.
- **`pod descendant sweep could not read the process table`**: three tries in a
  row failed, so the daemon could not look for such processes and one may still
  run. What follows also holds when the sweep is blind (above), in all cases but
  the last. One of the pod's reap records is
  kept. It names only survivors the sweep had already found, so it can be empty of them. A pod delete then reports that
  a process may still be running. At a daemon start, and when a create fails
  after it started a container, the kept record is marked `"unswept": true`, and
  the pod is swept again by the next create of the pod id, by a delete of it when
  the daemon does not hold the pod, or by the next daemon start, whichever comes
  first. What that means for the pod:
  - **The mark could not be written** (`record the survivors of the startup
    descendant sweep` or `record the survivors of a deleted pod's process tree`
    in the log, with an `err`): the daemon remembers the pod id instead, until it
    stops. A create sweeps first all the same. The file does not show it.
  - **A create of the pod id** is refused while the daemon still cannot look.
    The error says that the pod's earlier processes could not be looked for. The
    log has the cause: `not creating a pod: the process table could not be read`
    or `not creating a pod: the policy probe gave no usable answer`. Once the
    daemon can look, the sweep kills what it finds and clears the mark, and the
    create goes ahead unless a recorded process is still alive. A second create that arrives
    during the sweep is refused, because another create is in flight. A container
    start does not remove a marked record.
  - **After a failed create**, the pod dir stays too (`keeping the directory of a
    pod that could not be created`), because only the dir identifies the pod's
    processes. It can hold the pod's Secret files. If the same pod id is created
    again, a later delete of that pod removes the dir. If not, usually no delete
    comes and the dir stays until you remove it: see "Removing a kept pod dir"
    below.
  - **A delete of a pod the daemon does not hold** (one not attached again after
    a restart) sweeps again first. When the sweep can look, it kills what
    it finds, and the record and the dir go. When the table still cannot be read,
    the sweep is blind, the pod dir or a reap store is gone, the pod's records
    cannot be read, or something of the pod is still alive, the delete reports that processes of the
    pod may still be running, and logs `not removing a deleted pod's dir` with the
    reason. The record and the dir then stay, and the next delete that reaches
    the daemon, or the next daemon start, sweeps again.

  **Removing a kept pod dir.** Do not remove it by hand: while the doubt lasts,
  the dir is what the next sweep finds the pod's processes by. Restart the daemon
  first. Its start sweeps the pod if a reap record names it. Check that the log
  of that start has none of these for the pod's UID: `could not read the process
  table`, `sweep is blind`, `survived the sweep`. If it has one, keep the dir, go
  by that line's entry in this section, and restart again once its cause is gone.

  A pod with no directory of its UID under `<root>/podreap` before the restart is
  not swept by that start, and the log says nothing of it. The daemon then cannot
  tell whether a process of the pod still runs. Restart the Mac before you go on:
  no process of the pod outlives that.

  On an installed server, then preview what can go, and check that the pod's UID is in the list:

  ```
  sudo k3sm files reclaim
  ```

  A dir is listed only when its pod is gone from the cluster and the dir has not
  changed for an hour. To remove the listed dirs, all of them and with no undo:

  ```
  sudo k3sm files reclaim --yes
  ```

  The daemon refuses a pod it still holds or has still to sweep.
- **`pod processes outside its process group survived the sweep`**: the sweep
  sent `SIGKILL` and a process was still there. Its pid, start time and session
  are recorded in one of the pod's reap records (`survivors` in
  `<root>/podreap/<podID>/<pgid>.json`), and the next daemon start kills exactly
  that instance if it is still alive. While it lives, a create of the same pod
  id is refused (`recorded survivors alive`, above). Nothing to do unless it
  comes back on every start; then find the pid in the record and look at why it
  cannot die (`ps -o pid,stat,command -p <pid>`). Two cases differ. A survivor
  recorded without a `sid` is not killed by the next start, because its session
  could not be read. And when the log also says that the survivors are not
  recorded, or that there is no container process group to record them under, no
  record names them, and a later start finds them only while the pod dir exists.
- **`pod descendant sweep stopped: the pod dir or a reap store went away`**:
  a directory the probe names was removed while the sweep ran. The sweep
  stops at once, because the probe reads a missing path as "denied" and could
  then take another process for the pod's. Nothing was signalled after that
  point. If the pod's processes are still running, the next daemon start
  finds them only when the pod dir still exists. Two lines tell of the same cause:
  `pod descendant sweep skipped`, when the directory was gone before the sweep,
  and `pod descendant sweep ended without the pod dir or a reap store`, when that
  was seen only at its end. In all three cases a pod delete reports that a process
  may still be running. It keeps no record for that, because without the dir no
  later sweep can use one. Look for processes of the pod with the listing in
  recovery branch (c). If that leaves a doubt, restart the Mac: no process of the
  pod outlives that.
- **The startup reap was skipped**: the daemon could not read the reap store when
  it started, so it looked for nothing that an earlier run left. The start logs
  one error, with `root` and the reason in `err`:

  ```
  startup pod reap skipped: reap store root unreadable, orphaned pods may leak (reaping is best-effort, not a scheduling precondition)
  ```

  Until the daemon restarts, each delete of a pod that it does not hold then
  reports that the pod's processes could not be looked for, and keeps the pod dir.
  This is so even when the store can be read again meanwhile. Each such delete
  logs `not removing a deleted pod's dir` with the `reason`
  `the pod reap store cannot be read`. What to do:

  Do not let a new container start on the node until this is done: the first one
  makes a new store when there is none, and the old one then has no place to go.

  1. Look at the store itself. Its line must start with `d`, and its owner must be
     the user the daemon runs as, the `USER` of the daemon in the second listing:

     ```
     sudo /bin/ls -ld '/var/lib/k3sm/podreap'
     /bin/ps -axww -o user,pid,command
     ```

     If the owner is another user, that user could have changed the records, and
     they decide which process groups the daemon kills. Check them as in triage
     step 1 first. Then give the directory back, with `<user>` being the daemon's.
     This changes the directory only, and refuses anything but a real one:

     ```
     /bin/sh -c 'case "$1" in ""|[!abcdefghijklmnopqrstuvwxyz_]*|*[!abcdefghijklmnopqrstuvwxyz0123456789_-]*) echo "refused, not a user name" >&2; exit 1;; esac; d=/var/lib/k3sm/podreap; if sudo /bin/test -d "$d" -a ! -L "$d"; then sudo /usr/sbin/chown -h "$1" "$d"; else echo "refused, nothing changed, not a real directory" >&2; exit 1; fi' sh '<user>'
     ```

  2. If it is a directory with another mode than `drwx------`, restore the mode.
     This refuses anything but a real directory:

     ```
     /bin/sh -c 'd=/var/lib/k3sm/podreap; if sudo /bin/test -d "$d" -a ! -L "$d"; then sudo /bin/chmod 0700 "$d"; else echo "refused, nothing changed, not a real directory" >&2; exit 1; fi'
     ```

     If it is not a directory, the daemon did not make it. Find out what put it
     there and whether the real store was moved. Then set it aside. This removes
     nothing, and refuses a real directory and a name that is already taken:

     ```
     /bin/sh -c 'd=/var/lib/k3sm/podreap; if sudo /bin/test -d "$d" -a ! -L "$d"; then echo "refused, a real directory" >&2; exit 1; fi; if sudo /bin/test -e "$d.refused" -o -L "$d.refused"; then echo "refused, podreap.refused exists" >&2; exit 1; fi; sudo /bin/mv -n "$d" "$d.refused"'
     ```

     If the real store was moved, put it back now, before any new container
     starts. `<path>` is where it is, a full path of letters, digits, `.`, `_`,
     `-` and `/`. This refuses when something is at the store's place already,
     because the old store would end up inside it:

     ```
     /bin/sh -c 'case "$1" in /*) ;; *) echo "refused, not a full path" >&2; exit 1;; esac; case "$1" in *..*|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-]*) echo "refused, not a plain path" >&2; exit 1;; esac; d=/var/lib/k3sm/podreap; if sudo /bin/test -e "$d" -o -L "$d"; then echo "refused, podreap exists" >&2; exit 1; fi; if sudo /bin/test -d "$1" -a ! -L "$1"; then sudo /bin/mv -n "$1" "$d"; else echo "refused, nothing moved, not a real directory" >&2; exit 1; fi' sh '<path>'
     ```

     If it refuses because a new store is there, do not merge the two by hand.
     Treat the old records as lost (step 3). For any other `err`, such as an input/output error, check the disk first.
  3. Restart the daemon. The start reaps what the records name, and the error must
     not be in its log again. If the records are lost, the daemon cannot tell what
     an earlier run left: restart the Mac instead.

One case needs no handling. A process inside a pod cannot put a second
sandbox on itself to hide from the probe: macOS refuses it (`sandbox_apply:
Operation not permitted`, measured on macOS 27.2.1). A tool that wraps its
commands in `sandbox-exec` does not run them inside a pod at all.

## Beyond this runbook

Automatically reclaiming a genuinely leaked group on daemon restart,
re-adopting it into the running pod set instead of leaving it to either this
manual procedure or an eventual kill, is tracked follow-up work, not
something the current daemon does. Until it ships, keep-and-warn plus this
runbook is the complete recovery path.

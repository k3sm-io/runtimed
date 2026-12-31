# Recovering from an operator pin record the daemon refuses

What to do when the daemon refuses to reclaim images because it cannot use its
operator pin record. The daemon log then has this line, with the cause in `err`:

```
image reclaim refused: the root set could not be read
```

An image prune answers with one of two fixed sentences, and the log has the
detail:

- `the operator image pin record is over its limits; ...`
- `the operator image pin record cannot be read; ...`

## What the record is

`<root>/operator/images.json` lists the images an operator once pulled or tagged
by name on this node. Each one is a pin: a prune keeps its content. Current
daemons add no pins, so a record comes from an older one, which wrote it without
a limit.

The daemon accepts at most 8 MiB, 16384 images, and 4096 layers for one image.
While it refuses the record it deletes no image content at all, because it
cannot tell what is pinned. It never shortens the record by itself: choosing
which pins to drop is choosing which images may be deleted.

The paths below use the default data root, `/var/lib/k3sm`, written `<root>` in
the text. If your daemon uses another, change it in each command. Every command
checks its file first and prints `refused` when it is not usable. `refused`
means stop, not try another way.

**The only recovery you can run today is moving the whole record aside**, which
drops every pin (below). The daemon has a call that drops one pin and keeps the
others, `UntagImage`, but no shipped command uses it yet. `k3sm image untag` is
something else: it removes a name from the cluster registry.

## List the pins

Do this first, and keep the output: it is what you lose by moving the record.

```
sudo /bin/sh -c 'if [ ! -f "$1" ] || [ -L "$1" ]; then echo "refused, not a regular file: $1" >&2; exit 1; fi; out=$(/usr/bin/grep -oE "\"reference\":\"[^\"]*\",\"platform\":[{][^}]*[}]" "$1" | /bin/cat -v); if [ -n "$out" ]; then printf "%s\n" "$out"; else echo "nothing found in the form the daemon writes; this does not prove that the record has no pins: $1"; fi' sh '/var/lib/k3sm/operator/images.json'
```

It finds pins only in the form the daemon writes. When it finds nothing, or the
log says that the record cannot be read, the record may still hold pins.

The list does not show layer counts. When one image is over the layer limit, the
daemon log line names it, in this form (a log may put a backslash before each
quote):

```
image "<name>" (<os>/<architecture>) in the record is over the limit of 4096 layers
```

The platform can have more parts, such as `darwin/arm64/v8`. The line names the
first such image only, and cuts a name longer than 96 bytes.

## Move the whole record aside

**This drops every pin.** An image that no pod uses can then be deleted, and is
pulled again when it is next needed. An image that a pod uses stays protected by
the pod's own record.

The command moves the record out of the store and keeps it. It refuses a link,
anything that is not a regular file, and a destination that exists:

```
sudo /bin/sh -c 'if [ ! -f "$1" ] || [ -L "$1" ]; then echo "refused, nothing moved, not a regular file: $1" >&2; exit 1; elif [ -e "$2" ] || [ -L "$2" ]; then echo "refused, nothing moved, already exists: $2" >&2; exit 1; else /bin/mv -n -- "$1" "$2"; fi' sh '/var/lib/k3sm/operator/images.json' '/var/root/k3sm-operator-pins.json'
```

No restart is needed: a missing record means no pins, and the next prune runs.

If it prints `refused, nothing moved, not a regular file`, look at the entry with
`sudo /bin/ls -la '/var/lib/k3sm/operator'` and find out where it came from. The
daemon only writes a regular file there.

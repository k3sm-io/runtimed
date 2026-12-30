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

## List the pins

```
sudo /bin/sh -c 'if [ -f "$1" ] && [ ! -L "$1" ]; then /usr/bin/grep -oE "\"reference\":\"[^\"]*\",\"platform\":[{][^}]*[}]" "$1" | /bin/cat -v; else echo "refused, not a regular file: $1" >&2; exit 1; fi' sh '/var/lib/k3sm/operator/images.json'
```

## Drop one pin and keep the others

Use this when the record is over its limits. The `UntagImage` call of the
daemon's `Images` service removes the one pin its `reference` and `platform`
name. It is the only call that reads a larger record, up to eight times each
limit. Repeat it until the record is within the limits; the next prune then runs.

- Without a `platform` it removes the image's single pin. When there are pins for
  several platforms it removes nothing and says so.
- When one image has more than 4096 layers, remove that pin first. Any other
  removal is refused while it is listed. With two such images, use the section
  below.
- It deletes no content. The next prune does, for what no pod uses.

`k3sm image untag` is not this call: it removes a name from the cluster registry.

## Move the whole record aside

Use this when the record cannot be read, or when no pin in it is still wanted.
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

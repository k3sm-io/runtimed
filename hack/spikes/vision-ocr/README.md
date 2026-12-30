# vision-ocr spike

A measurement of whether Apple's Vision text recognition (`VNRecognizeTextRequest`) works inside a
native pod, and which sandbox refusal stops it when it does not. It is kept for reference and for
re-measuring after a macOS update or a profile change. It is not shipped and nothing in `runtimed`
builds or imports it.

The input is synthetic. `ocrprobe` draws the string `HELLO PLAIN TEXT` into an in-memory bitmap and
asks Vision to read it back, so the spike never opens a document.

- `ocrprobe.swift` runs four cases: the fast and the accurate recognition level, each with the default
  compute devices and with the CPU device chosen for every stage.
- `sbcheck.c` asks the kernel what the process's own sandbox answers for the calls Vision makes, and
  tries each one.
- `trace.m` is a `DYLD_INSERT_LIBRARIES` interposer that logs those calls as Vision makes them.
- `run.sh` builds the three into a temp dir, runs them and prints a report. It applies no sandbox of
  its own: it measures the sandbox it is started in.

## Running it

Run it inside a pod, with a Swift toolchain on the node (the Command Line Tools SDK is enough):

```sh
hack/spikes/vision-ocr/run.sh [report-file]
```

The last line is `SUMMARY vision-ocr=available` or `SUMMARY vision-ocr=unavailable`. The exit status
is 0 whenever the measurement ran, and 2 when the probes did not build. The script installs and
downloads nothing.

It writes a temp dir (the probes, the Swift module cache and the logs), the probe's cache dir
`Library/Caches/ocrprobe` under the home directory, and the report file if you name one. The first two
are removed on exit. Apple's tools may also update caches of their own, such as `xcrun`'s lookup
database in the user temp dir; the script leaves those alone. The report prints local paths (the SDK
and the home directory), so read it before sharing it.

A nested sandbox is refused inside a pod, so the spike cannot try a wider profile from there. To
measure a candidate grant, run it under that profile from an unconfined shell on a lab node.

## What it measured

**Result: a capability limit.** Vision text recognition is not available in a native pod without
`allow_gpu`, at either recognition level. No case read the string back.

- OS: macOS 27.2.1 (26B131), on an M1-family Apple Silicon Mac, 2026-12-06.
- SDK: the version was not recorded with this measurement. `run.sh` now prints it.
- Execution mode: native processes under the generated pod profile, in two pods without `allow_gpu`:
  a session pod whose `HOME` is a volume mount, and a build pod.

The tables are a summary; the raw reports are not kept in this repo.

| case | result | first refusal |
|---|---|---|
| fast, default devices | error `com.apple.Vision/8 Failed to create CVPixelBuffer`, under 10 ms | `iokit-open` of `IOSurfaceRootUserClient` |
| fast, CPU device | the same | the same |
| fast, plain-memory pixel buffer as input | the same | the same: Vision makes its own IOSurface-backed buffer |
| accurate, default devices | an error with no message, after about 2.7 s | `mach-lookup` of `com.apple.appleneuralengine` |
| accurate, CPU device | the same | the same |

What `sbcheck` reports in the same pods:

| call | sandbox answer |
|---|---|
| `mach-lookup com.apple.appleneuralengine` | deny |
| `iokit-open` of the IOSurface root user client | not permitted, so `IOSurfaceCreate` returns NULL |
| `CVPixelBufferCreate`, plain memory | ok |
| `CVPixelBufferCreate`, IOSurface-backed | `-6662` (allocation failed) |
| `file-issue-extension`, any path | deny |

## Why each level fails

**Fast.** Vision converts the input into an IOSurface-backed `CVPixelBuffer` before anything else. The
pod profile opens `IOSurfaceRootUserClient` only as part of the Metal grant (`pkg/sandbox/metal.go`),
so the buffer cannot be made and the request fails. No model is loaded and the Neural Engine is not
asked for anything.

**Accurate.** The recognition model ships uncompiled inside `TextRecognition.framework`. On first use
E5RT compiles it for the host's Neural Engine into `~/Library/Caches/<app>/com.apple.e5rt.e5bundlecache`.
The compile hands the Neural Engine segment to the `com.apple.appleneuralengine` service. The profile
refuses the lookup (`error 159 - Sandbox restriction`), E5RT reports `failed to compile ANE model`,
no model is loaded, and Vision fails the request with an error that carries no message. Choosing the
CPU device with `setComputeDevice` does not skip the compile.

**The `sandbox_extension_issue_file failed` lines.** E5RT prints them during the same handoff: it
tries to issue a read extension on the compiled model's directory so the Neural Engine daemon can
read it. They are a symptom of the refused handoff, not its cause:

- They appear only at the accurate level. The fast level fails without them.
- In the trace the service lookup is refused first, and the error E5RT acts on names the lookup.
- With the call made to return a token (`OCRPROBE_FAKE_EXT=1`), the compile fails the same way.
- The errno depends on the path alone. It is `ENOENT` when the cache is under a mount-path `HOME`
  such as `/home/agent`: that path exists through the path-rebase shim, and the kernel, which resolves
  the extension's path itself, does not see it. It is `EPERM` when the cache is at a real path,
  because no pod profile grants `file-issue-extension`. The outcome is the same in both.

## What it did not measure

- Whether the Metal grant (`allow_gpu`) alone is enough for the fast level. It opens the user client
  the fast level is refused, but no pod with that grant was measured.
- Which rules the accurate level needs. That takes runs under candidate profiles from an unconfined
  shell, as the Metal allow-set was derived. The lookup and the extension are the first two refusals,
  not a complete list.
- Whether the Neural Engine daemon answers a pod's uid at all once the lookup is allowed.
- Any chip family but the M1.
- Whether the accurate level can crash the process as well as fail. Two traced runs ended in a trap
  (exit 133) after the compile error; 24 runs without the interposer all returned the error. That
  points at the interposer, but it is not shown.

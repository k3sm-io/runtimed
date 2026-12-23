/*
 * k3sm path-rebase DYLD interpose shim.
 *
 * k3sm pods run as native processes at real host paths with NO chroot / mount
 * namespace (DESIGN §pod-model), so a volume mounted at an absolute container path
 * like "/etc/nats" is materialized under the pod's data volume at
 * "<rootfs>/etc/nats" — but the pod's own absolute "/etc/nats" open() reaches the
 * HOST /etc/nats, not the materialized copy. This dylib, loaded via
 * DYLD_INSERT_LIBRARIES, interposes the path-taking libc entry points and rewrites
 * an absolute path that falls under a configured mount prefix to "<rootfs><path>",
 * so a standard absolute mount path resolves to the materialized volume. Every
 * other path (/System, /usr/lib, /bin, and any host path NOT under a mount prefix)
 * passes through UNCHANGED — the rewrite is surgical, per declared mount prefix.
 *
 * Plain C built with clang (see ../hack/build-pathshim.sh), NOT Go cgo: a DYLD
 * interposer must be a C dylib with a __DATA,__interpose section, and runtimed's
 * pod-support artifacts stay independent of its Go build.
 *
 * Configuration comes from the environment (the runtime sets these per pod):
 *   K3SM_ROOTFS       - the pod data volume the mounts are rebased under
 *   K3SM_MOUNT_PATHS  - ':'-separated absolute mount prefixes to rebase
 *
 * If either is unset/empty, or K3SM_ROOTFS is "/" (not a valid rootfs: the
 * already-under-the-rootfs guard below would then cover every path), the shim
 * transparently defers to the real function for every call, so a non-pod
 * process loading it is unaffected.
 *
 * The rebased entry points: open, openat, libc's own open$NOCANCEL and
 * openat$NOCANCEL (the opens fts(3), opendir and stdio make), stat, lstat,
 * fstatat, access, faccessat, opendir, chdir; the directory/metadata family
 * mkdir, mkdirat, rmdir, unlink, unlinkat, rename, chmod, fchmodat, linkat,
 * symlink, symlinkat, readlink, utimensat, clonefileat; fopen and freopen;
 * and the exec targets of execve and posix_spawn (below). fts(3) walks
 * (rm -r, ls, chmod -R, find, cp -R, du) are covered through the $NOCANCEL
 * opens, with fts_path left in the mount namespace. A *at form rebases only an
 * absolute path. symlink/symlinkat rebase the link path, never the target
 * (content); readlink returns the stored bytes unmodified. A path that climbs
 * out of its mount with ".." is not rebased, and neither is a path already
 * at or under the rootfs (an outer interposer rebased it before re-entering
 * open$NOCANCEL). A mutating call, including an open for write, create or
 * truncate, refuses a mounted path too long to rebase (ENAMETOOLONG); a read
 * falls through.
 *
 * The shim is a path-translation convenience for a cooperative pod, not a
 * security boundary: the Seatbelt profile, judging the real path the kernel
 * sees, is the boundary. Because the $NOCANCEL opens are libc's own, a pod
 * that mounts at a prefix libc itself reads (/etc, /usr/share) has libc's
 * reads inside the pod rebased to the pod's mounted content too; that is the
 * pod's own view, Seatbelt on the real path is unchanged, and untrusted
 * tenancy belongs on the vm RuntimeClass.
 *
 * Documented ceilings of the rebase (the call reaches the HOST path).
 * "measured" = observed on macOS 26; "by reading" = from the imports and the
 * code path, not yet exercised:
 *   - mkdir -p of a path whose ancestors ABOVE a mount prefix do not exist on
 *     the host (by reading): mkdir(1) walks from "/", and an ancestor above a
 *     mount is a host path. A path at or under a mount works (the mount
 *     directory itself is materialized).
 *   - realpath(3), and so readlink -f (measured: readlink -f of a mounted
 *     symlink fails): libc resolves the components with its own calls.
 *   - chown -R (and chgrp, the same binary) (measured, pinned as a ceiling
 *     row in pkg/runtime's fts gate): the walk's opens are rebased, but
 *     chown(8) changes each entry with fchownat on the absolute fts path, and
 *     chown/lchown/fchownat stay uninterposed, so the call reaches the host
 *     path. chown is also outside the shadow set (next item).
 *   - a platform utility outside the shadow set (du, chown) loses this shim
 *     at exec in a pod (dyld scrubs DYLD_* from it), so it reads host paths
 *     whatever the rebase covers (measured for du in the fts gate).
 *   - copyfile(3)'s path form and removefile(3) (by reading): their opens
 *     now go through open$NOCANCEL, but neither is exercised by a gate row.
 *   - absolute-target symlinks followed by the kernel (by reading): an open
 *     or stat THROUGH a stored link to "/<mount>/..." resolves the target on
 *     the host; only an explicit readlink sees the bytes, unrebased.
 *   - public path-taking symbols deliberately left uninterposed, because no
 *     shadow utility's gate row needed them (by reading): link, renameat,
 *     renameatx_np, renamex_np, readlinkat, truncate, chown, lchown,
 *     fchownat, chflags, lchflags, utimes, lutimes, mkfifo, mknod, and the
 *     xattr family (getxattr, setxattr, listxattr, removexattr).
 *   - any other public path-taking symbol not named in the rebased list
 *     above, and a static or non-dyld payload (no DYLD_INSERT_LIBRARIES).
 *
 * Shadow-copy exec rewrite (a second, independent job, configured by
 *   K3SM_SHADOW_DIR   - the node's directory of ad-hoc re-signed copies
 * and read ONCE, by a load-time constructor). dyld scrubs DYLD_* from the
 * environment of a restricted (platform / CS_RESTRICT) process, so a pod whose
 * process tree execs a shell (/bin/sh, /bin/bash, /bin/zsh, /bin/dash,
 * /usr/bin/env), tar, or one of the common coreutils loses this shim and the
 * DNS shim for that process and every descendant. The node installer makes
 * re-signed copies of those binaries (never of the /bin/sh dispatcher, which
 * re-execs /private/var/select/sh; bash serves as sh, entering POSIX mode
 * because argv[0]'s basename is "sh"), and this shim interposes execve and
 * posix_spawn to exec the copy instead. argv[0] is kept (bar that "sh"
 * rule), so a binary that dispatches on it (egrep, zcat, [) still does. The
 * list is declared once, in pkg/shadowset, and reaches this file as the
 * generated shadow_table.h. Those two public symbols are
 * the whole surface: posix_spawnp, the execvp/execl/execv/execvP family,
 * system(3) and popen(3) all reach them through a cross-image call on this
 * macOS (verified 2026-09-26, macOS 26: an interposer on just these two logged
 * every one of those entry points), so interposing the wrappers too would only
 * rewrite twice.
 *
 * It also parses shebangs itself: the kernel's own "#!" follow (imgact_shell)
 * happens inside execve, where no interposer can see it, so a direct exec of
 * ./entrypoint.sh would otherwise land on the platform interpreter. The target's
 * first line is read here and, when its interpreter has a copy, the
 * kernel's argv shape is rebuilt (interp [one arg] script args...) and the copy
 * is exec'd. Recursion is bounded to that one level (the copy is a Mach-O, never
 * a script). TOCTOU: the file can change between this read and the exec; the
 * cost is the pre-shim behaviour for that one exec (the kernel follows whatever
 * shebang it finds), never a wider grant, because the rewrite only ever
 * substitutes a node-owned copy of a binary the pod could already run.
 *
 * The exec target (and a shebang's interpreter, and the file the shebang
 * probe reads) is rebased under the mount prefixes exactly as open() is, so a
 * container exec'ing a path under one of its mounts runs the materialized
 * copy, not the host path; the shadow plan is applied to the rebased target.
 *
 * A copy can be Required (pkg/shadowset Entry.Required): the Xcode tools
 * (xcodebuild, actool, ibtool, ibtoold) hang or fail without a message naming
 * the cause when run from the host, so an exec of one with no usable copy is
 * REFUSED (stderr message, errno set, never run) instead of falling back to
 * the host binary. The refusal applies only on a node with a shadow set
 * (K3SM_SHADOW_DIR) and only when the copy was looked up.
 *
 * When K3SM_SHADOW_DIR is unset or not absolute, or the directory or the copy
 * is not root-owned, of the right type (no symlink) and free of group/other
 * write bits, no shadow rewrite happens (the rebase still does), and a
 * Required host is refused as above.
 *
 * Restricted-child report (a third job, configured by
 *   K3SM_SHIM_REPORT  - an absolute file in the pod data volume
 * and read ONCE, by the same load-time constructor). An exec this shim does
 * NOT redirect to a shadow copy, and whose final target (the rebased path, or
 * for a script the interpreter its shebang names) carries the SIP
 * SF_RESTRICTED file flag, runs WITHOUT this shim: dyld scrubs DYLD_* from a
 * platform binary, so the child reads host paths where the pod's mounts
 * should be, and it fails (ENOENT, or a stranger's file) with nothing saying
 * why. The runtime cannot catch that from outside: such a child commonly
 * lives for about a millisecond, less than a fork notification plus a
 * code-signing read takes. So the decision is made here, before the exec,
 * by the same k3sm_plan_exec that decides the rewrite, and "<target>\n" is
 * appended to the report file with ONE write(2) for runtimed to read.
 *
 * It is only reported when the rebase is enabled (mounts are configured):
 * with no mount there is no host-path divergence for the child to suffer.
 *
 * SF_RESTRICTED is a deliberately conservative proxy for "dyld scrubs DYLD_*":
 * it is nearly every binary under /bin, /sbin, /usr/bin and /usr/sbin, but it
 * misses third-party binaries the hardened runtime or library validation keep
 * the shim out of, and it cannot see the descendants of a platform binary,
 * which have no shim left to report from. The report is ADVISORY and
 * forgeable: the pod owns the file and may write anything into it (or delete
 * it), so it only ever produces a warning, never a decision.
 *
 * execve reports BEFORE the real execve, because a successful exec does not
 * return: the record is "an exec was attempted", and a failed one is
 * reported too. posix_spawn reports only after it returned 0, in the parent.
 * The report never changes the exec's outcome, its argv or its envp, and
 * every failure (EMFILE, EACCES, ENOSPC, a FIFO or a symlink at the path, a
 * target too long for the buffer) is ignored with errno restored.
 *
 * POSIX semaphore names (a fourth job, configured by
 *   K3SM_SEM_PREFIX   - the pod's semaphore prefix, "/k3sm.<8 hex>."
 * and read ONCE, by the same load-time constructor). macOS has one host-wide
 * POSIX semaphore namespace, so the pod profile grants semaphores only under
 * the pod's own name prefix and the kernel refuses every other name with
 * EPERM. sem_open and sem_unlink are interposed to move a name that lacks the
 * prefix under it: one leading '/' is dropped and the rest appended to the
 * prefix ("/mp-abc" becomes "/k3sm.0123abcd.mp-abc"), so a workload that picks
 * its own names (Python multiprocessing, anything on POSIX semaphores) works
 * unchanged. The rewrite is a pure function of the name, so a child that
 * re-opens a semaphore by its original name reaches the same one. A name
 * already under the prefix passes through. sem_open refuses a name of 31 bytes
 * or more (PSEMNAMLEN), leaving 15 for the workload's part; a longer part is
 * replaced by 15 hex digits of a 64-bit FNV-1a hash of that part (after the
 * same leading '/' is dropped, so "/x" and "x" agree on both paths). sem_close takes a handle, not a name, so it needs no rewrite. A value
 * that is not exactly the prefix shape leaves the rewrite off.
 *
 * This is a compatibility aid, not the isolation: the profile's prefix filter
 * is. A process that loses the shim (a platform binary, an explicit
 * DYLD_INSERT_LIBRARIES) keeps its own names and gets EPERM, and no rewrite
 * can reach another pod's prefix, because this one only ever writes its own.
 *
 * System V IPC refusal (a sixth job, always on and unconfigured). Seatbelt
 * does not mediate shmget, semget or msgget: they create objects under the
 * pod profile's (deny default), while every later use (shmat, shmctl,
 * semop, semctl, msgsnd, msgctl) is EPERM, removal included. An object a pod
 * creates is therefore one it can never use or remove, and it holds a slot of
 * a host-wide table (kern.sysv.shmmni is 32) until runtimed's sweeper removes
 * it. So the three create calls fail here, before the kernel sees them, with
 * ENOSYS, the errno a kernel without System V IPC gives: a workload reports
 * "function not implemented" and can fall back, instead of half-succeeding.
 * Like the rest of this shim it is a compatibility aid, not the boundary: a
 * process without the shim still creates objects, the profile still refuses
 * every use of them, and the sweeper (runtimed pkg/runtime/sysvsweep.go) is
 * what returns their slots.
 *
 * Darwin user-dir suffix stickiness (a fifth job, configured by
 *   DIRHELPER_USER_DIR_SUFFIX - the pod's per-pod user-dir suffix, "k3sm.<pod id>"
 * and read ONCE, by the same load-time constructor). libSystem's dirhelper
 * reads it to answer confstr(_CS_DARWIN_USER_TEMP_DIR|CACHE_DIR) with the
 * pod's own links into its data volume (runtimed pkg/runtime/userdirs.go).
 * Build systems run tasks with a curated environment: Swift Build gives its
 * link step five variables (LLBUILD_* and PATH), so the swift-driver that
 * links never sees the suffix, asks for the shared temp tree the profile
 * denies and fails ("couldNotFindTmpDir"). execve and posix_spawn therefore
 * append "DIRHELPER_USER_DIR_SUFFIX=<the value this process loaded with>" to
 * a child envp that does not name it. An envp that names it (any value) is
 * passed unchanged, and so is one longer than K3SM_STICKY_ENV_MAX entries
 * (the child then fails closed, as before). Like the semaphore rewrite this is
 * a compatibility aid: the profile's two metadata literals are the boundary,
 * and another pod's suffix in an envp resolves nothing.
 *
 * Everything on the exec path is async-signal-safe (stack buffers,
 * open/fstat/read/write/close/stat/lstat, no malloc; the rebase config is
 * parsed at load), because execve is routinely called in a forked child of a
 * multithreaded process.
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <semaphore.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

/* -------- DYLD interpose plumbing -------- */

typedef struct interpose_s {
    const void *replacement;
    const void *original;
} interpose_t;

#define K3SM_MAX_MOUNTS 64
#define K3SM_MAXPATH PATH_MAX

typedef struct {
    int enabled;
    char rootfs[K3SM_MAXPATH];
    size_t rootfs_len;
    char mounts[K3SM_MAX_MOUNTS][K3SM_MAXPATH];
    size_t mount_len[K3SM_MAX_MOUNTS];
    int nmounts;
} k3sm_pathcfg_t;

static k3sm_pathcfg_t g_cfg;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void k3sm_pathcfg_init(void) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    const char *rootfs = getenv("K3SM_ROOTFS");
    const char *mounts = getenv("K3SM_MOUNT_PATHS");
    if (rootfs == NULL || rootfs[0] != '/' || mounts == NULL || mounts[0] == '\0') {
        g_cfg.enabled = 0;
        return;
    }
    snprintf(g_cfg.rootfs, sizeof(g_cfg.rootfs), "%s", rootfs);
    /* strip a trailing slash so "<rootfs>" + "/etc/x" never doubles it */
    g_cfg.rootfs_len = strlen(g_cfg.rootfs);
    while (g_cfg.rootfs_len > 1 && g_cfg.rootfs[g_cfg.rootfs_len - 1] == '/') {
        g_cfg.rootfs[--g_cfg.rootfs_len] = '\0';
    }
    /* A rootfs of "/" is not a valid configuration: rebasing under it is the
     * identity, and the already-under-the-rootfs guard would cover every
     * path. The shim stays disabled (every call passes through). */
    if (g_cfg.rootfs_len == 1) {
        g_cfg.enabled = 0;
        return;
    }

    char buf[K3SM_MAX_MOUNTS * K3SM_MAXPATH];
    snprintf(buf, sizeof(buf), "%s", mounts);
    char *save = NULL;
    for (char *tok = strtok_r(buf, ":", &save);
         tok != NULL && g_cfg.nmounts < K3SM_MAX_MOUNTS;
         tok = strtok_r(NULL, ":", &save)) {
        if (tok[0] != '/') {
            continue; /* only absolute prefixes */
        }
        size_t l = strlen(tok);
        while (l > 1 && tok[l - 1] == '/') {
            tok[--l] = '\0';
        }
        snprintf(g_cfg.mounts[g_cfg.nmounts], K3SM_MAXPATH, "%s", tok);
        g_cfg.mount_len[g_cfg.nmounts] = l;
        g_cfg.nmounts++;
    }
    g_cfg.enabled = g_cfg.nmounts > 0;
}

/*
 * k3sm_escapes reports whether rest (the part of a path after a mount prefix,
 * "" or starting with '/') climbs above the mount with "..": lexically,
 * "<mount>/a/../b" stays under the mount, "<mount>/../x" names a host path
 * outside it. Pure string walk, no allocation.
 */
static int k3sm_escapes(const char *rest) {
    int depth = 0;
    const char *c = rest;
    while (*c != '\0') {
        while (*c == '/') {
            c++;
        }
        const char *e = c;
        while (*e != '\0' && *e != '/') {
            e++;
        }
        size_t n = (size_t)(e - c);
        if (n == 2 && c[0] == '.' && c[1] == '.') {
            if (--depth < 0) {
                return 1;
            }
        } else if (n > 0 && !(n == 1 && c[0] == '.')) {
            depth++;
        }
        c = e;
    }
    return 0;
}

/*
 * k3sm_rebase_mode is the one rebase. If path is an absolute path at or under
 * a configured mount prefix (a '/'-bounded descendant, never a sibling like
 * /etcX, and not climbing back out with ".."), it writes "<rootfs><path>" into
 * buf and returns buf; otherwise it returns path unchanged. A mounted path too
 * long to rebase is returned unchanged when strict is 0 and refused (NULL,
 * errno ENAMETOOLONG) when strict is 1. A path that leaves one mount with ".."
 * and re-enters another is not rebased (the kernel resolves it on the host).
 * A path already at or under the rootfs is returned unchanged (no double
 * rebase). buf must be at least K3SM_MAXPATH bytes.
 */
static const char *k3sm_rebase_mode(const char *path, char *buf, int strict) {
    pthread_once(&g_once, k3sm_pathcfg_init);
    if (!g_cfg.enabled || path == NULL || path[0] != '/') {
        return path;
    }
    /* Already under the rootfs (a '/'-bounded descendant): a path an outer
     * interposer rebased (opendir, fopen, freopen re-enter open$NOCANCEL with
     * it) is left alone, so a mount whose prefix covers the rootfs never
     * rebases it twice. */
    if (strncmp(path, g_cfg.rootfs, g_cfg.rootfs_len) == 0 &&
        (path[g_cfg.rootfs_len] == '\0' || path[g_cfg.rootfs_len] == '/')) {
        return path;
    }
    for (int i = 0; i < g_cfg.nmounts; i++) {
        size_t l = g_cfg.mount_len[i];
        if (strncmp(path, g_cfg.mounts[i], l) != 0) {
            continue;
        }
        if (path[l] != '\0' && path[l] != '/') {
            continue;
        }
        if (k3sm_escapes(path + l)) {
            continue;
        }
        if (g_cfg.rootfs_len + strlen(path) >= (size_t)K3SM_MAXPATH) {
            if (strict) {
                errno = ENAMETOOLONG;
                return NULL;
            }
            return path; /* a read falls through to the (unmapped) host path */
        }
        memcpy(buf, g_cfg.rootfs, g_cfg.rootfs_len);
        strcpy(buf + g_cfg.rootfs_len, path);
        return buf;
    }
    return path;
}

/*
 * K3SM_REFUSED reports a strict rebase's refusal: the rebase returned NULL for
 * a non-NULL input (errno already ENAMETOOLONG). A NULL input comes back NULL
 * too, and is NOT a refusal: it passes straight to the real call, so the
 * kernel answers EFAULT exactly as without the shim.
 */
#define K3SM_REFUSED(p, in) ((p) == NULL && (in) != NULL)

/* The read-class rebase: an over-long mounted path is left unrewritten. */
static const char *k3sm_rebase(const char *path, char *buf) {
    return k3sm_rebase_mode(path, buf, 0);
}

/* -------- interposed path entry points -------- */

/*
 * The four open entry points: the public open and openat, and libc's own
 * open$NOCANCEL and openat$NOCANCEL. Each reads mode only when O_CREAT is set
 * and hands off to k3sm_open_common, so the four share one rebase rule.
 *
 * Why the $NOCANCEL pair. Measured on macOS 26.6 (25G83): libsystem_c's
 * fts_open/fts_read/fts_close, opendir (__opendir2) and fopen/freopen all
 * open through open$NOCANCEL/openat$NOCANCEL, a cross-image call into
 * libsystem_kernel that the public open/openat interposers never see, so an
 * fts(3) walk of a mounted directory read the host path. Evidence:
 *
 *   $ dyld_info -exports /usr/lib/system/libsystem_kernel.dylib | grep NOCANCEL
 *     (open lines only)
 *   [x86_64]  0x000112AC  _open$NOCANCEL    0x00011541  _openat$NOCANCEL
 *   [arm64]   0x000143D4  _open$NOCANCEL    0x000145BC  _openat$NOCANCEL
 *   [arm64e]  0x00015C24  _open$NOCANCEL    0x00015CEC  _openat$NOCANCEL
 *   $ dyld_info -imports /usr/lib/system/libsystem_c.dylib
 *   _open$NOCANCEL  (from libsystem_kernel)
 *   _openat$NOCANCEL  (from libsystem_kernel)
 *
 * and `nm -u` shows /bin/rm, /bin/ls, /bin/chmod, /usr/bin/find, /bin/cp and
 * /usr/bin/du all import _fts_open (the x86_64 slices _fts_open$INODE64).
 *
 * fts_open itself is deliberately NOT interposed: rebasing its argv roots
 * would put "<rootfs>/..." into fts_path, so find(1) output, ls -R headers
 * and find -exec arguments would leak the host path, and the x86_64 slice
 * binds fts_open$INODE64, a second name to keep in step. Rebasing the opens
 * underneath keeps fts_path in the pod's own (mount) namespace.
 *
 * open$NOCANCEL is a NON-PUBLIC symbol NAME: the function is the
 * cancellation-point-free twin of open(2), no SDK header declares it, so it
 * is declared below through __asm. A macOS that drops or renames either
 * export does not fail open: the two-level-namespace extern binding makes
 * the shim fail to load, and every process it is injected into dies at exec
 * (an availability failure that fails closed for the pod). The symbol canary
 * in internal/spicanary (both names must resolve) turns that into a red unit
 * test first; the behavioural gate pkg/runtime TestShadowCopiesRebaseFtsWalks
 * covers the other drift, a libc that stops routing fts, opendir and stdio
 * through these names (the walk would read the host path again).
 *
 * The stdio, opendir and freopen interposers rebase first and then re-enter
 * open$NOCANCEL with the already-rebased path; k3sm_rebase_mode's rootfs
 * guard makes that second pass a no-op, so a mount whose prefix covers the
 * rootfs is never rebased twice.
 */
extern int k3sm_real_open_nocancel(const char *path, int flags, ...) __asm("_open$NOCANCEL");
extern int k3sm_real_openat_nocancel(int fd, const char *path, int flags, ...) __asm("_openat$NOCANCEL");

enum { K3SM_OPEN, K3SM_OPENAT, K3SM_OPEN_NOCANCEL, K3SM_OPENAT_NOCANCEL };

/* an open that can create or modify the file */
static int k3sm_open_writes(int flags) {
    return (flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)) != 0;
}

/*
 * k3sm_open_common is the one open body. Only an ABSOLUTE path is rebased
 * (k3sm_rebase_mode leaves a relative one, or a dirfd-relative name, as is);
 * a mutating open of a mounted path too long to rebase is refused with
 * ENAMETOOLONG, a read falls through, as for every other mutating wrapper.
 */
static int k3sm_open_common(int which, int fd, const char *path, int flags, int has_mode, mode_t mode) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_mode(path, buf, k3sm_open_writes(flags));
    if (K3SM_REFUSED(p, path)) {
        return -1;
    }
    switch (which) {
    case K3SM_OPENAT:
        return has_mode ? openat(fd, p, flags, mode) : openat(fd, p, flags);
    case K3SM_OPEN_NOCANCEL:
        return has_mode ? k3sm_real_open_nocancel(p, flags, mode) : k3sm_real_open_nocancel(p, flags);
    case K3SM_OPENAT_NOCANCEL:
        return has_mode ? k3sm_real_openat_nocancel(fd, p, flags, mode) : k3sm_real_openat_nocancel(fd, p, flags);
    default:
        return has_mode ? open(p, flags, mode) : open(p, flags);
    }
}

/* K3SM_OPEN_MODE reads the variadic mode only when O_CREAT is set. */
#define K3SM_OPEN_MODE(last, flags, mode, has_mode) \
    do {                                             \
        if ((flags) & O_CREAT) {                     \
            va_list ap;                              \
            va_start(ap, last);                      \
            (mode) = (mode_t)va_arg(ap, int);        \
            va_end(ap);                              \
            (has_mode) = 1;                          \
        }                                            \
    } while (0)

int k3sm_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    int has_mode = 0;
    K3SM_OPEN_MODE(flags, flags, mode, has_mode);
    return k3sm_open_common(K3SM_OPEN, AT_FDCWD, path, flags, has_mode, mode);
}

int k3sm_openat(int fd, const char *path, int flags, ...) {
    mode_t mode = 0;
    int has_mode = 0;
    K3SM_OPEN_MODE(flags, flags, mode, has_mode);
    return k3sm_open_common(K3SM_OPENAT, fd, path, flags, has_mode, mode);
}

int k3sm_open_nocancel(const char *path, int flags, ...) {
    mode_t mode = 0;
    int has_mode = 0;
    K3SM_OPEN_MODE(flags, flags, mode, has_mode);
    return k3sm_open_common(K3SM_OPEN_NOCANCEL, AT_FDCWD, path, flags, has_mode, mode);
}

int k3sm_openat_nocancel(int fd, const char *path, int flags, ...) {
    mode_t mode = 0;
    int has_mode = 0;
    K3SM_OPEN_MODE(flags, flags, mode, has_mode);
    return k3sm_open_common(K3SM_OPENAT_NOCANCEL, fd, path, flags, has_mode, mode);
}

int k3sm_stat(const char *path, struct stat *st) {
    char buf[K3SM_MAXPATH];
    return stat(k3sm_rebase(path, buf), st);
}

int k3sm_lstat(const char *path, struct stat *st) {
    char buf[K3SM_MAXPATH];
    return lstat(k3sm_rebase(path, buf), st);
}

int k3sm_fstatat(int fd, const char *path, struct stat *st, int flag) {
    char buf[K3SM_MAXPATH];
    const char *p = (path != NULL && path[0] == '/') ? k3sm_rebase(path, buf) : path;
    return fstatat(fd, p, st, flag);
}

int k3sm_access(const char *path, int mode) {
    char buf[K3SM_MAXPATH];
    return access(k3sm_rebase(path, buf), mode);
}

int k3sm_faccessat(int fd, const char *path, int mode, int flag) {
    char buf[K3SM_MAXPATH];
    const char *p = (path != NULL && path[0] == '/') ? k3sm_rebase(path, buf) : path;
    return faccessat(fd, p, mode, flag);
}

DIR *k3sm_opendir(const char *path) {
    char buf[K3SM_MAXPATH];
    return opendir(k3sm_rebase(path, buf));
}

/*
 * chdir is rebased like stat: `tar -C <dir>` (what kubectl cp sends) is a
 * chdir(2) followed by relative opens, so without it a re-signed tar keeps the
 * shim and still lands in the host directory. A relative path passes through.
 */
int k3sm_chdir(const char *path) {
    char buf[K3SM_MAXPATH];
    return chdir(k3sm_rebase(path, buf));
}

/* -------- directory and metadata calls -------- */

/*
 * The directory/metadata family a pod's shadow utilities reach with a mounted
 * absolute path. Each is rebased exactly as open() is: a path at or under a
 * mount prefix becomes "<rootfs><path>", anything else passes through, and a
 * *at form rebases ONLY an absolute path (a relative one resolves against its
 * fd, which was itself opened through the rebase). The imports cited at each
 * site are `nm -u` of the macOS 26 binary the node re-signs into its shadow set.
 *
 * The wrappers add no allocation and no lock beyond what the real call does
 * (stack buffers, plus k3sm_rebase's one-time pthread_once config parse), and
 * leave errno as the real call set it. With the rebase disabled
 * (g_cfg.enabled false) each is the real call on the caller's pointer.
 */

/*
 * Every MUTATING wrapper uses this: a mutation must land wholly in one
 * namespace, the mount's materialized copy or the host, so a cooperative pod
 * gets a clean ENAMETOOLONG instead of a write to the host twin of a mounted
 * path it could not rebase. Functional correctness, not a boundary: the
 * sandbox profile on the real path is. Returns NULL (errno set) on refusal.
 */
static const char *k3sm_rebase_strict(const char *path, char *buf) {
    return k3sm_rebase_mode(path, buf, 1);
}

/* /bin/mkdir, /bin/cp: _mkdir */
int k3sm_mkdir(const char *path, mode_t mode) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : mkdir(p, mode);
}

/* /bin/cp: _mkdirat */
int k3sm_mkdirat(int fd, const char *path, mode_t mode) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : mkdirat(fd, p, mode);
}

/* /bin/rm, /bin/mv, /bin/ln, /bin/cp, /bin/rmdir: _rmdir */
int k3sm_rmdir(const char *path) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : rmdir(p);
}

/* /bin/rm, /bin/mv, /bin/ln, /usr/bin/sed: _unlink */
int k3sm_unlink(const char *path) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : unlink(p);
}

/* /bin/rm, /bin/cp: _unlinkat */
int k3sm_unlinkat(int fd, const char *path, int flag) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : unlinkat(fd, p, flag);
}

/*
 * /bin/mv, /usr/bin/sed: _rename. Each path is rebased on its own: a mounted
 * path too long to rebase is refused (ENAMETOOLONG) rather than acting on its
 * host twin, and a rename between a mount and a non-mount path rebases only
 * the mounted side, leaving the sandbox profile to judge both real paths.
 */
int k3sm_rename(const char *from, const char *to) {
    char fbuf[K3SM_MAXPATH], tbuf[K3SM_MAXPATH];
    const char *f = k3sm_rebase_strict(from, fbuf);
    const char *t = k3sm_rebase_strict(to, tbuf);
    if (K3SM_REFUSED(f, from) || K3SM_REFUSED(t, to)) {
        return -1;
    }
    return rename(f, t);
}

/* /bin/mkdir: _chmod */
int k3sm_chmod(const char *path, mode_t mode) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : chmod(p, mode);
}

/* /bin/chmod, /bin/cp: _fchmodat */
int k3sm_fchmodat(int fd, const char *path, mode_t mode, int flag) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : fchmodat(fd, p, mode, flag);
}

/* /bin/ln, /bin/cp: _linkat (each path rebased on its own, as rename) */
int k3sm_linkat(int fd1, const char *path1, int fd2, const char *path2, int flag) {
    char buf1[K3SM_MAXPATH], buf2[K3SM_MAXPATH];
    const char *p1 = k3sm_rebase_strict(path1, buf1);
    const char *p2 = k3sm_rebase_strict(path2, buf2);
    if (K3SM_REFUSED(p1, path1) || K3SM_REFUSED(p2, path2)) {
        return -1;
    }
    return linkat(fd1, p1, fd2, p2, flag);
}

/*
 * /bin/ln: _symlink. Only the LINK path is rebased: the target is the link's
 * content and is stored verbatim. A later explicit readlink through this
 * shim returns it unchanged; an open or stat THROUGH a link whose target is
 * absolute is followed by the kernel on the host, and the shim is not
 * consulted (a documented ceiling).
 */
int k3sm_symlink(const char *target, const char *linkpath) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(linkpath, buf);
    return K3SM_REFUSED(p, linkpath) ? -1 : symlink(target, p);
}

/* /bin/cp: _symlinkat (link path only, as symlink) */
int k3sm_symlinkat(const char *target, int fd, const char *linkpath) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(linkpath, buf);
    return K3SM_REFUSED(p, linkpath) ? -1 : symlinkat(target, fd, p);
}

/*
 * /usr/bin/readlink, /bin/cp: _readlink. The input path is rebased; the bytes
 * returned are the stored target, unmodified (the inverse of symlink).
 */
ssize_t k3sm_readlink(const char *restrict path, char *restrict out, size_t size) {
    char buf[K3SM_MAXPATH];
    return readlink(k3sm_rebase(path, buf), out, size);
}

/* /usr/bin/touch, /bin/cp: _utimensat */
int k3sm_utimensat(int fd, const char *path, const struct timespec times[2], int flag) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_rebase_strict(path, buf);
    return K3SM_REFUSED(p, path) ? -1 : utimensat(fd, p, times, flag);
}

/*
 * /bin/cp: _clonefileat (each path rebased on its own, as rename). cp -c
 * calls it directly, so without it a same-volume clone into a mount hits the
 * host path.
 */
int k3sm_clonefileat(int fd1, const char *src, int fd2, const char *dst, uint32_t flags) {
    char sbuf[K3SM_MAXPATH], dbuf[K3SM_MAXPATH];
    const char *s = k3sm_rebase_strict(src, sbuf);
    const char *d = k3sm_rebase_strict(dst, dbuf);
    if (K3SM_REFUSED(s, src) || K3SM_REFUSED(d, dst)) {
        return -1;
    }
    return clonefileat(fd1, s, fd2, d, flags);
}

/* a stdio mode that can create or modify the file ("w", "a", or any "+") */
static int k3sm_mode_writes(const char *mode) {
    return mode != NULL && (mode[0] == 'w' || mode[0] == 'a' || strchr(mode, '+') != NULL);
}

/*
 * /usr/bin/awk, /usr/bin/sed: _fopen; /usr/bin/awk: _freopen. Added on the
 * gate's probe: libc's stdio opens through open$NOCANCEL, which the public
 * open() interposer never sees, so awk given a mounted file NAME read the host
 * path. These public interposers rebase first (a writing mode fails closed
 * like the other mutations; a read keeps open()'s fall-through), and the
 * open$NOCANCEL interposer they then reach leaves the rebased path alone.
 */
FILE *k3sm_fopen(const char *restrict path, const char *restrict mode) {
    char buf[K3SM_MAXPATH];
    const char *p = k3sm_mode_writes(mode) ? k3sm_rebase_strict(path, buf) : k3sm_rebase(path, buf);
    return K3SM_REFUSED(p, path) ? NULL : fopen(p, mode);
}

FILE *k3sm_freopen(const char *restrict path, const char *restrict mode, FILE *restrict stream) {
    char buf[K3SM_MAXPATH];
    /* a NULL path (re-mode the open stream) passes through as NULL */
    const char *p = path;
    if (path != NULL) {
        p = k3sm_mode_writes(mode) ? k3sm_rebase_strict(path, buf) : k3sm_rebase(path, buf);
        if (p == NULL) {
            return NULL;
        }
    }
    return freopen(p, mode, stream);
}

/* -------- exec: mount rebase + shadow-shell rewrite -------- */

#define K3SM_SHEBANG_MAX 512 /* the kernel's IMG_SHSIZE: what it reads of "#!" */

/*
 * K3SM_MAX_REWRITE_ARGC bounds the argv a rewrite copies onto the stack. The
 * copy is a VLA of argc + 3 pointers, sized only when a rewrite needs a new
 * vector; above this bound the exec falls through with no argv rewrite (the
 * target path is still rebased), because execve runs on arbitrary threads,
 * some with small stacks, and 4096 pointers (32 KiB) is the most this shim
 * will ever put there. A shell with more than 4096 arguments keeps its
 * pre-shim behaviour; it never overflows a stack.
 */
#define K3SM_MAX_REWRITE_ARGC 4096

static char g_shadow_dir[K3SM_MAXPATH];
static size_t g_shadow_dir_len;

/*
 * K3SM_REPORT_MAX_BYTES caps the report file: once it holds this many bytes
 * nothing more is appended, so an exec loop cannot grow it without bound. It
 * equals the Go reader's per-poll byte cap (pkg/supervisor childReportReadCap),
 * pinned by pkg/supervisor TestReportCapMatchesShim: keep this line's shape.
 */
#define K3SM_REPORT_MAX_BYTES 65536

/* The restricted-child report file (K3SM_SHIM_REPORT), or "" when off. */
static char g_report_path[K3SM_MAXPATH];
static size_t g_report_len;

/* The host exec paths the copies stand in for, and the copy each maps to
 * (k3sm_shadow_map) plus the longest copy name (K3SM_SHADOW_COPY_MAX):
 * GENERATED from pkg/shadowset, the list the runtime reads too, and pinned by
 * pkg/shadowset/gen TestShadowTableIsCurrent. */
#include "shadow_table.h"

/* -------- POSIX semaphore names -------- */

#define K3SM_SEM_PREFIX_LEN 15 /* "/k3sm." + 8 hex + "." */
#define K3SM_SEM_NAME_MAX 30   /* sem_open refuses strlen >= PSEMNAMLEN (31) */

static char g_sem_prefix[K3SM_SEM_PREFIX_LEN + 1];
static size_t g_sem_prefix_len; /* 0: the rewrite is off */

/* k3sm_sem_init accepts K3SM_SEM_PREFIX only in the exact prefix shape. */
static void k3sm_sem_init(void) {
    const char *p = getenv("K3SM_SEM_PREFIX");
    if (p == NULL || strlen(p) != K3SM_SEM_PREFIX_LEN || strncmp(p, "/k3sm.", 6) != 0 ||
        p[K3SM_SEM_PREFIX_LEN - 1] != '.') {
        return;
    }
    for (int i = 6; i < K3SM_SEM_PREFIX_LEN - 1; i++) {
        if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'a' && p[i] <= 'f'))) {
            return;
        }
    }
    memcpy(g_sem_prefix, p, K3SM_SEM_PREFIX_LEN + 1);
    g_sem_prefix_len = K3SM_SEM_PREFIX_LEN;
}

/*
 * k3sm_sem_name returns name moved under the pod prefix (written into buf, at
 * least K3SM_SEM_NAME_MAX + 1 bytes), or name itself when the rewrite is off or
 * name already carries the prefix.
 */
static const char *k3sm_sem_name(const char *name, char *buf) {
    if (g_sem_prefix_len == 0 || name == NULL ||
        strncmp(name, g_sem_prefix, g_sem_prefix_len) == 0) {
        return name;
    }
    const char *rest = name[0] == '/' ? name + 1 : name;
    size_t rl = strlen(rest);
    memcpy(buf, g_sem_prefix, g_sem_prefix_len);
    if (g_sem_prefix_len + rl <= K3SM_SEM_NAME_MAX) {
        memcpy(buf + g_sem_prefix_len, rest, rl + 1);
        return buf;
    }
    /* Too long: 15 hex digits (the top 60 bits) of FNV-1a over the same part
     * the short path keeps (one leading '/' dropped), so "/x..." and "x..."
     * reach the same semaphore on both paths. */
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *c = (const unsigned char *)rest; *c != '\0'; c++) {
        h ^= *c;
        h *= 1099511628211ULL;
    }
    static const char hexd[] = "0123456789abcdef";
    size_t n = K3SM_SEM_NAME_MAX - g_sem_prefix_len;
    for (size_t i = 0; i < n; i++) {
        buf[g_sem_prefix_len + i] = hexd[(h >> (60 - 4 * i)) & 0xf];
    }
    buf[K3SM_SEM_NAME_MAX] = '\0';
    return buf;
}

/* sem_open is variadic: mode and value are read only with O_CREAT. */
sem_t *k3sm_sem_open(const char *name, int oflag, ...) {
    char buf[K3SM_SEM_NAME_MAX + 1];
    const char *n = k3sm_sem_name(name, buf);
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode_t mode = (mode_t)va_arg(ap, int);
        unsigned int value = va_arg(ap, unsigned int);
        va_end(ap);
        return sem_open(n, oflag, mode, value);
    }
    return sem_open(n, oflag);
}

int k3sm_sem_unlink(const char *name) {
    char buf[K3SM_SEM_NAME_MAX + 1];
    return sem_unlink(k3sm_sem_name(name, buf));
}

/* -------- System V IPC refusal -------- */

/* Each fails before the kernel creates anything (see the banner). */
int k3sm_shmget(key_t key, size_t size, int flags) {
    (void)key, (void)size, (void)flags;
    errno = ENOSYS;
    return -1;
}

int k3sm_semget(key_t key, int nsems, int flags) {
    (void)key, (void)nsems, (void)flags;
    errno = ENOSYS;
    return -1;
}

int k3sm_msgget(key_t key, int flags) {
    (void)key, (void)flags;
    errno = ENOSYS;
    return -1;
}

/* -------- DIRHELPER_USER_DIR_SUFFIX stickiness -------- */

#define K3SM_DIRSFX_NAME "DIRHELPER_USER_DIR_SUFFIX="
#define K3SM_DIRSFX_NAME_LEN (sizeof(K3SM_DIRSFX_NAME) - 1)
#define K3SM_DIRSFX_MAX 255
/* The longest envp the stickiness rebuilds, on the stack. Larger envps pass
 * through unchanged (fail closed), so a fork child's stack is never at risk. */
#define K3SM_STICKY_ENV_MAX 1024

static char g_dirsfx_entry[K3SM_DIRSFX_NAME_LEN + K3SM_DIRSFX_MAX + 1];
static int g_dirsfx_on;

/* Called once from the constructor: capture the entry, or leave the feature
 * off for an empty, oversized or path-like value. */
static void k3sm_dirsfx_init(void) {
    const char *v = getenv("DIRHELPER_USER_DIR_SUFFIX");
    if (v == NULL || v[0] == '\0' || strchr(v, '/') != NULL) {
        return;
    }
    size_t l = strlen(v);
    if (l > K3SM_DIRSFX_MAX) {
        return;
    }
    memcpy(g_dirsfx_entry, K3SM_DIRSFX_NAME, K3SM_DIRSFX_NAME_LEN);
    memcpy(g_dirsfx_entry + K3SM_DIRSFX_NAME_LEN, v, l + 1);
    g_dirsfx_on = 1;
}

/*
 * k3sm_sticky_envp returns envp, or out filled with envp plus the captured
 * suffix entry when envp lacks the name. out has K3SM_STICKY_ENV_MAX + 2
 * slots. Async-signal-safe: no allocation, only reads and pointer copies.
 */
static char *const *k3sm_sticky_envp(char *const envp[], char **out) {
    if (!g_dirsfx_on || envp == NULL) {
        return envp;
    }
    size_t n = 0;
    for (; envp[n] != NULL; n++) {
        if (strncmp(envp[n], K3SM_DIRSFX_NAME, K3SM_DIRSFX_NAME_LEN) == 0) {
            return envp;
        }
        if (n >= K3SM_STICKY_ENV_MAX) {
            return envp;
        }
        out[n] = envp[n];
    }
    out[n] = g_dirsfx_entry;
    out[n + 1] = NULL;
    return out;
}

__attribute__((constructor)) static void k3sm_shadow_init(void) {
    /* Settle the rebase config at load too, so an exec in a forked child
     * never runs the (non-async-signal-safe) parse. */
    pthread_once(&g_once, k3sm_pathcfg_init);
    const char *r = getenv("K3SM_SHIM_REPORT");
    if (r != NULL && r[0] == '/') {
        size_t rl = strlen(r);
        if (rl < sizeof(g_report_path)) { /* else too long: the report stays off */
            memcpy(g_report_path, r, rl + 1);
            g_report_len = rl;
        }
    }
    k3sm_sem_init();
    k3sm_dirsfx_init();
    const char *d = getenv("K3SM_SHADOW_DIR");
    if (d == NULL || d[0] != '/') {
        return;
    }
    size_t l = strlen(d);
    while (l > 1 && d[l - 1] == '/') {
        l--;
    }
    if (l + 1 + K3SM_SHADOW_COPY_MAX >= sizeof(g_shadow_dir)) {
        return; /* too long to hold "<dir>/<copy>": leave the feature off */
    }
    memcpy(g_shadow_dir, d, l);
    g_shadow_dir[l] = '\0';
    g_shadow_dir_len = l;
}

/*
 * k3sm_trusted reports whether path is owned by root, is a directory (want_dir)
 * or a regular file, is not a symlink (lstat), and carries no group or other
 * write bit. The shadow exec is exempt from the runtime's signature gate and
 * Seatbelt lets a pod read and exec under /Library, so ownership and mode are
 * the whole boundary: they are checked here, at the point of use.
 */
static int k3sm_trusted(const char *path, int want_dir) {
    struct stat st;
    if (lstat(path, &st) != 0 || st.st_uid != 0) {
        return 0;
    }
    if (want_dir ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) {
        return 0;
    }
    return (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}

/*
 * k3sm_shadow_copy writes "<dir>/<copy>" into buf when host has a copy
 * and both the directory and the copy pass k3sm_trusted, returning 1 and
 * setting *is_sh when host is /bin/sh; else returns 0 (the caller then runs
 * the real function on the original path).
 */
static int k3sm_shadow_copy(const char *host, char *buf, int *is_sh, const char **copy) {
    if (g_shadow_dir_len == 0 || host == NULL) {
        return 0;
    }
    for (size_t i = 0; i < sizeof(k3sm_shadow_map) / sizeof(k3sm_shadow_map[0]); i++) {
        if (strcmp(host, k3sm_shadow_map[i].host) != 0) {
            continue;
        }
        memcpy(buf, g_shadow_dir, g_shadow_dir_len);
        buf[g_shadow_dir_len] = '/';
        strcpy(buf + g_shadow_dir_len + 1, k3sm_shadow_map[i].copy);
        if (!k3sm_trusted(g_shadow_dir, 1) || !k3sm_trusted(buf, 0)) {
            return 0;
        }
        *is_sh = strcmp(host, "/bin/sh") == 0;
        if (copy != NULL) {
            *copy = k3sm_shadow_map[i].copy;
        }
        return 1;
    }
    return 0;
}

/*
 * k3sm_shadow_is_required reports whether host's copy is Required
 * (pkg/shadowset Entry.Required): the host binary cannot work in a pod
 * without it, so an exec with no usable copy is refused rather than run.
 */
static int k3sm_shadow_is_required(const char *host) {
    for (size_t i = 0; k3sm_shadow_required[i] != NULL; i++) {
        if (strcmp(host, k3sm_shadow_required[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

/*
 * k3sm_refuse_required tells the pod, on stderr, why an exec of a Required
 * host binary was refused. write(2) only: this runs between fork and exec.
 */
static void k3sm_refuse_required(const char *host) {
    static const char a[] = "k3sm: refusing to run ";
    static const char b[] = " in this pod: the node has no usable re-signed copy of it in its shadow "
                            "directory, and the original cannot work in a pod (it hangs or fails "
                            "without naming the cause). Run `sudo k3sm install` on the node (again "
                            "after every Xcode update). If the install skipped the copy (an "
                            "Xcode not owned by root, or not signed by Apple), `k3sm doctor` "
                            "names the reason, and only a root-owned, Apple-signed Xcode at "
                            "/Applications/Xcode.app gets one.\n";
    (void)!write(2, a, sizeof(a) - 1);
    (void)!write(2, host, strlen(host));
    (void)!write(2, b, sizeof(b) - 1);
}

/* k3sm_argv_has reports whether argv[1..argc) holds s, or s=<value> when
 * as_key (pkg/shadowset argvHasKey / argvHasAny). */
static int k3sm_argv_has(char *const argv[], size_t argc, const char *s, int as_key) {
    size_t n = strlen(s);
    for (size_t i = 1; i < argc; i++) {
        if (strcmp(argv[i], s) == 0 || (as_key && strncmp(argv[i], s, n) == 0 && argv[i][n] == '=')) {
            return 1;
        }
    }
    return 0;
}

/* k3sm_basename_is_sh reports whether s's last path component is "sh". */
static int k3sm_basename_is_sh(const char *s) {
    if (s == NULL) {
        return 0;
    }
    const char *b = strrchr(s, '/');
    return strcmp(b ? b + 1 : s, "sh") == 0;
}

/*
 * k3sm_shebang reads path's first line and, when it is "#!interp [arg]", copies
 * interp and the (optional, whitespace-trimmed, single) arg into the caller's
 * buffers and returns 1. Mirrors XNU's imgact_shell: everything after the
 * interpreter up to the newline is ONE argument. The open is O_NONBLOCK and
 * only a regular file is read, so a FIFO or a device never blocks the exec.
 */
static int k3sm_shebang(const char *path, char *interp, char *arg) {
    char head[K3SM_SHEBANG_MAX + 1];
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return 0;
    }
    ssize_t n = read(fd, head, K3SM_SHEBANG_MAX);
    close(fd);
    if (n < 3 || head[0] != '#' || head[1] != '!') {
        return 0;
    }
    head[n] = '\0';
    char *p = head + 2;
    char *end = memchr(p, '\n', (size_t)(n - 2));
    if (end == NULL) {
        return 0; /* no complete first line inside the kernel's window */
    }
    *end = '\0';
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    char *q = p;
    while (*q != '\0' && *q != ' ' && *q != '\t') {
        q++;
    }
    if (q == p || (size_t)(q - p) >= K3SM_MAXPATH) {
        return 0;
    }
    memcpy(interp, p, (size_t)(q - p));
    interp[q - p] = '\0';
    while (*q == ' ' || *q == '\t') {
        q++;
    }
    char *e = q + strlen(q);
    while (e > q && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r')) {
        e--;
    }
    memcpy(arg, q, (size_t)(e - q));
    arg[e - q] = '\0';
    return 1;
}

/*
 * k3sm_restricted reports whether path names a file carrying the SIP
 * SF_RESTRICTED flag (the proxy for "dyld will scrub DYLD_* from it"). stat
 * follows a symlink such as /bin/sh's, which is what the kernel execs too.
 */
static int k3sm_restricted(const char *path) {
    struct stat st;
    return path != NULL && stat(path, &st) == 0 && (st.st_flags & SF_RESTRICTED) != 0;
}

/*
 * k3sm_report appends "<target>\n" to the report file with one write(2).
 * Async-signal-safe; never fails the caller: every error is ignored and errno
 * is restored. O_NOFOLLOW refuses a symlink at the path and O_NONBLOCK keeps
 * a FIFO from blocking the exec; anything but a regular file is not written,
 * and neither is a file already K3SM_REPORT_MAX_BYTES long.
 */
static void k3sm_report(const char *target) {
    int saved = errno;
    char line[K3SM_MAXPATH + 1];
    size_t l = target != NULL ? strlen(target) : 0;
    if (g_report_len != 0 && l != 0 && l < K3SM_MAXPATH && memchr(target, '\n', l) == NULL) {
        memcpy(line, target, l);
        line[l] = '\n';
        int fd = open(g_report_path, O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size < K3SM_REPORT_MAX_BYTES) {
                ssize_t w = write(fd, line, l + 1);
                (void)w; /* best effort: a short or failed write is dropped */
            }
            close(fd);
        }
    }
    errno = saved;
}

/* What an exec becomes. */
enum { K3SM_EXEC_ASIS, K3SM_EXEC_PATH, K3SM_EXEC_DIRECT, K3SM_EXEC_SCRIPT, K3SM_EXEC_REFUSE };

typedef struct {
    int kind;
    const char *exec_path;  /* the file to exec (all kinds but ASIS) */
    const char *argv0;      /* DIRECT: the new argv[0], or NULL to keep it */
    const char *copy;       /* DIRECT: the copy's name (its appended arguments) */
    const char *interp_name; /* SCRIPT: argv[0] (the interpreter as written) */
    const char *script;     /* SCRIPT: the (rebased) script path */
    int report;              /* the exec runs a restricted binary, unshimmed */
    const char *report_target; /* report: the file the kernel will run */
    char path_buf[K3SM_MAXPATH];
    char copy_buf[K3SM_MAXPATH];
    char interp[K3SM_MAXPATH];
    char interp_buf[K3SM_MAXPATH];
    char arg[K3SM_SHEBANG_MAX + 1];
} k3sm_exec_plan_t;

/*
 * k3sm_plan_exec decides what an exec of path becomes, WITHOUT building any
 * argv. Order, identical to internal/shadowexec Rewrite:
 *   1. the target is rebased exactly as k3sm_open rebases (a path under a
 *      mount prefix becomes "<rootfs><path>");
 *   2. the rebased target has a copy and the copy is trusted: DIRECT;
 *   3. may_read_script and the rebased target is a script: its interpreter is
 *      rebased too; if the (unrebased) interpreter has a copy and the
 *      copy is trusted, exec the copy; else if the rebase moved the
 *      interpreter, exec the rebased interpreter; either as SCRIPT, with the
 *      kernel's argv shape and the rebased script path;
 *   4. otherwise the rebased target, if the rebase moved it (PATH), else ASIS.
 * too_many_args (argc > K3SM_MAX_REWRITE_ARGC) limits the plan to PATH.
 *
 * Every outcome but the two shadow-copy ones falls through to one exit, where
 * the plan is marked report when the rebase is enabled and the file the kernel
 * will actually run (the target, or a read shebang's rebased interpreter) is
 * SF_RESTRICTED: that exec is not covered, and the child runs without the shim.
 * A relative file is only stat'ed when cwd_known (the kernel resolves it
 * against this process's cwd), so a posix_spawn whose file actions may chdir
 * the child never judges the wrong file.
 */
static void k3sm_plan_exec(const char *path, char *const argv[], int may_read_script,
                           int cwd_known, int too_many_args, k3sm_exec_plan_t *pl) {
    pl->kind = K3SM_EXEC_ASIS;
    pl->report = 0;
    pl->report_target = NULL;
    if (path == NULL) {
        return;
    }
    const char *target = k3sm_rebase(path, pl->path_buf);
    const char *runs = target; /* what the kernel will execute */
    int moved = target != path;
    int is_sh = 0;
    pl->copy = NULL;
    if (!too_many_args && argv != NULL) {
        if (k3sm_shadow_copy(target, pl->copy_buf, &is_sh, &pl->copy)) {
            pl->kind = K3SM_EXEC_DIRECT;
            pl->exec_path = pl->copy_buf;
            pl->argv0 = NULL;
            if (is_sh && (argv[0] == NULL || !k3sm_basename_is_sh(argv[0]))) {
                pl->argv0 = "sh"; /* bash enters POSIX mode only when named sh */
            }
            return;
        }
        if (may_read_script && (g_shadow_dir_len != 0 || g_cfg.enabled) &&
            k3sm_shebang(target, pl->interp, pl->arg)) {
            const char *ri = k3sm_rebase(pl->interp, pl->interp_buf);
            if (k3sm_shadow_copy(pl->interp, pl->copy_buf, &is_sh, NULL)) {
                pl->kind = K3SM_EXEC_SCRIPT;
                pl->exec_path = pl->copy_buf;
                pl->interp_name = is_sh && !k3sm_basename_is_sh(pl->interp) ? "sh" : pl->interp;
                pl->script = target;
                return;
            }
            runs = ri;
            if (ri != pl->interp) {
                pl->kind = K3SM_EXEC_SCRIPT;
                pl->exec_path = ri;
                pl->interp_name = pl->interp;
                pl->script = target;
            }
        }
    }
    /* A Required host whose copy was not usable above: refused, never run.
     * Only on a node with a shadow set (K3SM_SHADOW_DIR), which is where the
     * copy is expected to exist, and only when the copy was looked up: an
     * argv past the rewrite bound skips the lookup and runs as before. */
    if (pl->kind == K3SM_EXEC_ASIS && !too_many_args && g_shadow_dir_len != 0 &&
        k3sm_shadow_is_required(target)) {
        pl->kind = K3SM_EXEC_REFUSE;
        pl->exec_path = target;
        return;
    }
    if (pl->kind == K3SM_EXEC_ASIS && moved) {
        pl->kind = K3SM_EXEC_PATH;
        pl->exec_path = target;
    }
    /* The single no-shadow-rewrite outcome: is this exec uncovered? */
    if (g_cfg.enabled && g_report_len != 0 && runs != NULL && (runs[0] == '/' || cwd_known) &&
        k3sm_restricted(runs)) {
        pl->report = 1;
        pl->report_target = runs;
    }
}

/* k3sm_argc counts argv, stopping one past the rewrite bound. */
static size_t k3sm_argc(char *const argv[]) {
    size_t argc = 0;
    if (argv != NULL) {
        while (argv[argc] != NULL && argc <= K3SM_MAX_REWRITE_ARGC) {
            argc++;
        }
    }
    return argc;
}

/* k3sm_fill_argv writes the rewritten vector for a DIRECT or SCRIPT plan into
 * nargv (capacity argc + 3 + K3SM_SHADOW_APPEND_MAX, the caller's VLA). */
static void k3sm_fill_argv(const k3sm_exec_plan_t *pl, char *const argv[], size_t argc, char **nargv) {
    size_t j = 0;
    if (pl->kind == K3SM_EXEC_DIRECT) {
        for (size_t i = 0; i < argc; i++) {
            nargv[j++] = argv[i];
        }
        if (pl->argv0 != NULL) {
            if (j == 0) {
                j = 1;
            }
            nargv[0] = (char *)pl->argv0;
        }
        /* The copy's appended arguments (pkg/shadowset AppendFor), each unless
         * the caller passed its key or one of its unless arguments. */
        for (size_t k = 0; pl->copy != NULL && j > 0 && k3sm_shadow_append[k].copy != NULL; k++) {
            if (strcmp(k3sm_shadow_append[k].copy, pl->copy) != 0 ||
                k3sm_argv_has(argv, argc, k3sm_shadow_append[k].key, 1)) {
                continue;
            }
            int unless = 0;
            for (size_t u = 0; k3sm_shadow_append[k].unless[u] != NULL; u++) {
                if (k3sm_argv_has(argv, argc, k3sm_shadow_append[k].unless[u], 0)) {
                    unless = 1;
                }
            }
            if (!unless) {
                nargv[j++] = (char *)k3sm_shadow_append[k].arg;
            }
        }
        nargv[j] = NULL;
        return;
    }
    /* SCRIPT: interp [arg] script argv[1..] */
    nargv[j++] = (char *)pl->interp_name;
    if (pl->arg[0] != '\0') {
        nargv[j++] = (char *)pl->arg;
    }
    nargv[j++] = (char *)pl->script;
    for (size_t i = 1; i < argc; i++) {
        nargv[j++] = argv[i];
    }
    nargv[j] = NULL;
}

int k3sm_execve(const char *path, char *const argv[], char *const envp_in[]) {
    char *sticky[K3SM_STICKY_ENV_MAX + 2];
    char *const *envp = k3sm_sticky_envp(envp_in, sticky);
    if (g_shadow_dir_len == 0 && !g_cfg.enabled) {
        return execve(path, argv, envp);
    }
    size_t argc = k3sm_argc(argv);
    k3sm_exec_plan_t pl;
    /* execve resolves a relative path against the caller's own cwd, which is
     * also where the shebang read resolves it. */
    k3sm_plan_exec(path, argv, 1, 1, argc > K3SM_MAX_REWRITE_ARGC, &pl);
    if (pl.report) {
        /* Before the exec: a successful execve does not return, so this
         * records an ATTEMPTED exec (a failing one is reported too). */
        k3sm_report(pl.report_target);
    }
    switch (pl.kind) {
    case K3SM_EXEC_REFUSE:
        k3sm_refuse_required(pl.exec_path);
        errno = ENOEXEC;
        return -1;
    case K3SM_EXEC_PATH:
        return execve(pl.exec_path, argv, envp);
    case K3SM_EXEC_DIRECT:
    case K3SM_EXEC_SCRIPT: {
        char *nargv[argc + 3 + K3SM_SHADOW_APPEND_MAX]; /* sized only now, argc <= K3SM_MAX_REWRITE_ARGC */
        k3sm_fill_argv(&pl, argv, argc, nargv);
        return execve(pl.exec_path, nargv, envp);
    }
    default:
        return execve(path, argv, envp);
    }
}

int k3sm_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                     const posix_spawnattr_t *attr, char *const argv[], char *const envp_in[]) {
    char *sticky[K3SM_STICKY_ENV_MAX + 2];
    char *const *envp = k3sm_sticky_envp(envp_in, sticky);
    if (g_shadow_dir_len == 0 && !g_cfg.enabled) {
        return posix_spawn(pid, path, fa, attr, argv, envp);
    }
    size_t argc = k3sm_argc(argv);
    k3sm_exec_plan_t pl;
    /* A file action may chdir the child before the kernel resolves a relative
     * path, and the actions are opaque here, so a relative script is not read. */
    int may_read = path != NULL && (path[0] == '/' || fa == NULL);
    k3sm_plan_exec(path, argv, may_read, fa == NULL, argc > K3SM_MAX_REWRITE_ARGC, &pl);
    int rc;
    switch (pl.kind) {
    case K3SM_EXEC_REFUSE:
        k3sm_refuse_required(pl.exec_path);
        rc = ENOEXEC;
        break;
    case K3SM_EXEC_PATH:
        rc = posix_spawn(pid, pl.exec_path, fa, attr, argv, envp);
        break;
    case K3SM_EXEC_DIRECT:
    case K3SM_EXEC_SCRIPT: {
        char *nargv[argc + 3 + K3SM_SHADOW_APPEND_MAX]; /* sized only now, argc <= K3SM_MAX_REWRITE_ARGC */
        k3sm_fill_argv(&pl, argv, argc, nargv);
        rc = posix_spawn(pid, pl.exec_path, fa, attr, nargv, envp);
        break;
    }
    default:
        rc = posix_spawn(pid, path, fa, attr, argv, envp);
        break;
    }
    if (rc == 0 && pl.report) {
        /* Only a spawn that happened is reported, from the parent. */
        k3sm_report(pl.report_target);
    }
    return rc;
}

__attribute__((used)) static const interpose_t k3sm_path_interposers[]
    __attribute__((section("__DATA,__interpose"))) = {
        {(const void *)k3sm_open, (const void *)open},
        {(const void *)k3sm_openat, (const void *)openat},
        {(const void *)k3sm_open_nocancel, (const void *)k3sm_real_open_nocancel},
        {(const void *)k3sm_openat_nocancel, (const void *)k3sm_real_openat_nocancel},
        {(const void *)k3sm_stat, (const void *)stat},
        {(const void *)k3sm_lstat, (const void *)lstat},
        {(const void *)k3sm_fstatat, (const void *)fstatat},
        {(const void *)k3sm_access, (const void *)access},
        {(const void *)k3sm_faccessat, (const void *)faccessat},
        {(const void *)k3sm_opendir, (const void *)opendir},
        {(const void *)k3sm_chdir, (const void *)chdir},
        {(const void *)k3sm_mkdir, (const void *)mkdir},
        {(const void *)k3sm_mkdirat, (const void *)mkdirat},
        {(const void *)k3sm_rmdir, (const void *)rmdir},
        {(const void *)k3sm_unlink, (const void *)unlink},
        {(const void *)k3sm_unlinkat, (const void *)unlinkat},
        {(const void *)k3sm_rename, (const void *)rename},
        {(const void *)k3sm_chmod, (const void *)chmod},
        {(const void *)k3sm_fchmodat, (const void *)fchmodat},
        {(const void *)k3sm_linkat, (const void *)linkat},
        {(const void *)k3sm_symlink, (const void *)symlink},
        {(const void *)k3sm_symlinkat, (const void *)symlinkat},
        {(const void *)k3sm_readlink, (const void *)readlink},
        {(const void *)k3sm_utimensat, (const void *)utimensat},
        {(const void *)k3sm_clonefileat, (const void *)clonefileat},
        {(const void *)k3sm_fopen, (const void *)fopen},
        {(const void *)k3sm_freopen, (const void *)freopen},
        {(const void *)k3sm_execve, (const void *)execve},
        {(const void *)k3sm_posix_spawn, (const void *)posix_spawn},
        {(const void *)k3sm_sem_open, (const void *)sem_open},
        {(const void *)k3sm_sem_unlink, (const void *)sem_unlink},
        {(const void *)k3sm_shmget, (const void *)shmget},
        {(const void *)k3sm_semget, (const void *)semget},
        {(const void *)k3sm_msgget, (const void *)msgget},
};

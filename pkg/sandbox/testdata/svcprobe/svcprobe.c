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

/*
 * svcprobe: the helper TestClassBaselineReachServices runs, once confined (the
 * exec-shim applies the pod profile before it starts this program) and once
 * unconfined as the control. It performs one operation and prints one line:
 *
 *   SVCPROBE ok
 *   SVCPROBE <errno|kern|ioreturn|notify> <decimal code>
 *   SVCPROBE none <what was not found>
 *
 * Before a System V create it also prints "SVCPROBE-PID <its own pid>", which is
 * the creator the kernel records for a shared memory segment.
 *
 * It exits 0 whenever it printed a line, and 2 on a usage or setup error.
 *
 * What it does to the host is limited on purpose: a shared memory segment is
 * opened and closed, never mapped; an IOKit user client is opened and closed,
 * no method is called; a Mach name is looked up or registered, no message is
 * sent to it; the syslog socket is connected, nothing is written.
 */

#include <errno.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <notify.h>
#include <semaphore.h>
#include <servers/bootstrap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <IOKit/IOKitLib.h>

/*
 * Private SPI, used by this test helper only: libxpc exports bootstrap_register2
 * but no SDK header declares it. The flag asks launchd for a per-pid (local-name)
 * registration, visible to nothing but this process.
 */
#define SVCPROBE_PER_PID_SERVICE 1ULL
kern_return_t bootstrap_register2(mach_port_t bp, name_t name, mach_port_t sp, uint64_t flags);

static int ok(void) {
    printf("SVCPROBE ok\n");
    return 0;
}

static int code(const char *kind, long long c) {
    printf("SVCPROBE %s %lld\n", kind, c);
    return 0;
}

static int none(const char *what) {
    printf("SVCPROBE none %s\n", what);
    return 0;
}

static int rc(int r) {
    return r < 0 ? code("errno", errno) : ok();
}

static int kern(kern_return_t kr) {
    return kr == KERN_SUCCESS ? ok() : code("kern", kr);
}

/* sysv looks an object up by key, or creates it when flags carry IPC_CREAT. */
static int sysv(const char *kind, const char *key, int flags) {
    key_t k = (key_t)strtol(key, NULL, 10);
    int create = (flags & IPC_CREAT) != 0;
    if (strcmp(kind, "shm") == 0) {
        return rc(shmget(k, create ? 4096 : 0, flags));
    }
    if (strcmp(kind, "sem") == 0) {
        return rc(semget(k, create ? 1 : 0, flags));
    }
    if (strcmp(kind, "msg") == 0) {
        return rc(msgget(k, flags));
    }
    fprintf(stderr, "unknown System V kind %s\n", kind);
    return 2;
}

static int shm(const char *name, int flags) {
    int fd = shm_open(name, flags, 0600);
    if (fd < 0) {
        return code("errno", errno);
    }
    close(fd);
    return ok();
}

static int sem(const char *name, int flags) {
    sem_t *s = sem_open(name, flags, 0600, 0);
    if (s == SEM_FAILED) {
        return code("errno", errno);
    }
    sem_close(s);
    return ok();
}

/* notify registers for name, posts it and waits for its own post to arrive. */
static int notify(const char *name) {
    int token = 0, seen = 0;
    uint32_t st = notify_register_check(name, &token);
    if (st == NOTIFY_STATUS_OK) {
        /* The first check after a registration always reports a change. */
        st = notify_check(token, &seen);
    }
    if (st == NOTIFY_STATUS_OK) {
        st = notify_post(name);
    }
    if (st != NOTIFY_STATUS_OK) {
        return code("notify", st);
    }
    for (int i = 0; i < 500; i++) {
        seen = 0;
        st = notify_check(token, &seen);
        if (st != NOTIFY_STATUS_OK) {
            return code("notify", st);
        }
        if (seen) {
            notify_cancel(token);
            return ok();
        }
        usleep(10000);
    }
    return none("post-not-delivered");
}

static int iokit(const char *cls) {
    io_service_t svc = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(cls));
    if (svc == IO_OBJECT_NULL) {
        return none("service");
    }
    io_connect_t conn = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(svc, mach_task_self(), 0, &conn);
    IOObjectRelease(svc);
    if (kr != KERN_SUCCESS) {
        return code("ioreturn", (long long)(uint32_t)kr);
    }
    IOServiceClose(conn);
    return ok();
}

static int syslog_connect(const char *path) {
    struct sockaddr_un sa = {.sun_family = AF_UNIX};
    if (strlcpy(sa.sun_path, path, sizeof(sa.sun_path)) >= sizeof(sa.sun_path)) {
        fprintf(stderr, "socket path too long\n");
        return 2;
    }
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) {
        return code("errno", errno);
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        return code("errno", errno);
    }
    close(fd);
    return ok();
}

static int mach_look_up(const char *name) {
    mach_port_t port = MACH_PORT_NULL;
    return kern(bootstrap_look_up(bootstrap_port, name, &port));
}

static int mach_register(const char *arg, int per_pid) {
    mach_port_t port = MACH_PORT_NULL;
    name_t name;
    if (strlcpy(name, arg, sizeof(name)) >= sizeof(name)) {
        fprintf(stderr, "Mach name too long\n");
        return 2;
    }
    if (mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port) != KERN_SUCCESS ||
        mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
        fprintf(stderr, "cannot allocate a Mach port\n");
        return 2;
    }
    /* The registration ends when this process exits and the port dies. */
    if (per_pid) {
        return kern(bootstrap_register2(bootstrap_port, name, port, SVCPROBE_PER_PID_SERVICE));
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    return kern(bootstrap_register(bootstrap_port, name, port));
#pragma clang diagnostic pop
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "sysv-create") == 0) {
        printf("SVCPROBE-PID %d\n", (int)getpid());
        return sysv(argv[2], argv[3], IPC_CREAT | IPC_EXCL | 0600);
    }
    if (argc == 4 && strcmp(argv[1], "sysv-open") == 0) {
        return sysv(argv[2], argv[3], 0);
    }
    if (argc == 3) {
        const char *op = argv[1], *arg = argv[2];
        if (strcmp(op, "shm-create") == 0) {
            return shm(arg, O_CREAT | O_EXCL | O_RDWR);
        }
        if (strcmp(op, "shm-open") == 0) {
            return shm(arg, O_RDONLY);
        }
        if (strcmp(op, "shm-unlink") == 0) {
            return rc(shm_unlink(arg));
        }
        if (strcmp(op, "sem-create") == 0) {
            return sem(arg, O_CREAT | O_EXCL);
        }
        if (strcmp(op, "sem-open") == 0) {
            return sem(arg, 0);
        }
        if (strcmp(op, "sem-unlink") == 0) {
            return rc(sem_unlink(arg));
        }
        if (strcmp(op, "notify") == 0) {
            return notify(arg);
        }
        if (strcmp(op, "iokit-open") == 0) {
            return iokit(arg);
        }
        if (strcmp(op, "syslog-connect") == 0) {
            return syslog_connect(arg);
        }
        if (strcmp(op, "mach-lookup") == 0) {
            return mach_look_up(arg);
        }
        if (strcmp(op, "mach-register-local") == 0) {
            return mach_register(arg, 1);
        }
        if (strcmp(op, "mach-register-global") == 0) {
            return mach_register(arg, 0);
        }
    }
    fprintf(stderr, "usage: svcprobe <op> <argument> [argument]\n");
    return 2;
}

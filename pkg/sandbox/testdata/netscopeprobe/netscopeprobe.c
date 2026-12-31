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
 * netscopeprobe: the helper TestNetScopeForms runs, once confined (the exec-shim
 * applies the profile before it starts this program) and once unconfined as the
 * control. It tries one operation and prints one line:
 *
 *   RESULT <stage> <errno>    the call that failed
 *   RESULT done 0             everything worked
 *
 * Lines that start with NOTE come before it and say what a call beside the
 * measured one answered.
 *
 * An errno of -1 means the calls worked and the data or the state was wrong. The
 * stage "reply" means the request had already left this process. It exits 0
 * whenever it printed that line, and 2 on a usage error.
 *
 *   inet <tcp|udp|icmp> <4|6|m> <op> <ip> <port> <scope> <reply|send>
 *        op: socket listen bind connect connectx sendto sendmsg unspec reconnect
 *        (reconnect: a connect with family AF_UNSPEC, then a plain one)
 *        (family m is an IPv6 socket and a v4-mapped destination)
 *   join <4|6> <interface index>          join a multicast group on loopback
 *   sys <control|event|route|vsock>       create the socket, nothing more
 *   stream <state> <connect|connectx|disconnectx> <path> <endpoint>
 *        state: fresh received pair peer-closed peer-shutdown own-shutdown
 *   dgram <connect|sendto|sendmsg|sendfd> <path>
 *   received <op> <endpoint>              use a descriptor the endpoint hands out
 *        op: readwrite shutdown sizes rcvtimeo sndtimeo fork exec descriptor
 *            tcplisten tcpaccept
 *   serve <path> | dial <path>            the two ends of one unix stream
 *   loop <path>                           both ends in one process
 *   ubind <path>                          bind, then unlink
 *   alias <symlink|link|rename> <target> <alias>   make it, connect, undo it
 *   move <rename|link|swap> <from> <to>            do it, connect to <to>, leave it
 *   unlink <path>
 *   dirbind <folder> <link> <name>        bind through a symlink to a folder
 *   mk <file|dir|fifo> <path>             create it, then remove it
 *   self <rmdir|rename|replace|chmod|chown|chflags|acl> <path> [other path]
 *   at <folder> <command...>              chdir first
 *   fdecho <fd>                           internal: the exec'd half of "received exec"
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define BAD_STATE (-1)

static const char *self_path;

static int report(const char *stage, int code) {
    printf("RESULT %s %d\n", stage, code);
    fflush(stdout);
    return 0;
}

static int fail(const char *stage) { return report(stage, errno); }

static int ok(void) { return report("done", 0); }

static int usage(void) {
    /* Not the arguments themselves: they can be host addresses. */
    fprintf(stderr, "netscopeprobe: bad arguments\n");
    exit(2);
}

static int is(const char *a, const char *b) { return strcmp(a, b) == 0; }

static struct sockaddr_un unix_addr(const char *path) {
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    if (strlen(path) >= sizeof(sa.sun_path)) {
        fprintf(stderr, "netscopeprobe: a socket path of %zu bytes is too long\n", strlen(path));
        exit(2);
    }
    sa.sun_family = AF_UNIX;
    sa.sun_len = sizeof(sa);
    strcpy(sa.sun_path, path);
    return sa;
}

static int unix_connect(int fd, const char *path) {
    struct sockaddr_un sa = unix_addr(path);
    return connect(fd, (struct sockaddr *)&sa, sizeof(sa));
}

static int unix_bind(int fd, const char *path) {
    struct sockaddr_un sa = unix_addr(path);
    return bind(fd, (struct sockaddr *)&sa, sizeof(sa));
}

static void timeout(int fd, int option, int millis) {
    struct timeval tv = {.tv_sec = millis / 1000, .tv_usec = (millis % 1000) * 1000};
    if (setsockopt(fd, SOL_SOCKET, option, &tv, sizeof(tv)) != 0) {
        printf("NOTE set-timeout %d\n", errno);
    }
}

/* echo writes four bytes and reads the same four back. NULL means it worked;
 * otherwise the failed stage, with errno set (0 for an early end or bad data). */
static const char *echo(int fd) {
    char buf[4];
    size_t got = 0;
    if (write(fd, "ping", 4) != 4) {
        return "write";
    }
    while (got < sizeof(buf)) {
        ssize_t n = read(fd, buf + got, sizeof(buf) - got);
        if (n < 0) {
            return "read";
        }
        if (n == 0) {
            errno = 0;
            return "read";
        }
        got += (size_t)n;
    }
    if (memcmp(buf, "ping", 4) != 0) {
        errno = 0;
        return "read";
    }
    return NULL;
}

static int echo_result(int fd) {
    const char *stage = echo(fd);
    if (stage == NULL) {
        return ok();
    }
    return report(stage, errno == 0 ? BAD_STATE : errno);
}

/* ---- IP sockets ---- */

static uint16_t checksum(const uint8_t *p, size_t n) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < n; i += 2) {
        sum += (uint32_t)(p[i] << 8 | p[i + 1]);
    }
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

static int inet_probe(char **a) {
    const char *proto = a[0], *family = a[1], *op = a[2], *ip = a[3];
    int tcp = is(proto, "tcp"), icmp = is(proto, "icmp"), reply = is(a[6], "reply");
    int v6 = !is(family, "4");
    int number = !icmp ? 0 : v6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    struct sockaddr_storage ss;
    struct sockaddr *to = (struct sockaddr *)&ss;
    socklen_t len;

    memset(&ss, 0, sizeof(ss));
    if (v6) {
        struct sockaddr_in6 *sa = (struct sockaddr_in6 *)&ss;
        char text[INET6_ADDRSTRLEN + 8];
        snprintf(text, sizeof(text), "%s%s", is(family, "m") ? "::ffff:" : "", ip);
        len = sizeof(*sa);
        sa->sin6_len = sizeof(*sa);
        sa->sin6_family = AF_INET6;
        sa->sin6_port = htons((uint16_t)atoi(a[4]));
        sa->sin6_scope_id = (uint32_t)atoi(a[5]);
        if (inet_pton(AF_INET6, text, &sa->sin6_addr) != 1) {
            return usage();
        }
    } else {
        struct sockaddr_in *sa = (struct sockaddr_in *)&ss;
        len = sizeof(*sa);
        sa->sin_len = sizeof(*sa);
        sa->sin_family = AF_INET;
        sa->sin_port = htons((uint16_t)atoi(a[4]));
        if (inet_pton(AF_INET, ip, &sa->sin_addr) != 1) {
            return usage();
        }
    }

    int fd = socket(v6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, number);
    if (fd < 0) {
        return fail("socket");
    }
    if (is(op, "socket")) {
        return ok();
    }
    if (is(op, "listen")) {
        return listen(fd, 1) != 0 ? fail("listen") : ok();
    }
    if (is(op, "bind")) {
        return bind(fd, to, len) != 0 ? fail("bind") : ok();
    }
    timeout(fd, SO_RCVTIMEO, 5000);
    if (!v6 && IN_MULTICAST(ntohl(((struct sockaddr_in *)&ss)->sin_addr.s_addr))) {
        /* The test's receiver joined the group on loopback only. */
        struct in_addr loop = {.s_addr = htonl(INADDR_LOOPBACK)};
        if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &loop, sizeof(loop)) != 0) {
            /* The datagram would leave on a real interface. */
            return fail("multicast-if");
        }
    }

    uint8_t echo_request[12] = {v6 ? 128 : 8, 0, 0, 0, 0x4b, 0x33, 0, 1, 'k', '3', 's', 'm'};
    if (icmp && !v6) {
        uint16_t sum = checksum(echo_request, sizeof(echo_request));
        echo_request[2] = (uint8_t)(sum >> 8);
        echo_request[3] = (uint8_t)sum;
    }
    struct iovec iov = {.iov_base = "probe", .iov_len = 5};
    if (icmp) {
        iov.iov_base = echo_request;
        iov.iov_len = sizeof(echo_request);
    }

    if (is(op, "connect") || is(op, "unspec") || is(op, "reconnect")) {
        sa_family_t named = ss.ss_family;
        if (!is(op, "connect")) {
            ss.ss_family = AF_UNSPEC;
        }
        if (is(op, "reconnect")) {
            printf("NOTE unspec-connect %d\n", connect(fd, to, len) == 0 ? 0 : errno);
            ss.ss_family = named;
        }
        if (connect(fd, to, len) != 0) {
            return fail("connect");
        }
        if (tcp) {
            return ok();
        }
        if (send(fd, iov.iov_base, iov.iov_len, 0) < 0) {
            return fail("send");
        }
    } else if (is(op, "connectx")) {
        sa_endpoints_t ep;
        size_t sent = 0;
        memset(&ep, 0, sizeof(ep));
        ep.sae_dstaddr = to;
        ep.sae_dstaddrlen = len;
        if (connectx(fd, &ep, SAE_ASSOCID_ANY, tcp ? CONNECT_DATA_IDEMPOTENT : 0, &iov, 1, &sent, NULL) != 0 &&
            errno != EINPROGRESS) {
            return fail("connectx");
        }
        if (tcp) {
            struct pollfd p = {.fd = fd, .events = POLLOUT};
            int err = 0;
            socklen_t errlen = sizeof(err);
            int n = poll(&p, 1, 5000);
            if (n < 0) {
                return fail("poll");
            }
            if (n == 0) {
                return report("poll", ETIMEDOUT);
            }
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) != 0) {
                return fail("so-error");
            }
            return err != 0 ? report("connect-result", err) : ok();
        }
    } else if (is(op, "sendto")) {
        if (sendto(fd, iov.iov_base, iov.iov_len, 0, to, len) < 0) {
            return fail("sendto");
        }
    } else if (is(op, "sendmsg")) {
        struct msghdr m;
        memset(&m, 0, sizeof(m));
        m.msg_name = to;
        m.msg_namelen = len;
        m.msg_iov = &iov;
        m.msg_iovlen = 1;
        if (sendmsg(fd, &m, 0) < 0) {
            return fail("sendmsg");
        }
    } else {
        return usage();
    }
    if (reply) {
        char buf[64];
        if (recv(fd, buf, sizeof(buf), 0) < 0) {
            return fail("reply");
        }
    }
    return ok();
}

static int join_probe(const char *family, const char *index) {
    int v6 = is(family, "6");
    int fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return fail("socket");
    }
    if (v6) {
        struct ipv6_mreq m;
        memset(&m, 0, sizeof(m));
        m.ipv6mr_interface = (unsigned int)atoi(index);
        if (inet_pton(AF_INET6, "ff12::4b34", &m.ipv6mr_multiaddr) != 1) {
            return usage();
        }
        return setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &m, sizeof(m)) != 0 ? fail("join") : ok();
    }
    struct ip_mreq m;
    memset(&m, 0, sizeof(m));
    m.imr_interface.s_addr = htonl(INADDR_LOOPBACK);
    if (inet_pton(AF_INET, "239.255.75.52", &m.imr_multiaddr) != 1) {
        return usage();
    }
    return setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof(m)) != 0 ? fail("join") : ok();
}

static int sys_probe(const char *kind) {
    int fd;
    if (is(kind, "control")) {
        fd = socket(AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    } else if (is(kind, "event")) {
        fd = socket(AF_SYSTEM, SOCK_RAW, SYSPROTO_EVENT);
    } else if (is(kind, "route")) {
        fd = socket(AF_ROUTE, SOCK_RAW, 0);
    } else if (is(kind, "vsock")) {
        fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    } else {
        return usage();
    }
    return fd < 0 ? fail("socket") : ok();
}

/* ---- descriptors handed out by the endpoint ---- */

/* take reads one byte and one descriptor from fd. It returns -1 with errno set,
 * errno 0 when no descriptor came with the byte. */
static int take(int fd) {
    char byte;
    union {
        struct cmsghdr align;
        char space[CMSG_SPACE(sizeof(int))];
    } control;
    struct iovec iov = {.iov_base = &byte, .iov_len = 1};
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = control.space;
    m.msg_controllen = sizeof(control.space);
    ssize_t n = recvmsg(fd, &m, 0);
    if (n < 0) {
        return -1;
    }
    struct cmsghdr *c = n == 1 ? CMSG_FIRSTHDR(&m) : NULL;
    if (c == NULL || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
        errno = 0;
        return -1;
    }
    int got;
    memcpy(&got, CMSG_DATA(c), sizeof(got));
    return got;
}

/* receive asks the endpoint for the descriptor kind names. The connection stays
 * open until this process ends, which is how the test knows when to clean up. A
 * failure is reported here and ends the process. */
static int receive(const char *endpoint, char kind) {
    int conn = socket(AF_UNIX, SOCK_STREAM, 0);
    if (conn < 0) {
        exit(fail("endpoint-socket"));
    }
    if (unix_connect(conn, endpoint) != 0) {
        exit(fail("endpoint-connect"));
    }
    if (write(conn, &kind, 1) != 1) {
        exit(fail("endpoint-write"));
    }
    int fd = take(conn);
    if (fd < 0) {
        exit(report("endpoint-receive", errno == 0 ? BAD_STATE : errno));
    }
    return fd;
}

static int child_result(pid_t pid) {
    int status;
    if (waitpid(pid, &status, 0) != pid) {
        return fail("wait");
    }
    if (!WIFEXITED(status)) {
        return report("child", BAD_STATE);
    }
    return WEXITSTATUS(status) == 0 ? ok() : report("child", WEXITSTATUS(status));
}

/* echo_status is echo as an exit status: 0, or the errno (255 for bad data). */
static int echo_status(int fd) {
    if (echo(fd) == NULL) {
        return 0;
    }
    return errno == 0 ? 255 : errno;
}

static int received_probe(const char *op, const char *endpoint) {
    if (is(op, "readwrite")) {
        return echo_result(receive(endpoint, 'p'));
    }
    if (is(op, "shutdown")) {
        char byte;
        int fd = receive(endpoint, 'p');
        if (shutdown(fd, SHUT_WR) != 0) {
            return fail("shutdown");
        }
        /* The peer closes when it reads the end of the stream. */
        ssize_t n = read(fd, &byte, 1);
        return n < 0 ? fail("read") : n > 0 ? report("read", BAD_STATE) : ok();
    }
    if (is(op, "sizes")) {
        int fd = receive(endpoint, 'p');
        int options[2] = {SO_SNDBUF, SO_RCVBUF};
        for (int i = 0; i < 2; i++) {
            int want = 32768, got = 0;
            socklen_t len = sizeof(got);
            if (setsockopt(fd, SOL_SOCKET, options[i], &want, sizeof(want)) != 0) {
                return fail("setsockopt");
            }
            if (getsockopt(fd, SOL_SOCKET, options[i], &got, &len) != 0) {
                return fail("getsockopt");
            }
            if (got < want) {
                return report("getsockopt", BAD_STATE);
            }
        }
        return echo_result(fd);
    }
    if (is(op, "rcvtimeo") || is(op, "sndtimeo")) {
        /* The peer of this pair never reads and never writes. */
        char block[4096];
        int fd = receive(endpoint, 'q');
        int sending = is(op, "sndtimeo");
        struct timeval tv = {.tv_sec = 0, .tv_usec = 200000};
        if (setsockopt(fd, SOL_SOCKET, sending ? SO_SNDTIMEO : SO_RCVTIMEO, &tv, sizeof(tv)) != 0) {
            return fail("setsockopt");
        }
        memset(block, 'x', sizeof(block));
        ssize_t n;
        do {
            n = sending ? write(fd, block, sizeof(block)) : read(fd, block, sizeof(block));
        } while (sending && n > 0);
        if (n < 0 && errno == EAGAIN) {
            return ok();
        }
        return n < 0 ? fail(sending ? "write" : "read") : report(sending ? "write" : "read", BAD_STATE);
    }
    if (is(op, "fork") || is(op, "exec")) {
        int fd = receive(endpoint, 'p');
        char number[16];
        snprintf(number, sizeof(number), "%d", fd);
        fflush(stdout);
        pid_t pid = fork();
        if (pid < 0) {
            return fail("fork");
        }
        if (pid == 0) {
            if (is(op, "exec")) {
                execl(self_path, self_path, "fdecho", number, (char *)NULL);
                _exit(errno);
            }
            _exit(echo_status(fd));
        }
        return child_result(pid);
    }
    if (is(op, "descriptor")) {
        int session = receive(endpoint, 'b');
        int fd = take(session);
        if (fd < 0) {
            return report("session-receive", errno == 0 ? BAD_STATE : errno);
        }
        return echo_result(fd);
    }
    if (is(op, "tcplisten")) {
        return listen(receive(endpoint, 't'), 1) != 0 ? fail("listen") : ok();
    }
    if (is(op, "tcpaccept")) {
        /* The test has already connected to this listener. */
        return accept(receive(endpoint, 'l'), NULL, NULL) < 0 ? fail("accept") : ok();
    }
    return usage();
}

/* ---- unix sockets by path ---- */

static int stream_probe(const char *state, const char *op, const char *path, const char *endpoint) {
    int fd;
    if (is(state, "fresh")) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return fail("socket");
        }
    } else if (is(state, "received")) {
        fd = receive(endpoint, 'u');
    } else if (is(state, "pair")) {
        fd = receive(endpoint, 'p');
    } else if (is(state, "peer-closed")) {
        fd = receive(endpoint, 'c');
    } else if (is(state, "peer-shutdown")) {
        fd = receive(endpoint, 'x');
    } else if (is(state, "own-shutdown")) {
        fd = receive(endpoint, 'p');
        if (shutdown(fd, SHUT_RDWR) != 0) {
            return fail("shutdown");
        }
    } else {
        return usage();
    }
    if (is(op, "connectx")) {
        struct sockaddr_un sa = unix_addr(path);
        sa_endpoints_t ep;
        memset(&ep, 0, sizeof(ep));
        ep.sae_dstaddr = (struct sockaddr *)&sa;
        ep.sae_dstaddrlen = sizeof(sa);
        return connectx(fd, &ep, SAE_ASSOCID_ANY, 0, NULL, 0, NULL, NULL) != 0 ? fail("connectx") : ok();
    }
    if (is(op, "disconnectx")) {
        /* What matters is whether the connect after it gets anywhere. */
        int r = disconnectx(fd, SAE_ASSOCID_ANY, SAE_CONNID_ANY);
        printf("NOTE disconnectx %d\n", r == 0 ? 0 : errno);
    } else if (!is(op, "connect")) {
        return usage();
    }
    return unix_connect(fd, path) != 0 ? fail("connect") : ok();
}

static int dgram_probe(const char *op, const char *path) {
    int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) {
        return fail("socket");
    }
    if (is(op, "connect")) {
        return unix_connect(fd, path) != 0 ? fail("connect") : ok();
    }
    struct sockaddr_un sa = unix_addr(path);
    if (is(op, "sendto")) {
        return sendto(fd, "x", 1, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? fail("sendto") : ok();
    }
    struct iovec iov = {.iov_base = "x", .iov_len = 1};
    union {
        struct cmsghdr align;
        char space[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr m;
    memset(&m, 0, sizeof(m));
    memset(&control, 0, sizeof(control));
    m.msg_name = &sa;
    m.msg_namelen = sizeof(sa);
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    if (is(op, "sendfd")) {
        int null = open("/dev/null", O_RDONLY);
        if (null < 0) {
            return fail("open-null");
        }
        m.msg_control = control.space;
        m.msg_controllen = sizeof(control.space);
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &null, sizeof(null));
    } else if (!is(op, "sendmsg")) {
        return usage();
    }
    return sendmsg(fd, &m, 0) < 0 ? fail("sendmsg") : ok();
}

/* serve answers one connection on path. */
static int serve(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return fail("socket");
    }
    if (unix_bind(fd, path) != 0) {
        return fail("bind");
    }
    if (listen(fd, 1) != 0) {
        return fail("listen");
    }
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int ready = poll(&p, 1, 15000);
    if (ready <= 0) {
        return ready < 0 ? fail("poll") : report("poll", ETIMEDOUT);
    }
    int conn = accept(fd, NULL, NULL);
    if (conn < 0) {
        return fail("accept");
    }
    char buf[4];
    size_t got = 0;
    timeout(conn, SO_RCVTIMEO, 5000);
    while (got < sizeof(buf)) {
        ssize_t n = read(conn, buf + got, sizeof(buf) - got);
        if (n <= 0) {
            return n < 0 ? fail("read") : report("read", BAD_STATE);
        }
        got += (size_t)n;
    }
    return write(conn, buf, sizeof(buf)) != (ssize_t)sizeof(buf) ? fail("write") : ok();
}

/* dial retries until the other process listens, for about ten seconds. A name
 * that does not exist yet may answer EPERM under a profile, so that is retried
 * too; a lasting refusal is still reported. */
static int dial(const char *path) {
    for (int tries = 0;; tries++) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) {
            return fail("socket");
        }
        if (unix_connect(fd, path) == 0) {
            timeout(fd, SO_RCVTIMEO, 5000);
            return echo_result(fd);
        }
        if ((errno != ENOENT && errno != ECONNREFUSED && errno != EPERM) || tries >= 500) {
            return fail("connect");
        }
        close(fd);
        usleep(20000);
    }
}

static int loop(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int client = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0 || client < 0) {
        return fail("socket");
    }
    if (unix_bind(fd, path) != 0) {
        return fail("bind");
    }
    if (listen(fd, 1) != 0) {
        return fail("listen");
    }
    if (unix_connect(client, path) != 0) {
        return fail("connect");
    }
    if (accept(fd, NULL, NULL) < 0) {
        return fail("accept");
    }
    return unlink(path) != 0 ? fail("unlink") : ok();
}

static int ubind(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return fail("socket");
    }
    if (unix_bind(fd, path) != 0) {
        return fail("bind");
    }
    return unlink(path) != 0 ? fail("unlink") : ok();
}

/* ---- names ---- */

static int make_alias(const char *how, const char *target, const char *alias) {
    if (is(how, "symlink")) {
        return symlink(target, alias);
    }
    if (is(how, "link")) {
        return link(target, alias);
    }
    if (is(how, "rename")) {
        return rename(target, alias);
    }
    if (is(how, "swap")) {
        return renamex_np(target, alias, RENAME_SWAP);
    }
    return usage();
}

static int alias_probe(const char *how, const char *target, const char *alias) {
    if (make_alias(how, target, alias) != 0) {
        return fail(how);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int err = fd < 0 || unix_connect(fd, alias) != 0 ? errno : 0;
    int undone = is(how, "rename") ? rename(alias, target) : unlink(alias);
    if (undone != 0) {
        /* Later probes need the target where it was. */
        int undo = errno;
        printf("NOTE connect %d\n", err);
        return report("undo", undo);
    }
    return err != 0 ? report("connect", err) : ok();
}

/* move leaves its result in place: the caller gives every run its own sockets. */
static int move(const char *how, const char *from, const char *to) {
    if (make_alias(how, from, to) != 0) {
        return fail(how);
    }
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return fail("socket");
    }
    return unix_connect(fd, to) != 0 ? fail("connect") : ok();
}

static int dirbind(const char *folder, const char *alias, const char *name) {
    char path[1024];
    if (symlink(folder, alias) != 0) {
        return fail("symlink");
    }
    snprintf(path, sizeof(path), "%s/%s", alias, name);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int err = fd < 0 || unix_bind(fd, path) != 0 ? errno : 0;
    if (err == 0) {
        unlink(path);
    }
    unlink(alias);
    return err != 0 ? report("bind", err) : ok();
}

static int mk(const char *kind, const char *path) {
    if (is(kind, "file")) {
        if (open(path, O_CREAT | O_EXCL | O_WRONLY, 0600) < 0) {
            return fail("create");
        }
    } else if (is(kind, "dir")) {
        if (mkdir(path, 0700) != 0) {
            return fail("mkdir");
        }
        return rmdir(path) != 0 ? fail("rmdir") : ok();
    } else if (is(kind, "fifo")) {
        if (mkfifo(path, 0600) != 0) {
            return fail("mkfifo");
        }
    } else {
        return usage();
    }
    return unlink(path) != 0 ? fail("unlink") : ok();
}

/* set_acl gives everyone a read entry on path. The entry names the group by its
 * fixed UUID, so nothing here asks a directory service. */
static int set_acl(const char *path) {
    static const uint8_t everyone[16] = {0xAB, 0xCD, 0xEF, 0xAB, 0xCD, 0xEF, 0xAB, 0xCD,
                                         0xEF, 0xAB, 0xCD, 0xEF, 0x00, 0x00, 0x00, 0x0C};
    acl_t acl = acl_init(1);
    acl_entry_t entry;
    acl_permset_t perms;
    if (acl == NULL || acl_create_entry(&acl, &entry) != 0 || acl_set_tag_type(entry, ACL_EXTENDED_ALLOW) != 0 ||
        acl_set_qualifier(entry, everyone) != 0 || acl_get_permset(entry, &perms) != 0 ||
        acl_add_perm(perms, ACL_READ_DATA) != 0 || acl_set_permset(entry, perms) != 0) {
        return fail("acl-build");
    }
    return acl_set_file(path, ACL_TYPE_EXTENDED, acl) != 0 ? fail("acl") : ok();
}

static int self_probe(const char *op, const char *path, const char *other) {
    int r;
    if (is(op, "rmdir")) {
        r = rmdir(path);
    } else if (is(op, "rename") && other != NULL) {
        r = rename(path, other);
    } else if (is(op, "replace") && other != NULL) {
        r = rename(other, path);
    } else if (is(op, "chmod")) {
        r = chmod(path, 0777);
    } else if (is(op, "chown")) {
        r = chown(path, geteuid(), getegid());
    } else if (is(op, "chflags")) {
        r = chflags(path, UF_HIDDEN);
    } else if (is(op, "acl")) {
        return set_acl(path);
    } else {
        return usage();
    }
    return r != 0 ? fail(op) : ok();
}

static int dispatch(int n, char **a) {
    if (n < 2) {
        return usage();
    }
    const char *cmd = a[0];
    if (is(cmd, "at") && n > 2) {
        return chdir(a[1]) != 0 ? fail("chdir") : dispatch(n - 2, a + 2);
    }
    if (is(cmd, "inet") && n == 8) {
        return inet_probe(a + 1);
    }
    if (is(cmd, "join") && n == 3) {
        return join_probe(a[1], a[2]);
    }
    if (is(cmd, "sys") && n == 2) {
        return sys_probe(a[1]);
    }
    if (is(cmd, "stream") && n == 5) {
        return stream_probe(a[1], a[2], a[3], a[4]);
    }
    if (is(cmd, "dgram") && n == 3) {
        return dgram_probe(a[1], a[2]);
    }
    if (is(cmd, "received") && n == 3) {
        return received_probe(a[1], a[2]);
    }
    if (is(cmd, "serve") && n == 2) {
        return serve(a[1]);
    }
    if (is(cmd, "dial") && n == 2) {
        return dial(a[1]);
    }
    if (is(cmd, "loop") && n == 2) {
        return loop(a[1]);
    }
    if (is(cmd, "ubind") && n == 2) {
        return ubind(a[1]);
    }
    if (is(cmd, "alias") && n == 4) {
        return alias_probe(a[1], a[2], a[3]);
    }
    if (is(cmd, "move") && n == 4) {
        return move(a[1], a[2], a[3]);
    }
    if (is(cmd, "unlink") && n == 2) {
        return unlink(a[1]) != 0 ? fail("unlink") : ok();
    }
    if (is(cmd, "dirbind") && n == 4) {
        return dirbind(a[1], a[2], a[3]);
    }
    if (is(cmd, "mk") && n == 3) {
        return mk(a[1], a[2]);
    }
    if (is(cmd, "self") && (n == 3 || n == 4)) {
        return self_probe(a[1], a[2], n == 4 ? a[3] : NULL);
    }
    if (is(cmd, "fdecho") && n == 2) {
        exit(echo_status(atoi(a[1])));
    }
    return usage();
}

int main(int argc, char **argv) {
    self_path = argv[0];
    signal(SIGPIPE, SIG_IGN);
    /* Shorter than the test's own bound, so a hung probe prints no result. */
    alarm(25);
    return dispatch(argc - 1, argv + 1);
}

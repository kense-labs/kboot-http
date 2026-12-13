/* Native kqueue (macOS/BSD) / epoll (Linux) HTTP Reactor + TCP_NODELAY + SO_REUSEPORT for kboot_http.
 * - O(ready) event demultiplexing (1 syscall returns up to 64 ready connections)
 * - Automatic TCP_NODELAY + O_NONBLOCK + SO_NOSIGPIPE on every accepted peer
 * - Optional SO_REUSEPORT multi-process scaling on the exact same port
 * - Direct non-blocking recv/send with zero intermediate socket-table overhead
 */
#include "klang.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <sys/event.h>
#define KBOOT_USE_KQUEUE 1
#elif defined(__linux__)
#include <sys/epoll.h>
#define KBOOT_USE_EPOLL 1
#else
#define KBOOT_USE_POLL 1
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} k_sl_u8;

#define KBOOT_MAX_EVENTS 64

typedef struct {
    int listen_fd;
    int ev_fd;
    int local_port;
    int shared_listen;
} KbootReactor;

static int set_nonblock_nodelay(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return 0;
}

int32_t kboot_listen_open(k_sl_u8 host, int32_t port, int32_t reuse_port) {
    signal(SIGPIPE, SIG_IGN);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuse_port) {
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    }
#else
    (void)reuse_port;
#endif
    set_nonblock_nodelay(fd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (host.data && host.len > 0 && host.len < 64) {
        char hbuf[64];
        memcpy(hbuf, host.data, (size_t)host.len);
        hbuf[host.len] = '\0';
        if (strcmp(hbuf, "0.0.0.0") == 0) {
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
        } else if (inet_pton(AF_INET, hbuf, &addr.sin_addr) != 1) {
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 4096) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

uint64_t kboot_reactor_attach(int32_t fd, int32_t shared_listen) {
    if (fd < 0) return 0;
    signal(SIGPIPE, SIG_IGN);

    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    int bound_port = 0;
    if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
        bound_port = (int)ntohs(bound.sin_port);
    }

    int ev_fd = -1;
#if defined(KBOOT_USE_KQUEUE)
    ev_fd = kqueue();
    if (ev_fd < 0) return 0;
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    if (kevent(ev_fd, &kev, 1, NULL, 0, NULL) < 0) {
        close(ev_fd); return 0;
    }
#elif defined(KBOOT_USE_EPOLL)
    ev_fd = epoll_create1(EPOLL_CLOEXEC);
    if (ev_fd < 0) return 0;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.fd = fd;
    if (epoll_ctl(ev_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        close(ev_fd); return 0;
    }
#endif

    KbootReactor *r = (KbootReactor *)calloc(1, sizeof(KbootReactor));
    if (!r) {
        if (ev_fd >= 0) close(ev_fd);
        return 0;
    }
    r->listen_fd = fd;
    r->ev_fd = ev_fd;
    r->local_port = bound_port;
    r->shared_listen = shared_listen ? 1 : 0;
    return (uint64_t)(uintptr_t)r;
}

uint64_t kboot_reactor_open(k_sl_u8 host, int32_t port, int32_t reuse_port) {
    int fd = kboot_listen_open(host, port, reuse_port);
    if (fd < 0) return 0;
    uint64_t r = kboot_reactor_attach(fd, 0);
    if (!r) close(fd);
    return r;
}

int32_t kboot_reactor_local_port(uint64_t rh) {
    if (!rh) return 0;
    return ((KbootReactor *)(uintptr_t)rh)->local_port;
}

static void reactor_register_peer(KbootReactor *r, int pfd) {
#if defined(KBOOT_USE_KQUEUE)
    struct kevent kev;
    EV_SET(&kev, (uintptr_t)pfd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    kevent(r->ev_fd, &kev, 1, NULL, 0, NULL);
#elif defined(KBOOT_USE_EPOLL)
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP;
    ev.data.fd = pfd;
    epoll_ctl(r->ev_fd, EPOLL_CTL_ADD, pfd, &ev);
#else
    (void)r; (void)pfd;
#endif
}

int32_t kboot_reactor_wait(uint64_t rh, int32_t timeout_ms, int64_t *out_fds, int32_t max_out) {
    if (!rh || !out_fds || max_out <= 0) return 0;
    KbootReactor *r = (KbootReactor *)(uintptr_t)rh;
    int ready_cnt = 0;

#if defined(KBOOT_USE_KQUEUE)
    struct kevent events[KBOOT_MAX_EVENTS];
    int lim = max_out < KBOOT_MAX_EVENTS ? max_out : KBOOT_MAX_EVENTS;
    struct timespec ts;
    struct timespec *tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tsp = &ts;
    }
    int n = kevent(r->ev_fd, NULL, 0, events, lim, tsp);
    if (n <= 0) return 0;

    for (int i = 0; i < n; i++) {
        int fd = (int)events[i].ident;
        if (fd == r->listen_fd) {
            /* Fair 1-accept-per-wakeup when sharing listen_fd across forked workers so all cores pull connections. */
            int max_acc = r->shared_listen ? 1 : 64;
            for (int ac = 0; ac < max_acc; ac++) {
                int p = accept(r->listen_fd, NULL, NULL);
                if (p < 0) break;
                set_nonblock_nodelay(p);
                reactor_register_peer(r, p);
            }
        } else {
            if (ready_cnt < max_out) {
                out_fds[ready_cnt++] = (int64_t)fd;
            }
        }
    }
#elif defined(KBOOT_USE_EPOLL)
    struct epoll_event events[KBOOT_MAX_EVENTS];
    int lim = max_out < KBOOT_MAX_EVENTS ? max_out : KBOOT_MAX_EVENTS;
    int n = epoll_wait(r->ev_fd, events, lim, timeout_ms);
    if (n <= 0) return 0;

    for (int i = 0; i < n; i++) {
        int fd = events[i].data.fd;
        if (fd == r->listen_fd) {
            /* Fair 1-accept-per-wakeup when sharing listen_fd across forked workers so all cores pull connections. */
            int max_acc = r->shared_listen ? 1 : 64;
            for (int ac = 0; ac < max_acc; ac++) {
                int p = accept(r->listen_fd, NULL, NULL);
                if (p < 0) break;
                set_nonblock_nodelay(p);
                reactor_register_peer(r, p);
            }
        } else {
            if (ready_cnt < max_out) {
                out_fds[ready_cnt++] = (int64_t)fd;
            }
        }
    }
#endif
    return ready_cnt;
}

void kboot_reactor_close_peer(uint64_t rh, int64_t fd) {
    (void)rh;
    if (fd > 0) close((int)fd);
}

void kboot_reactor_close(uint64_t rh) {
    if (!rh) return;
    KbootReactor *r = (KbootReactor *)(uintptr_t)rh;
    if (r->ev_fd >= 0) close(r->ev_fd);
    if (r->listen_fd >= 0) close(r->listen_fd);
    free(r);
}

/* Direct non-blocking recv into K builder: >0 bytes read, 0 EOF, -2 EAGAIN, -1 error. */
int64_t kboot_fast_recv(int64_t fd, k_rref out, int64_t max_bytes) {
    if (fd <= 0 || max_bytes <= 0) return -1;
    uint8_t buf[16384];
    size_t want = max_bytes < (int64_t)sizeof(buf) ? (size_t)max_bytes : sizeof(buf);
    ssize_t n;
    do {
        n = recv((int)fd, buf, want, 0);
    } while (n < 0 && errno == EINTR);
    if (n > 0) {
        k_bld_append(out, buf, (int64_t)n);
        return (int64_t)n;
    }
    if (n == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return -2;
    return -1;
}

/* Direct coalesced send loop (handles partial writes / EAGAIN cleanly). Returns 1 on success, 0 on error. */
int32_t kboot_fast_send(int64_t fd, k_sl_u8 data) {
    if (fd <= 0) return 0;
    if (!data.data || data.len <= 0) return 1;
    const uint8_t *p = data.data;
    size_t rem = (size_t)data.len;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (rem > 0) {
        ssize_t n = send((int)fd, p, rem, flags);
        if (n > 0) {
            p += (size_t)n;
            rem -= (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd;
            pfd.fd = (int)fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, 2000) <= 0) return 0;
            continue;
        }
        return 0;
    }
    return 1;
}

/* Fork (n - 1) child worker processes sharing the same SO_REUSEPORT listener port.
 * Returns: 0 in child workers, >0 (number of children spawned) in parent, -1 on error. */
static pid_t g_kboot_children[64];
static int g_kboot_child_count = 0;

int32_t kboot_fork_workers(int32_t total_workers) {
    if (total_workers <= 1) return 0;
    if (total_workers > 64) total_workers = 64;
    g_kboot_child_count = 0;
    for (int i = 1; i < total_workers; i++) {
        pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) {
            g_kboot_child_count = 0;
            return 0;
        }
        g_kboot_children[g_kboot_child_count++] = pid;
    }
    return g_kboot_child_count;
}

void kboot_stop_forked_workers(void) {
    for (int i = 0; i < g_kboot_child_count; i++) {
        if (g_kboot_children[i] > 0) kill(g_kboot_children[i], SIGTERM);
    }
    for (int i = 0; i < g_kboot_child_count; i++) {
        if (g_kboot_children[i] > 0) {
            waitpid(g_kboot_children[i], NULL, 0);
            g_kboot_children[i] = 0;
        }
    }
    g_kboot_child_count = 0;
}

static inline uint64_t swar_has_byte(uint64_t x, uint8_t b) {
    uint64_t v = x ^ (0x0101010101010101ULL * (uint64_t)b);
    return (v - 0x0101010101010101ULL) & ~v & 0x8080808080808080ULL;
}

/* 64-bit SWAR 8-byte literal fast-forward + zero-alloc single-pass route matcher.
 * Returns: >=0 parameter count (fast path), -1 mismatch, -2 fallback to K (wildcard or '%'). */
int32_t kboot_match_route_fast(k_sl_u8 pattern, k_sl_u8 actual,
                               int64_t *n0, int64_t *n1, int64_t *v0, int64_t *v1) {
    if (!pattern.data || !actual.data || pattern.len <= 0 || actual.len <= 0) return -1;
    const uint8_t *p0_base = pattern.data;
    const uint8_t *a0_base = actual.data;
    const uint8_t *pe = p0_base + pattern.len;
    const uint8_t *ae = a0_base + actual.len;
    if (*p0_base != '/' || *a0_base != '/') return -1;

    int32_t pcnt = 0;
    const uint8_t *pp = p0_base + 1;
    const uint8_t *ap = a0_base + 1;

    while (pp < pe) {
        /* 8-byte SWAR literal fast-forward (compares 8 literal bytes per iteration) */
        while (pp + 8 <= pe && ap + 8 <= ae) {
            uint64_t pw, aw;
            memcpy(&pw, pp, 8);
            memcpy(&aw, ap, 8);
            uint64_t spec = swar_has_byte(pw, '{') | swar_has_byte(pw, ':') | swar_has_byte(pw, '*');
            uint64_t diff = pw ^ aw;
            if ((diff | spec) == 0) {
                pp += 8; ap += 8;
                continue;
            }
            if (spec == 0) return -1;
            int spos = __builtin_ctzll(spec) >> 3;
            if (diff != 0 && (__builtin_ctzll(diff) >> 3) < spos) return -1;
            pp += spos; ap += spos;
            break;
        }
        if (pp >= pe) break;

        uint8_t c0 = *pp;
        if ((c0 == '{' || c0 == ':' || c0 == '*') && pp[-1] == '/') {
            if (ap[-1] != '/') return -1;
            const uint8_t *seg_end = pp + 1;
            while (seg_end < pe && *seg_end != '/') seg_end++;
            int p_more = seg_end < pe;
            int64_t seg_len = seg_end - pp;
            if (c0 == '{' && seg_len > 2 && seg_end[-1] == '}') {
                if (!p_more && seg_len > 5 && seg_end[-4] == '.' && seg_end[-3] == '.' && seg_end[-2] == '.') {
                    return -2;
                }
                const uint8_t *a_start = ap;
                while (ap < ae) {
                    uint8_t ac = *ap;
                    if (ac == '/') break;
                    if (ac == '%') return -2;
                    ap++;
                }
                int a_more = ap < ae;
                if (ap == a_start || p_more != a_more) return -1;
                if (pcnt < 8) {
                    n0[pcnt] = (int64_t)(pp - p0_base) + 1;
                    n1[pcnt] = (int64_t)(seg_end - p0_base) - 1;
                    v0[pcnt] = (int64_t)(a_start - a0_base);
                    v1[pcnt] = (int64_t)(ap - a0_base);
                    pcnt++;
                }
                if (!p_more) return pcnt;
                pp = seg_end + 1; ap++;
                continue;
            }
            if (c0 == ':' && seg_len > 1) {
                const uint8_t *a_start = ap;
                while (ap < ae) {
                    uint8_t ac = *ap;
                    if (ac == '/') break;
                    if (ac == '%') return -2;
                    ap++;
                }
                int a_more = ap < ae;
                if (ap == a_start || p_more != a_more) return -1;
                if (pcnt < 8) {
                    n0[pcnt] = (int64_t)(pp - p0_base) + 1;
                    n1[pcnt] = (int64_t)(seg_end - p0_base);
                    v0[pcnt] = (int64_t)(a_start - a0_base);
                    v1[pcnt] = (int64_t)(ap - a0_base);
                    pcnt++;
                }
                if (!p_more) return pcnt;
                pp = seg_end + 1; ap++;
                continue;
            }
            if (c0 == '*' && !p_more) return -2;
        }
        /* Tail literal byte compare */
        if (ap >= ae || *ap != c0) return -1;
        pp++; ap++;
    }
    return (ap == ae) ? pcnt : -1;
}

/* Single-call coalesced 200 OK application/json response writer + send (zero K builder/format overhead). */
int32_t kboot_fast_send_200_json(int64_t fd, k_sl_u8 body, int32_t keep_alive) {
    if (fd <= 0) return 0;
    static const char P_KA[] = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nConnection: keep-alive\r\nContent-Length: ";
    static const char P_CL[] = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nConnection: close\r\nContent-Length: ";
    const char *pref = keep_alive ? P_KA : P_CL;
    size_t plen = keep_alive ? (sizeof(P_KA) - 1) : (sizeof(P_CL) - 1);
    size_t blen = body.len > 0 ? (size_t)body.len : 0;

    char stack[8192];
    memcpy(stack, pref, plen);
    size_t pos = plen;
    if (blen == 0) {
        stack[pos++] = '0';
    } else {
        char num[24]; int nn = 0; size_t x = blen;
        while (x > 0) { num[nn++] = (char)('0' + (x % 10)); x /= 10; }
        while (nn > 0) stack[pos++] = num[--nn];
    }
    stack[pos++] = '\r'; stack[pos++] = '\n';
    stack[pos++] = '\r'; stack[pos++] = '\n';

    if (pos + blen <= sizeof(stack)) {
        if (blen > 0 && body.data) memcpy(stack + pos, body.data, blen);
        k_sl_u8 all = { (const uint8_t *)stack, (int64_t)(pos + blen) };
        return kboot_fast_send(fd, all);
    }
    k_sl_u8 hdr = { (const uint8_t *)stack, (int64_t)pos };
    if (!kboot_fast_send(fd, hdr)) return 0;
    return (blen > 0) ? kboot_fast_send(fd, body) : 1;
}

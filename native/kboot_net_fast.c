/* Native kqueue (macOS/BSD) / epoll (Linux) / WSAPoll (Windows) HTTP Reactor + TCP_NODELAY + SO_REUSEPORT for kboot_http.
 * - O(ready) event demultiplexing (1 syscall returns up to 128 ready connections)
 * - Automatic TCP_NODELAY + non-blocking + SIGPIPE suppression on every accepted peer
 * - Optional SO_REUSEPORT / shared-listener least-connections worker scaling
 * - Direct non-blocking recv/send with zero intermediate socket-table overhead
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "klang.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#define KBOOT_USE_WSAPOLL 1
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/mman.h>
#ifndef MAP_ANON
#define MAP_ANON MAP_ANONYMOUS
#endif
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
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#define KBOOT_NET_NEON 1
#define KBOOT_NET_SSE2 0
#elif defined(__SSE2__) || defined(_M_X64) || defined(__x86_64__)
#include <emmintrin.h>
#define KBOOT_NET_NEON 0
#define KBOOT_NET_SSE2 1
#else
#define KBOOT_NET_NEON 0
#define KBOOT_NET_SSE2 0
#endif

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define KBOOT_NET_ALIGN64 __declspec(align(64))
#define KBOOT_NET_TLS __declspec(thread)
static inline int kboot_ctz32(uint32_t x) {
    unsigned long idx = 0;
    _BitScanForward(&idx, x);
    return (int)idx;
}
static inline int kboot_ctz64(uint64_t x) {
    unsigned long idx = 0;
    _BitScanForward64(&idx, x);
    return (int)idx;
}
#else
#define KBOOT_NET_ALIGN64 _Alignas(64)
#define KBOOT_NET_TLS _Thread_local
static inline int kboot_ctz32(uint32_t x) { return __builtin_ctz(x); }
static inline int kboot_ctz64(uint64_t x) { return __builtin_ctzll(x); }
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} k_sl_u8;

#define KBOOT_MAX_EVENTS 128

/* Cache-line-aligned atomic least-connections balancer shared across worker threads or forked processes. */
typedef struct {
#if defined(_WIN32)
    KBOOT_NET_ALIGN64 volatile LONG count;
#else
    KBOOT_NET_ALIGN64 _Atomic int32_t count;
#endif
} KbootWorkerSlot;

typedef struct {
    KbootWorkerSlot conns[64];
    int32_t nworkers;
} KbootAcceptPool;

static inline int32_t slot_load(KbootWorkerSlot *s) {
#if defined(_WIN32)
    return (int32_t)InterlockedCompareExchange(&s->count, 0, 0);
#else
    return atomic_load_explicit(&s->count, memory_order_relaxed);
#endif
}
static inline void slot_inc(KbootWorkerSlot *s) {
#if defined(_WIN32)
    InterlockedIncrement(&s->count);
#else
    atomic_fetch_add_explicit(&s->count, 1, memory_order_relaxed);
#endif
}
static inline void slot_dec(KbootWorkerSlot *s) {
#if defined(_WIN32)
    InterlockedDecrement(&s->count);
#else
    atomic_fetch_sub_explicit(&s->count, 1, memory_order_relaxed);
#endif
}

static KbootAcceptPool *g_accept_pool = NULL;
static int32_t g_worker_id = 0;

#if defined(_WIN32)
static volatile LONG g_wsa_inited = 0;
static void ensure_wsa(void) {
    if (InterlockedCompareExchange(&g_wsa_inited, 1, 0) == 0) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
        InterlockedExchange(&g_wsa_inited, 2);
    } else {
        while (InterlockedCompareExchange(&g_wsa_inited, 2, 2) != 2) {
            SwitchToThread();
        }
    }
}
#endif

typedef struct {
    int listen_fd;
    int ev_fd;
    int local_port;
    int shared_listen;
    int accept_defer;
    int owns_listen_fd;
    int32_t worker_id;
    KbootAcceptPool *pool;
#if defined(KBOOT_USE_WSAPOLL)
    WSAPOLLFD *pfds;
    int32_t pfd_cnt;
    int32_t pfd_cap;
#endif
} KbootReactor;

static int set_nonblock_nodelay(int fd) {
#if defined(_WIN32)
    u_long mode = 1;
    ioctlsocket((SOCKET)fd, FIONBIO, &mode);
    int one = 1;
    setsockopt((SOCKET)fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
#endif
    return 0;
}

int32_t kboot_listen_open(k_sl_u8 host, int32_t port, int32_t reuse_port) {
#if defined(_WIN32)
    ensure_wsa();
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int fd = (int)(intptr_t)s;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    (void)reuse_port;
    set_nonblock_nodelay(fd);
#else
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
#endif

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

#if defined(_WIN32)
    if (bind((SOCKET)fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        closesocket((SOCKET)fd);
        return -1;
    }
    if (listen((SOCKET)fd, 4096) != 0) {
        closesocket((SOCKET)fd);
        return -1;
    }
#else
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 4096) != 0) {
        close(fd);
        return -1;
    }
#endif
    return fd;
}

void kboot_listen_close(int32_t fd) {
#if defined(_WIN32)
    if (fd >= 0) closesocket((SOCKET)fd);
#else
    if (fd >= 0) close(fd);
#endif
}

uint64_t kboot_pool_create(int32_t total_workers) {
    if (total_workers < 1) total_workers = 1;
    if (total_workers > 64) total_workers = 64;
    KbootAcceptPool *p = NULL;
#if defined(_WIN32)
    p = (KbootAcceptPool *)_aligned_malloc(sizeof(KbootAcceptPool), 64);
    if (!p) return 0;
#else
    if (posix_memalign((void **)&p, 64, sizeof(KbootAcceptPool)) != 0 || !p) return 0;
#endif
    memset(p, 0, sizeof(KbootAcceptPool));
    p->nworkers = total_workers;
    return (uint64_t)(uintptr_t)p;
}

void kboot_pool_free(uint64_t ph) {
#if defined(_WIN32)
    if (ph) _aligned_free((void *)(uintptr_t)ph);
#else
    if (ph) free((void *)(uintptr_t)ph);
#endif
}

static uint64_t reactor_attach_core(int32_t fd, int32_t shared_listen, KbootAcceptPool *pool,
                                    int32_t worker_id, int owns_listen_fd) {
    if (fd < 0) return 0;
#if defined(_WIN32)
    ensure_wsa();
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    int bound_port = 0;
#if defined(_WIN32)
    if (getsockname((SOCKET)fd, (struct sockaddr *)&bound, &blen) == 0) {
        bound_port = (int)ntohs(bound.sin_port);
    }
#else
    if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
        bound_port = (int)ntohs(bound.sin_port);
    }
#endif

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
#if !defined(_WIN32)
        if (ev_fd >= 0) close(ev_fd);
#endif
        return 0;
    }
    r->listen_fd = fd;
    r->ev_fd = ev_fd;
    r->local_port = bound_port;
    r->shared_listen = shared_listen ? 1 : 0;
    r->owns_listen_fd = owns_listen_fd;
    r->worker_id = (worker_id >= 0 && worker_id < 64) ? worker_id : 0;
    r->pool = pool;
#if defined(KBOOT_USE_WSAPOLL)
    r->pfd_cap = 256;
    r->pfds = (WSAPOLLFD *)calloc((size_t)r->pfd_cap, sizeof(WSAPOLLFD));
    if (!r->pfds) { free(r); return 0; }
    r->pfds[0].fd = (SOCKET)fd;
    r->pfds[0].events = POLLRDNORM;
    r->pfds[0].revents = 0;
    r->pfd_cnt = 1;
#endif
    return (uint64_t)(uintptr_t)r;
}

uint64_t kboot_reactor_attach(int32_t fd, int32_t shared_listen) {
    return reactor_attach_core(fd, shared_listen, shared_listen ? g_accept_pool : NULL, g_worker_id, 1);
}

uint64_t kboot_reactor_attach_pool(int32_t fd, uint64_t pool_h, int32_t worker_id) {
    KbootAcceptPool *pool = (KbootAcceptPool *)(uintptr_t)pool_h;
    int shared = (pool && pool->nworkers > 1) ? 1 : 0;
    return reactor_attach_core(fd, shared, pool, worker_id, 0);
}

uint64_t kboot_reactor_open(k_sl_u8 host, int32_t port, int32_t reuse_port) {
    int fd = kboot_listen_open(host, port, reuse_port);
    if (fd < 0) return 0;
    uint64_t r = kboot_reactor_attach(fd, 0);
    if (!r) kboot_listen_close(fd);
    return r;
}

int32_t kboot_reactor_local_port(uint64_t rh) {
    if (!rh) return 0;
    return ((KbootReactor *)(uintptr_t)rh)->local_port;
}

static int worker_should_accept(const KbootReactor *r) {
    KbootAcceptPool *pool = r->pool;
    if (!pool || pool->nworkers <= 1) return 1;
    int32_t mine = slot_load(&pool->conns[r->worker_id]);
    int32_t min_c = mine;
    int32_t nw = pool->nworkers;
    for (int32_t i = 0; i < nw; i++) {
        int32_t c = slot_load(&pool->conns[i]);
        if (c < min_c) min_c = c;
    }
    return mine <= min_c;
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
#elif defined(KBOOT_USE_WSAPOLL)
    if (r->pfd_cnt >= r->pfd_cap) {
        int32_t ncap = r->pfd_cap ? r->pfd_cap * 2 : 256;
        WSAPOLLFD *np = (WSAPOLLFD *)realloc(r->pfds, (size_t)ncap * sizeof(WSAPOLLFD));
        if (!np) return;
        r->pfds = np;
        r->pfd_cap = ncap;
    }
    r->pfds[r->pfd_cnt].fd = (SOCKET)pfd;
    r->pfds[r->pfd_cnt].events = POLLRDNORM;
    r->pfds[r->pfd_cnt].revents = 0;
    r->pfd_cnt++;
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
            if (r->shared_listen && !worker_should_accept(r)) {
                if (r->accept_defer < 2) {
                    r->accept_defer++;
                    if (n == 1) usleep(100);
                    continue;
                }
            }
            r->accept_defer = 0;
            int max_acc = r->shared_listen ? 1 : 64;
            int accepted = 0;
            for (int ac = 0; ac < max_acc; ac++) {
                int p = accept(r->listen_fd, NULL, NULL);
                if (p < 0) break;
                set_nonblock_nodelay(p);
                reactor_register_peer(r, p);
                if (r->shared_listen && r->pool) slot_inc(&r->pool->conns[r->worker_id]);
                accepted = 1;
            }
            if (accepted && r->shared_listen) sched_yield();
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
            if (r->shared_listen && !worker_should_accept(r)) {
                if (r->accept_defer < 2) {
                    r->accept_defer++;
                    if (n == 1) usleep(100);
                    continue;
                }
            }
            r->accept_defer = 0;
            int max_acc = r->shared_listen ? 1 : 64;
            int accepted = 0;
            for (int ac = 0; ac < max_acc; ac++) {
                int p = accept(r->listen_fd, NULL, NULL);
                if (p < 0) break;
                set_nonblock_nodelay(p);
                reactor_register_peer(r, p);
                if (r->shared_listen && r->pool) slot_inc(&r->pool->conns[r->worker_id]);
                accepted = 1;
            }
            if (accepted && r->shared_listen) sched_yield();
        } else {
            if (ready_cnt < max_out) {
                out_fds[ready_cnt++] = (int64_t)fd;
            }
        }
    }
#elif defined(KBOOT_USE_WSAPOLL)
    int n = WSAPoll(r->pfds, (ULONG)r->pfd_cnt, timeout_ms);
    if (n <= 0) return 0;
    int32_t snap_cnt = r->pfd_cnt;
    if (snap_cnt > 0 && (r->pfds[0].revents & POLLRDNORM)) {
        if (r->shared_listen && !worker_should_accept(r)) {
            if (r->accept_defer < 2) {
                r->accept_defer++;
                if (n == 1) SwitchToThread();
            } else {
                r->accept_defer = 0;
                SOCKET ps = accept((SOCKET)r->listen_fd, NULL, NULL);
                if (ps != INVALID_SOCKET) {
                    int p = (int)(intptr_t)ps;
                    set_nonblock_nodelay(p);
                    reactor_register_peer(r, p);
                    if (r->shared_listen && r->pool) slot_inc(&r->pool->conns[r->worker_id]);
                    SwitchToThread();
                }
            }
        } else {
            r->accept_defer = 0;
            int max_acc = r->shared_listen ? 1 : 64;
            int accepted = 0;
            for (int ac = 0; ac < max_acc; ac++) {
                SOCKET ps = accept((SOCKET)r->listen_fd, NULL, NULL);
                if (ps == INVALID_SOCKET) break;
                int p = (int)(intptr_t)ps;
                set_nonblock_nodelay(p);
                reactor_register_peer(r, p);
                if (r->shared_listen && r->pool) slot_inc(&r->pool->conns[r->worker_id]);
                accepted = 1;
            }
            if (accepted && r->shared_listen) SwitchToThread();
        }
    }
    for (int32_t i = 1; i < snap_cnt && ready_cnt < max_out; i++) {
        if (r->pfds[i].revents & (POLLRDNORM | POLLHUP | POLLERR | POLLNVAL)) {
            out_fds[ready_cnt++] = (int64_t)(intptr_t)r->pfds[i].fd;
        }
    }
#endif
    return ready_cnt;
}

void kboot_reactor_close_peer(uint64_t rh, int64_t fd) {
    if (fd > 0) {
#if defined(_WIN32)
        if (rh) {
            KbootReactor *r = (KbootReactor *)(uintptr_t)rh;
            for (int32_t i = 1; i < r->pfd_cnt; i++) {
                if ((int64_t)(intptr_t)r->pfds[i].fd == fd) {
                    r->pfds[i] = r->pfds[--r->pfd_cnt];
                    break;
                }
            }
            if (r->shared_listen && r->pool) slot_dec(&r->pool->conns[r->worker_id]);
        }
        closesocket((SOCKET)fd);
#else
        close((int)fd);
        if (rh) {
            KbootReactor *r = (KbootReactor *)(uintptr_t)rh;
            if (r->shared_listen && r->pool) slot_dec(&r->pool->conns[r->worker_id]);
        }
#endif
    }
}

void kboot_reactor_close(uint64_t rh) {
    if (!rh) return;
    KbootReactor *r = (KbootReactor *)(uintptr_t)rh;
#if defined(_WIN32)
    for (int32_t i = 1; i < r->pfd_cnt; i++) {
        closesocket(r->pfds[i].fd);
    }
    free(r->pfds);
    if (r->owns_listen_fd && r->listen_fd >= 0) closesocket((SOCKET)r->listen_fd);
#else
    if (r->ev_fd >= 0) close(r->ev_fd);
    if (r->owns_listen_fd && r->listen_fd >= 0) close(r->listen_fd);
#endif
    free(r);
}

/* Direct non-blocking recv into K builder: >0 bytes read, 0 EOF, -2 EAGAIN, -1 error.
 * Uses TLS scratch buffer to avoid 16KB stack probes & stack canary on every recv(). */
int64_t kboot_fast_recv(int64_t fd, k_rref out, int64_t max_bytes) {
    if (fd <= 0 || max_bytes <= 0) return -1;
    static KBOOT_NET_TLS uint8_t buf[16384];
    size_t want = max_bytes < (int64_t)sizeof(buf) ? (size_t)max_bytes : sizeof(buf);
#if defined(_WIN32)
    int n = recv((SOCKET)fd, (char *)buf, (int)want, 0);
    if (n > 0) {
        k_bld_append(out, buf, (int64_t)n);
        return (int64_t)n;
    }
    if (n == 0) return 0;
    int err = WSAGetLastError();
    if (err == WSAEWOULDBLOCK) return -2;
    return -1;
#else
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
#endif
}

/* Direct coalesced send loop (handles partial writes / EAGAIN cleanly). Returns 1 on success, 0 on error. */
int32_t kboot_fast_send(int64_t fd, k_sl_u8 data) {
    if (fd <= 0) return 0;
    if (!data.data || data.len <= 0) return 1;
    const uint8_t *p = data.data;
    size_t rem = (size_t)data.len;
#if defined(_WIN32)
    while (rem > 0) {
        int chunk = rem > 0x7fffffffU ? 0x7fffffff : (int)rem;
        int n = send((SOCKET)fd, (const char *)p, chunk, 0);
        if (n > 0) {
            p += (size_t)n;
            rem -= (size_t)n;
            continue;
        }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK) {
            WSAPOLLFD pfd;
            pfd.fd = (SOCKET)fd;
            pfd.events = POLLWRNORM;
            pfd.revents = 0;
            if (WSAPoll(&pfd, 1, 2000) <= 0) return 0;
            continue;
        }
        return 0;
    }
    return 1;
#else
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
#endif
}

/* Fork (n - 1) child worker processes sharing the same SO_REUSEPORT listener port (POSIX only).
 * Returns: 0 in child workers, >0 (number of children spawned) in parent, -1 on error / Windows. */
#if defined(_WIN32)
int32_t kboot_fork_workers(int32_t total_workers) {
    (void)total_workers;
    return -1;
}
void kboot_stop_forked_workers(void) {}
#else
static pid_t g_kboot_children[64];
static int g_kboot_child_count = 0;

int32_t kboot_fork_workers(int32_t total_workers) {
    if (total_workers <= 1) return 0;
    if (total_workers > 64) total_workers = 64;
    if (g_accept_pool) {
        munmap(g_accept_pool, sizeof(KbootAcceptPool));
        g_accept_pool = NULL;
    }
    void *mem = mmap(NULL, sizeof(KbootAcceptPool), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
    if (mem != MAP_FAILED) {
        memset(mem, 0, sizeof(KbootAcceptPool));
        g_accept_pool = (KbootAcceptPool *)mem;
        g_accept_pool->nworkers = total_workers;
    }
    g_worker_id = 0;
    g_kboot_child_count = 0;
    for (int i = 1; i < total_workers; i++) {
        pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) {
            g_worker_id = i;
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
    if (g_accept_pool) {
        munmap(g_accept_pool, sizeof(KbootAcceptPool));
        g_accept_pool = NULL;
    }
}
#endif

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
            int spos = kboot_ctz64(spec) >> 3;
            if (diff != 0 && (kboot_ctz64(diff) >> 3) < spos) return -1;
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

    /* TLS 16KB scratch avoids stack probes AND coalesces 100-row JSON in 1 send()! */
    static KBOOT_NET_TLS char stack[16384];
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

/* Append a 200 OK application/json response into a reusable wire builder (for coalesced HTTP/1.1 pipelining). */
void kboot_append_200_json(k_rref wire, k_sl_u8 body, int32_t keep_alive) {
    static const char P_KA[] = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nConnection: keep-alive\r\nContent-Length: ";
    static const char P_CL[] = "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nConnection: close\r\nContent-Length: ";
    const char *pref = keep_alive ? P_KA : P_CL;
    size_t plen = keep_alive ? (sizeof(P_KA) - 1) : (sizeof(P_CL) - 1);
    size_t blen = body.len > 0 ? (size_t)body.len : 0;

    char hdr[160];
    memcpy(hdr, pref, plen);
    size_t pos = plen;
    if (blen == 0) {
        hdr[pos++] = '0';
    } else {
        char num[24]; int nn = 0; size_t x = blen;
        while (x > 0) { num[nn++] = (char)('0' + (x % 10)); x /= 10; }
        while (nn > 0) hdr[pos++] = num[--nn];
    }
    hdr[pos++] = '\r'; hdr[pos++] = '\n';
    hdr[pos++] = '\r'; hdr[pos++] = '\n';
    k_bld_append(wire, hdr, (int64_t)pos);
    if (blen > 0 && body.data) k_bld_append(wire, body.data, (int64_t)blen);
}

/* ---------------------------------------------------------------------------
 * Single-Pass ARM64 NEON HTTP/1.1 Request Head Parser (zero pre-scan, zero memchr)
 * Returns: 1 = complete head parsed, 0 = incomplete (\r\n\r\n not found yet), -1 = malformed.
 * out[0..15]:
 *   [0]=hdr_end, [1]=meth_len, [2]=target_start, [3]=target_end,
 *   [4]=ver_start, [5]=ver_end, [6]=hdrs_start, [7]=flags,
 *   [8]=cl_val, [9]=qm_off (-1 if none), [10]=orig_v0, [11]=orig_v1,
 *   [12]=auth_v0, [13]=auth_v1, [14]=trace_v0, [15]=trace_v1
 * flags: bit0=has_cl, bit1=chunked, bit2=close, bit3=ka, bit4=has_pct, bit5=http11, bit6=has_xff
 * --------------------------------------------------------------------------- */
static inline const uint8_t *find_cr_fast(const uint8_t *p, const uint8_t *end) {
#if KBOOT_NET_NEON
    const uint8x16_t vcr = vdupq_n_u8('\r');
    while (p + 16 <= end) {
        uint8x16_t v = vld1q_u8(p);
        uint8x16_t eq = vceqq_u8(v, vcr);
        uint64_t m = vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)), 0);
        if (m != 0) return p + (kboot_ctz64(m) >> 2);
        p += 16;
    }
#elif KBOOT_NET_SSE2
    const __m128i vcr = _mm_set1_epi8('\r');
    while (p + 16 <= end) {
        __m128i v = _mm_loadu_si128((const __m128i *)p);
        int m = _mm_movemask_epi8(_mm_cmpeq_epi8(v, vcr));
        if (m != 0) return p + kboot_ctz32((uint32_t)m);
        p += 16;
    }
#endif
    while (p < end) {
        if (*p == '\r') return p;
        p++;
    }
    return NULL;
}

static inline uint64_t load64_lower(const uint8_t *p) {
    uint64_t w;
    memcpy(&w, p, 8);
    return w | 0x2020202020202020ULL;
}

static inline int ascii_eq_fold_n(const uint8_t *a, const char *b_lower, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t ca = a[i];
        if (ca >= 'A' && ca <= 'Z') ca = (uint8_t)(ca + 32);
        if (ca != (uint8_t)b_lower[i]) return 0;
    }
    return 1;
}

static inline int ascii_contains_fold(const uint8_t *hay, size_t hlen, const char *needle_lower, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (ascii_eq_fold_n(hay + i, needle_lower, nlen)) return 1;
    }
    return 0;
}

int32_t kboot_http_parse_head_fast(k_sl_u8 raw, int64_t *out) {
    if (!raw.data || raw.len < 4 || !out) return 0;
    const uint8_t *base = raw.data;
    const uint8_t *end = base + raw.len;

    /* 1. Single-pass request line: METHOD SP TARGET SP HTTP/1.x CRLF */
    const uint8_t *p = base;
    while (p < end && *p != ' ' && *p != '\r') p++;
    if (p == base || p >= end || *p != ' ') return (p >= end) ? 0 : -1;
    size_t sp1 = (size_t)(p - base);
    p++;

    const uint8_t *t_start = p;
    int64_t qm_off = -1;
    int64_t flags = 0;
    while (p < end) {
        uint8_t c = *p;
        if (c == ' ') break;
        if (c == '\r') return -1;
        if (c == '?' && qm_off < 0) qm_off = (int64_t)(p - t_start);
        else if (c == '%' && qm_off < 0) flags |= 16;
        p++;
    }
    if (p == t_start || p >= end) return (p >= end) ? 0 : -1;
    size_t target_start = (size_t)(t_start - base);
    size_t target_end = (size_t)(p - base);
    p++;

    const uint8_t *v_start = p;
    while (p < end && *p != '\r') p++;
    if (p + 1 >= end) return 0;
    if (p[1] != '\n') return -1;
    size_t ver_start = (size_t)(v_start - base);
    size_t ver_end = (size_t)(p - base);
    if (ver_end - ver_start == 8 && memcmp(v_start, "HTTP/1.1", 8) == 0) {
        flags |= 32;
    }
    p += 2; /* skip \r\n after request line */

    size_t hdrs_start = (size_t)(p - base);
    int64_t cl_val = 0;
    int64_t orig_v0 = -1, orig_v1 = -1;
    int64_t auth_v0 = -1, auth_v1 = -1;
    int64_t trace_v0 = -1, trace_v1 = -1;
    size_t hdr_end = (size_t)-1;

    /* 2. Single-pass header loop: NEON \r jump, skip non-control headers without scanning ':' */
    while (p < end) {
        if (*p == '\r') {
            if (p + 1 >= end) return 0;
            if (p[1] == '\n') {
                hdr_end = (p == base + hdrs_start) ? (hdrs_start - 2) : (size_t)(p - base - 2);
                break;
            }
            return -1;
        }
        const uint8_t *cr = find_cr_fast(p, end);
        if (!cr || cr + 1 >= end) return 0;
        if (cr[1] != '\n') return -1;

        uint8_t k0 = (uint8_t)(*p | 0x20u);
        if (k0 == 'c' || k0 == 'a' || k0 == 'o' || k0 == 't' || k0 == 'x') {
            size_t line_len = (size_t)(cr - p);
            if (k0 == 'c') {
                if (line_len > 15 && p[14] == ':' && load64_lower(p) == 0x2d746e65746e6f63ULL &&
                    ascii_eq_fold_n(p + 8, "length", 6)) {
                    const uint8_t *vs = p + 15;
                    while (vs < cr && (*vs == ' ' || *vs == '\t')) vs++;
                    const uint8_t *ve = cr;
                    while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                    if (ve <= vs) return -1;
                    int64_t v = 0;
                    for (const uint8_t *q = vs; q < ve; q++) {
                        uint8_t d = *q;
                        if (d < '0' || d > '9') return -1;
                        v = v * 10 + (int64_t)(d - '0');
                    }
                    cl_val = v;
                    flags |= 1;
                } else if (line_len > 11 && p[10] == ':' && load64_lower(p) == 0x697463656e6e6f63ULL &&
                           (p[8] | 0x20u) == 'o' && (p[9] | 0x20u) == 'n') {
                    const uint8_t *vs = p + 11;
                    while (vs < cr && (*vs == ' ' || *vs == '\t')) vs++;
                    const uint8_t *ve = cr;
                    while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                    if (ve - vs == 10 && load64_lower(vs) == 0x696c612d7065656bULL) flags |= 8;
                    else if (ve - vs == 5 && ascii_eq_fold_n(vs, "close", 5)) flags |= 4;
                    else if (ascii_contains_fold(vs, (size_t)(ve - vs), "close", 5)) flags |= 4;
                    else if (ascii_contains_fold(vs, (size_t)(ve - vs), "keep-alive", 10)) flags |= 8;
                }
            } else if (k0 == 'a' && line_len > 14 && p[13] == ':' &&
                       load64_lower(p) == 0x7a69726f68747561ULL && ascii_eq_fold_n(p + 8, "ation", 5)) {
                const uint8_t *vs = p + 14;
                while (vs < cr && (*vs == ' ' || *vs == '\t')) vs++;
                const uint8_t *ve = cr;
                while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                auth_v0 = (int64_t)((size_t)(vs - base) - hdrs_start);
                auth_v1 = (int64_t)((size_t)(ve - base) - hdrs_start);
            } else if (k0 == 'o' && line_len > 7 && p[6] == ':' && ascii_eq_fold_n(p, "origin", 6)) {
                const uint8_t *vs = p + 7;
                while (vs < cr && (*vs == ' ' || *vs == '\t')) vs++;
                const uint8_t *ve = cr;
                while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                orig_v0 = (int64_t)((size_t)(vs - base) - hdrs_start);
                orig_v1 = (int64_t)((size_t)(ve - base) - hdrs_start);
            } else if (k0 == 't' && line_len > 18 && p[17] == ':' &&
                       load64_lower(p) == 0x726566736e617274ULL && ascii_eq_fold_n(p + 8, "-encoding", 9)) {
                const uint8_t *vs = p + 18;
                if (ascii_contains_fold(vs, (size_t)(cr - vs), "chunked", 7)) flags |= 2;
            } else if (k0 == 'x') {
                if (line_len > 11 && p[10] == ':' && load64_lower(p) == 0x65636172742d78ULL + 0x2d00000000000000ULL &&
                    (p[8] | 0x20u) == 'i' && (p[9] | 0x20u) == 'd') {
                    const uint8_t *vs = p + 11;
                    while (vs < cr && (*vs == ' ' || *vs == '\t')) vs++;
                    const uint8_t *ve = cr;
                    while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                    trace_v0 = (int64_t)((size_t)(vs - base) - hdrs_start);
                    trace_v1 = (int64_t)((size_t)(ve - base) - hdrs_start);
                } else if (line_len > 11 && p[10] == ':' && ascii_eq_fold_n(p, "x-trace-id", 10)) {
                    const uint8_t *vs = p + 11;
                    while (vs < cr && (*vs == ' ' || *vs == '\t')) vs++;
                    const uint8_t *ve = cr;
                    while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                    trace_v0 = (int64_t)((size_t)(vs - base) - hdrs_start);
                    trace_v1 = (int64_t)((size_t)(ve - base) - hdrs_start);
                } else if (line_len > 16 && p[15] == ':' && ascii_eq_fold_n(p, "x-forwarded-for", 15)) {
                    flags |= 64;
                }
            }
        }
        p = cr + 2;
    }
    if (hdr_end == (size_t)-1) return 0;

    out[0]  = (int64_t)hdr_end;
    out[1]  = (int64_t)sp1;
    out[2]  = (int64_t)target_start;
    out[3]  = (int64_t)target_end;
    out[4]  = (int64_t)ver_start;
    out[5]  = (int64_t)ver_end;
    out[6]  = (int64_t)hdrs_start;
    out[7]  = flags;
    out[8]  = cl_val;
    out[9]  = qm_off;
    out[10] = orig_v0; out[11] = orig_v1;
    out[12] = auth_v0; out[13] = auth_v1;
    out[14] = trace_v0; out[15] = trace_v1;
    return 1;
}

/* Fused single-FFI recv() + NEON HTTP/1.1 head parse on an empty read buffer.
 * Returns: 1 = head parsed, 3 = partial (bytes appended, need more), 2 = EAGAIN, 0 = EOF, -1 = error. */
int32_t kboot_recv_and_parse_head(int64_t fd, k_rref raw_out, int64_t max_bytes, int64_t *pinfo) {
    if (fd <= 0 || max_bytes <= 0 || !pinfo) return -1;
    static KBOOT_NET_TLS uint8_t buf[16384];
    size_t want = max_bytes < (int64_t)sizeof(buf) ? (size_t)max_bytes : sizeof(buf);
#if defined(_WIN32)
    int n = recv((SOCKET)fd, (char *)buf, (int)want, 0);
    if (n == 0) return 0;
    if (n < 0) return (WSAGetLastError() == WSAEWOULDBLOCK) ? 2 : -1;
#else
    ssize_t n;
    do {
        n = recv((int)fd, buf, want, 0);
    } while (n < 0 && errno == EINTR);
    if (n == 0) return 0;
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? 2 : -1;
#endif
    k_bld_append(raw_out, buf, (int64_t)n);
    if (n < 4) return 3;
    k_sl_u8 sl = { buf, (int64_t)n };
    int32_t pr = kboot_http_parse_head_fast(sl, pinfo);
    if (pr == 1) return 1;
    if (pr < 0) return -1;
    return 3;
}

/* ---------------------------------------------------------------------------
 * Zero-Hash Inline-Prefix8 Flat Segment-Trie RouteTable (`kboot_rt_*`)
 * Compares <=8-byte segments in ONE 64-bit register op (zero FNV-1a, zero memcmp!).
 * --------------------------------------------------------------------------- */
#define KBOOT_RT_MAX_PARAMS 8

typedef struct {
    char pnames[KBOOT_RT_MAX_PARAMS][32];
    uint8_t plens[KBOOT_RT_MAX_PARAMS];
    int32_t pcnt;
    int32_t route_id;
} KbootRtRouteMeta;

typedef struct {
    uint64_t prefix8;   /* inline zero-padded first <=8 bytes of segment */
    uint16_t seg_len;
    int32_t child_idx;
    char *tail;         /* non-NULL only if seg_len > 8 */
} KbootRtLitEdge;

typedef struct {
    KbootRtLitEdge *edges;
    int32_t edge_cnt;
    int32_t edge_cap;
    int32_t param_child;       /* -1 if none */
    int32_t meta_by_method[8]; /* index into rt->metas, or -1 */
} KbootRtNode;

typedef struct {
    KbootRtNode *nodes;
    int32_t node_cnt;
    int32_t node_cap;
    KbootRtRouteMeta *metas;
    int32_t meta_cnt;
    int32_t meta_cap;
} KbootRouteTable;

static inline uint64_t pack_prefix8(const uint8_t *p, size_t n) {
    if (n >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        return w;
    }
    uint64_t w = 0;
    if (n >= 4) {
        uint32_t lo; memcpy(&lo, p, 4);
        w = (uint64_t)lo;
        for (size_t i = 4; i < n; i++) w |= ((uint64_t)p[i]) << (i * 8);
        return w;
    }
    for (size_t i = 0; i < n; i++) w |= ((uint64_t)p[i]) << (i * 8);
    return w;
}

static inline int32_t rt_method_idx(const uint8_t *m, int64_t len) {
    if (!m || len <= 0) return 7;
    uint8_t c0 = m[0];
    if (c0 == 'G' && len == 3) return 0;
    if (c0 == 'P') {
        if (len == 4 && m[1] == 'O') return 1;
        if (len == 3 && m[1] == 'U') return 2;
        if (len == 5 && m[1] == 'A') return 3;
    }
    if (c0 == 'D' && len == 6) return 4;
    if (c0 == 'H' && len == 4) return 5;
    if (c0 == 'O' && len == 7) return 6;
    return 7;
}

static int32_t rt_alloc_node(KbootRouteTable *rt) {
    if (rt->node_cnt >= rt->node_cap) {
        int32_t ncap = rt->node_cap ? rt->node_cap * 2 : 32;
        KbootRtNode *nn = (KbootRtNode *)realloc(rt->nodes, (size_t)ncap * sizeof(KbootRtNode));
        if (!nn) return -1;
        rt->nodes = nn;
        rt->node_cap = ncap;
    }
    int32_t idx = rt->node_cnt++;
    KbootRtNode *nd = &rt->nodes[idx];
    nd->edges = NULL;
    nd->edge_cnt = 0;
    nd->edge_cap = 0;
    nd->param_child = -1;
    for (int i = 0; i < 8; i++) nd->meta_by_method[i] = -1;
    return idx;
}

uint64_t kboot_rt_create(void) {
    KbootRouteTable *rt = (KbootRouteTable *)calloc(1, sizeof(KbootRouteTable));
    if (!rt) return 0;
    if (rt_alloc_node(rt) < 0) { free(rt); return 0; }
    return (uint64_t)(uintptr_t)rt;
}

void kboot_rt_free(uint64_t rh) {
    if (!rh) return;
    KbootRouteTable *rt = (KbootRouteTable *)(uintptr_t)rh;
    for (int32_t i = 0; i < rt->node_cnt; i++) {
        for (int32_t j = 0; j < rt->nodes[i].edge_cnt; j++) {
            free(rt->nodes[i].edges[j].tail);
        }
        free(rt->nodes[i].edges);
    }
    free(rt->nodes);
    free(rt->metas);
    free(rt);
}

int32_t kboot_rt_add(uint64_t rh, k_sl_u8 method, k_sl_u8 pattern, int32_t route_id) {
    if (!rh || !pattern.data || pattern.len <= 0 || pattern.data[0] != '/') return 0;
    KbootRouteTable *rt = (KbootRouteTable *)(uintptr_t)rh;
    int32_t midx = rt_method_idx(method.data, method.len);
    const uint8_t *p = pattern.data;
    size_t plen = (size_t)pattern.len;

    int32_t cur = 0;
    KbootRtRouteMeta meta;
    memset(&meta, 0, sizeof(meta));
    meta.route_id = route_id;

    size_t pos = 1;
    while (pos <= plen) {
        const uint8_t *sl = (pos < plen) ? (const uint8_t *)memchr(p + pos, '/', plen - pos) : NULL;
        size_t end = sl ? (size_t)(sl - p) : plen;
        size_t slen = end - pos;
        const uint8_t *seg = p + pos;

        if (slen > 2 && seg[0] == '{' && seg[slen - 1] == '}') {
            if (meta.pcnt < KBOOT_RT_MAX_PARAMS) {
                size_t nlen = slen - 2;
                if (nlen > 31) nlen = 31;
                memcpy(meta.pnames[meta.pcnt], seg + 1, nlen);
                meta.pnames[meta.pcnt][nlen] = '\0';
                meta.plens[meta.pcnt] = (uint8_t)nlen;
                meta.pcnt++;
            }
            if (rt->nodes[cur].param_child < 0) {
                int32_t ch = rt_alloc_node(rt);
                if (ch < 0) return 0;
                rt->nodes[cur].param_child = ch;
            }
            cur = rt->nodes[cur].param_child;
        } else if (slen > 1 && seg[0] == ':') {
            if (meta.pcnt < KBOOT_RT_MAX_PARAMS) {
                size_t nlen = slen - 1;
                if (nlen > 31) nlen = 31;
                memcpy(meta.pnames[meta.pcnt], seg + 1, nlen);
                meta.pnames[meta.pcnt][nlen] = '\0';
                meta.plens[meta.pcnt] = (uint8_t)nlen;
                meta.pcnt++;
            }
            if (rt->nodes[cur].param_child < 0) {
                int32_t ch = rt_alloc_node(rt);
                if (ch < 0) return 0;
                rt->nodes[cur].param_child = ch;
            }
            cur = rt->nodes[cur].param_child;
        } else {
            uint64_t p8 = pack_prefix8(seg, slen);
            int32_t found = -1;
            KbootRtNode *nd = &rt->nodes[cur];
            for (int32_t e = 0; e < nd->edge_cnt; e++) {
                if (nd->edges[e].seg_len == slen && nd->edges[e].prefix8 == p8 &&
                    (slen <= 8 || memcmp(nd->edges[e].tail, seg + 8, slen - 8) == 0)) {
                    found = nd->edges[e].child_idx;
                    break;
                }
            }
            if (found < 0) {
                int32_t ch = rt_alloc_node(rt);
                if (ch < 0) return 0;
                nd = &rt->nodes[cur];
                if (nd->edge_cnt >= nd->edge_cap) {
                    int32_t ecap = nd->edge_cap ? nd->edge_cap * 2 : 4;
                    KbootRtLitEdge *ne = (KbootRtLitEdge *)realloc(nd->edges, (size_t)ecap * sizeof(KbootRtLitEdge));
                    if (!ne) return 0;
                    nd->edges = ne;
                    nd->edge_cap = ecap;
                }
                char *tail = NULL;
                if (slen > 8) {
                    tail = (char *)malloc(slen - 8);
                    if (!tail) return 0;
                    memcpy(tail, seg + 8, slen - 8);
                }
                nd->edges[nd->edge_cnt].prefix8 = p8;
                nd->edges[nd->edge_cnt].seg_len = (uint16_t)slen;
                nd->edges[nd->edge_cnt].child_idx = ch;
                nd->edges[nd->edge_cnt].tail = tail;
                nd->edge_cnt++;
                found = ch;
            }
            cur = found;
        }
        if (!sl) break;
        pos = end + 1;
    }

    if (rt->meta_cnt >= rt->meta_cap) {
        int32_t mcap = rt->meta_cap ? rt->meta_cap * 2 : 32;
        KbootRtRouteMeta *nm = (KbootRtRouteMeta *)realloc(rt->metas, (size_t)mcap * sizeof(KbootRtRouteMeta));
        if (!nm) return 0;
        rt->metas = nm;
        rt->meta_cap = mcap;
    }
    int32_t meta_idx = rt->meta_cnt++;
    rt->metas[meta_idx] = meta;
    rt->nodes[cur].meta_by_method[midx] = meta_idx;
    return 1;
}

int32_t kboot_rt_match(uint64_t rh, k_sl_u8 method, k_sl_u8 path,
                       int64_t *v0, int64_t *v1, int32_t *meta_out) {
    if (!rh || !path.data || path.len <= 0 || path.data[0] != '/') return -1;
    const KbootRouteTable *rt = (const KbootRouteTable *)(uintptr_t)rh;
    int32_t midx = rt_method_idx(method.data, method.len);
    const uint8_t *p = path.data;
    const uint8_t *pe = p + path.len;
    const KbootRtNode *nodes = rt->nodes;

    int32_t cur = 0;
    int32_t pcnt = 0;
    const uint8_t *sp = p + 1;
    for (;;) {
        const uint8_t *ep = sp;
        while (ep < pe && *ep != '/') ep++;
        size_t slen = (size_t)(ep - sp);

        const KbootRtNode *nd = &nodes[cur];
        int32_t next_node = -1;
        int32_t ec = nd->edge_cnt;
        if (ec > 0) {
            uint64_t p8 = pack_prefix8(sp, slen);
            const KbootRtLitEdge *edges = nd->edges;
            for (int32_t e = 0; e < ec; e++) {
                if (edges[e].seg_len == slen && edges[e].prefix8 == p8) {
                    if (slen <= 8 || memcmp(edges[e].tail, sp + 8, slen - 8) == 0) {
                        next_node = edges[e].child_idx;
                        break;
                    }
                }
            }
        }
        if (next_node < 0) {
            if (nd->param_child >= 0 && slen > 0) {
                if (pcnt < KBOOT_RT_MAX_PARAMS) {
                    v0[pcnt] = (int64_t)(sp - p);
                    v1[pcnt] = (int64_t)(ep - p);
                    pcnt++;
                }
                next_node = nd->param_child;
            } else {
                return -1;
            }
        }
        cur = next_node;
        if (ep >= pe) break;
        sp = ep + 1;
    }

    int32_t mi = nodes[cur].meta_by_method[midx];
    if (mi < 0) mi = nodes[cur].meta_by_method[7];
    if (mi < 0) return -1;
    meta_out[0] = pcnt;
    meta_out[1] = mi;
    return rt->metas[mi].route_id;
}

int32_t kboot_rt_param_idx(uint64_t rh, int32_t meta_idx, k_sl_u8 name) {
    if (!rh || meta_idx < 0 || !name.data || name.len <= 0) return -1;
    const KbootRouteTable *rt = (const KbootRouteTable *)(uintptr_t)rh;
    if (meta_idx >= rt->meta_cnt) return -1;
    const KbootRtRouteMeta *m = &rt->metas[meta_idx];
    for (int32_t i = 0; i < m->pcnt; i++) {
        if ((int64_t)m->plens[i] == name.len && memcmp(m->pnames[i], name.data, (size_t)name.len) == 0) {
            return i;
        }
    }
    return -1;
}

// KBoot HTTP — 100% Pure-K Native TCP HTTP/1.1 Server & Client, Compile-Time Route Decorators,
// Parameterized Segment-Trie Router (:param / {param} / *wildcard), Middleware, CORS, Rate Limit, and SSE.

namespace kboot_http;

import std;
import os;
import ffi;
import net;
import json;
import crypto;
import tls;
import kboot_ddd;
import kboot_config;
import kboot_validation;
import compress.gzip;
// ---------------------------------------------------------------------------
// Compile-Time Route, Policy, Throttle, Caching & OpenAPI Decorators (v0.4.0)
// ---------------------------------------------------------------------------

// Async-First default HTTP decorators (`on async fn`)
decorator Get(path: const u8[:]) on async fn;
decorator Post(path: const u8[:]) on async fn;
decorator Put(path: const u8[:]) on async fn;
decorator Patch(path: const u8[:]) on async fn;
decorator Delete(path: const u8[:]) on async fn;
decorator Route(method: const u8[:], path: const u8[:]) on async fn;
decorator Middleware(name: const u8[:]) on async fn;
decorator UseMiddleware(name: const u8[:]) on async fn;
decorator AuthGuard() on async fn;
decorator RequireAuth() on async fn;
decorator RequireRole(role: const u8[:]) on async fn;
decorator Throttle(max_requests: i64, window_ms: i64) on async fn;
decorator CacheControl(value: const u8[:]) on async fn;
decorator Deprecated(reason: const u8[:]) on async fn;
decorator OpenApi(summary: const u8[:], tag: const u8[:]) on async fn;

// Explicit synchronous escape-hatch decorators (`*Sync`, `on fn`)
decorator GetSync(path: const u8[:]) on fn;
decorator PostSync(path: const u8[:]) on fn;
decorator PutSync(path: const u8[:]) on fn;
decorator PatchSync(path: const u8[:]) on fn;
decorator DeleteSync(path: const u8[:]) on fn;
decorator RouteSync(method: const u8[:], path: const u8[:]) on fn;
decorator MiddlewareSync(name: const u8[:]) on fn;
decorator UseMiddlewareSync(name: const u8[:]) on fn;
decorator RequireAuthSync() on fn;
decorator RequireRoleSync(role: const u8[:]) on fn;
decorator ThrottleSync(max_requests: i64, window_ms: i64) on fn;
decorator CacheControlSync(value: const u8[:]) on fn;
decorator DeprecatedSync(reason: const u8[:]) on fn;
decorator OpenApiSync(summary: const u8[:], tag: const u8[:]) on fn;

// ---------------------------------------------------------------------------
// ASCII / URL Encoding Helpers
// ---------------------------------------------------------------------------

fn ascii_lower(c: u8) -> u8 {
    return if c >= 'A' && c <= 'Z' { c + 32 } else { c };
}

fn eq_fold(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len {
        if ascii_lower(a[i]) != ascii_lower(b[i]) { return false; }
    }
    return true;
}

fn find_fold(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    if needle.len > hay.len { return -1; }
    let limit = hay.len - needle.len + 1;
    for i in limit {
        if eq_fold(hay[i..i + needle.len], needle) { return i; }
    }
    return -1;
}

fn hex_val(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as i32; }
    return -1;
}

fn is_unreserved(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
}

fn url_encode(s: const u8[:], out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    for c in s {
        if is_unreserved(c) {
            out.push(c);
        } else {
            out.push('%');
            out.push(hex[(c >> 4) as i64]);
            out.push(hex[(c & 15) as i64]);
        }
    }
}

fn url_decode(s: const u8[:], out: u8[>..]&, plus_as_space: bool) {
    var i: i64 = 0;
    while i < s.len {
        if s[i] == '%' && i + 2 < s.len {
            let hi = hex_val(s[i + 1]);
            let lo = hex_val(s[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as! u8);
                i += 3;
                continue;
            }
        }
        if plus_as_space && s[i] == '+' { out.push(' '); }
        else { out.push(s[i]); }
        i += 1;
    }
}

// ---------------------------------------------------------------------------
// RequestSync & ResponseSync Types
// ---------------------------------------------------------------------------

struct HeaderKV {
    name: u8[..63] = "",
    value: u8[..511] = "",
}

struct ParamKV {
    name: u8[..63] = "",
    value: u8[..255] = "",
}

// ---------------------------------------------------------------------------
// 100% Pure-K HTTP/1.1 Reactor, Atomic Accept Pool, Parser & Segment-Trie Router
// Built strictly on K stdlib (`net` + `ffi` atomics) — Zero Custom C Code!
// ---------------------------------------------------------------------------

var g_http_lock_buf: u8[16] = [0; 16];

fn http_lock_ptr() -> u64 {
    return (ffi::slice_ptr(g_http_lock_buf[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn http_lock_acquire() {
    let p = http_lock_ptr();
    var spins: i32 = 0;
    while !ffi::atomic_cas_i64(p, 0, 1) {
        spins += 1;
        if spins > 64 {
            sleep_ms(0);
            spins = 0;
        }
    }
}

fn http_lock_release() {
    ffi::atomic_store_i64(http_lock_ptr(), 0);
}

fn listen_open_raw(host: const u8[:], port: i32, reuse_port: i32) -> i64 {
    let _ = reuse_port;
    let fd = net::listen_tcp(host, port);
    if fd <= 0 { return -1; }
    return fd;
}

fn listen_close_raw(fd: i64) {
    if fd > 0 { net::close(fd); }
}

// Cache-line-spaced atomic least-connections pool (slot 0 +0 = nworkers, +8 = shared accept lock, slot 1+i = worker i count)
var g_shared_accept_lock_buf: u8[16] = [0; 16];

fn pool_create_raw(total_workers: i32) -> u64 {
    var nw = total_workers;
    if nw < 1 { nw = 1; }
    if nw > 64 { nw = 64; }
    let mem = ffi::alloc(65 * 64);
    if mem == 0 { return 0; }
    ffi::atomic_store_i64(mem, nw);
    ffi::atomic_store_i64(mem + 8, 0);
    for i in 64 {
        ffi::atomic_store_i64(mem + ((i + 1) * 64) as u64, 0);
    }
    return mem;
}

fn pool_free_raw(pool: u64) {
    if pool != 0 { ffi::free(pool); }
}

struct PureReactor {
    active: bool = false,
    listen_fd: i64 = -1,
    local_port: i32 = 0,
    shared_listen: bool = false,
    owns_listen: bool = false,
    accept_defer: i32 = 0,
    worker_id: i32 = 0,
    pool: u64 = 0,
    keepalive_timeout_ms: i64 = 30000,
    read_timeout_ms: i64 = 15000,
    last_evict_ms: i64 = 0,
    poll_cursor: i32 = 0,
    peer_cnt: i32 = 0,
    peers: i64[512] = [-1; 512],
    peer_active_ms: i64[512] = [0; 512],
    peer_req_start_ms: i64[512] = [0; 512],
    peer_reqs: i32[512] = [0; 512],
    evicted_cnt: i32 = 0,
    evicted_fds: i64[512] = [-1; 512],
}

var g_reactors: PureReactor[>..<] = [];

fn ensure_reactors_locked() {
    if g_reactors.len == 0 {
        for _ in 64 { g_reactors.push(PureReactor { .. }); }
    }
}

fn reactor_active_conns(rh: u64) -> i32 {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return 0; }
    let idx = (rh - 1) as i64;
    return if g_reactors[idx].active { g_reactors[idx].peer_cnt } else { 0 };
}

fn reactor_set_keepalive_timeout(rh: u64, timeout_ms: i64) {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return; }
    let idx = (rh - 1) as i64;
    if g_reactors[idx].active && timeout_ms > 0 {
        g_reactors[idx].keepalive_timeout_ms = timeout_ms;
    }
}

fn reactor_set_read_timeout(rh: u64, timeout_ms: i64) {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return; }
    let idx = (rh - 1) as i64;
    if g_reactors[idx].active && timeout_ms > 0 {
        g_reactors[idx].read_timeout_ms = timeout_ms;
    }
}

fn reactor_mark_peer_partial(rh: u64, fd: i64, active: i64) {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len || fd <= 0 { return; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return; }
    let pcnt = g_reactors[idx].peer_cnt;
    for i in pcnt {
        if g_reactors[idx].peers[i] == fd {
            if active == 0 {
                g_reactors[idx].peer_req_start_ms[i] = 0;
            } else if g_reactors[idx].peer_req_start_ms[i] == 0 {
                // Always stamp monotonic clock_ns() ms to match reactor_evict_idle_idx clock domain!
                g_reactors[idx].peer_req_start_ms[i] = clock_ns() / 1000000;
            }
            return;
        }
    }
}

fn reactor_attach_core(fd: i64, shared_listen: bool, pool: u64, worker_id: i32, owns_listen: bool) -> u64 {
    if fd <= 0 { return 0; }
    let lport = net::local_port(fd);
    http_lock_acquire();
    ensure_reactors_locked();
    var slot: i64 = -1;
    for i in 64 {
        if !g_reactors[i].active {
            g_reactors[i] = PureReactor {
                active: true,
                listen_fd: fd,
                local_port: if lport > 0 { lport } else { 0 },
                shared_listen: shared_listen,
                owns_listen: owns_listen,
                accept_defer: 0,
                worker_id: if worker_id >= 0 && worker_id < 64 { worker_id } else { 0 },
                pool: pool,
                peer_cnt: 0,
                ..
            };
            slot = i;
            break;
        }
    }
    http_lock_release();
    if slot < 0 { return 0; }
    return (slot + 1) as u64;
}

fn reactor_attach_raw(listen_fd: i64, shared_listen: i32) -> u64 {
    return reactor_attach_core(listen_fd, shared_listen != 0, 0, 0, true);
}

fn reactor_attach_pool_raw(listen_fd: i64, pool: u64, worker_id: i32) -> u64 {
    let nw = if pool != 0 { ffi::atomic_load_i64(pool) } else { 1 };
    return reactor_attach_core(listen_fd, nw > 1, pool, worker_id, false);
}

fn reactor_open_raw(host: const u8[:], port: i32, reuse_port: i32) -> u64 {
    let fd = listen_open_raw(host, port, reuse_port);
    if fd < 0 { return 0; }
    let r = reactor_attach_core(fd, false, 0, 0, true);
    if r == 0 { listen_close_raw(fd); }
    return r;
}

fn reactor_local_port(r: u64) -> i32 {
    if r == 0 || r > 64 || ((r - 1) as i64) >= g_reactors.len { return 0; }
    return g_reactors[(r - 1) as i64].local_port;
}

fn worker_should_accept_idx(idx: i64) -> bool {
    let pool = g_reactors[idx].pool;
    if pool == 0 { return true; }
    let nw = ffi::atomic_load_i64(pool);
    if nw <= 1 { return true; }
    let wid = g_reactors[idx].worker_id;
    let mine = ffi::atomic_load_i64(pool + ((wid + 1) * 64) as u64);
    var min_c = mine;
    for i in nw {
        let c = ffi::atomic_load_i64(pool + ((i + 1) * 64) as u64);
        if c < min_c { min_c = c; }
    }
    return mine <= min_c;
}

fn shared_accept_lock_ptr(idx: i64) -> u64 {
    if g_reactors[idx].pool != 0 { return g_reactors[idx].pool + 8; }
    return (ffi::slice_ptr(g_shared_accept_lock_buf[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn reactor_try_accept_idx(idx: i64) -> i32 {
    let shared = g_reactors[idx].shared_listen;
    if shared && !worker_should_accept_idx(idx) {
        if g_reactors[idx].accept_defer < 2 {
            g_reactors[idx].accept_defer += 1;
            return 0;
        }
    }
    g_reactors[idx].accept_defer = 0;
    // Serialize accept() on shared blocking listener to prevent TOCTOU poll()+__accept() thundering-herd deadlock
    let lk = if shared { shared_accept_lock_ptr(idx) } else { 0 };
    if shared && !ffi::atomic_cas_i64(lk, 0, 1) { return 0; }
    let max_acc: i32 = if shared { 1 } else { 32 };
    var acc: i32 = 0;
    var now_ms: i64 = 0;
    while acc < max_acc && g_reactors[idx].peer_cnt < 512 {
        let p = net::accept(g_reactors[idx].listen_fd, 0);
        if p <= 0 { break; }
        if now_ms == 0 { now_ms = clock_ns() / 1000000; }
        let _ = net::set_timeout(p, 5000, 5000);
        let pos = g_reactors[idx].peer_cnt;
        g_reactors[idx].peers[pos] = p;
        g_reactors[idx].peer_active_ms[pos] = now_ms;
        g_reactors[idx].peer_req_start_ms[pos] = 0;
        g_reactors[idx].peer_reqs[pos] = 0;
        g_reactors[idx].peer_cnt = pos + 1;
        if shared && g_reactors[idx].pool != 0 {
            let wid = g_reactors[idx].worker_id;
            let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, 1);
        }
        acc += 1;
    }
    if shared { ffi::atomic_store_i64(lk, 0); }
    return acc;
}

fn reactor_evict_idle_idx(idx: i64, now_ms: i64) {
    g_reactors[idx].last_evict_ms = now_ms;
    let ka_ms = g_reactors[idx].keepalive_timeout_ms;
    let rd_ms = g_reactors[idx].read_timeout_ms;
    if (ka_ms <= 0 && rd_ms <= 0) || g_reactors[idx].peer_cnt <= 0 { return; }
    var i: i32 = 0;
    while i < g_reactors[idx].peer_cnt {
        let last = g_reactors[idx].peer_active_ms[i];
        let rstart = g_reactors[idx].peer_req_start_ms[i];
        let idle_expired = ka_ms > 0 && last > 0 && now_ms - last > ka_ms;
        let slowloris_expired = rd_ms > 0 && rstart > 0 && now_ms - rstart > rd_ms;
        if idle_expired || slowloris_expired {
            let pfd = g_reactors[idx].peers[i];
            let end = g_reactors[idx].peer_cnt - 1;
            g_reactors[idx].peers[i] = g_reactors[idx].peers[end];
            g_reactors[idx].peer_active_ms[i] = g_reactors[idx].peer_active_ms[end];
            g_reactors[idx].peer_req_start_ms[i] = g_reactors[idx].peer_req_start_ms[end];
            g_reactors[idx].peer_reqs[i] = g_reactors[idx].peer_reqs[end];
            g_reactors[idx].peers[end] = -1;
            g_reactors[idx].peer_active_ms[end] = 0;
            g_reactors[idx].peer_req_start_ms[end] = 0;
            g_reactors[idx].peer_reqs[end] = 0;
            g_reactors[idx].peer_cnt = end;
            if g_reactors[idx].shared_listen && g_reactors[idx].pool != 0 {
                let wid = g_reactors[idx].worker_id;
                let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, -1);
            }
            if pfd > 0 {
                if g_reactors[idx].evicted_cnt < 512 {
                    let ec = g_reactors[idx].evicted_cnt;
                    g_reactors[idx].evicted_fds[ec] = pfd;
                    g_reactors[idx].evicted_cnt = ec + 1;
                }
                net::close(pfd);
            }
            continue;
        }
        i += 1;
    }
}

fn reactor_take_evicted(rh: u64, out_fds: i64[128]&) -> i32 {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return 0; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return 0; }
    let total = g_reactors[idx].evicted_cnt;
    if total <= 0 { return 0; }
    let n: i32 = if total > 128 { 128 } else { total };
    for i in n {
        out_fds[i] = g_reactors[idx].evicted_fds[i];
    }
    let rem = total - n;
    for i in rem {
        g_reactors[idx].evicted_fds[i] = g_reactors[idx].evicted_fds[n + i];
    }
    for i in rem..total {
        g_reactors[idx].evicted_fds[i] = -1;
    }
    g_reactors[idx].evicted_cnt = rem;
    return n;
}

fn reactor_detach_peer(rh: u64, fd: i64) {
    if fd <= 0 || rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return; }
    let pcnt = g_reactors[idx].peer_cnt;
    var i: i32 = 0;
    while i < pcnt {
        if g_reactors[idx].peers[i] == fd {
            let last = pcnt - 1;
            g_reactors[idx].peers[i] = g_reactors[idx].peers[last];
            g_reactors[idx].peer_active_ms[i] = g_reactors[idx].peer_active_ms[last];
            g_reactors[idx].peer_req_start_ms[i] = g_reactors[idx].peer_req_start_ms[last];
            g_reactors[idx].peer_reqs[i] = g_reactors[idx].peer_reqs[last];
            g_reactors[idx].peers[last] = -1;
            g_reactors[idx].peer_active_ms[last] = 0;
            g_reactors[idx].peer_req_start_ms[last] = 0;
            g_reactors[idx].peer_reqs[last] = 0;
            g_reactors[idx].peer_cnt = last;
            if g_reactors[idx].shared_listen && g_reactors[idx].pool != 0 {
                let wid = g_reactors[idx].worker_id;
                let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, -1);
            }
            break;
        }
        i += 1;
    }
}

fn reactor_stop_accept(rh: u64) {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return; }
    if g_reactors[idx].owns_listen && g_reactors[idx].listen_fd > 0 {
        net::close(g_reactors[idx].listen_fd);
    }
    g_reactors[idx].listen_fd = -1;
}

// Check if the next request served on `fd` will reach `max_reqs` (so response emits Connection: close).
fn reactor_peer_will_close(rh: u64, fd: i64, max_reqs: i32) -> bool {
    if max_reqs <= 0 || rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len || fd <= 0 { return false; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return false; }
    let pcnt = g_reactors[idx].peer_cnt;
    var i: i32 = 0;
    while i < pcnt {
        if g_reactors[idx].peers[i] == fd {
            return g_reactors[idx].peer_reqs[i] + 1 >= max_reqs;
        }
        i += 1;
    }
    return false;
}

// Increment served request counter for `fd`; returns true if under `max_reqs` (or unlimited).
fn reactor_inc_peer_reqs(rh: u64, fd: i64, max_reqs: i32) -> bool {
    if max_reqs <= 0 { return true; }
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len || fd <= 0 { return true; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return true; }
    let pcnt = g_reactors[idx].peer_cnt;
    var i: i32 = 0;
    while i < pcnt {
        if g_reactors[idx].peers[i] == fd {
            let next = g_reactors[idx].peer_reqs[i] + 1;
            g_reactors[idx].peer_reqs[i] = next;
            return next < max_reqs;
        }
        i += 1;
    }
    return true;
}

fn reactor_wait_raw(rh: u64, timeout_ms: i32, out_fds: i64[128]&, max_out: i32) -> i32 {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len || max_out <= 0 { return 0; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return 0; }
    let lim = if max_out < 128 { max_out } else { 128 };
    let t_start_ns = clock_ns();
    let deadline_ns = if timeout_ms > 0 { t_start_ns + (timeout_ms as i64) * 1000000 } else { 0 };
    var idle_spins: i32 = 0;

    loop {
        if g_reactors[idx].listen_fd > 0 {
            let _ = reactor_try_accept_idx(idx);
        }
        let cur_ms = clock_ns() / 1000000;
        var evict_iv: i64 = 1000;
        if g_reactors[idx].keepalive_timeout_ms > 0 && g_reactors[idx].keepalive_timeout_ms < evict_iv {
            evict_iv = g_reactors[idx].keepalive_timeout_ms;
        }
        if g_reactors[idx].read_timeout_ms > 0 && g_reactors[idx].read_timeout_ms < evict_iv {
            evict_iv = g_reactors[idx].read_timeout_ms;
        }
        if cur_ms - g_reactors[idx].last_evict_ms >= evict_iv {
            reactor_evict_idle_idx(idx, cur_ms);
        }
        var ready_cnt: i32 = 0;
        let pcnt = g_reactors[idx].peer_cnt;
        if pcnt > 0 {
            let start = g_reactors[idx].poll_cursor % pcnt;
            var scanned: i32 = 0;
            while scanned < pcnt && ready_cnt < lim {
                let pi = (start + scanned) % pcnt;
                let pfd = g_reactors[idx].peers[pi];
                if pfd > 0 {
                    let pr = net::poll_read(pfd, 0);
                    if pr != 0 {
                        out_fds[ready_cnt] = pfd;
                        g_reactors[idx].peer_active_ms[pi] = cur_ms;
                        ready_cnt += 1;
                    }
                }
                scanned += 1;
            }
            g_reactors[idx].poll_cursor = (start + scanned) % pcnt;
        }
        if ready_cnt > 0 { return ready_cnt; }
        if timeout_ms <= 0 { return 0; }
        let now_ns = clock_ns();
        let rem_ns = deadline_ns - now_ns;
        if rem_ns <= 0 {
            reactor_evict_idle_idx(idx, now_ns / 1000000);
            return 0;
        }
        if g_reactors[idx].peer_cnt == 0 {
            if g_reactors[idx].listen_fd <= 0 { return 0; }
            var wms = (rem_ns + 999999) / 1000000;
            if wms > 15 { wms = 15; }
            let shared = g_reactors[idx].shared_listen;
            let lk = if shared { shared_accept_lock_ptr(idx) } else { 0 };
            if shared && !ffi::atomic_cas_i64(lk, 0, 1) {
                sleep_ms(1);
                continue;
            }
            let p = net::accept(g_reactors[idx].listen_fd, wms as! i32);
            if shared { ffi::atomic_store_i64(lk, 0); }
            if p > 0 {
                let _ = net::set_timeout(p, 5000, 5000);
                g_reactors[idx].peers[0] = p;
                g_reactors[idx].peer_active_ms[0] = clock_ns() / 1000000;
                g_reactors[idx].peer_req_start_ms[0] = 0;
                g_reactors[idx].peer_reqs[0] = 0;
                g_reactors[idx].peer_cnt = 1;
                if g_reactors[idx].shared_listen && g_reactors[idx].pool != 0 {
                    let wid = g_reactors[idx].worker_id;
                    let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, 1);
                }
                if net::poll_read(p, 1) != 0 {
                    out_fds[0] = p;
                    return 1;
                }
            } else if p < 0 {
                sleep_ms(1);
            }
        } else if g_reactors[idx].peer_cnt == 1 {
            // Direct low-latency OS wait when 1 Keep-Alive peer is active (zero 1ms sleep penalty).
            var wms = (rem_ns + 999999) / 1000000;
            if wms > 10 { wms = 10; }
            let p0 = g_reactors[idx].peers[0];
            if net::poll_read(p0, wms as! i32) != 0 {
                g_reactors[idx].peer_active_ms[0] = clock_ns() / 1000000;
                out_fds[0] = p0;
                return 1;
            }
        } else {
            idle_spins += 1;
            if idle_spins > 4 {
                reactor_evict_idle_idx(idx, now_ns / 1000000);
                sleep_ms(if idle_spins > 16 { 2 } else { 1 });
            }
        }
    }
    return 0;
}

fn reactor_close_peer(rh: u64, fd: i64) {
    if fd <= 0 { return; }
    reactor_detach_peer(rh, fd);
    net::close(fd);
}

fn reactor_close(rh: u64) {
    if rh == 0 || rh > 64 || ((rh - 1) as i64) >= g_reactors.len { return; }
    let idx = (rh - 1) as i64;
    var snap_peers: i64[512] = [-1; 512];
    var snap_cnt: i32 = 0;
    var snap_listen: i64 = -1;
    var snap_owns = false;
    var snap_pool: u64 = 0;
    var snap_shared = false;
    var snap_wid: i32 = 0;

    http_lock_acquire();
    if g_reactors[idx].active {
        snap_cnt = g_reactors[idx].peer_cnt;
        for i in snap_cnt {
            snap_peers[i] = g_reactors[idx].peers[i];
        }
        snap_listen = g_reactors[idx].listen_fd;
        snap_owns = g_reactors[idx].owns_listen;
        snap_pool = g_reactors[idx].pool;
        snap_shared = g_reactors[idx].shared_listen;
        snap_wid = g_reactors[idx].worker_id;
        g_reactors[idx] = PureReactor { .. };
    }
    http_lock_release();

    if snap_shared && snap_pool != 0 && snap_cnt > 0 {
        let _ = ffi::atomic_add_i64(snap_pool + ((snap_wid + 1) * 64) as u64, -(snap_cnt as i64));
    }
    for i in snap_cnt {
        if snap_peers[i] > 0 { net::close(snap_peers[i]); }
    }
    if snap_owns && snap_listen > 0 {
        net::close(snap_listen);
    }
}

fn fast_recv(fd: i64, out: u8[>..]&, max_bytes: i64) -> i64 {
    if fd <= 0 || max_bytes <= 0 { return -1; }
    return net::read_some(fd, out, max_bytes);
}

fn fast_send(fd: i64, data: const u8[:]) -> i32 {
    if fd <= 0 { return 0; }
    if data.len == 0 { return 1; }
    return if net::write_all(fd, data) { 1 } else { 0 };
}

fn append_200_json(wire: u8[>..]&, body: const u8[:], keep_alive: i32) {
    wire.append(if keep_alive != 0 {
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nConnection: keep-alive\r\nContent-Length: "
    } else {
        "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nConnection: close\r\nContent-Length: "
    });
    format(wire, body.len);
    wire.append("\r\n\r\n");
    if body.len > 0 { wire.append(body); }
}

fn fast_send_200_json(fd: i64, body: const u8[:], keep_alive: i32) -> i32 {
    var wire: u8[>..] = [];
    append_200_json(wire, body, keep_alive);
    return fast_send(fd, wire[..]);
}

// Pure-K single-pass parameterized route matcher (returns >=0 param count, -1 mismatch, -2 fallback)
fn match_route_fast_raw(pattern: const u8[:], actual: const u8[:],
                        n0: i64[8]&, n1: i64[8]&, v0: i64[8]&, v1: i64[8]&) -> i32 {
    let plen = pattern.len;
    let alen = actual.len;
    if plen <= 0 || alen <= 0 || pattern[0] != '/' || actual[0] != '/' { return -1; }
    var pcnt: i32 = 0;
    var pi: i64 = 1;
    var ai: i64 = 1;
    while pi < plen {
        let c0 = pattern[pi];
        if (c0 == '{' || c0 == ':' || c0 == '*') && pattern[pi - 1] == '/' {
            if actual[ai - 1] != '/' { return -1; }
            var seg_end = pi + 1;
            while seg_end < plen && pattern[seg_end] != '/' { seg_end += 1; }
            let p_more = seg_end < plen;
            let seg_len = seg_end - pi;
            if c0 == '{' && seg_len > 2 && pattern[seg_end - 1] == '}' {
                if !p_more && seg_len > 5 && pattern[seg_end - 4] == '.' && pattern[seg_end - 3] == '.' && pattern[seg_end - 2] == '.' {
                    return -2;
                }
                let a_start = ai;
                while ai < alen {
                    let ac = actual[ai];
                    if ac == '/' { break; }
                    if ac == '%' { return -2; }
                    ai += 1;
                }
                let a_more = ai < alen;
                if ai == a_start || p_more != a_more { return -1; }
                if pcnt < 8 {
                    n0[pcnt] = pi + 1;
                    n1[pcnt] = seg_end - 1;
                    v0[pcnt] = a_start;
                    v1[pcnt] = ai;
                    pcnt += 1;
                }
                if !p_more { return pcnt; }
                pi = seg_end + 1;
                ai += 1;
                continue;
            }
            if c0 == ':' && seg_len > 1 {
                let a_start = ai;
                while ai < alen {
                    let ac = actual[ai];
                    if ac == '/' { break; }
                    if ac == '%' { return -2; }
                    ai += 1;
                }
                let a_more = ai < alen;
                if ai == a_start || p_more != a_more { return -1; }
                if pcnt < 8 {
                    n0[pcnt] = pi + 1;
                    n1[pcnt] = seg_end;
                    v0[pcnt] = a_start;
                    v1[pcnt] = ai;
                    pcnt += 1;
                }
                if !p_more { return pcnt; }
                pi = seg_end + 1;
                ai += 1;
                continue;
            }
            if c0 == '*' && !p_more { return -2; }
        }
        if ai >= alen || actual[ai] != c0 { return -1; }
        pi += 1;
        ai += 1;
    }
    return if ai == alen { pcnt } else { -1 };
}

fn is_http_tchar(c: u8) -> bool {
    if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') { return true; }
    return c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
           c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
           c == '`' || c == '|' || c == '~';
}

// Pure-K RFC 9112 hardened single-pass HTTP/1.1 request head parser.
// Rejects duplicate Content-Length/Transfer-Encoding, CL+TE smuggling, non-tchar header names, bare LF/NUL, and >64 header floods.
// Returns: 1 = complete head parsed, 0 = incomplete, -1 = malformed/smuggling.
fn http_parse_head_fast_raw(raw: const u8[:], out: i64[16]&) -> i32 {
    let n = raw.len;
    if n < 4 { return 0; }
    var p: i64 = 0;
    while p < n && raw[p] != ' ' {
        if !is_http_tchar(raw[p]) { return -1; }
        p += 1;
    }
    if p == 0 || p >= n { return if p >= n { 0 } else { -1 }; }
    let sp1 = p;
    p += 1;

    let target_start = p;
    var qm_off: i64 = -1;
    var flags: i64 = 0;
    while p < n {
        let c = raw[p];
        if c == ' ' { break; }
        if c < 32 || c == 127 { return -1; }
        if c == '?' && qm_off < 0 { qm_off = p - target_start; }
        else if c == '%' && qm_off < 0 { flags |= 16; }
        p += 1;
    }
    if p == target_start || p >= n { return if p >= n { 0 } else { -1 }; }
    let target_end = p;
    p += 1;

    let ver_start = p;
    while p < n && raw[p] != '\r' {
        if raw[p] == '\n' || raw[p] == 0 { return -1; }
        p += 1;
    }
    if p + 1 >= n { return 0; }
    if raw[p + 1] != '\n' { return -1; }
    let ver_end = p;
    let ver_s = raw[ver_start..ver_end];
    if ver_s == "HTTP/1.1" {
        flags |= 32;
    } else if ver_s != "HTTP/1.0" {
        return -1;
    }
    p += 2;

    let hdrs_start = p;
    var cl_val: i64 = 0;
    var orig_v0: i64 = -1; var orig_v1: i64 = -1;
    var auth_v0: i64 = -1; var auth_v1: i64 = -1;
    var trace_v0: i64 = -1; var trace_v1: i64 = -1;
    var hdr_end: i64 = -1;
    var hdr_count: i32 = 0;
    var host_count: i32 = 0;

    while p < n {
        if raw[p] == '\r' {
            if p + 1 >= n { return 0; }
            if raw[p + 1] == '\n' {
                hdr_end = if p == hdrs_start { hdrs_start - 2 } else { p - 2 };
                break;
            }
            return -1;
        }
        hdr_count += 1;
        if hdr_count > 64 { return -1; }
        var cr = p;
        var colon_pos: i64 = -1;
        while cr < n && raw[cr] != '\r' {
            let hc = raw[cr];
            // RFC 9112 §2.2 / §5: reject bare LF and NUL inside header lines (prevents header smuggling & splitting)
            if hc == '\n' || hc == 0 { return -1; }
            if colon_pos < 0 {
                if hc == ':' {
                    colon_pos = cr;
                } else if !is_http_tchar(hc) {
                    return -1;
                }
            }
            cr += 1;
        }
        if cr + 1 >= n { return 0; }
        if raw[cr + 1] != '\n' { return -1; }
        // Require non-empty RFC 9110 tchar header name before ':'
        if colon_pos <= p { return -1; }

        let k0 = raw[p] | 32;
        if k0 == 'c' || k0 == 'a' || k0 == 'o' || k0 == 't' || k0 == 'x' || k0 == 'h' || k0 == 'e' {
            let klen = colon_pos - p;
            if k0 == 'h' && klen == 4 && eq_fold(raw[p..colon_pos], "host") {
                host_count += 1;
                if host_count > 1 { return -1; }
                var vs = colon_pos + 1;
                while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                var ve = cr;
                while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                for hi in vs..ve {
                    if raw[hi] <= 32 || raw[hi] == 127 { return -1; }
                }
            } else if k0 == 'e' && klen == 6 && eq_fold(raw[p..colon_pos], "expect") {
                var vs = colon_pos + 1;
                while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                var ve = cr;
                while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                if eq_fold(raw[vs..ve], "100-continue") { flags |= 256; }
                else { return -1; }
            } else if k0 == 'c' {
                if klen == 14 && eq_fold(raw[p..colon_pos], "content-length") {
                    var vs = colon_pos + 1;
                    while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                    var ve = cr;
                    while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                    // RFC 9112 §6.3: reject duplicate, empty, or non-digit Content-Length
                    if (flags & 1) != 0 || ve <= vs || ve - vs > 15 { return -1; }
                    var v: i64 = 0;
                    var qi = vs;
                    while qi < ve {
                        let ch = raw[qi];
                        if ch < '0' || ch > '9' { return -1; }
                        v = v * 10 + (ch - '0');
                        qi += 1;
                    }
                    cl_val = v;
                    flags |= 1;
                } else if klen == 10 && eq_fold(raw[p..colon_pos], "connection") {
                    var vs = colon_pos + 1;
                    while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                    var ve = cr;
                    while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                    let val = raw[vs..ve];
                    if val.len == 10 && eq_fold(val, "keep-alive") { flags |= 8; }
                    else if val.len == 5 && eq_fold(val, "close") { flags |= 4; }
                    else {
                        if find_fold(val, "keep-alive") >= 0 { flags |= 8; }
                        if find_fold(val, "close") >= 0 { flags |= 4; }
                    }
                }
            } else if k0 == 'a' && klen == 13 && eq_fold(raw[p..colon_pos], "authorization") {
                if auth_v0 < 0 {
                    var vs = colon_pos + 1;
                    while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                    var ve = cr;
                    while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                    auth_v0 = vs - hdrs_start;
                    auth_v1 = ve - hdrs_start;
                }
            } else if k0 == 'o' && klen == 6 && eq_fold(raw[p..colon_pos], "origin") {
                if orig_v0 < 0 {
                    var vs = colon_pos + 1;
                    while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                    var ve = cr;
                    while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                    orig_v0 = vs - hdrs_start;
                    orig_v1 = ve - hdrs_start;
                }
            } else if k0 == 't' && klen == 17 && eq_fold(raw[p..colon_pos], "transfer-encoding") {
                if (flags & 128) != 0 { return -1; } // RFC 9112: reject duplicate Transfer-Encoding
                var vs = colon_pos + 1;
                while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                var ve = cr;
                while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                flags |= 128; // saw Transfer-Encoding
                if eq_fold(raw[vs..ve], "chunked") {
                    flags |= 2;
                } else {
                    return -1; // reject unknown/stacked Transfer-Encoding
                }
            } else if k0 == 'x' {
                if klen == 10 && eq_fold(raw[p..colon_pos], "x-trace-id") {
                    if trace_v0 < 0 {
                        var vs = colon_pos + 1;
                        while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                        var ve = cr;
                        while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                        trace_v0 = vs - hdrs_start;
                        trace_v1 = ve - hdrs_start;
                    }
                } else if klen == 15 && eq_fold(raw[p..colon_pos], "x-forwarded-for") {
                    flags |= 64;
                }
            }
        }
        p = cr + 2;
    }
    if hdr_end < 0 { return 0; }
    // RFC 9112 §3.2: HTTP/1.1 requests MUST contain exactly one Host header
    if (flags & 32) != 0 && host_count != 1 { return -1; }
    // RFC 9112 §6.3: reject conflicting Content-Length + ANY Transfer-Encoding (HTTP RequestSync Smuggling)
    if (flags & 1) != 0 && ((flags & 2) != 0 || (flags & 128) != 0) { return -1; }

    out[0]  = hdr_end;
    out[1]  = sp1;
    out[2]  = target_start;
    out[3]  = target_end;
    out[4]  = ver_start;
    out[5]  = ver_end;
    out[6]  = hdrs_start;
    out[7]  = flags;
    out[8]  = cl_val;
    out[9]  = qm_off;
    out[10] = orig_v0; out[11] = orig_v1;
    out[12] = auth_v0; out[13] = auth_v1;
    out[14] = trace_v0; out[15] = trace_v1;
    return 1;
}

fn recv_and_parse_head_raw(fd: i64, raw: u8[>..]&, max_bytes: i64, out: i64[16]&) -> i32 {
    let n = fast_recv(fd, raw, max_bytes);
    if n == 0 { return 0; }
    if n == -2 { return 2; }
    if n < 0 { return -1; }
    if raw.len < 4 { return 3; }
    let pr = http_parse_head_fast_raw(raw[..], out);
    if pr == 1 { return 1; }
    if pr < 0 { return -1; }
    return 3;
}

// Pure-K Flat Segment-Trie RouteTable (`rt_*`)
struct RtLitEdge {
    seg: u8[..47] = "",
    child_idx: i32 = -1,
    next_edge: i32 = -1,
}

struct RtNode {
    first_edge: i32 = -1,
    param_child: i32 = -1,
    meta_by_method: i32[8] = [-1; 8],
}

struct RtMeta {
    pnames: u8[..31][8] = [""; 8],
    pcnt: i32 = 0,
    route_id: i32 = -1,
}

struct PureRouteTable {
    active: bool = false,
    node_cnt: i32 = 0,
    edge_cnt: i32 = 0,
    meta_cnt: i32 = 0,
    nodes: RtNode[256] = [RtNode { .. }; 256],
    edges: RtLitEdge[512] = [RtLitEdge { .. }; 512],
    metas: RtMeta[256] = [RtMeta { .. }; 256],
}

var g_route_tables: PureRouteTable[>..<] = [];

fn ensure_route_tables_locked() {
    if g_route_tables.len == 0 {
        for _ in 16 { g_route_tables.push(PureRouteTable { .. }); }
    }
}

fn rt_method_idx(m: const u8[:]) -> i32 {
    if m == "GET" { return 0; }
    if m == "POST" { return 1; }
    if m == "PUT" { return 2; }
    if m == "PATCH" { return 3; }
    if m == "DELETE" { return 4; }
    if m == "HEAD" { return 5; }
    if m == "OPTIONS" { return 6; }
    if m == "*" { return 7; }
    return -1;
}

fn rt_create() -> u64 {
    http_lock_acquire();
    ensure_route_tables_locked();
    var slot: i64 = -1;
    for i in 16 {
        if !g_route_tables[i].active {
            g_route_tables[i] = PureRouteTable { active: true, node_cnt: 1, .. };
            slot = i;
            break;
        }
    }
    http_lock_release();
    if slot < 0 { return 0; }
    return (slot + 1) as u64;
}

fn rt_free(rt: u64) {
    if rt == 0 || rt > 16 || ((rt - 1) as i64) >= g_route_tables.len { return; }
    http_lock_acquire();
    g_route_tables[(rt - 1) as i64] = PureRouteTable { .. };
    http_lock_release();
}

fn rt_add_raw(rt: u64, method: const u8[:], pattern: const u8[:], route_id: i32) -> i32 {
    if rt == 0 || rt > 16 || ((rt - 1) as i64) >= g_route_tables.len || pattern.len <= 0 || pattern[0] != '/' { return 0; }
    let idx = (rt - 1) as i64;
    if !g_route_tables[idx].active { return 0; }
    let midx = rt_method_idx(method);
    if midx < 0 { return 0; }
    var cur: i32 = 0;
    var meta = RtMeta { route_id: route_id, .. };

    var pos: i64 = 1;
    let plen = pattern.len;
    while pos <= plen {
        var end = pos;
        while end < plen && pattern[end] != '/' { end += 1; }
        let seg = pattern[pos..end];
        let slen = seg.len;

        if slen > 2 && seg[0] == '{' && seg[slen - 1] == '}' {
            if meta.pcnt < 8 {
                meta.pnames[meta.pcnt] = kboot_ddd::clip(seg[1..slen - 1], 31);
                meta.pcnt += 1;
            }
            if g_route_tables[idx].nodes[cur].param_child < 0 {
                if g_route_tables[idx].node_cnt >= 256 { return 0; }
                let ch = g_route_tables[idx].node_cnt;
                g_route_tables[idx].node_cnt = ch + 1;
                g_route_tables[idx].nodes[ch] = RtNode { .. };
                g_route_tables[idx].nodes[cur].param_child = ch;
            }
            cur = g_route_tables[idx].nodes[cur].param_child;
        } else if slen > 1 && seg[0] == ':' {
            if meta.pcnt < 8 {
                meta.pnames[meta.pcnt] = kboot_ddd::clip(seg[1..], 31);
                meta.pcnt += 1;
            }
            if g_route_tables[idx].nodes[cur].param_child < 0 {
                if g_route_tables[idx].node_cnt >= 256 { return 0; }
                let ch = g_route_tables[idx].node_cnt;
                g_route_tables[idx].node_cnt = ch + 1;
                g_route_tables[idx].nodes[ch] = RtNode { .. };
                g_route_tables[idx].nodes[cur].param_child = ch;
            }
            cur = g_route_tables[idx].nodes[cur].param_child;
        } else {
            var found: i32 = -1;
            var e = g_route_tables[idx].nodes[cur].first_edge;
            while e >= 0 {
                if g_route_tables[idx].edges[e].seg[..] == seg {
                    found = g_route_tables[idx].edges[e].child_idx;
                    break;
                }
                e = g_route_tables[idx].edges[e].next_edge;
            }
            if found < 0 {
                if g_route_tables[idx].node_cnt >= 256 || g_route_tables[idx].edge_cnt >= 512 { return 0; }
                let ch = g_route_tables[idx].node_cnt;
                g_route_tables[idx].node_cnt = ch + 1;
                g_route_tables[idx].nodes[ch] = RtNode { .. };
                let ei = g_route_tables[idx].edge_cnt;
                g_route_tables[idx].edge_cnt = ei + 1;
                g_route_tables[idx].edges[ei] = RtLitEdge {
                    seg: kboot_ddd::clip(seg, 47),
                    child_idx: ch,
                    next_edge: g_route_tables[idx].nodes[cur].first_edge,
                };
                g_route_tables[idx].nodes[cur].first_edge = ei;
                found = ch;
            }
            cur = found;
        }
        if end >= plen { break; }
        pos = end + 1;
    }

    if g_route_tables[idx].meta_cnt >= 256 { return 0; }
    let mi = g_route_tables[idx].meta_cnt;
    g_route_tables[idx].meta_cnt = mi + 1;
    g_route_tables[idx].metas[mi] = meta;
    g_route_tables[idx].nodes[cur].meta_by_method[midx] = mi;
    return 1;
}

recursive fn rt_match_dfs(idx: i64, cur: i32, midx: i32, path: const u8[:], sp: i64,
                          pcnt: i32, v0: i64[8]&, v1: i64[8]&, meta_out: i32[2]&) -> i32 {
    let pe = path.len;
    var ep = sp;
    while ep < pe && path[ep] != '/' { ep += 1; }
    let seg = path[sp..ep];

    // 1. Prefer exact literal segment match first, backtracking to param_child if literal subtree fails
    var e = g_route_tables[idx].nodes[cur].first_edge;
    while e >= 0 {
        if g_route_tables[idx].edges[e].seg[..] == seg {
            let child = g_route_tables[idx].edges[e].child_idx;
            if ep >= pe {
                var mi: i32 = if midx >= 0 { g_route_tables[idx].nodes[child].meta_by_method[midx] } else { -1 };
                if mi < 0 { mi = g_route_tables[idx].nodes[child].meta_by_method[7]; }
                if mi >= 0 {
                    meta_out[0] = pcnt;
                    meta_out[1] = mi;
                    return g_route_tables[idx].metas[mi].route_id;
                }
            } else {
                let r = rt_match_dfs(idx, child, midx, path, ep + 1, pcnt, v0, v1, meta_out);
                if r >= 0 { return r; }
            }
            break;
        }
        e = g_route_tables[idx].edges[e].next_edge;
    }

    // 2. Fallback / backtrack to parameterized segment child
    let pch = g_route_tables[idx].nodes[cur].param_child;
    if pch >= 0 && seg.len > 0 {
        var next_pcnt = pcnt;
        if pcnt < 8 {
            v0[pcnt] = sp;
            v1[pcnt] = ep;
            next_pcnt = pcnt + 1;
        }
        if ep >= pe {
            var mi: i32 = if midx >= 0 { g_route_tables[idx].nodes[pch].meta_by_method[midx] } else { -1 };
            if mi < 0 { mi = g_route_tables[idx].nodes[pch].meta_by_method[7]; }
            if mi >= 0 {
                meta_out[0] = next_pcnt;
                meta_out[1] = mi;
                return g_route_tables[idx].metas[mi].route_id;
            }
        } else {
            let r = rt_match_dfs(idx, pch, midx, path, ep + 1, next_pcnt, v0, v1, meta_out);
            if r >= 0 { return r; }
        }
    }
    return -1;
}

fn rt_match_raw(rt: u64, method: const u8[:], path: const u8[:],
                v0: i64[8]&, v1: i64[8]&, meta_out: i32[2]&) -> i32 {
    if rt == 0 || rt > 16 || ((rt - 1) as i64) >= g_route_tables.len || path.len <= 0 || path[0] != '/' { return -1; }
    let idx = (rt - 1) as i64;
    if !g_route_tables[idx].active { return -1; }
    let midx = rt_method_idx(method);
    return rt_match_dfs(idx, 0, midx, path, 1, 0, v0, v1, meta_out);
}

fn rt_param_idx_raw(rt: u64, meta_idx: i32, name: const u8[:]) -> i32 {
    if rt == 0 || rt > 16 || ((rt - 1) as i64) >= g_route_tables.len || meta_idx < 0 || name.len == 0 { return -1; }
    let idx = (rt - 1) as i64;
    if !g_route_tables[idx].active || meta_idx >= g_route_tables[idx].meta_cnt { return -1; }
    let pcnt = g_route_tables[idx].metas[meta_idx].pcnt;
    var i: i32 = 0;
    while i < pcnt {
        if g_route_tables[idx].metas[meta_idx].pnames[i][..] == name { return i; }
        i += 1;
    }
    return -1;
}

root struct RequestSync {
    method: u8[..15] = "GET",
    raw_target: u8[..1023] = "/",
    path: u8[..511] = "/",
    query: u8[..511] = "",
    // Keep short requests inline. Parsed lookups must see the complete query,
    // even when its percent-encoded form exceeds the legacy inline preview.
    long_query: u8[>..] = [],
    http_version: u8[..15] = "HTTP/1.1",
    remote_ip: u8[..63] = "127.0.0.1",
    trace_id: u8[..63] = "",
    sock: i64 = -1,
    fast_p_count: i32 = 0,
    fast_p_pat: u8[..255] = "",
    fast_p_n0: i64[8] = [0; 8],
    fast_p_n1: i64[8] = [0; 8],
    fast_p_v0: i64[8] = [0; 8],
    fast_p_v1: i64[8] = [0; 8],
    fast_rt: u64 = 0,
    fast_rt_meta: i32 = -1,
    fast_auth_v0: i64 = -1,
    fast_auth_v1: i64 = -1,
    raw_hdrs: u8[>..] = [],
    headers: HeaderKV[>..<] = [],
    params: ParamKV[>..<] = [],
    body: u8[>..] = [],
}

root struct ResponseSync {
    // Size of the selected representation when HEAD was served from metadata.
    head_content_length: i64 = -1,
    status: i32 = 200,
    content_type: u8[..127] = "application/json; charset=utf-8",
    streamed: bool = false,
    handled: bool = false,
    headers: HeaderKV[>..<] = [],
    body: u8[>..] = [],
}

fn req_reset(req: RequestSync&) {
    req.method = "GET";
    req.raw_target = "/";
    req.path = "/";
    req.query = "";
    if req.long_query.len > 0 { req.long_query.clear(); }
    req.http_version = "HTTP/1.1";
    req.remote_ip = "127.0.0.1";
    req.trace_id = "";
    req.sock = -1;
    req.fast_p_count = 0;
    req.fast_rt = 0;
    req.fast_rt_meta = -1;
    req.fast_auth_v0 = -1;
    req.fast_auth_v1 = -1;
    if req.raw_hdrs.len > 0 { req.raw_hdrs.clear(); }
    if req.headers.len > 0 { req.headers.clear(); }
    if req.params.len > 0 { req.params.clear(); }
    if req.body.len > 0 { req.body.clear(); }
}

fn response_content_length(resp: const ResponseSync&, is_head: bool) -> i64 {
    if is_head && resp.head_content_length >= 0 { return resp.head_content_length; }
    return resp.body.len;
}

fn resp_reset(resp: ResponseSync&) {
    resp.head_content_length = -1;
    resp.status = 200;
    if resp.content_type.len != 31 || resp.content_type[0] != 'a' || resp.content_type[..] != "application/json; charset=utf-8" {
        resp.content_type = "application/json; charset=utf-8";
    }
    resp.streamed = false;
    resp.handled = false;
    if resp.headers.len > 0 { resp.headers.clear(); }
    if resp.body.len > 0 { resp.body.clear(); }
}

fn req_header(req: const RequestSync&, name: const u8[:]) -> const u8[:] {
    for i in req.headers.len {
        if eq_fold(req.headers[i].name[..], name) {
            return req.headers[i].value[..];
        }
    }
    let rh = req.raw_hdrs[..];
    var pos: i64 = 0;
    let rlen = rh.len;
    while pos < rlen {
        var end = pos;
        while end < rlen && rh[end] != '\r' && rh[end] != '\n' { end += 1; }
        var col = pos;
        while col < end && rh[col] != ':' { col += 1; }
        if col > pos && col < end && eq_fold(trim(rh[pos..col]), name) {
            return trim(rh[col + 1..end]);
        }
        pos = end + 1;
        if pos < rlen && rh[pos] == '\n' { pos += 1; }
    }
    return "";
}

fn req_header_last(req: const RequestSync&, name: const u8[:]) -> const u8[:] {
    var ri = req.headers.len;
    while ri > 0 {
        ri -= 1;
        if eq_fold(req.headers[ri].name[..], name) {
            return req.headers[ri].value[..];
        }
    }
    let rh = req.raw_hdrs[..];
    var pos: i64 = 0;
    let rlen = rh.len;
    var best_s: i64 = -1;
    var best_e: i64 = -1;
    while pos < rlen {
        var end = pos;
        while end < rlen && rh[end] != '\r' && rh[end] != '\n' { end += 1; }
        var col = pos;
        while col < end && rh[col] != ':' { col += 1; }
        if col > pos && col < end && eq_fold(trim(rh[pos..col]), name) {
            best_s = col + 1;
            best_e = end;
        }
        pos = end + 1;
        if pos < rlen && rh[pos] == '\n' { pos += 1; }
    }
    if best_s >= 0 { return trim(rh[best_s..best_e]); }
    return "";
}

fn req_bearer(req: const RequestSync&) -> const u8[:] {
    // O(1) fast path when Authorization offsets were captured during SIMD HTTP head parse
    let auth = if req.fast_auth_v0 >= 0 && req.fast_auth_v1 <= req.raw_hdrs.len {
        req.raw_hdrs[req.fast_auth_v0..req.fast_auth_v1]
    } else {
        trim(req_header(req, "Authorization"))
    };
    if auth.len > 7 && (starts_with(auth, "Bearer ") || eq_fold(auth[..7], "Bearer ")) {
        return if auth[7] > 32 && auth[auth.len - 1] > 32 { auth[7..] } else { trim(auth[7..]) };
    }
    return "";
}

fn req_cookie(req: const RequestSync&, name: const u8[:]) -> const u8[:] {
    // Scan ALL Cookie headers (RFC 9113 §8.2.3 allows multiple Cookie header lines)
    for hi in req.headers.len {
        if !eq_fold(req.headers[hi].name[..], "Cookie") { continue; }
        let raw = req.headers[hi].value[..];
        var pos: i64 = 0;
        while pos < raw.len {
            let semi = find(raw[pos..], ";");
            let end = if semi < 0 { raw.len } else { pos + semi };
            let part = trim(raw[pos..end]);
            let eq = find(part, "=");
            if eq > 0 && trim(part[..eq]) == name {
                return trim(part[eq + 1..]);
            }
            if semi < 0 { break; }
            pos = end + 1;
        }
    }
    if req.headers.len == 0 && req.raw_hdrs.len > 0 {
        let rh = req.raw_hdrs[..];
        var hpos: i64 = 0;
        while hpos < rh.len {
            let nl = find(rh[hpos..], "\r\n");
            let hend = if nl < 0 { rh.len } else { hpos + nl };
            let line = rh[hpos..hend];
            let col = find(line, ":");
            if col > 0 && eq_fold(trim(line[..col]), "Cookie") {
                let raw = trim(line[col + 1..]);
                var pos: i64 = 0;
                while pos < raw.len {
                    let semi = find(raw[pos..], ";");
                    let end = if semi < 0 { raw.len } else { pos + semi };
                    let part = trim(raw[pos..end]);
                    let eq = find(part, "=");
                    if eq > 0 && trim(part[..eq]) == name {
                        return trim(part[eq + 1..]);
                    }
                    if semi < 0 { break; }
                    pos = end + 1;
                }
            }
            if nl < 0 { break; }
            hpos = hend + 2;
        }
    }
    return "";
}

fn req_query(req: const RequestSync&, name: const u8[:], out: u8[>..]&) -> bool {
    let q = if req.long_query.len > 0 { req.long_query[..] } else { req.query[..] };
    var pos: i64 = 0;
    while pos < q.len {
        let amp = find(q[pos..], "&");
        let end = if amp < 0 { q.len } else { pos + amp };
        let part = q[pos..end];
        let eq = find(part, "=");
        if eq >= 0 {
            var k: u8[>..] = [];
            url_decode(part[..eq], k, true);
            if k[..] == name {
                url_decode(part[eq + 1..], out, true);
                return true;
            }
        } else if part == name {
            return true;
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn req_param(req: const RequestSync&, name: const u8[:]) -> const u8[:] {
    if req.fast_rt != 0 && req.fast_rt_meta >= 0 {
        let idx = rt_param_idx_raw(req.fast_rt, req.fast_rt_meta, name);
        if idx >= 0 && idx < req.fast_p_count {
            return req.path[req.fast_p_v0[idx]..req.fast_p_v1[idx]];
        }
        return "";
    }
    for i in req.fast_p_count {
        if req.fast_p_pat[req.fast_p_n0[i]..req.fast_p_n1[i]] == name {
            return req.path[req.fast_p_v0[i]..req.fast_p_v1[i]];
        }
    }
    for i in req.params.len {
        if req.params[i].name[..] == name {
            return req.params[i].value[..];
        }
    }
    return "";
}

fn rt_add(rt: u64, method: const u8[:], pattern: const u8[:], route_id: i32) -> bool {
    return rt_add_raw(rt, method, pattern, route_id) != 0;
}

fn is_dot_segment(seg: const u8[:]) -> bool {
    if seg == "." || seg == ".." { return true; }
    if seg.len == 3 && seg[0] == '%' && seg[1] == '2' && (seg[2] == 'e' || seg[2] == 'E') { return true; }
    if seg.len == 4 {
        if seg[0] == '.' && seg[1] == '%' && seg[2] == '2' && (seg[3] == 'e' || seg[3] == 'E') { return true; }
        if seg[0] == '%' && seg[1] == '2' && (seg[2] == 'e' || seg[2] == 'E') && seg[3] == '.' { return true; }
    }
    if seg.len == 6 && seg[0] == '%' && seg[1] == '2' && (seg[2] == 'e' || seg[2] == 'E') &&
       seg[3] == '%' && seg[4] == '2' && (seg[5] == 'e' || seg[5] == 'E') {
        return true;
    }
    return false;
}

// Normalize HTTP request-target path without decoding `%2F` (prevents segment forgery & double-decoding):
// - Rejects raw or percent-encoded control chars (< 0x20 or 0x7F), invalid `%` escapes, and `.`/`..` dot segments
// - Collapses repeated `//` and strips trailing `/` (preserving `"/"` and `"*"`)
fn normalize_request_path(raw_path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if raw_path.len == 0 { return false; }
    if raw_path == "*" {
        out.push('*');
        return true;
    }
    if raw_path[0] != '/' { return false; }
    var i: i64 = 0;
    var prev_slash = false;
    while i < raw_path.len {
        let c = raw_path[i];
        if c < 32 || c == 127 { return false; }
        if c == '%' {
            if i + 2 >= raw_path.len { return false; }
            let hi = hex_val(raw_path[i + 1]);
            let lo = hex_val(raw_path[i + 2]);
            if hi < 0 || lo < 0 { return false; }
            let decoded = (hi << 4) | lo;
            if decoded < 32 || decoded == 127 { return false; }
            out.push('%');
            out.push(raw_path[i + 1]);
            out.push(raw_path[i + 2]);
            prev_slash = false;
            i += 3;
            continue;
        }
        if c == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
            i += 1;
            continue;
        }
        out.push(c);
        prev_slash = false;
        i += 1;
    }
    while out.len > 1 && out[out.len - 1] == '/' {
        out.resize(out.len - 1);
    }
    // Reject `.` and `..` path traversal segments (including `%2e` variants)
    var sp: i64 = 1;
    while sp < out.len {
        var ep = sp;
        while ep < out.len && out[ep] != '/' { ep += 1; }
        if is_dot_segment(out[sp..ep]) { return false; }
        sp = ep + 1;
    }
    return true;
}

// Match `req` against a compiled RouteTable (O(1) static hash + O(depth) flat segment trie).
// Note: `rt` must outlive `req` while `req_param` is queried on the matched request.
fn rt_match(rt: u64, req: RequestSync&) -> i32 {
    var meta: i32[2] = [0, -1];
    let rid = rt_match_raw(rt, req.method[..], req.path[..], req.fast_p_v0, req.fast_p_v1, meta);
    if rid < 0 { return -1; }
    if req.params.len > 0 { req.params.clear(); }
    let pcnt = meta[0];
    let mi = meta[1];
    if pcnt > 0 && find(req.path[..], "%") >= 0 {
        // Single-pass per-segment URL decode when percent-encoding is present
        let idx = (rt - 1) as i64;
        var k: i32 = 0;
        while k < pcnt {
            let v0 = req.fast_p_v0[k];
            let v1 = req.fast_p_v1[k];
            req.params.push(ParamKV {
                name: g_route_tables[idx].metas[mi].pnames[k],
                value: clip_maybe_decode(req.path[v0..v1]),
            });
            k += 1;
        }
        req.fast_p_count = 0;
        req.fast_rt = 0;
        req.fast_rt_meta = -1;
        return rid;
    }
    req.fast_p_count = pcnt;
    req.fast_rt = rt;
    req.fast_rt_meta = mi;
    return rid;
}

checkfree fn has_ctl_header_char(s: const u8[:]) -> bool {
    for i in 0..s.len {
        let c = s[i];
        if c == '\r' || c == '\n' || c == 0 { return true; }
    }
    return false;
}

fn strip_ctl_header_chars(s: const u8[:], out: u8[>..]&) {
    for c in s {
        if c != '\r' && c != '\n' && c != 0 { out.push(c); }
    }
}

checkfree fn has_ctl_header_val_char(s: const u8[:]) -> bool {
    for i in 0..s.len {
        let c = s[i];
        if (c < 32 && c != '\t') || c == 127 { return true; }
    }
    return false;
}

fn strip_ctl_header_val_chars(s: const u8[:], out: u8[>..]&) {
    for c in s {
        if (c >= 32 && c != 127) || c == '\t' { out.push(c); }
    }
}

fn resp_set_header(resp: ResponseSync&, name: const u8[:], value: const u8[:]) {
    if name.len == 0 || name.len > 63 { return; }
    for nc in name { if !is_http_tchar(nc) { return; } }
    // Prevent duplicate framing headers on wire (RFC 9112 response smuggling defense)
    if eq_fold(name, "Content-Length") || eq_fold(name, "Transfer-Encoding") || eq_fold(name, "Connection") {
        return;
    }
    var clean_v: u8[>..] = [];
    let val_slice = if has_ctl_header_val_char(value) {
        strip_ctl_header_val_chars(value, clean_v);
        clean_v[..]
    } else {
        value
    };
    if eq_fold(name, "Content-Type") {
        resp.content_type = kboot_ddd::clip(val_slice, 127);
        return;
    }
    let k = kboot_ddd::clip(name, 63);
    let v = kboot_ddd::clip(val_slice, 511);
    for i in resp.headers.len {
        if eq_fold(resp.headers[i].name[..], k) {
            resp.headers[i].value = v;
            return;
        }
    }
    resp.headers.push(HeaderKV { name: k, value: v });
}

fn resp_append_vary(resp: ResponseSync&, token: const u8[:]) {
    let tok = trim(token);
    if tok.len == 0 || has_ctl_header_char(tok) { return; }
    for i in resp.headers.len {
        if eq_fold(resp.headers[i].name[..], "Vary") {
            let existing = resp.headers[i].value[..];
            var pos: i64 = 0;
            while pos <= existing.len {
                let comma = find(existing[pos..], ",");
                let end = if comma < 0 { existing.len } else { pos + comma };
                if eq_fold(trim(existing[pos..end]), tok) { return; }
                if comma < 0 { break; }
                pos = end + 1;
            }
            var merged: u8[>..] = [];
            format(merged, existing, ", ", tok);
            resp.headers[i].value = kboot_ddd::clip(merged[..], 511);
            return;
        }
    }
    resp_set_header(resp, "Vary", tok);
}

// OWASP enterprise security response headers helper
fn resp_security_headers(resp: ResponseSync&) {
    resp_set_header(resp, "X-Content-Type-Options", "nosniff");
    resp_set_header(resp, "X-Frame-Options", "DENY");
    resp_set_header(resp, "Referrer-Policy", "strict-origin-when-cross-origin");
    resp_set_header(resp, "X-XSS-Protection", "0");
}

// RFC 9110 Conditional GET ETag check: returns true and writes 304 Not Modified if If-None-Match matches.
fn resp_etag_check(req: const RequestSync&, resp: ResponseSync&, etag: const u8[:]) -> bool {
    resp_set_header(resp, "ETag", etag);
    let inm = req_header(req, "If-None-Match");
    if inm.len > 0 && (inm == etag || inm == "*") {
        resp.status = 304;
        resp.body.clear();
        resp.handled = true;
        return true;
    }
    return false;
}

// RFC 9110 405 Method Not Allowed with mandatory Allow header.
fn resp_method_not_allowed(resp: ResponseSync&, allow_csv: const u8[:]) {
    resp_set_header(resp, "Allow", allow_csv);
    resp_json(resp, 405, "{\"error\":\"method_not_allowed\"}");
}

// Enterprise structured JSON HTTP access log formatter.
fn format_access_log_json(req: const RequestSync&, resp: const ResponseSync&, latency_us: i64, out: u8[>..]&) {
    out.append("{\"method\":");
    json::format_string(out, req.method[..]);
    out.append(",\"path\":");
    json::format_string(out, req.path[..]);
    format(out, ",\"status\":", resp.status, ",\"bytes\":", resp.body.len, ",\"latency_us\":", latency_us);
    out.append(",\"remote_ip\":");
    json::format_string(out, req.remote_ip[..]);
    if req.trace_id.len > 0 {
        out.append(",\"trace_id\":");
        json::format_string(out, req.trace_id[..]);
    }
    out.push('}');
}

fn resp_json(resp: ResponseSync&, status: i32, body: const u8[:]) {
    resp.status = status;
    resp.content_type = "application/json; charset=utf-8";
    resp.body.clear();
    resp.body.append(body);
    resp.handled = true;
}

fn resp_text(resp: ResponseSync&, status: i32, body: const u8[:]) {
    resp.status = status;
    resp.content_type = "text/plain; charset=utf-8";
    resp.body.clear();
    resp.body.append(body);
    resp.handled = true;
}

fn resp_html(resp: ResponseSync&, status: i32, body: const u8[:]) {
    resp.status = status;
    resp.content_type = "text/html; charset=utf-8";
    resp.body.clear();
    resp.body.append(body);
    resp.handled = true;
}

fn resp_bytes(resp: ResponseSync&, status: i32, content_type: const u8[:], data: const u8[:]) {
    resp.status = status;
    var clean_ct: u8[>..] = [];
    if has_ctl_header_char(content_type) {
        strip_ctl_header_chars(content_type, clean_ct);
        resp.content_type = kboot_ddd::clip(clean_ct[..], 127);
    } else {
        resp.content_type = kboot_ddd::clip(content_type, 127);
    }
    resp.body.clear();
    resp.body.append(data);
    resp.handled = true;
}

fn resp_empty(resp: ResponseSync&, status: i32) {
    resp.status = status;
    resp.body.clear();
    resp.handled = true;
}

fn resp_redirect(resp: ResponseSync&, status: i32, location: const u8[:]) {
    resp.status = status;
    resp_set_header(resp, "Location", location);
    resp.body.clear();
    resp.handled = true;
}

fn resp_error(resp: ResponseSync&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    kboot_ddd::format_error_json(err, out);
    resp_json(resp, kboot_ddd::error_http_status(err), out[..]);
}

fn append_cookie_safe(s: const u8[:], out: u8[>..]&) {
    for c in s {
        if c >= 32 && c != 127 && c != ';' { out.push(c); }
    }
}

// Append a Set-Cookie header (supports multiple cookies via separate headers; enforces RFC 6265 token name & strips CTL/';').
// Refuses to emit a cookie whose serialized attributes exceed 511B so HttpOnly/Secure/SameSite are never silently truncated.
fn resp_set_cookie(resp: ResponseSync&, name: const u8[:], value: const u8[:],
                   path: const u8[:], max_age_sec: i64, http_only: bool,
                   secure: bool, same_site: const u8[:]) {
    if name.len == 0 { return; }
    for nc in name { if !is_http_tchar(nc) { return; } }
    var val: u8[>..] = [];
    val.append(name);
    val.push('=');
    append_cookie_safe(value, val);
    if path.len > 0 { val.append("; Path="); append_cookie_safe(path, val); }
    if max_age_sec >= 0 { format(val, "; Max-Age=", max_age_sec); }
    if http_only { val.append("; HttpOnly"); }
    if secure { val.append("; Secure"); }
    if same_site.len > 0 { val.append("; SameSite="); append_cookie_safe(same_site, val); }
    if val.len > 511 { return; }
    resp.headers.push(HeaderKV { name: "Set-Cookie", value: kboot_ddd::clip(val[..], 511) });
}

// Apply hardened OWASP security response headers.
fn resp_apply_security_headers(resp: ResponseSync&) {
    resp_set_header(resp, "X-Content-Type-Options", "nosniff");
    resp_set_header(resp, "X-Frame-Options", "DENY");
    resp_set_header(resp, "Referrer-Policy", "strict-origin-when-cross-origin");
    resp_set_header(resp, "Permissions-Policy", "camera=(), microphone=(), geolocation=()");
}

// Fluent UFCS Chaining API on `ResponseSync&` (zero-copy `-> ResponseSync&`)
fn reset(resp: ResponseSync&) -> ResponseSync& {
    resp_reset(resp);
    return resp;
}

fn header(resp: ResponseSync&, name: const u8[:], value: const u8[:]) -> ResponseSync& {
    resp_set_header(resp, name, value);
    return resp;
}

fn vary(resp: ResponseSync&, token: const u8[:]) -> ResponseSync& {
    resp_append_vary(resp, token);
    return resp;
}

fn security_headers(resp: ResponseSync&) -> ResponseSync& {
    resp_apply_security_headers(resp);
    return resp;
}

fn cookie(resp: ResponseSync&, name: const u8[:], value: const u8[:],
          path: const u8[:], max_age_sec: i64, http_only: bool,
          secure: bool, same_site: const u8[:]) -> ResponseSync& {
    resp_set_cookie(resp, name, value, path, max_age_sec, http_only, secure, same_site);
    return resp;
}

fn json(resp: ResponseSync&, status: i32, body: const u8[:]) -> ResponseSync& {
    resp_json(resp, status, body);
    return resp;
}

fn text(resp: ResponseSync&, status: i32, body: const u8[:]) -> ResponseSync& {
    resp_text(resp, status, body);
    return resp;
}

fn html(resp: ResponseSync&, status: i32, body: const u8[:]) -> ResponseSync& {
    resp_html(resp, status, body);
    return resp;
}

fn bytes(resp: ResponseSync&, status: i32, content_type: const u8[:], data: const u8[:]) -> ResponseSync& {
    resp_bytes(resp, status, content_type, data);
    return resp;
}

fn empty(resp: ResponseSync&, status: i32) -> ResponseSync& {
    resp_empty(resp, status);
    return resp;
}

fn redirect(resp: ResponseSync&, status: i32, location: const u8[:]) -> ResponseSync& {
    resp_redirect(resp, status, location);
    return resp;
}

fn error(resp: ResponseSync&, err: kboot_ddd::DomainError) -> ResponseSync& {
    resp_error(resp, err);
    return resp;
}

fn cors(resp: ResponseSync&, origin: const u8[:], allow_origins: const u8[:]) -> ResponseSync& {
    resp_apply_cors(resp, origin, allow_origins);
    return resp;
}

fn method_not_allowed(resp: ResponseSync&, allow_csv: const u8[:]) -> ResponseSync& {
    resp_method_not_allowed(resp, allow_csv);
    return resp;
}

fn json_struct<T>(resp: ResponseSync&, status: i32, payload: T) -> ResponseSync& {
    resp_json_struct(resp, status, payload);
    return resp;
}

// Fluent UFCS Readers on `RequestSync` & `RateLimiter`
fn reset(req: RequestSync&) -> RequestSync& { req_reset(req); return req; }
fn header(req: const RequestSync&, name: const u8[:]) -> const u8[:] { return req_header(req, name); }
fn header_last(req: const RequestSync&, name: const u8[:]) -> const u8[:] { return req_header_last(req, name); }
fn bearer(req: const RequestSync&) -> const u8[:] { return req_bearer(req); }
fn cookie(req: const RequestSync&, name: const u8[:]) -> const u8[:] { return req_cookie(req, name); }
fn param(req: const RequestSync&, name: const u8[:]) -> const u8[:] { return req_param(req, name); }
fn query_param(req: const RequestSync&, name: const u8[:], out: u8[>..]&) -> bool { return req_query(req, name, out); }

fn query_int(req: const RequestSync&, name: const u8[:], default_val: i64) -> i64 {
    var qv: u8[>..] = [];
    if !req_query(req, name, qv) { return default_val; }
    let v, ok = parse_int(trim(qv[..]), 10);
    return if ok { v } else { default_val };
}

fn allow(rl: RateLimiter&, key: const u8[:], max_requests: i64, window_ms: i64, now_ms: i64) -> i64, bool {
    return rate_limit_allow(rl, key, max_requests, window_ms, now_ms);
}

// ---------------------------------------------------------------------------
// Multipart/Form-Data Parser (RFC 7578) for File Uploads
// ---------------------------------------------------------------------------

struct MultipartPart {
    name: u8[..127] = "",
    filename: u8[..255] = "",
    content_type: u8[..127] = "application/octet-stream",
    data_off: i64 = 0,
    data_len: i64 = 0,
}

root struct MultipartForm {
    parts: MultipartPart[>..<] = [],
    arena: u8[>..] = [],
}

fn extract_quoted_param(header_val: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    var needle: u8[>..] = [];
    format(needle, key, "=");
    var i: i64 = 0;
    var in_quote = false;
    var pos: i64 = -1;
    while i < header_val.len {
        let c = header_val[i];
        if c == '"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote && i + needle.len <= header_val.len && eq_fold(header_val[i..i + needle.len], needle[..]) {
            if i == 0 || header_val[i - 1] == ';' || header_val[i - 1] == ' ' || header_val[i - 1] == '\t' {
                pos = i;
                break;
            }
        }
        i += 1;
    }
    if pos < 0 { return false; }
    let rest = trim(header_val[pos + needle.len..]);
    if rest.len == 0 { return false; }
    out.clear();
    if rest[0] == '"' {
        let endq = find(rest[1..], "\"");
        if endq < 0 { return false; }
        out.append(rest[1..1 + endq]);
        return true;
    }
    let semi = find(rest, ";");
    let end = if semi < 0 { rest.len } else { semi };
    out.append(trim(rest[..end]));
    return true;
}

fn find_multipart_boundary(body: const u8[:], delim: const u8[:], from: i64) -> i64 {
    var cur = from;
    while cur < body.len {
        let rel = find(body[cur..], delim);
        if rel < 0 { return -1; }
        let p = cur + rel;
        let start_ok = (p == 0) || (body[p - 1] == '\n');
        let after = p + delim.len;
        let end_ok = (after + 2 <= body.len && body[after] == '-' && body[after + 1] == '-') ||
                     (after + 2 <= body.len && body[after] == '\r' && body[after + 1] == '\n') ||
                     (after < body.len && body[after] == '\n');
        if start_ok && end_ok { return p; }
        cur = p + 1;
    }
    return -1;
}

fn parse_multipart(content_type: const u8[:], body: const u8[:], form: MultipartForm&) -> bool {
    form.parts.clear();
    form.arena.clear();
    if find_fold(content_type, "multipart/form-data") < 0 { return false; }
    var boundary: u8[>..] = [];
    if !extract_quoted_param(content_type, "boundary", boundary) || boundary.len == 0 { return false; }

    var delim: u8[>..] = [];
    format(delim, "--", boundary[..]);
    var pos = find_multipart_boundary(body, delim[..], 0);
    if pos < 0 { return false; }

    loop {
        if form.parts.len >= 1024 { return false; } // Prevent part-count memory amplification DoS
        pos += delim.len;
        if pos + 2 <= body.len && body[pos] == '-' && body[pos + 1] == '-' { break; }
        if pos + 2 <= body.len && body[pos] == '\r' && body[pos + 1] == '\n' { pos += 2; }
        else if pos < body.len && body[pos] == '\n' { pos += 1; }
        else { break; }

        let next_abs = find_multipart_boundary(body, delim[..], pos);
        if next_abs < 0 { break; }
        let next_pos = next_abs - pos;
        var part_raw = body[pos..pos + next_pos];
        // Strip trailing CRLF or LF preceding next boundary
        if part_raw.len >= 2 && part_raw[part_raw.len - 2] == '\r' && part_raw[part_raw.len - 1] == '\n' {
            part_raw = part_raw[..part_raw.len - 2];
        } else if part_raw.len >= 1 && part_raw[part_raw.len - 1] == '\n' {
            part_raw = part_raw[..part_raw.len - 1];
        }

        let crlf_sep = find(part_raw, "\r\n\r\n");
        let lf_sep = find(part_raw, "\n\n");
        var hdr_end: i64 = -1;
        var sep_len: i64 = 0;
        if crlf_sep >= 0 && (lf_sep < 0 || crlf_sep <= lf_sep) {
            hdr_end = crlf_sep;
            sep_len = 4;
        } else if lf_sep >= 0 {
            hdr_end = lf_sep;
            sep_len = 2;
        }
        if hdr_end < 0 {
            pos = pos + next_pos;
            continue;
        }
        let hdr_block = part_raw[..hdr_end];
        let payload = part_raw[hdr_end + sep_len..];

        var pname: u8[>..] = [];
        var fname: u8[>..] = [];
        var ctype: u8[>..] = [];
        var hp: i64 = 0;
        while hp < hdr_block.len {
            let nl = find(hdr_block[hp..], "\n");
            let end = if nl < 0 { hdr_block.len } else { hp + nl };
            let line = trim(hdr_block[hp..end]);
            let colon = find(line, ":");
            if colon > 0 {
                let hk = trim(line[..colon]);
                let hv = trim(line[colon + 1..]);
                if eq_fold(hk, "Content-Disposition") {
                    let _ = extract_quoted_param(hv, "name", pname);
                    let _ = extract_quoted_param(hv, "filename", fname);
                } else if eq_fold(hk, "Content-Type") {
                    ctype.clear();
                    ctype.append(hv);
                }
            }
            if nl < 0 { break; }
            hp = end + 1;
        }

        let off = form.arena.len;
        form.arena.append(payload);
        form.parts.push(MultipartPart {
            name: kboot_ddd::clip(pname[..], 127),
            filename: kboot_ddd::clip(fname[..], 255),
            content_type: if ctype.len > 0 { kboot_ddd::clip(ctype[..], 127) } else { "application/octet-stream" },
            data_off: off,
            data_len: payload.len,
        });
        pos = pos + next_pos;
    }
    return form.parts.len > 0;
}

fn multipart_part_data(form: const MultipartForm&, idx: i64) -> const u8[:] {
    if idx < 0 || idx >= form.parts.len { return ""; }
    let p = form.parts[idx];
    return form.arena[p.data_off..p.data_off + p.data_len];
}

fn multipart_find_field(form: const MultipartForm&, name: const u8[:]) -> i64 {
    for i in form.parts.len {
        if form.parts[i].name[..] == name { return i; }
    }
    return -1;
}

// ---------------------------------------------------------------------------
// Traversal-Safe Static File Server with MIME Detection & ETag / 304 Support
// ---------------------------------------------------------------------------

fn ends_with_fold(s: const u8[:], suf: const u8[:]) -> bool {
    if suf.len > s.len { return false; }
    return eq_fold(s[s.len - suf.len..], suf);
}

fn mime_for_path(path: const u8[:]) -> const u8[:] {
    if ends_with_fold(path, ".html") || ends_with_fold(path, ".htm") { return "text/html; charset=utf-8"; }
    if ends_with_fold(path, ".css") { return "text/css; charset=utf-8"; }
    if ends_with_fold(path, ".js") || ends_with_fold(path, ".mjs") { return "application/javascript; charset=utf-8"; }
    if ends_with_fold(path, ".json") { return "application/json; charset=utf-8"; }
    if ends_with_fold(path, ".svg") { return "image/svg+xml"; }
    if ends_with_fold(path, ".png") { return "image/png"; }
    if ends_with_fold(path, ".jpg") || ends_with_fold(path, ".jpeg") { return "image/jpeg"; }
    if ends_with_fold(path, ".webp") { return "image/webp"; }
    if ends_with_fold(path, ".ico") { return "image/x-icon"; }
    if ends_with_fold(path, ".wasm") { return "application/wasm"; }
    if ends_with_fold(path, ".pdf") { return "application/pdf"; }
    if ends_with_fold(path, ".md") || ends_with_fold(path, ".txt") { return "text/plain; charset=utf-8"; }
    return "application/octet-stream";
}

fn is_safe_rel_path(rel: const u8[:]) -> bool {
    if rel.len == 0 || rel[0] == '/' || rel[0] == '\\' { return false; }
    for c in rel {
        if c == 0 || c == '\\' || c == ':' { return false; }
    }
    var pos: i64 = 0;
    while pos <= rel.len {
        let sl = find(rel[pos..], "/");
        let end = if sl < 0 { rel.len } else { pos + sl };
        let seg = rel[pos..end];
        if seg == ".." || seg == "." { return false; }
        if sl < 0 { break; }
        pos = end + 1;
    }
    return true;
}

fn serve_static_file(req: const RequestSync&, resp: ResponseSync&, root_dir: const u8[:],
                     rel_path: const u8[:], cache_control: const u8[:]) -> bool {
    if !is_safe_rel_path(rel_path) {
        resp_error(resp, kboot_ddd::err_forbidden("invalid static path"));
        return false;
    }
    var canon_root: u8[>..] = [];
    if !realpath(root_dir, canon_root) || canon_root.len == 0 {
        return false;
    }
    var full: u8[>..] = [];
    format(full, canon_root[..], "/", rel_path);
    var canon_full: u8[>..] = [];
    if !realpath(full[..], canon_full) {
        return false;
    }
    var root_prefix: u8[>..] = [];
    root_prefix.append(canon_root[..]);
    if root_prefix[root_prefix.len - 1] != '/' { root_prefix.push('/'); }
    if !starts_with(canon_full[..], root_prefix[..]) {
        resp_error(resp, kboot_ddd::err_forbidden("static path escapes root"));
        return false;
    }
    if stat_kind(canon_full[..], true) != 1 { return false; }
    let fsz = stat_size(canon_full[..], true);
    if fsz < 0 || fsz > 67108864 { return false; }

    var content: u8[>..] = [];
    if !read_file(canon_full[..], content) {
        return false;
    }
    let h = hash(content[..]);
    var etag: u8[>..] = [];
    format(etag, "W/\"", content.len, "-", h, "\"");
    resp_set_header(resp, "ETag", etag[..]);
    resp_set_header(resp, "X-Content-Type-Options", "nosniff");
    if ends_with_fold(rel_path, ".svg") {
        resp_set_header(resp, "Content-Security-Policy", "sandbox");
    }
    if cache_control.len > 0 {
        resp_set_header(resp, "Cache-Control", cache_control);
    }
    let inm = trim(req_header(req, "If-None-Match"));
    if inm.len > 0 && inm == etag[..] {
        resp_empty(resp, 304);
        return true;
    }
    resp_bytes(resp, 200, mime_for_path(rel_path), content[..]);
    return true;
}

fn cors_origin_allowed(origin: const u8[:], allow_origins: const u8[:]) -> bool {
    if origin.len == 0 || has_ctl_header_char(origin) || allow_origins.len == 0 { return false; }
    var pos: i64 = 0;
    while pos <= allow_origins.len {
        let comma = find(allow_origins[pos..], ",");
        let end = if comma < 0 { allow_origins.len } else { pos + comma };
        if trim(allow_origins[pos..end]) == origin { return true; }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn cors_allow_has_wildcard(allow_origins: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos <= allow_origins.len {
        let comma = find(allow_origins[pos..], ",");
        let end = if comma < 0 { allow_origins.len } else { pos + comma };
        if trim(allow_origins[pos..end]) == "*" { return true; }
        if comma < 0 { break; }
        pos = end + 1;
    }
    return false;
}

fn resp_apply_cors(resp: ResponseSync&, origin: const u8[:], allow_origins: const u8[:]) {
    if allow_origins.len == 0 { return; }
    let has_wild = cors_allow_has_wildcard(allow_origins);
    if !has_wild {
        // Non-wildcard CORS allowlist must always emit Vary: Origin so shared caches never poison across origins
        resp_append_vary(resp, "Origin");
    }
    if origin.len == 0 || has_ctl_header_char(origin) { return; }
    if has_wild {
        // Never combine wildcard '*' with Access-Control-Allow-Credentials: true (RFC / Fetch SOP)
        resp_set_header(resp, "Access-Control-Allow-Origin", "*");
    } else if cors_origin_allowed(origin, allow_origins) {
        resp_set_header(resp, "Access-Control-Allow-Origin", origin);
        resp_set_header(resp, "Access-Control-Allow-Credentials", "true");
    } else {
        return;
    }
    resp_set_header(resp, "Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    resp_set_header(resp, "Access-Control-Allow-Headers",
                    "Authorization, Content-Type, X-Workspace-Token, X-Agent-Name, X-Inertia, X-Inertia-Version, X-Inertia-Partial-Data, X-Inertia-Partial-Except, X-Inertia-Partial-Component, Accept");
    resp_set_header(resp, "Access-Control-Expose-Headers", "Content-Disposition, X-Trace-Id, X-Inertia");
}

// ---------------------------------------------------------------------------
// Parameterized Route Matching (:id, {id}, *rest / {path...}) — Zero-Alloc Fast Path
// ---------------------------------------------------------------------------

fn clip_maybe_decode(seg: const u8[:]) -> u8[..255] {
    if find(seg, "%") < 0 {
        return kboot_ddd::clip(seg, 255);
    }
    var decoded: u8[>..] = [];
    url_decode(seg, decoded, false);
    return kboot_ddd::clip(decoded[..], 255);
}

fn match_route(method: const u8[:], pattern: const u8[:], req: RequestSync&) -> bool {
    if req.method[..] != method && method != "*" && !eq_fold(method, req.method[..]) { return false; }
    let actual = req.path[..];
    let plen = pattern.len;
    let alen = actual.len;
    if plen == alen && pattern == actual && path_specificity(pattern) == 0 {
        req.fast_p_count = 0;
        req.fast_rt = 0;
        req.fast_rt_meta = -1;
        if req.params.len > 0 { req.params.clear(); }
        return true;
    }

    // Zero-alloc single-pass C pointer matcher (no bounds/overflow traps, no libc calls)
    if plen <= 255 {
        let rc = match_route_fast_raw(pattern, actual, req.fast_p_n0, req.fast_p_n1, req.fast_p_v0, req.fast_p_v1);
        if rc == -1 { return false; }
        if rc >= 0 {
            if req.params.len > 0 { req.params.clear(); }
            if rc > 0 { req.fast_p_pat = pattern; }
            req.fast_p_count = rc;
            req.fast_rt = 0;
            req.fast_rt_meta = -1;
            return true;
        }
    }
    return match_route_slow(pattern, actual, req);
}

// Out-of-line fallback for wildcards (`*name` / `{name...}`), percent-encoded params, or patterns >255 bytes.
// Kept separate so `match_route` has a zero-array stack frame on the hot path.
fn match_route_slow(pattern: const u8[:], actual: const u8[:], req: RequestSync&) -> bool {
    let plen = pattern.len;
    let alen = actual.len;
    if plen == 0 || alen == 0 || pattern[0] != '/' || actual[0] != '/' { return false; }
    var p_n0: i64[8] = [0; 8];
    var p_n1: i64[8] = [0; 8];
    var p_v0: i64[8] = [0; 8];
    var p_v1: i64[8] = [0; 8];
    var pcount: i32 = 0;
    var pi: i64 = 1;
    var ai: i64 = 1;
    loop {
        var p_end = pi;
        while p_end < plen && pattern[p_end] != '/' { p_end += 1; }
        let p_more = p_end < plen;
        let p_seg = pattern[pi..p_end];

        if !p_more && p_seg.len > 0 && p_seg[0] == '*' {
            req.fast_p_count = 0;
            req.fast_rt = 0;
            req.fast_rt_meta = -1;
            req.params.clear();
            for k in pcount {
                req.params.push(ParamKV {
                    name: kboot_ddd::clip(pattern[p_n0[k]..p_n1[k]], 63),
                    value: clip_maybe_decode(actual[p_v0[k]..p_v1[k]]),
                });
            }
            let pname = if p_seg.len > 1 { p_seg[1..] } else { "wildcard" };
            req.params.push(ParamKV { name: kboot_ddd::clip(pname, 63), value: clip_maybe_decode(actual[ai..]) });
            return true;
        }
        if !p_more && p_seg.len > 5 && p_seg[0] == '{' && ends_with(p_seg, "...}") {
            req.fast_p_count = 0;
            req.fast_rt = 0;
            req.fast_rt_meta = -1;
            req.params.clear();
            for k in pcount {
                req.params.push(ParamKV {
                    name: kboot_ddd::clip(pattern[p_n0[k]..p_n1[k]], 63),
                    value: clip_maybe_decode(actual[p_v0[k]..p_v1[k]]),
                });
            }
            req.params.push(ParamKV { name: kboot_ddd::clip(p_seg[1..p_seg.len - 4], 63), value: clip_maybe_decode(actual[ai..]) });
            return true;
        }

        var a_end = ai;
        while a_end < alen && actual[a_end] != '/' { a_end += 1; }
        let a_more = a_end < alen;
        if p_more != a_more { return false; }

        if p_seg.len > 2 && p_seg[0] == '{' && p_seg[p_seg.len - 1] == '}' {
            if a_end == ai { return false; }
            if pcount < 8 {
                p_n0[pcount] = pi + 1; p_n1[pcount] = p_end - 1;
                p_v0[pcount] = ai; p_v1[pcount] = a_end;
                pcount += 1;
            }
        } else if p_seg.len > 1 && p_seg[0] == ':' {
            if a_end == ai { return false; }
            if pcount < 8 {
                p_n0[pcount] = pi + 1; p_n1[pcount] = p_end;
                p_v0[pcount] = ai; p_v1[pcount] = a_end;
                pcount += 1;
            }
        } else if p_seg != actual[ai..a_end] {
            return false;
        }

        if !p_more { break; }
        pi = p_end + 1;
        ai = a_end + 1;
    }

    req.fast_p_count = 0;
    req.fast_rt = 0;
    req.fast_rt_meta = -1;
    req.params.clear();
    for k in pcount {
        req.params.push(ParamKV {
            name: kboot_ddd::clip(pattern[p_n0[k]..p_n1[k]], 63),
            value: clip_maybe_decode(actual[p_v0[k]..p_v1[k]]),
        });
    }
    return true;
}

// ---------------------------------------------------------------------------
// HTTP/1.1 Wire Parser & Serializer (Chunked + Content-Length + SSE)
// ---------------------------------------------------------------------------

fn status_reason(status: i32) -> const u8[:] {
    if status == 200 { return "OK"; }
    if status == 201 { return "Created"; }
    if status == 202 { return "Accepted"; }
    if status == 204 { return "No Content"; }
    if status == 301 { return "Moved Permanently"; }
    if status == 302 { return "Found"; }
    if status == 304 { return "Not Modified"; }
    if status == 400 { return "Bad RequestSync"; }
    if status == 401 { return "Unauthorized"; }
    if status == 403 { return "Forbidden"; }
    if status == 404 { return "Not Found"; }
    if status == 405 { return "Method Not Allowed"; }
    if status == 409 { return "Conflict"; }
    if status == 413 { return "Payload Too Large"; }
    if status == 414 { return "URI Too Long"; }
    if status == 422 { return "Unprocessable Entity"; }
    if status == 429 { return "Too Many Requests"; }
    if status == 500 { return "Internal Server Error"; }
    if status == 502 { return "Bad Gateway"; }
    if status == 503 { return "Service Unavailable"; }
    return "OK";
}

// Incremental O(N) RFC 9112 §7.1 chunked transfer decoder.
// Advances `pos` only on completed chunks/trailers and appends decoded payloads directly to `out`.
// Returns: 1 = complete body+trailers decoded, 0 = need more bytes, -1 = malformed, -2 = exceeds max_body.
fn decode_chunked_inc(raw: const u8[:], pos: i64&, max_body: i64, out_start: i64, out: u8[>..]&) -> i32 {
    while pos < raw.len {
        let crlf = find(raw[pos..], "\r\n");
        if crlf < 0 {
            return if raw.len - pos > 4096 { -1 } else { 0 };
        }
        let full_line = raw[pos..pos + crlf];
        for lc in full_line {
            if lc == '\r' || lc == '\n' || lc == 0 { return -1; }
        }
        if full_line.len == 0 || full_line[0] == ' ' || full_line[0] == '\t' {
            return -1;
        }
        var size_line = full_line;
        let semi = find(size_line, ";");
        if semi >= 0 { size_line = size_line[..semi]; }
        var sz_end = size_line.len;
        while sz_end > 0 && (size_line[sz_end - 1] == ' ' || size_line[sz_end - 1] == '\t') { sz_end -= 1; }
        let trimmed_sz = size_line[..sz_end];
        if trimmed_sz.len == 0 || trimmed_sz.len > 15 {
            return -1;
        }
        var sz: i64 = 0;
        for ch in trimmed_sz {
            let hv = hex_val(ch);
            if hv < 0 { return -1; }
            sz = (sz << 4) | hv;
        }
        let data_pos = pos + crlf + 2;
        if sz == 0 {
            // Consume trailer section (up to 32 valid RFC 9110 header lines terminated by empty CRLF)
            var tpos = data_pos;
            var trailer_cnt: i32 = 0;
            loop {
                if tpos + 2 > raw.len { return 0; }
                if raw[tpos] == '\r' && raw[tpos + 1] == '\n' {
                    pos = tpos + 2;
                    return 1;
                }
                trailer_cnt += 1;
                if trailer_cnt > 32 { return -1; }
                let t_end = find(raw[tpos..], "\r\n");
                if t_end < 0 {
                    return if raw.len - tpos > 8192 { -1 } else { 0 };
                }
                let tline = raw[tpos..tpos + t_end];
                var tcol: i64 = -1;
                for ti in tline.len {
                    let tc = tline[ti];
                    if tc == '\r' || tc == '\n' || tc == 0 { return -1; }
                    if tcol < 0 {
                        if tc == ':' { tcol = ti; }
                        else if !is_http_tchar(tc) { return -1; }
                    }
                }
                if tcol <= 0 { return -1; }
                tpos = tpos + t_end + 2;
            }
        }
        let decoded_so_far = out.len - out_start;
        if max_body > 0 && sz > max_body - decoded_so_far {
            return -2;
        }
        if sz > raw.len - data_pos || (raw.len - data_pos - sz) < 2 {
            return 0;
        }
        if raw[data_pos + sz] != '\r' || raw[data_pos + sz + 1] != '\n' {
            return -1;
        }
        out.append(raw[data_pos..data_pos + sz]);
        pos = data_pos + sz + 2;
    }
    return 0;
}

// Strict RFC 9112 §7.1 chunked transfer decoder.
// Returns: 1 = complete body+trailers decoded, 0 = need more bytes, -1 = malformed, -2 = exceeds max_body.
fn decode_chunked_status(raw: const u8[:], max_body: i64, out: u8[>..]&, consumed_out: i64&) -> i32 {
    var pos: i64 = 0;
    let out_start = out.len;
    let st = decode_chunked_inc(raw, pos, max_body, out_start, out);
    if st == 1 {
        consumed_out = pos;
        return 1;
    }
    out.resize(out_start);
    return st;
}

fn decode_chunked_consumed(raw: const u8[:], out: u8[>..]&, consumed_out: i64&) -> bool {
    return decode_chunked_status(raw, 52428800, out, consumed_out) == 1;
}

fn decode_chunked(raw: const u8[:], out: u8[>..]&) -> bool {
    var consumed: i64 = 0;
    return decode_chunked_consumed(raw, out, consumed);
}

// Shift unconsumed trailing bytes to the front of `buf` for HTTP/1.1 keep-alive pipelining.
fn buf_consume_prefix(buf: u8[>..]&, n: i64) {
    if n <= 0 { return; }
    if n >= buf.len {
        buf.clear();
        return;
    }
    let rem = buf.len - n;
    for i in rem {
        buf[i] = buf[n + i];
    }
    buf.resize(rem);
}

// Parse an HTTP/1.1 request using a persistent connection buffer `raw` (O(N) header scan,
// zero-alloc unescaped path fast path, fast trace ID). Returns 1=ok, 0=EOF/empty, -1=bad, -2=too large.
fn read_request_buffered(sock: i64, max_body: i64, raw: u8[>..]&, req: RequestSync&) -> i32 {
    req_reset(req);
    req.sock = sock;
    var hdr_end: i64 = -1;
    let max_hdr: i64 = 32768;
    var scan_from: i64 = 0;
    let deadline_ns = clock_ns() + 15000000000; // 15s total wall-clock Slowloris deadline

    loop {
        if raw.len >= 4 {
            let rel = find(raw[scan_from..], "\r\n\r\n");
            if rel >= 0 { hdr_end = scan_from + rel; break; }
            scan_from = if raw.len > 3 { raw.len - 3 } else { 0 };
        }
        if raw.len >= max_hdr { return -2; }
        if clock_ns() > deadline_ns { return -1; }
        let n = net::read(sock, raw, 8192);
        if n == 0 { return if raw.len == 0 { 0 } else { -1 }; }
        if n < 0 { return if raw.len == 0 && n == -2 { 0 } else { -1 }; }
    }

    // RequestSync line: METHOD TARGET HTTP/1.1
    let first_crlf = find(raw[..hdr_end], "\r\n");
    let req_line = if first_crlf < 0 { raw[..hdr_end] } else { raw[..first_crlf] };
    for rc in req_line {
        if rc == '\r' || rc == '\n' || rc == 0 { return -1; }
    }
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return -1; }
    for mi in sp1 {
        if !is_http_tchar(req_line[mi]) { return -1; }
    }
    let rest1 = req_line[sp1 + 1..];
    let sp2 = find(rest1, " ");
    if sp2 <= 0 { return -1; }

    let ver_s = rest1[sp2 + 1..];
    if ver_s != "HTTP/1.1" && ver_s != "HTTP/1.0" { return -1; }
    req.method = kboot_ddd::clip(req_line[..sp1], 15);
    let target = rest1[..sp2];
    req.raw_target = kboot_ddd::clip(target, 1023);
    req.http_version = kboot_ddd::clip(ver_s, 15);

    let qm = find(target, "?");
    let raw_path = if qm >= 0 { target[..qm] } else { target };
    var clean_p: u8[>..] = [];
    if !normalize_request_path(raw_path, clean_p) { return -1; }
    if clean_p.len > 511 { return -3; }
    req.path = kboot_ddd::clip(clean_p[..], 511);
    if qm >= 0 {
        req.query = kboot_ddd::clip(target[qm + 1..], 511);
        if target.len - qm - 1 > 511 { req.long_query.append(target[qm + 1..]); }
    }

    // Headers (strict RFC 9112 smuggling & flood guards matching fast path)
    var hpos = if first_crlf < 0 { hdr_end } else { first_crlf + 2 };
    var hdr_cnt: i32 = 0;
    var host_cnt: i32 = 0;
    var has_cl = false;
    var has_te = false;
    var te_is_chunked = false;
    var expect_100 = false;
    var cl_val: i64 = 0;
    while hpos < hdr_end {
        hdr_cnt += 1;
        if hdr_cnt > 64 { return -1; }
        let nl = find(raw[hpos..hdr_end], "\r\n");
        let end = if nl < 0 { hdr_end } else { hpos + nl };
        let line = raw[hpos..end];
        var colon: i64 = -1;
        for li in line.len {
            let lc = line[li];
            if lc == '\r' || lc == '\n' || lc == 0 { return -1; }
            if colon < 0 {
                if lc == ':' { colon = li; }
                else if !is_http_tchar(lc) { return -1; }
            }
        }
        if colon <= 0 { return -1; }
        let k = kboot_ddd::clip(line[..colon], 63);
        let v = kboot_ddd::clip(trim(line[colon + 1..]), 511);
        if eq_fold(k, "Host") {
            host_cnt += 1;
            if host_cnt > 1 { return -1; }
            for hc in v { if hc <= 32 || hc == 127 { return -1; } }
        } else if eq_fold(k, "Expect") {
            if eq_fold(v, "100-continue") { expect_100 = true; }
            else { return -1; }
        } else if eq_fold(k, "Content-Length") {
            if has_cl || v.len == 0 || v.len > 15 { return -1; }
            var cv: i64 = 0;
            for ch in v {
                if ch < '0' || ch > '9' { return -1; }
                cv = cv * 10 + (ch - '0');
            }
            cl_val = cv;
            has_cl = true;
        } else if eq_fold(k, "Transfer-Encoding") {
            if has_te { return -1; }
            has_te = true;
            if eq_fold(v, "chunked") { te_is_chunked = true; } else { return -1; }
        }
        req.headers.push(HeaderKV { name: k, value: v });
        if nl < 0 { break; }
        hpos = end + 2;
    }
    if ver_s == "HTTP/1.1" && host_cnt != 1 { return -1; }
    if has_cl && has_te { return -1; }

    // Assign trace id (propagate incoming X-Trace-Id or generate zero-alloc trace ID)
    let incoming_trace = req_header(req, "X-Trace-Id");
    if incoming_trace.len > 0 && !has_ctl_header_char(incoming_trace) {
        req.trace_id = kboot_ddd::clip(incoming_trace, 63);
    } else {
        req.trace_id = kboot_ddd::fast_trace_id_trc();
    }

    // Body (Content-Length or Transfer-Encoding: chunked)
    let body_start = hdr_end + 4;

    if te_is_chunked {
        if expect_100 && raw.len == body_start {
            let _ = net::write_all(sock, "HTTP/1.1 100 Continue\r\n\r\n");
        }
        var chunk_pos = body_start;
        let body_out_start = req.body.len;
        loop {
            let cs = decode_chunked_inc(raw[..], chunk_pos, max_body, body_out_start, req.body);
            if cs == 1 {
                buf_consume_prefix(raw, chunk_pos);
                return 1;
            }
            if cs < 0 { req.body.resize(body_out_start); return cs; }
            if raw.len - body_start > max_body + 65536 { req.body.resize(body_out_start); return -2; }
            if clock_ns() > deadline_ns { req.body.resize(body_out_start); return -1; }
            let n = net::read(sock, raw, 16384);
            if n <= 0 { req.body.resize(body_out_start); return -1; }
        }
    } else if has_cl {
        if cl_val > max_body { return -2; }
        let target_len = body_start + cl_val;
        if expect_100 && raw.len < target_len {
            let _ = net::write_all(sock, "HTTP/1.1 100 Continue\r\n\r\n");
        }
        while raw.len < target_len {
            if clock_ns() > deadline_ns { return -1; }
            let need = target_len - raw.len;
            let n = net::read(sock, raw, if need > 65536 { 65536 } else { need });
            if n <= 0 { return -1; }
        }
        if cl_val > 0 {
            req.body.append(raw[body_start..target_len]);
        }
        buf_consume_prefix(raw, target_len);
    } else {
        buf_consume_prefix(raw, body_start);
    }
    return 1;
}

fn read_request(sock: i64, max_body: i64, req: RequestSync&) -> i32 {
    var raw: u8[>..] = [];
    return read_request_buffered(sock, max_body, raw, req);
}

// Single-syscall coalesced response serializer supporting HTTP/1.1 Keep-Alive, HEAD suppression, and 204/304 rules.
fn write_response_opts(sock: i64, resp: const ResponseSync&, keep_alive: bool, suppress_body: bool, wire: u8[>..]&) -> bool {
    if resp.streamed { return true; }
    let no_body_status = (resp.status >= 100 && resp.status < 200) || resp.status == 204 || resp.status == 304;
    wire.clear();
    format(wire, "HTTP/1.1 ", resp.status, " ", status_reason(resp.status), "\r\n");
    if resp.content_type.len > 0 && !no_body_status {
        format(wire, "Content-Type: ", resp.content_type[..], "\r\n");
    }
    if !no_body_status {
        format(wire, "Content-Length: ", response_content_length(resp, suppress_body), "\r\n");
    }
    if keep_alive {
        wire.append("Connection: keep-alive\r\n");
    } else {
        wire.append("Connection: close\r\n");
    }
    var has_cache_ctrl = false;
    for i in resp.headers.len {
        let h = resp.headers[i];
        if eq_fold(h.name[..], "Cache-Control") { has_cache_ctrl = true; }
        format(wire, h.name[..], ": ", h.value[..], "\r\n");
    }
    if !has_cache_ctrl {
        wire.append("Cache-Control: private, no-transform, max-age=0\r\n");
    }
    wire.append("\r\n");
    if suppress_body || no_body_status || resp.body.len == 0 {
        return net::write_all(sock, wire[..]);
    }
    if resp.body.len <= 65536 {
        // Coalesce headers + body into ONE write syscall (eliminates delayed-ACK stalls)
        wire.append(resp.body[..]);
        return net::write_all(sock, wire[..]);
    }
    if !net::write_all(sock, wire[..]) { return false; }
    return net::write_all(sock, resp.body[..]);
}

fn write_response_ex(sock: i64, resp: const ResponseSync&, keep_alive: bool, wire: u8[>..]&) -> bool {
    return write_response_opts(sock, resp, keep_alive, false, wire);
}

fn write_response(sock: i64, resp: const ResponseSync&) -> bool {
    var wire: u8[>..] = [];
    return write_response_ex(sock, resp, false, wire);
}

// ---------------------------------------------------------------------------
// SSE (Server-Sent Events) Live Stream Writer
// ---------------------------------------------------------------------------

fn sse_begin(sock: i64, origin: const u8[:], allow_origins: const u8[:], resp: ResponseSync&) -> bool {
    var head: u8[>..] = [];
    head.append("HTTP/1.1 200 OK\r\n");
    head.append("Content-Type: text/event-stream; charset=utf-8\r\n");
    head.append("Cache-Control: no-cache, no-transform\r\n");
    head.append("Connection: keep-alive\r\n");
    head.append("X-Accel-Buffering: no\r\n");
    if cors_allow_has_wildcard(allow_origins) {
        head.append("Access-Control-Allow-Origin: *\r\n");
    } else if cors_origin_allowed(origin, allow_origins) {
        format(head, "Access-Control-Allow-Origin: ", origin, "\r\n");
        head.append("Access-Control-Allow-Credentials: true\r\n");
        head.append("Vary: Origin\r\n");
    }
    head.append("\r\n");
    if !net::write_all(sock, head[..]) { return false; }
    resp.streamed = true;
    resp.handled = true;
    return true;
}

fn sse_send(sock: i64, event_name: const u8[:], data: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    if event_name.len > 0 {
        frame.append("event: ");
        strip_ctl_header_chars(event_name, frame);
        frame.push('\n');
    }
    var pos: i64 = 0;
    loop {
        var end = pos;
        while end < data.len && data[end] != '\n' && data[end] != '\r' {
            end += 1;
        }
        format(frame, "data: ", data[pos..end], "\n");
        if end >= data.len { break; }
        if data[end] == '\r' && end + 1 < data.len && data[end + 1] == '\n' {
            pos = end + 2;
        } else {
            pos = end + 1;
        }
    }
    frame.push('\n');
    return net::write_all(sock, frame[..]);
}

fn sse_keepalive(sock: i64) -> bool {
    return net::write_all(sock, ": keepalive\n\n");
}

// ---------------------------------------------------------------------------
// Outbound HTTP/1.1 Client (for Webhooks, Health Checks, & Integration Tests)
// ---------------------------------------------------------------------------

fn client_request(host: const u8[:], port: i32, method: const u8[:], target: const u8[:],
                  content_type: const u8[:], extra_headers: const u8[:], body: const u8[:],
                  timeout_ms: i32, resp_headers: u8[>..]&, resp_body: u8[>..]&) -> i32 {
    resp_headers.clear();
    resp_body.clear();
    if host.len == 0 || method.len == 0 || target.len == 0 || port <= 0 || port > 65535 ||
       has_ctl_header_char(host) || has_ctl_header_char(method) ||
       has_ctl_header_char(target) || has_ctl_header_char(content_type) ||
       find(host, " ") >= 0 || find(host, "\t") >= 0 ||
       find(method, " ") >= 0 || find(method, "\t") >= 0 ||
       find(target, " ") >= 0 || find(target, "\t") >= 0 {
        return -1;
    }
    if extra_headers.len > 0 {
        if extra_headers[0] == '\r' || extra_headers[0] == '\n' { return -1; }
        if find(extra_headers, "\r\n\r\n") >= 0 || find(extra_headers, "\n\n") >= 0 { return -1; }
        for ei in extra_headers.len {
            let ec = extra_headers[ei];
            if ec == 0 { return -1; }
            if ec == '\r' && (ei + 1 >= extra_headers.len || extra_headers[ei + 1] != '\n') { return -1; }
            if ec == '\n' && (ei == 0 || extra_headers[ei - 1] != '\r') { return -1; }
        }
    }
    let sock = net::connect_tcp(host, port, timeout_ms);
    if sock <= 0 { return -2; } // -2 = connect failed before any bytes were sent (safe to failover)
    defer net::close(sock);
    let _ = net::set_timeout(sock, timeout_ms, timeout_ms);

    var req: u8[>..] = [];
    format(req, method, " ", target, " HTTP/1.1\r\n");
    format(req, "Host: ", host, ":", port, "\r\n");
    req.append("User-Agent: kboot-http/1.1\r\n");
    req.append("Connection: close\r\n");
    if content_type.len > 0 { format(req, "Content-Type: ", content_type, "\r\n"); }
    if body.len > 0 || method == "POST" || method == "PUT" || method == "PATCH" {
        format(req, "Content-Length: ", body.len, "\r\n");
    }
    if extra_headers.len > 0 {
        req.append(extra_headers);
        if !ends_with(extra_headers, "\r\n") { req.append("\r\n"); }
    }
    req.append("\r\n");
    if !net::write_all(sock, req[..]) { return -1; }
    if body.len > 0 && !net::write_all(sock, body) { return -1; }

    let max_resp_hdr: i64 = 65536;
    let max_resp_body: i64 = 33554432;
    let eff_to = if timeout_ms > 0 { timeout_ms as i64 } else { 5000 };
    let deadline_ns = clock_ns() + eff_to * 1000000;
    var raw: u8[>..] = [];
    var code: i64 = 0;
    var body_start: i64 = 0;

    // Loop past 1xx interim responses (except 101 Switching Protocols)
    var interim_cnt: i32 = 0;
    loop {
        var hdr_end: i64 = -1;
        var scan_from: i64 = 0;
        loop {
            if raw.len >= 4 {
                let rel = find(raw[scan_from..], "\r\n\r\n");
                if rel >= 0 { hdr_end = scan_from + rel; break; }
                scan_from = if raw.len > 3 { raw.len - 3 } else { 0 };
            }
            if raw.len > max_resp_hdr || clock_ns() > deadline_ns { return -1; }
            let n = net::read(sock, raw, 16384);
            if n <= 0 { break; }
        }
        if hdr_end < 0 { return -1; }

        let st_end = find(raw[..hdr_end], "\r\n");
        let st_line = if st_end < 0 { raw[..hdr_end] } else { raw[..st_end] };
        if !starts_with(st_line, "HTTP/1.") { return -1; }
        let sp1 = find(st_line, " ");
        if sp1 < 0 { return -1; }
        let rest = trim(st_line[sp1 + 1..]);
        let sp2 = find(rest, " ");
        let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
        let parsed_code, ok = parse_int(code_s, 10);
        if !ok || parsed_code < 100 || parsed_code > 599 { return -1; }
        code = parsed_code;

        if code >= 100 && code < 200 && code != 101 {
            interim_cnt += 1;
            if interim_cnt > 8 { return -1; }
            buf_consume_prefix(raw, hdr_end + 4);
            continue;
        }
        resp_headers.clear();
        if st_end >= 0 && st_end + 2 <= hdr_end {
            resp_headers.append(raw[st_end + 2..hdr_end]);
        }
        body_start = hdr_end + 4;
        break;
    }

    if (code >= 100 && code < 200) || code == 204 || code == 304 || eq_fold(method, "HEAD") { return code as! i32; }

    var resp_cl: i64 = -1;
    var has_resp_cl = false;
    var resp_chunked = false;
    var hp: i64 = 0;
    while hp < resp_headers.len {
        let nl = find(resp_headers[hp..], "\r\n");
        let end = if nl < 0 { resp_headers.len } else { hp + nl };
        let line = resp_headers[hp..end];
        let col = find(line, ":");
        if col > 0 {
            let hk = trim(line[..col]);
            let hv = trim(line[col + 1..]);
            if eq_fold(hk, "Content-Length") {
                if has_resp_cl || hv.len == 0 || hv.len > 15 { return -1; }
                for ch in hv { if ch < '0' || ch > '9' { return -1; } }
                let cv, okc = parse_int(hv, 10);
                if !okc || cv < 0 { return -1; }
                resp_cl = cv;
                has_resp_cl = true;
            } else if eq_fold(hk, "Transfer-Encoding") {
                if resp_chunked { return -1; }
                if eq_fold(hv, "chunked") { resp_chunked = true; } else { return -1; }
            }
        }
        if nl < 0 { break; }
        hp = end + 2;
    }
    if has_resp_cl && resp_chunked { return -1; }

    if resp_chunked {
        var chunk_pos = body_start;
        resp_body.clear();
        loop {
            let cs = decode_chunked_inc(raw[..], chunk_pos, max_resp_body, 0, resp_body);
            if cs == 1 { return code as! i32; }
            if cs < 0 { resp_body.clear(); return -1; }
            if raw.len - body_start > max_resp_body + 65536 || clock_ns() > deadline_ns { resp_body.clear(); return -1; }
            let n = net::read(sock, raw, 65536);
            if n <= 0 { resp_body.clear(); return -1; }
        }
    } else if resp_cl >= 0 {
        if resp_cl > max_resp_body { return -1; }
        let target_len = body_start + resp_cl;
        while raw.len < target_len {
            if clock_ns() > deadline_ns { return -1; }
            let need = target_len - raw.len;
            let n = net::read(sock, raw, if need > 65536 { 65536 } else { need });
            if n <= 0 { return -1; }
        }
        if resp_cl > 0 { resp_body.append(raw[body_start..target_len]); }
        return code as! i32;
    } else {
        loop {
            if raw.len - body_start > max_resp_body || clock_ns() > deadline_ns { return -1; }
            let n = net::read(sock, raw, 65536);
            if n == 0 { break; }
            if n < 0 { return -1; }
        }
        if raw.len > body_start { resp_body.append(raw[body_start..]); }
        return code as! i32;
    }
}

// ---------------------------------------------------------------------------
// Fixed-Window Rate Limiter (Middleware Helper, O(1) Hash-Indexed)
// ---------------------------------------------------------------------------

struct RateBucket {
    key: u8[..127] = "",
    window_start_ms: i64 = 0,
    window_ms: i64 = 0,
    count: i64 = 0,
}

root struct RateLimiter {
    buckets: RateBucket[>..<] = [],
    index: i64[>..<] = [],
    last_evict_ms: i64 = 0,
    evict_cursor: i64 = 0,
}

var g_rl_lock_buf: u8[16] = [0; 16];

fn rl_lock_ptr() -> u64 {
    return (ffi::slice_ptr(g_rl_lock_buf[..]) + 7) & 0xFFFFFFFFFFFFFFF8;
}

fn rl_lock_acquire() {
    let p = rl_lock_ptr();
    var spins: i32 = 0;
    while !ffi::atomic_cas_i64(p, 0, 1) {
        spins += 1;
        if spins > 64 { sleep_ms(0); spins = 0; }
    }
}

fn rl_lock_release() {
    ffi::atomic_store_i64(rl_lock_ptr(), 0);
}

// O(1) open-addressed backward-shift delete of bucket `target_idx` from `rl.index`.
fn rl_index_remove(rl: RateLimiter&, key: const u8[:], target_idx: i64) {
    if rl.index.len == 0 { return; }
    let mask = rl.index.len - 1;
    var pos = (hash(key) & (mask as u64)) as i64;
    var found: i64 = -1;
    for _ in rl.index.len {
        let v = rl.index[pos];
        if v == 0 { return; }
        if v - 1 == target_idx { found = pos; break; }
        pos = (pos + 1) & mask;
    }
    if found < 0 { return; }
    var hole = found;
    var cur = (hole + 1) & mask;
    for _ in rl.index.len {
        let v = rl.index[cur];
        if v == 0 { break; }
        let ideal = (hash(rl.buckets[v - 1].key[..]) & (mask as u64)) as i64;
        let dist_cur = (cur - ideal) & mask;
        let dist_hole = (cur - hole) & mask;
        if dist_cur >= dist_hole {
            rl.index[hole] = v;
            hole = cur;
        }
        cur = (cur + 1) & mask;
    }
    rl.index[hole] = 0;
}

fn rl_reindex(rl: RateLimiter&, new_cap: i64) {
    var cap = if new_cap < 32 { 32 } else { new_cap };
    while (rl.buckets.len * 3) >= (cap * 2) { cap *= 2; }
    rl.index.clear();
    rl.index.resize(cap, 0);
    let mask = cap - 1;
    for i in rl.buckets.len {
        var slot = (hash(rl.buckets[i].key[..]) & (mask as u64)) as i64;
        for _ in cap {
            if rl.index[slot] == 0 { rl.index[slot] = i + 1; break; }
            slot = (slot + 1) & mask;
        }
    }
}

fn rl_evict_expired(rl: RateLimiter&, window_ms: i64, now_ms: i64) {
    rl.last_evict_ms = now_ms;
    let before = rl.buckets.len;
    var i: i64 = 0;
    while i < rl.buckets.len {
        let bwin = if rl.buckets[i].window_ms > 0 { rl.buckets[i].window_ms } else { window_ms };
        if now_ms - rl.buckets[i].window_start_ms >= bwin {
            let last = rl.buckets.len - 1;
            if i != last { rl.buckets[i] = rl.buckets[last]; }
            rl.buckets.pop();
            continue;
        }
        i += 1;
    }
    if rl.buckets.len != before {
        rl_reindex(rl, 32);
    }
}

fn rate_limit_allow(rl: RateLimiter&, key: const u8[:], max_requests: i64,
                    window_ms: i64, now_ms: i64) -> i64, bool {
    rl_lock_acquire();
    defer rl_lock_release();
    let eff_win = if window_ms > 0 { window_ms } else { 1000 };
    let k = kboot_ddd::clip(key, 127);
    var idx: i64 = -1;
    if rl.index.len > 0 {
        let mask = rl.index.len - 1;
        var slot = (hash(k) & (mask as u64)) as i64;
        for _ in rl.index.len {
            let v = rl.index[slot];
            if v == 0 { break; }
            if rl.buckets[v - 1].key[..] == k { idx = v - 1; break; }
            slot = (slot + 1) & mask;
        }
    }
    if idx < 0 {
        let sweep_iv = if eff_win < 1000 { eff_win } else { 1000 };
        if rl.buckets.len >= 4096 && (rl.last_evict_ms == 0 || now_ms - rl.last_evict_ms >= sweep_iv || now_ms < rl.last_evict_ms) {
            rl_evict_expired(rl, eff_win, now_ms);
        }
        if rl.buckets.len >= 8192 {
            // O(1) ring-cursor eviction + O(1) backward-shift hash-index update (eliminates O(N) flood DoS)
            let vic = rl.evict_cursor % rl.buckets.len;
            rl.evict_cursor = (vic + 1) % rl.buckets.len;
            let old_key = rl.buckets[vic].key;
            rl_index_remove(rl, old_key[..], vic);
            rl.buckets[vic] = RateBucket { key: k, window_start_ms: now_ms, window_ms: eff_win, count: 0 };
            let mask = rl.index.len - 1;
            var slot = (hash(k) & (mask as u64)) as i64;
            for _ in rl.index.len {
                if rl.index[slot] == 0 { rl.index[slot] = vic + 1; break; }
                slot = (slot + 1) & mask;
            }
            idx = vic;
        } else {
            idx = rl.buckets.len;
            rl.buckets.push(RateBucket { key: k, window_start_ms: now_ms, window_ms: eff_win, count: 0 });
            if rl.index.len == 0 {
                rl_reindex(rl, 32);
            } else if (rl.buckets.len * 3) >= (rl.index.len * 2) {
                rl_reindex(rl, rl.index.len * 2);
            } else {
                let mask = rl.index.len - 1;
                var slot = (hash(k) & (mask as u64)) as i64;
                for _ in rl.index.len {
                    if rl.index[slot] == 0 { rl.index[slot] = idx + 1; break; }
                    slot = (slot + 1) & mask;
                }
            }
        }
    }
    if now_ms - rl.buckets[idx].window_start_ms >= eff_win {
        rl.buckets[idx].window_start_ms = now_ms;
        rl.buckets[idx].window_ms = eff_win;
        rl.buckets[idx].count = 0;
    }
    if rl.buckets[idx].count >= max_requests {
        return 0, false;
    }
    rl.buckets[idx].count += 1;
    return max_requests - rl.buckets[idx].count, true;
}

// ---------------------------------------------------------------------------
// Server Configuration & Generic Serving Loops (Keep-Alive + Single-RequestSync)
// ---------------------------------------------------------------------------

struct ServerConfig {
    host: u8[..63] = "0.0.0.0",
    port: i32 = 8000,
    max_body_bytes: i64 = 52428800, // 50 MB
    read_timeout_ms: i32 = 15000,
    write_timeout_ms: i32 = 30000,
    cors_origins: u8[..255] = "",
    trust_proxy: bool = false,
    keepalive_enabled: bool = true,
    keepalive_max_requests: i32 = 1000,
    keepalive_timeout_ms: i32 = 5000,
}

fn should_keep_alive(req: const RequestSync&, cfg: const ServerConfig&, served: i32) -> bool {
    if !cfg.keepalive_enabled || (cfg.keepalive_max_requests > 0 && served >= cfg.keepalive_max_requests) { return false; }
    let conn = req_header(req, "Connection");
    if find_fold(conn, "close") >= 0 { return false; }
    if req.http_version[..] == "HTTP/1.1" { return true; }
    return find_fold(conn, "keep-alive") >= 0;
}

// Fast inline decimal i64 formatter (zero format() overhead on HTTP Content-Length).
fn append_dec_i64(out: u8[>..]&, v: i64) {
    if v == 0 { out.push('0'); return; }
    var x = v;
    if x < 0 { out.push('-'); x = -x; }
    var tmp: u8[24] = [0; 24];
    var n: i32 = 0;
    while x > 0 {
        tmp[n] = ('0' + (x % 10)) as! u8;
        x /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(tmp[n]);
    }
}

// Ultra-fast SIMD C-parsed HTTP/1.1 Keep-Alive & Pipelined request reader over non-blocking fd.
// Uses O(1) cursor `raw_pos` (zero memmove across pipelined requests in the same recv buffer!).
// Returns: 1 = complete request parsed, 2 = need more bytes (EAGAIN), 0 = clean EOF, -1 = bad, -2 = too large.
fn read_request_fast_cursor_ex(fd: i64, max_body: i64, raw: u8[>..]&, raw_pos: i64&, req: RequestSync&,
                               keep_alive_out: bool&, origin_v0: i64&, origin_v1: i64&,
                               wire_buf: u8[>..]&, sent_100: bool&) -> i32 {
    let max_hdr: i64 = 32768;
    var pinfo: i64[16] = [0; 16];

    if raw.len == raw_pos {
        if raw_pos > 0 {
            raw.clear();
            raw_pos = 0;
        }
        let fr = recv_and_parse_head_raw(fd, raw, 16384, pinfo);
        if fr == 2 { return 2; }
        if fr == 0 { return 0; }
        if fr < 0 { return -1; }
        if fr != 1 {
            loop {
                if raw.len - raw_pos >= max_hdr { return -2; }
                let n = fast_recv(fd, raw, 16384);
                if n == -2 { return 2; }
                if n == 0 { return if raw.len == raw_pos { 0 } else { -1 }; }
                if n < 0 { return -1; }
                let avail = raw.len - raw_pos;
                if avail >= 4 {
                    let pr = http_parse_head_fast_raw(raw[raw_pos..], pinfo);
                    if pr == 1 { break; }
                    if pr < 0 { return -1; }
                }
            }
        }
    } else {
        loop {
            let avail = raw.len - raw_pos;
            if avail >= 4 {
                let pr = http_parse_head_fast_raw(raw[raw_pos..], pinfo);
                if pr == 1 { break; }
                if pr < 0 { return -1; }
            }
            if avail >= max_hdr { return -2; }
            let n = fast_recv(fd, raw, 16384);
            if n == -2 { return 2; }
            if n == 0 { return if raw.len == raw_pos { 0 } else { -1 }; }
            if n < 0 { return -1; }
        }
    }

    let base = raw_pos;
    let hdr_end = base + pinfo[0];
    let sp1 = base + pinfo[1];
    let target_start = base + pinfo[2];
    let target_end = base + pinfo[3];
    let ver_start = base + pinfo[4];
    let ver_end = base + pinfo[5];
    let hdrs_start = base + pinfo[6];
    let flags = pinfo[7];
    let has_cl = (flags & 1) != 0;
    let is_chunked = (flags & 2) != 0;
    let conn_close = (flags & 4) != 0;
    let conn_ka = (flags & 8) != 0;
    let has_pct = (flags & 16) != 0;
    let is_http11 = (flags & 32) != 0;
    let expect_100 = (flags & 256) != 0;
    let cl_val = pinfo[8];
    let qm_off = pinfo[9];
    origin_v0 = pinfo[10]; origin_v1 = pinfo[11];
    let auth_v0 = pinfo[12]; let auth_v1 = pinfo[13];
    let trace_v0 = pinfo[14]; let trace_v1 = pinfo[15];

    let body_start = hdr_end + 4;
    if has_cl {
        if cl_val > max_body { return -2; }
        let target_len = body_start + cl_val;
        if expect_100 && !sent_100 && cl_val > 0 && raw.len == body_start {
            if wire_buf.len > 0 {
                let ok_pre = fast_send(fd, wire_buf[..]) != 0;
                wire_buf.clear();
                if !ok_pre { return -1; }
            }
            let _ = fast_send(fd, "HTTP/1.1 100 Continue\r\n\r\n");
            sent_100 = true;
        }
        while raw.len < target_len {
            let need = target_len - raw.len;
            let n = fast_recv(fd, raw, if need > 16384 { 16384 } else { need });
            if n == -2 { return 2; }
            if n <= 0 { return -1; }
        }
    }

    req.sock = fd;
    req.fast_p_count = 0;
    req.fast_rt = 0;
    req.fast_rt_meta = -1;
    req.fast_auth_v0 = auth_v0;
    req.fast_auth_v1 = auth_v1;
    req.remote_ip = "127.0.0.1";
    req.raw_target = "";
    if req.raw_hdrs.len > 0 { req.raw_hdrs.clear(); }
    if req.headers.len > 0 { req.headers.clear(); }
    if req.params.len > 0 { req.params.clear(); }
    if req.body.len > 0 { req.body.clear(); }
    if req.trace_id.len > 0 { req.trace_id = ""; }
    if req.query.len > 0 { req.query = ""; }
    if req.long_query.len > 0 { req.long_query.clear(); }

    let meth = raw[base..sp1];
    let target = raw[target_start..target_end];
    let ver = raw[ver_start..ver_end];
    req.method = if meth.len <= 15 { meth } else { meth[..15] };
    req.raw_target = kboot_ddd::clip(target, 1023);
    if !is_http11 || req.http_version.len != 8 || req.http_version[7] != '1' {
        req.http_version = if ver.len <= 15 { ver } else { ver[..15] };
    }

    let raw_path = if qm_off >= 0 { target[..qm_off] } else { target };
    let needs_norm = has_pct || find(raw_path, "//") >= 0 || find(raw_path, "/.") >= 0 ||
                     (raw_path.len > 1 && raw_path[raw_path.len - 1] == '/');
    if !needs_norm && raw_path.len > 0 && (raw_path[0] == '/' || raw_path == "*") {
        if raw_path.len > 511 { return -3; }
        req.path = raw_path;
    } else {
        var clean_p: u8[>..] = [];
        if !normalize_request_path(raw_path, clean_p) { return -1; }
        if clean_p.len > 511 { return -3; }
        req.path = kboot_ddd::clip(clean_p[..], 511);
    }
    if qm_off >= 0 {
        req.query = kboot_ddd::clip(target[qm_off + 1..], 511);
        if target.len - qm_off - 1 > 511 { req.long_query.append(target[qm_off + 1..]); }
    }

    if hdr_end > hdrs_start {
        req.raw_hdrs.append(raw[hdrs_start..hdr_end]);
    }
    if trace_v0 >= 0 {
        let tv = req.raw_hdrs[trace_v0..trace_v1];
        if !has_ctl_header_char(tv) {
            req.trace_id = kboot_ddd::clip(tv, 63);
        }
    }

    keep_alive_out = if conn_close { false } else if is_http11 { true } else { conn_ka };

    if is_chunked {
        if expect_100 && !sent_100 && raw.len == body_start {
            if wire_buf.len > 0 {
                let ok_pre = fast_send(fd, wire_buf[..]) != 0;
                wire_buf.clear();
                if !ok_pre { return -1; }
            }
            let _ = fast_send(fd, "HTTP/1.1 100 Continue\r\n\r\n");
            sent_100 = true;
        }
        var chunk_pos = body_start;
        let body_out_start = req.body.len;
        loop {
            let cs = decode_chunked_inc(raw[..], chunk_pos, max_body, body_out_start, req.body);
            if cs == 1 {
                raw_pos = chunk_pos;
                return 1;
            }
            if cs < 0 { req.body.resize(body_out_start); return cs; }
            if raw.len - body_start > max_body + 65536 { req.body.resize(body_out_start); return -2; }
            let n = fast_recv(fd, raw, 16384);
            if n == -2 { req.body.resize(body_out_start); return 2; }
            if n <= 0 { req.body.resize(body_out_start); return -1; }
        }
    } else if has_cl {
        if cl_val > 0 { req.body.append(raw[body_start..body_start + cl_val]); }
        raw_pos = body_start + cl_val;
    } else {
        raw_pos = body_start;
    }
    return 1;
}

fn read_request_fast_cursor(fd: i64, max_body: i64, raw: u8[>..]&, raw_pos: i64&, req: RequestSync&,
                            keep_alive_out: bool&, origin_v0: i64&, origin_v1: i64&) -> i32 {
    var empty_wire: u8[>..] = [];
    var s100 = false;
    return read_request_fast_cursor_ex(fd, max_body, raw, raw_pos, req, keep_alive_out, origin_v0, origin_v1, empty_wire, s100);
}

fn read_request_fast(fd: i64, max_body: i64, raw: u8[>..]&, req: RequestSync&,
                     keep_alive_out: bool&, origin_v0: i64&, origin_v1: i64&) -> i32 {
    var pos: i64 = 0;
    let rc = read_request_fast_cursor(fd, max_body, raw, pos, req, keep_alive_out, origin_v0, origin_v1);
    if rc == 1 { buf_consume_prefix(raw, pos); }
    return rc;
}

// Append HTTP/1.1 response into `wire` (used for coalesced HTTP/1.1 pipelining burst flushes).
fn append_response_wire_opts(resp: const ResponseSync&, keep_alive: bool, suppress_body: bool, wire: u8[>..]&) {
    if resp.streamed { return; }
    let no_body_status = (resp.status >= 100 && resp.status < 200) || resp.status == 204 || resp.status == 304;
    if !suppress_body && resp.status == 200 && resp.headers.len == 0 && resp.content_type[..] == "application/json; charset=utf-8" {
        append_200_json(wire, resp.body[..], if keep_alive { 1 } else { 0 });
        return;
    }
    wire.append("HTTP/1.1 ");
    append_dec_i64(wire, resp.status);
    wire.push(' ');
    wire.append(status_reason(resp.status));
    wire.append("\r\n");
    if resp.content_type.len > 0 && !no_body_status {
        wire.append("Content-Type: ");
        wire.append(resp.content_type[..]);
        wire.append("\r\n");
    }
    if !no_body_status {
        wire.append("Content-Length: ");
        append_dec_i64(wire, response_content_length(resp, suppress_body));
        wire.append("\r\n");
    }
    wire.append(if keep_alive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
    for i in resp.headers.len {
        wire.append(resp.headers[i].name[..]);
        wire.append(": ");
        wire.append(resp.headers[i].value[..]);
        wire.append("\r\n");
    }
    wire.append("\r\n");
    if !suppress_body && !no_body_status && resp.body.len > 0 { wire.append(resp.body[..]); }
}

fn append_response_wire(resp: const ResponseSync&, keep_alive: bool, wire: u8[>..]&) {
    append_response_wire_opts(resp, keep_alive, false, wire);
}

// Single-syscall coalesced fast HTTP/1.1 response writer (1 C call + 1 send() on common 200 JSON path).
fn write_response_fast_opts(fd: i64, resp: const ResponseSync&, keep_alive: bool, suppress_body: bool, wire: u8[>..]&) -> bool {
    if resp.streamed { return true; }
    let no_body_status = (resp.status >= 100 && resp.status < 200) || resp.status == 204 || resp.status == 304;
    if !suppress_body && resp.status == 200 && resp.headers.len == 0 && resp.content_type[..] == "application/json; charset=utf-8" {
        return fast_send_200_json(fd, resp.body[..], if keep_alive { 1 } else { 0 }) != 0;
    }
    wire.clear();

    wire.append("HTTP/1.1 ");
    append_dec_i64(wire, resp.status);
    wire.push(' ');
    wire.append(status_reason(resp.status));
    wire.append("\r\n");
    if resp.content_type.len > 0 && !no_body_status {
        wire.append("Content-Type: ");
        wire.append(resp.content_type[..]);
        wire.append("\r\n");
    }
    if !no_body_status {
        wire.append("Content-Length: ");
        append_dec_i64(wire, response_content_length(resp, suppress_body));
        wire.append("\r\n");
    }
    wire.append(if keep_alive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
    for i in resp.headers.len {
        wire.append(resp.headers[i].name[..]);
        wire.append(": ");
        wire.append(resp.headers[i].value[..]);
        wire.append("\r\n");
    }
    wire.append("\r\n");
    if suppress_body || no_body_status || resp.body.len == 0 {
        let ok0 = fast_send(fd, wire[..]) != 0;
        wire.clear();
        return ok0;
    }
    if resp.body.len <= 65536 {
        wire.append(resp.body[..]);
        let ok = fast_send(fd, wire[..]) != 0;
        wire.clear();
        return ok;
    }
    let ok_h = fast_send(fd, wire[..]) != 0;
    wire.clear();
    if !ok_h { return false; }
    return fast_send(fd, resp.body[..]) != 0;
}

fn write_response_fast(fd: i64, resp: const ResponseSync&, keep_alive: bool, wire: u8[>..]&) -> bool {
    return write_response_fast_opts(fd, resp, keep_alive, false, wire);
}

// Fast non-blocking Keep-Alive + Pipelined request step with O(1) cursor and coalesced response buffering.
// Uses rightmost X-Forwarded-For hop appended by trusted reverse proxy (prevents client-spoofed leftmost IP).
fn apply_trusted_proxy_ip(fd: i64, req: RequestSync&, cfg: const ServerConfig&) {
    var peer_host: u8[>..] = []; var peer_port: i32 = 0;
    if fd > 0 && net::peer_addr(fd, peer_host, peer_port) && peer_host.len > 0 { req.remote_ip = kboot_ddd::clip(peer_host[..], 63); }
    if !cfg.trust_proxy { return; }
    let xff = req_header_last(req, "X-Forwarded-For");
    if xff.len > 0 {
        var end = xff.len;
        while end > 0 {
            var start = end;
            while start > 0 && xff[start - 1] != ',' { start -= 1; }
            let hop = trim(xff[start..end]);
            if hop.len > 0 {
                if !has_ctl_header_char(hop) {
                    req.remote_ip = kboot_ddd::clip(hop, 63);
                }
                return;
            }
            if start == 0 { break; }
            end = start - 1;
        }
    }
}

fn serve_step_pipe_ex<Handler>(fd: i64, cfg: const ServerConfig&, read_buf: u8[>..]&, raw_pos: i64&,
                               wire_buf: u8[>..]&, req: RequestSync&, resp: ResponseSync&, sent_100: bool&) -> i32 {
    var ka = true;
    var ov0: i64 = -1;
    var ov1: i64 = -1;
    let rc = read_request_fast_cursor_ex(fd, cfg.max_body_bytes, read_buf, raw_pos, req, ka, ov0, ov1, wire_buf, sent_100);
    if rc == 2 { return 2; }
    sent_100 = false;
    if rc == 0 { return 0; }
    resp_reset(resp);
    if rc == -3 {
        resp_json(resp, 414, "{\"error\":\"uri_too_long\",\"message\":\"RequestSync URI exceeds limit\"}");
        append_response_wire(resp, false, wire_buf);
        let _ = fast_send(fd, wire_buf[..]);
        wire_buf.clear();
        return 0;
    }
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"RequestSync body exceeds limit\"}");
        append_response_wire(resp, false, wire_buf);
        let _ = fast_send(fd, wire_buf[..]);
        wire_buf.clear();
        return 0;
    }
    if rc < 0 {
        resp_json(resp, 400, "{\"error\":\"bad_request\",\"message\":\"Malformed HTTP request\"}");
        append_response_wire(resp, false, wire_buf);
        let _ = fast_send(fd, wire_buf[..]);
        wire_buf.clear();
        return 0;
    }

    let keep_alive = cfg.keepalive_enabled && ka;
    let is_head = req.method[..] == "HEAD";
    apply_trusted_proxy_ip(fd, req, cfg);
    if cfg.cors_origins.len > 0 {
        let orig = if ov0 >= 0 && ov1 <= req.raw_hdrs.len { req.raw_hdrs[ov0..ov1] } else { "" };
        resp_apply_cors(resp, orig, cfg.cors_origins[..]);
    }
    if req.trace_id.len > 0 {
        resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);
    }

    // Flush queued pipelined responses before GET handlers (WS/SSE upgrades), while coalescing non-GET bursts
    if wire_buf.len > 0 && req.method[..] == "GET" {
        let ok_pre = fast_send(fd, wire_buf[..]) != 0;
        wire_buf.clear();
        if !ok_pre { return 0; }
    }

    Handler(req, resp);
    if !resp.handled {
        if req.method[..] == "OPTIONS" {
            resp_empty(resp, 204);
        } else {
            resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
        }
    }
    if resp.streamed { return 3; }

    // Single non-pipelined request fast path: 0 extra copy, 1 send() syscall
    if wire_buf.len == 0 && raw_pos >= read_buf.len {
        if !write_response_fast_opts(fd, resp, keep_alive, is_head, wire_buf) || !keep_alive { return 0; }
        return 1;
    }
    // Pipelined burst path: coalesce multiple responses into wire_buf for 1 single send() syscall
    append_response_wire_opts(resp, keep_alive, is_head, wire_buf);
    if !keep_alive { return 0; }
    return 1;
}

fn serve_step_pipe<Handler>(fd: i64, cfg: const ServerConfig&, read_buf: u8[>..]&, raw_pos: i64&,
                            wire_buf: u8[>..]&, req: RequestSync&, resp: ResponseSync&) -> i32 {
    var s100 = false;
    return serve_step_pipe_ex(fd, cfg, read_buf, raw_pos, wire_buf, req, resp, s100) { rq, rs => Handler(rq, rs); };
}

// Backwards-compatible wrapper for direct callers of `serve_step_fast`.
fn serve_step_fast<Handler>(fd: i64, cfg: const ServerConfig&, read_buf: u8[>..]&, wire_buf: u8[>..]&,
                            req: RequestSync&, resp: ResponseSync&) -> i32 {
    var pos: i64 = 0;
    wire_buf.clear();
    let st = serve_step_pipe(fd, cfg, read_buf, pos, wire_buf, req, resp) { rq, rs => Handler(rq, rs); };
    if pos > 0 { buf_consume_prefix(read_buf, pos); }
    if wire_buf.len > 0 {
        let ok = fast_send(fd, wire_buf[..]) != 0;
        wire_buf.clear();
        if !ok { return 0; }
    }
    return st;
}

// Handle a single HTTP/1.1 request on an already-readable socket using caller-owned reusable buffers.
// Returns: 1 = served & keep-alive stays open, 0 = close connection (EOF, error, or Connection: close).
fn serve_step<Handler>(peer: i64, cfg: const ServerConfig&, read_buf: u8[>..]&, wire_buf: u8[>..]&,
                       req: RequestSync&, resp: ResponseSync&, served: i32&) -> i32 {
    let rc = read_request_buffered(peer, cfg.max_body_bytes, read_buf, req);
    if rc == 0 { return 0; }
    resp_reset(resp);
    if rc == -3 {
        resp_json(resp, 414, "{\"error\":\"uri_too_long\",\"message\":\"RequestSync URI exceeds limit\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return 0;
    }
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"RequestSync body exceeds limit\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return 0;
    }
    if rc < 0 {
        resp_json(resp, 400, "{\"error\":\"bad_request\",\"message\":\"Malformed HTTP request\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return 0;
    }

    served += 1;
    apply_trusted_proxy_ip(peer, req, cfg);
    let keep_alive = should_keep_alive(req, cfg, served);
    let origin = req_header(req, "Origin");
    resp_apply_cors(resp, origin, cfg.cors_origins[..]);
    resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);

    if req.method[..] == "OPTIONS" {
        resp_empty(resp, 204);
        if !write_response_opts(peer, resp, keep_alive, false, wire_buf) || !keep_alive { return 0; }
        return 1;
    }

    Handler(req, resp);
    if !resp.handled {
        resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
    }
    if resp.streamed { return 0; }
    if !write_response_opts(peer, resp, keep_alive, req.method[..] == "HEAD", wire_buf) || !keep_alive { return 0; }
    return 1;
}

// Serve up to `cfg.keepalive_max_requests` HTTP/1.1 requests over one TCP socket,
// reusing RequestSync, ResponseSync, read, and write buffers with zero per-request re-allocation.
// Note: Call a helper function inside the trailing `Handler` block rather than `return;`.
fn serve_connection<Handler>(peer: i64, cfg: const ServerConfig&) -> i32 {
    let _ = net::set_timeout(peer, cfg.read_timeout_ms, cfg.write_timeout_ms);
    var req = RequestSync { .. };
    var resp = ResponseSync { .. };
    var read_buf: u8[>..] = [];
    var wire_buf: u8[>..] = [];
    var served: i32 = 0;

    loop {
        if served == 1 && cfg.keepalive_timeout_ms != cfg.read_timeout_ms {
            let _ = net::set_timeout(peer, cfg.keepalive_timeout_ms, cfg.write_timeout_ms);
        }
        let keep = serve_step(peer, cfg, read_buf, wire_buf, req, resp, served) { rq, rs =>
            Handler(rq, rs);
        };
        if keep <= 0 { break; }
    }
    return served;
}

fn serve_one<Handler>(peer: i64, cfg: const ServerConfig&) {
    let _ = net::set_timeout(peer, cfg.read_timeout_ms, cfg.write_timeout_ms);
    var req = RequestSync { .. };
    var resp = ResponseSync { .. };
    var wire_buf: u8[>..] = [];
    let rc = read_request(peer, cfg.max_body_bytes, req);
    if rc == 0 { return; }
    if rc == -3 {
        resp_json(resp, 414, "{\"error\":\"uri_too_long\",\"message\":\"RequestSync URI exceeds limit\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return;
    }
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"RequestSync body exceeds limit\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return;
    }
    if rc < 0 {
        resp_json(resp, 400, "{\"error\":\"bad_request\",\"message\":\"Malformed HTTP request\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return;
    }

    apply_trusted_proxy_ip(peer, req, cfg);
    let origin = req_header(req, "Origin");
    resp_apply_cors(resp, origin, cfg.cors_origins[..]);
    resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);

    if req.method[..] == "OPTIONS" {
        resp_empty(resp, 204);
        let _ = write_response_opts(peer, resp, false, false, wire_buf);
        return;
    }

    Handler(req, resp);
    if !resp.handled {
        resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
    }
    if !resp.streamed {
        let _ = write_response_opts(peer, resp, false, req.method[..] == "HEAD", wire_buf);
    }
}

// ---------------------------------------------------------------------------
// Zero-Boilerplate DTO Binding, Struct JSON ResponseSync & Declarative Router (v0.4.0)
// Controllers contribute functions to `namespace kboot_routes`:
//   @kboot_http::Post("/v1/orders")
//   @kboot_http::RequireRole("member")
//   @kboot_http::Throttle(60, 60000)
//   @kboot_http::OpenApi("Create order", "Orders")
//   fn kboot_routes::create_order(ctx: AppCtx&, req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&)
// ---------------------------------------------------------------------------

fn bind_json<T>(req: const RequestSync&, resp: ResponseSync&, target: T&) -> bool {
    if !kboot_validation::from_json(req.body[..], target) {
        resp_json(resp, 400, "{\"code\":400,\"error\":\"bad_json\",\"message\":\"request body must be a valid JSON object\"}");
        return false;
    }
    return true;
}

fn bind_and_validate<T>(req: const RequestSync&, resp: ResponseSync&, target: T&) -> bool {
    var bag = kboot_validation::ValidationBag { .. };
    if !kboot_validation::bind_validate_json(req.body[..], target, bag) {
        var out: u8[>..] = [];
        kboot_validation::bag_format_422_json(bag, out);
        resp_json(resp, 422, out[..]);
        return false;
    }
    return true;
}

fn resp_json_struct<T>(resp: ResponseSync&, status: i32, payload: T) {
    var out: u8[>..] = [];
    kboot_validation::to_json(payload, out);
    resp_json(resp, status, out[..]);
}

// Conditional GET JSON response with weak ETag (`If-None-Match` -> 304 Not Modified).
fn resp_json_etag(req: const RequestSync&, resp: ResponseSync&, status: i32, body: const u8[:]) {
    let h = hash(body);
    var etag: u8[>..] = [];
    format(etag, "W/\"", body.len, "-", h, "\"");
    resp_set_header(resp, "ETag", etag[..]);
    let inm = trim(req_header(req, "If-None-Match"));
    if inm.len > 0 && inm == etag[..] {
        resp_empty(resp, 304);
        return;
    }
    resp_json(resp, status, body);
}

// Bind URL query string parameters (`?page=2&active=true`) directly into typed struct T.
fn bind_query<T>(req: const RequestSync&, target: T&) -> i64 {
    if req.long_query.len > 0 { return kboot_validation::from_urlencoded(req.long_query[..], target); }
    return kboot_validation::from_urlencoded(req.query[..], target);
}

// Bind `application/x-www-form-urlencoded` body into typed struct T.
fn bind_form<T>(req: const RequestSync&, target: T&) -> i64 {
    return kboot_validation::from_urlencoded(req.body[..], target);
}

// Bind URL-encoded form body into typed struct T + run all compile-time validation decorators.
fn bind_form_and_validate<T>(req: const RequestSync&, resp: ResponseSync&, target: T&) -> bool {
    let _ = kboot_validation::from_urlencoded(req.body[..], target);
    var bag = kboot_validation::ValidationBag { .. };
    if !kboot_validation::validate(target, bag) {
        var out: u8[>..] = [];
        kboot_validation::bag_format_422_json(bag, out);
        resp_json(resp, 422, out[..]);
        return false;
    }
    return true;
}

// Invoke a named `@Middleware("name")` handler declared in `namespace kboot_middleware`.
fn invoke_named_middleware_sync<Ctx>(ctx: Ctx&, req: RequestSync&, resp: ResponseSync&, mw_name: const u8[:]) -> bool {
    const for <MN, MF, MM> in decorated<MiddlewareSync, namespace kboot_middleware> {
        if MM.name == mw_name {
            if !MF(ctx, req, resp) { return false; }
        }
    }
    return true;
}

// Route specificity: 0 = exact static path, 1 = parameterized (:x / {x}), 2 = wildcard (*x / {x...}).
checkfree fn path_specificity(pattern: const u8[:]) -> i32 {
    var has_param = false;
    let n = pattern.len;
    for i in 0..n {
        let c = pattern[i];
        if c == '*' { return 2; }
        if c == '.' && i + 3 < n && pattern[i + 1] == '.' && pattern[i + 2] == '.' && pattern[i + 3] == '}' {
            return 2;
        }
        if c == ':' || c == '{' { has_param = true; }
    }
    return if has_param { 1 } else { 0 };
}

fn route_throttle_key(req: const RequestSync&, route_name: const u8[:], out: u8[>..]&) {
    let client = if req.remote_ip.len > 0 { req.remote_ip[..] } else { "local" };
    format(out, route_name, "|", client);
}

fn route_check_throttle(rl: RateLimiter&, metrics: kboot_config::Metrics&, req: const RequestSync&,
                        resp: ResponseSync&, route_name: const u8[:], max_req: i64, window_ms: i64) -> bool {
    var k: u8[>..] = [];
    route_throttle_key(req, route_name, k);
    let rem, allowed = rate_limit_allow(rl, k[..], max_req, window_ms, kboot_ddd::now_ms());
    var rem_s: u8[>..] = []; format(rem_s, rem);
    resp_set_header(resp, "X-RateLimit-Remaining", rem_s[..]);
    if !allowed {
        kboot_config::metric_inc(metrics, "kboot_http_rate_limited_total", 1);
        let retry_s = if window_ms >= 1000 { window_ms / 1000 } else { 1 };
        var rs: u8[>..] = []; format(rs, retry_s);
        resp_set_header(resp, "Retry-After", rs[..]);
        resp_apply_security_headers(resp);
        resp_error(resp, kboot_ddd::err_rate_limited("rate limit exceeded"));
        return false;
    }
    return true;
}

fn finish_dispatched_route(metrics: kboot_config::Metrics&, resp: ResponseSync&, t0_ns: i64) {
    if !resp.streamed {
        resp_apply_security_headers(resp);
    }
    let dt_us = (time_ns() - t0_ns) / 1000;
    kboot_config::metric_observe(metrics, "kboot_http_duration_us", if dt_us > 0 { dt_us } else { 1 });
}

// Fast-path pass matcher: pass 0 checks direct `pattern == req.path` first (single memcmp!).
fn match_route_pass(method: const u8[:], pattern: const u8[:], pass: i32, req: RequestSync&) -> bool {
    if pass == 0 {
        if pattern != req.path[..] { return false; }
        if path_specificity(pattern) != 0 { return false; }
        if method != "*" && req.method[..] != method && !eq_fold(method, req.method[..]) { return false; }
        req.fast_p_count = 0;
        req.fast_rt = 0;
        req.fast_rt_meta = -1;
        if req.params.len > 0 { req.params.clear(); }
        return true;
    }
    return path_specificity(pattern) == pass && match_route(method, pattern, req);
}

// Production compile-time declarative route dispatcher across `namespace kboot_routes`.
// Specificity order: static routes -> parameterized routes -> wildcard routes.
// Guards (@Throttle, @RequireRole, @RequireAuth, @CacheControl, @Deprecated) are compiled
// ONLY onto routes carrying those decorators (zero overhead on undecorated routes!).
// Trailing block `CheckAuth`: `{ ctx, req, resp, min_role => bool }` (returns false & sets 401/403 on denial).
fn dispatch_routes_guarded_sync<Ctx, CheckAuth>(ctx: Ctx&, rl: RateLimiter&, metrics: kboot_config::Metrics&,
                                           req: RequestSync&, resp: ResponseSync&) -> bool {
    let t0_ns = time_ns();
    kboot_config::metric_inc(metrics, "kboot_http_requests_total", 1);

    for pass in 3 {
        let p_i32 = pass as! i32;
        if req.method[..] == "GET" || req.method[..] == "HEAD" {
            let get_m = req.method[..];
            const for <Name, Handler, Meta> in decorated<GetSync, namespace kboot_routes> {
                if match_route_pass(get_m, Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<ThrottleSync, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRoleSync, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuthSync, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControlSync, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<DeprecatedSync, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddlewareSync, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware_sync(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "POST" {
            const for <Name, Handler, Meta> in decorated<PostSync, namespace kboot_routes> {
                if match_route_pass("POST", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<ThrottleSync, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRoleSync, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuthSync, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControlSync, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<DeprecatedSync, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddlewareSync, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware_sync(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "PUT" {
            const for <Name, Handler, Meta> in decorated<PutSync, namespace kboot_routes> {
                if match_route_pass("PUT", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<ThrottleSync, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRoleSync, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuthSync, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControlSync, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<DeprecatedSync, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddlewareSync, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware_sync(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "PATCH" {
            const for <Name, Handler, Meta> in decorated<PatchSync, namespace kboot_routes> {
                if match_route_pass("PATCH", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<ThrottleSync, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRoleSync, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuthSync, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControlSync, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<DeprecatedSync, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddlewareSync, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware_sync(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "DELETE" {
            const for <Name, Handler, Meta> in decorated<DeleteSync, namespace kboot_routes> {
                if match_route_pass("DELETE", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<ThrottleSync, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRoleSync, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuthSync, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControlSync, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<DeprecatedSync, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddlewareSync, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware_sync(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        }

        const for <Name, Handler, Meta> in decorated<RouteSync, namespace kboot_routes> {
            if match_route_pass(Meta.method, Meta.path, p_i32, req) {
                const for <TN, TF, TM> in decorated<ThrottleSync, namespace kboot_routes> {
                    const if TN == Name {
                        if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                    }
                }
                const for <RN, RF, RM> in decorated<RequireRoleSync, namespace kboot_routes> {
                    const if RN == Name {
                        if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                    }
                }
                const for <AN, AF, AM> in decorated<RequireAuthSync, namespace kboot_routes> {
                    const if AN == Name {
                        if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                    }
                }
                const for <CN, CF, CM> in decorated<CacheControlSync, namespace kboot_routes> {
                    const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                }
                const for <DN, DF, DM> in decorated<DeprecatedSync, namespace kboot_routes> {
                    const if DN == Name {
                        resp_set_header(resp, "Deprecation", "true");
                        resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                    }
                }
                const for <WN, WF, WM> in decorated<UseMiddlewareSync, namespace kboot_routes> {
                    const if WN == Name {
                        if !invoke_named_middleware_sync(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                    }
                }
                Handler(ctx, req, resp);
                finish_dispatched_route(metrics, resp, t0_ns);
                return true;
            }
        }
    }

    return false;
}

// Convenience dispatcher for public apps without custom auth/rate-limiter state (fails closed on @RequireAuth/@RequireRole).
fn dispatch_routes_sync<Ctx>(ctx: Ctx&, req: RequestSync&, resp: ResponseSync&) -> bool {
    var rl = RateLimiter { .. };
    var metrics = kboot_config::Metrics { .. };
    return dispatch_routes_guarded_sync(ctx, rl, metrics, req, resp) { c, rq, rs, role =>
        let _ = c; let _ = rq; let _ = role;
        resp_error(rs, kboot_ddd::err_unauthorized("authentication required; use dispatch_routes_guarded for protected routes"));
        false
    };
}

// ---------------------------------------------------------------------------
// Compile-Time Route Manifest & OpenAPI 3.1.0 Spec Generator
// ---------------------------------------------------------------------------

struct RouteMetaInfo {
    role: u8[..31] = "",
    requires_auth: bool = false,
    summary: u8[..127] = "",
    tag: u8[..63] = "default",
    deprecated: bool = false,
    throttle_max: i64 = 0,
    throttle_win_ms: i64 = 0,
}

fn collect_route_meta(handler_name: const u8[:]) -> RouteMetaInfo {
    var info = RouteMetaInfo { .. };
    const for <N, F, M> in decorated<RequireAuth, namespace kboot_routes> {
        if N == handler_name { info.requires_auth = true; }
    }
    const for <N, F, M> in decorated<RequireRole, namespace kboot_routes> {
        if N == handler_name { info.requires_auth = true; info.role = kboot_ddd::clip(M.role, 31); }
    }
    const for <N, F, M> in decorated<OpenApi, namespace kboot_routes> {
        if N == handler_name {
            info.summary = kboot_ddd::clip(M.summary, 127);
            info.tag = kboot_ddd::clip(M.tag, 63);
        }
    }
    const for <N, F, M> in decorated<Deprecated, namespace kboot_routes> {
        if N == handler_name { info.deprecated = true; }
    }
    const for <N, F, M> in decorated<Throttle, namespace kboot_routes> {
        if N == handler_name { info.throttle_max = M.max_requests; info.throttle_win_ms = M.window_ms; }
    }
    const for <N, F, M> in decorated<RequireAuthSync, namespace kboot_routes> {
        if N == handler_name { info.requires_auth = true; }
    }
    const for <N, F, M> in decorated<RequireRoleSync, namespace kboot_routes> {
        if N == handler_name { info.requires_auth = true; info.role = kboot_ddd::clip(M.role, 31); }
    }
    const for <N, F, M> in decorated<OpenApiSync, namespace kboot_routes> {
        if N == handler_name {
            info.summary = kboot_ddd::clip(M.summary, 127);
            info.tag = kboot_ddd::clip(M.tag, 63);
        }
    }
    const for <N, F, M> in decorated<DeprecatedSync, namespace kboot_routes> {
        if N == handler_name { info.deprecated = true; }
    }
    const for <N, F, M> in decorated<ThrottleSync, namespace kboot_routes> {
        if N == handler_name { info.throttle_max = M.max_requests; info.throttle_win_ms = M.window_ms; }
    }
    return info;
}

fn append_route_manifest_item(out: u8[>..]&, count: i64&, method: const u8[:], path: const u8[:], name: const u8[:]) {
    let m = collect_route_meta(name);
    if count > 0 { out.push(','); }
    out.append("{\"method\":"); json::format_string(out, method);
    out.append(",\"path\":"); json::format_string(out, path);
    out.append(",\"handler\":"); json::format_string(out, name);
    out.append(",\"auth\":"); json::format_bool(out, m.requires_auth);
    if m.role.len > 0 { out.append(",\"role\":"); json::format_string(out, m.role[..]); }
    if m.summary.len > 0 { out.append(",\"summary\":"); json::format_string(out, m.summary[..]); }
    out.append(",\"tag\":"); json::format_string(out, m.tag[..]);
    if m.deprecated { out.append(",\"deprecated\":true"); }
    if m.throttle_max > 0 {
        out.append(",\"throttle\":{\"max\":"); json::format_int(out, m.throttle_max);
        out.append(",\"window_ms\":"); json::format_int(out, m.throttle_win_ms);
        out.push('}');
    }
    out.push('}');
    count += 1;
}

fn routes_manifest_json(out: u8[>..]&) {
    out.push('[');
    var count: i64 = 0;
    const for <N, F, M> in decorated<Get, namespace kboot_routes> { append_route_manifest_item(out, count, "GET", M.path, N); }
    const for <N, F, M> in decorated<Post, namespace kboot_routes> { append_route_manifest_item(out, count, "POST", M.path, N); }
    const for <N, F, M> in decorated<Put, namespace kboot_routes> { append_route_manifest_item(out, count, "PUT", M.path, N); }
    const for <N, F, M> in decorated<Patch, namespace kboot_routes> { append_route_manifest_item(out, count, "PATCH", M.path, N); }
    const for <N, F, M> in decorated<Delete, namespace kboot_routes> { append_route_manifest_item(out, count, "DELETE", M.path, N); }
    const for <N, F, M> in decorated<Route, namespace kboot_routes> { append_route_manifest_item(out, count, M.method, M.path, N); }
    const for <N, F, M> in decorated<GetSync, namespace kboot_routes> { append_route_manifest_item(out, count, "GET", M.path, N); }
    const for <N, F, M> in decorated<PostSync, namespace kboot_routes> { append_route_manifest_item(out, count, "POST", M.path, N); }
    const for <N, F, M> in decorated<PutSync, namespace kboot_routes> { append_route_manifest_item(out, count, "PUT", M.path, N); }
    const for <N, F, M> in decorated<PatchSync, namespace kboot_routes> { append_route_manifest_item(out, count, "PATCH", M.path, N); }
    const for <N, F, M> in decorated<DeleteSync, namespace kboot_routes> { append_route_manifest_item(out, count, "DELETE", M.path, N); }
    const for <N, F, M> in decorated<RouteSync, namespace kboot_routes> { append_route_manifest_item(out, count, M.method, M.path, N); }
    out.push(']');
}

fn openapi_add_unique_path(paths: u8[..127][>..<]&, p: const u8[:]) {
    let clipped = kboot_ddd::clip(p, 127);
    for i in paths.len {
        if paths[i][..] == clipped { return; }
    }
    paths.push(clipped);
}

fn openapi_emit_path_params(out: u8[>..]&, path: const u8[:]) {
    var pos: i64 = 1;
    var pcnt: i64 = 0;
    while pos < path.len {
        var ep = pos;
        while ep < path.len && path[ep] != '/' { ep += 1; }
        let seg = path[pos..ep];
        var pname: u8[..127] = "";
        if seg.len > 2 && seg[0] == '{' && seg[seg.len - 1] == '}' {
            var inner = seg[1..seg.len - 1];
            if ends_with(inner, "...") && inner.len > 3 { inner = inner[..inner.len - 3]; }
            pname = kboot_ddd::clip(inner, 127);
        } else if seg.len > 1 && seg[0] == ':' {
            pname = kboot_ddd::clip(seg[1..], 127);
        }
        if pname.len > 0 {
            if pcnt == 0 { out.append(",\"parameters\":["); }
            else { out.push(','); }
            out.append("{\"name\":"); json::format_string(out, pname[..]);
            out.append(",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}");
            pcnt += 1;
        }
        pos = ep + 1;
    }
    if pcnt > 0 { out.push(']'); }
}

fn openapi_emit_op(out: u8[>..]&, op_count: i64&, method_lower: const u8[:], path: const u8[:], name: const u8[:]) {
    let m = collect_route_meta(name);
    if op_count > 0 { out.push(','); }
    json::format_string(out, method_lower);
    out.append(":{\"operationId\":"); json::format_string(out, name);
    out.append(",\"summary\":"); json::format_string(out, if m.summary.len > 0 { m.summary[..] } else { name });
    out.append(",\"tags\":["); json::format_string(out, m.tag[..]); out.push(']');
    if m.deprecated { out.append(",\"deprecated\":true"); }
    openapi_emit_path_params(out, path);
    if m.requires_auth {
        out.append(",\"security\":[{\"bearerAuth\":[]}]");
        if m.role.len > 0 { out.append(",\"x-required-role\":"); json::format_string(out, m.role[..]); }
    }
    out.append(",\"responses\":{\"200\":{\"description\":\"OK\"}");
    if method_lower == "post" || method_lower == "put" || method_lower == "patch" {
        out.append(",\"422\":{\"description\":\"Validation Error\"}");
    }
    if m.requires_auth {
        out.append(",\"401\":{\"description\":\"Unauthorized\"}");
    }
    if m.throttle_max > 0 {
        out.append(",\"429\":{\"description\":\"Too Many Requests\"}");
    }
    out.append("}}");
    op_count += 1;
}

// Generate an OpenAPI 3.1.0 JSON specification directly from compile-time route decorators.
fn openapi_json(title: const u8[:], version: const u8[:], out: u8[>..]&) {
    var paths: u8[..127][>..<] = [];
    const for <N, F, M> in decorated<Get, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<Post, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<Put, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<Patch, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<Delete, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<Route, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<GetSync, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<PostSync, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<PutSync, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<PatchSync, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<DeleteSync, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }
    const for <N, F, M> in decorated<RouteSync, namespace kboot_routes> { openapi_add_unique_path(paths, M.path); }

    out.append("{\"openapi\":\"3.1.0\",\"info\":{\"title\":");
    json::format_string(out, title);
    out.append(",\"version\":");
    json::format_string(out, version);
    out.append("},\"components\":{\"securitySchemes\":{\"bearerAuth\":{\"type\":\"http\",\"scheme\":\"bearer\",\"bearerFormat\":\"JWT\"}}},\"paths\":{");
    for pi in paths.len {
        let p = paths[pi][..];
        if pi > 0 { out.push(','); }
        json::format_string(out, p);
        out.append(":{");
        var oc: i64 = 0;
        const for <N, F, M> in decorated<Get, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "get", p, N); } }
        const for <N, F, M> in decorated<Post, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "post", p, N); } }
        const for <N, F, M> in decorated<Put, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "put", p, N); } }
        const for <N, F, M> in decorated<Patch, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "patch", p, N); } }
        const for <N, F, M> in decorated<Delete, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "delete", p, N); } }
        const for <N, F, M> in decorated<Route, namespace kboot_routes> {
            if M.path == p && M.method != "*" {
                var lm: u8[>..] = [];
                for c in M.method { lm.push(ascii_lower(c)); }
                openapi_emit_op(out, oc, lm[..], p, N);
            }
        }
        const for <N, F, M> in decorated<GetSync, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "get", p, N); } }
        const for <N, F, M> in decorated<PostSync, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "post", p, N); } }
        const for <N, F, M> in decorated<PutSync, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "put", p, N); } }
        const for <N, F, M> in decorated<PatchSync, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "patch", p, N); } }
        const for <N, F, M> in decorated<DeleteSync, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "delete", p, N); } }
        const for <N, F, M> in decorated<RouteSync, namespace kboot_routes> {
            if M.path == p && M.method != "*" {
                var lm: u8[>..] = [];
                for c in M.method { lm.push(ascii_lower(c)); }
                openapi_emit_op(out, oc, lm[..], p, N);
            }
        }
        out.push('}');
    }
    out.append("}}");
}

// ---------------------------------------------------------------------------
// Kense OS Tenant Scope Headers, W3C Trace Context (traceparent) & Streaming SSE
// ---------------------------------------------------------------------------

struct TraceContext {
    trace_id: u8[..32] = "",
    span_id: u8[..16] = "",
    parent_span_id: u8[..16] = "",
    sampled: bool = true,
}

fn http_is_lower_hex(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    var all_zero = true;
    for i in s.len {
        let c = s[i];
        let is_h = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if !is_h { return false; }
        if c != '0' { all_zero = false; }
    }
    return !all_zero;
}

fn http_random_hex(n_bytes: i64, out: u8[>..]&) {
    let lut = "0123456789abcdef";
    var raw: u8[32] = [0; 32];
    let take = if n_bytes > 32 { 32 } else if n_bytes < 1 { 1 } else { n_bytes };
    if !random_bytes(raw[..take]) {
        let t = time_ns() as u64;
        for i in take { raw[i] = (((t >> ((i % 8) * 8)) ^ ((i * 131 + 17) as u64)) & 0xff) as! u8; }
    }
    for i in take {
        let b = raw[i];
        out.push(lut[(b >> 4) & 0x0f]);
        out.push(lut[b & 0x0f]);
    }
}

// Parse W3C Trace Context (`traceparent: 00-<32hex>-<16hex>-<2hex>`) or mint a fresh trace/span.
fn req_extract_traceparent(req: const RequestSync&, ctx_out: TraceContext&) -> bool {
    let hdr = trim(req_header(req, "traceparent"));
    var child_span: u8[>..] = [];
    http_random_hex(8, child_span);
    if hdr.len == 55 && hdr[0] == '0' && hdr[1] == '0' && hdr[2] == '-' &&
       hdr[35] == '-' && hdr[52] == '-' {
        let tid = hdr[3..35];
        let psid = hdr[36..52];
        let flg = hdr[53..55];
        if http_is_lower_hex(tid) && http_is_lower_hex(psid) &&
           ((flg[0] >= '0' && flg[0] <= '9') || (flg[0] >= 'a' && flg[0] <= 'f')) &&
           ((flg[1] >= '0' && flg[1] <= '9') || (flg[1] >= 'a' && flg[1] <= 'f')) {
            let f_lo = if flg[1] >= 'a' { (flg[1] - 'a' + 10) as i64 } else { (flg[1] - '0') as i64 };
            ctx_out = TraceContext {
                trace_id: kboot_ddd::clip(tid, 32),
                span_id: kboot_ddd::clip(child_span[..], 16),
                parent_span_id: kboot_ddd::clip(psid, 16),
                sampled: (f_lo & 1) != 0,
            };
            return true;
        }
    }
    var fresh_tid: u8[>..] = [];
    http_random_hex(16, fresh_tid);
    ctx_out = TraceContext {
        trace_id: kboot_ddd::clip(fresh_tid[..], 32),
        span_id: kboot_ddd::clip(child_span[..], 16),
        parent_span_id: "",
        sampled: true,
    };
    return false;
}

fn traceparent_format(ctx: const TraceContext&, out: u8[>..]&) {
    out.append("00-");
    out.append(ctx.trace_id[..]);
    out.push('-');
    out.append(ctx.span_id[..]);
    out.append(if ctx.sampled { "-01" } else { "-00" });
}

fn resp_set_traceparent(resp: ResponseSync&, ctx: const TraceContext&) {
    var val: u8[>..] = [];
    traceparent_format(ctx, val);
    resp_set_header(resp, "traceparent", val[..]);
}

// Extract and validate Kense OS tenant headers (`X-Kense-Org`, `X-Kense-Project`, `X-Kense-Actor`,
// `X-Kense-Policy-Epoch`, `X-RequestSync-Id`, `Idempotency-Key`) for strict project isolation.
fn req_extract_project_scope(req: const RequestSync&, scope_out: kboot_ddd::ProjectScope&) -> kboot_ddd::DomainError {
    let org = trim(req_header(req, "X-Kense-Org"));
    let proj = trim(req_header(req, "X-Kense-Project"));
    let actor = trim(req_header(req, "X-Kense-Actor"));
    let epoch_s = trim(req_header(req, "X-Kense-Policy-Epoch"));
    let hdr_rid = trim(req_header(req, "X-RequestSync-Id"));
    let idem = trim(req_header(req, "Idempotency-Key"));

    var epoch: i64 = 0;
    if epoch_s.len > 0 {
        let parsed, ok = parse_int(epoch_s, 10);
        if !ok || parsed < 0 {
            return kboot_ddd::err_validation("X-Kense-Policy-Epoch", "policy epoch must be a non-negative integer");
        }
        epoch = parsed;
    }

    var rid_buf: u8[>..] = [];
    if hdr_rid.len > 0 {
        rid_buf.append(hdr_rid);
    } else {
        let eid = kboot_ddd::entity_id_new("req");
        rid_buf.append(eid.raw[..]);
    }

    let s = kboot_ddd::project_scope_new(org, proj, actor, epoch, rid_buf[..], idem);
    let ve = kboot_ddd::project_scope_validate(s);
    if kboot_ddd::is_err(ve) { return ve; }
    scope_out = s;
    return kboot_ddd::ok_err();
}

fn resp_set_project_headers(resp: ResponseSync&, scope: const kboot_ddd::ProjectScope&) {
    resp_set_header(resp, "X-Kense-Org", scope.org_id[..]);
    resp_set_header(resp, "X-Kense-Project", scope.project_id[..]);
    var ep: u8[>..] = [];
    format(ep, scope.policy_epoch);
    resp_set_header(resp, "X-Kense-Policy-Epoch", ep[..]);
    if scope.request_id.len > 0 {
        resp_set_header(resp, "X-RequestSync-Id", scope.request_id[..]);
    }
}

// Send an SSE event with an explicit event ID (for STK-20 cursor-resumable Last-Event-ID streams).
fn sse_send_with_id(sock: i64, event_id: const u8[:], event_name: const u8[:], data: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    if event_id.len > 0 {
        frame.append("id: ");
        frame.append(event_id);
        frame.push('\n');
    }
    if event_name.len > 0 {
        frame.append("event: ");
        frame.append(event_name);
        frame.push('\n');
    }
    var pos: i64 = 0;
    while pos <= data.len {
        let nl = find(data[pos..], "\n");
        let end = if nl < 0 { data.len } else { pos + nl };
        frame.append("data: ");
        frame.append(data[pos..end]);
        frame.push('\n');
        if nl < 0 { break; }
        pos = end + 1;
    }
    frame.push('\n');
    return net::write_all(sock, frame[..]);
}

// ---------------------------------------------------------------------------
// Pure-K RFC 8446 TLS 1.3 + mTLS Server/Client & Double-Buffered Live Cert Store
// (Formally verified by specs/tla/TlsCertRotation.tla)
// ---------------------------------------------------------------------------

const TLS_SLOT_CERT_MAX: i64 = 2048;
const TLS_SLOT_KEY_MAX:  i64 = 128;
const TLS_SLOT_CA_MAX:   i64 = 2048;
const TLS_SLOT_STRIDE:   i64 = 4248; // 24 (3*i64 lens) + 2048 + 128 + 2048
const TLS_STORE_BYTES:   i64 = 8520; // 24 (mu, active, gen) + 2 * 4248

struct TlsCertStore {
    ptr: u64 = 0,
}

// Generate an ephemeral self-signed P-256 CA + Leaf X.509v3 certificate pair (DER + 121B SEC1 key).
fn tls_generate_self_signed_pki(cn: const u8[:], org: const u8[:], valid_sec: i64,
                                ca_cert_der: u8[>..]&, ca_key_sec1: u8[>..]&,
                                srv_cert_der: u8[>..]&, srv_key_sec1: u8[>..]&) -> bool {
    ca_cert_der.clear(); ca_key_sec1.clear();
    srv_cert_der.clear(); srv_key_sec1.clear();
    let now_s = kboot_ddd::now_ms() / 1000;
    let nb = now_s - 60;
    let na = now_s + (if valid_sec > 60 { valid_sec } else { 86400 });

    var ca_k: u8[121] = [0; 121];
    if !crypto::p256_keygen_sec1(ca_k[..]) { return false; }
    if !tls::x509_create_cert_p256("kboot-root-ca", org, "kboot-root-ca", org,
                                   ca_k[56..121], ca_k[..], true, nb, na, ca_cert_der) {
        return false;
    }
    ca_key_sec1.append(ca_k[..]);

    var srv_k: u8[121] = [0; 121];
    if !crypto::p256_keygen_sec1(srv_k[..]) { return false; }
    if !tls::x509_create_cert_p256(cn, org, "kboot-root-ca", org,
                                   srv_k[56..121], ca_k[..], false, nb, na, srv_cert_der) {
        return false;
    }
    srv_key_sec1.append(srv_k[..]);
    return true;
}

// Issue a P-256 mTLS client leaf certificate signed by `ca_key_sec1` / `ca_cert_der`.
fn tls_issue_client_cert(client_cn: const u8[:], client_org: const u8[:],
                         ca_cert_der: const u8[:], ca_key_sec1: const u8[:], valid_sec: i64,
                         cli_cert_der: u8[>..]&, cli_key_sec1: u8[>..]&) -> bool {
    cli_cert_der.clear(); cli_key_sec1.clear();
    if ca_cert_der.len < 64 || ca_key_sec1.len != 121 { return false; }
    var t0: i64 = 0; var t1: i64 = 0;
    var sig: u8[>..] = []; var pubk: u8[>..] = []; var ser: u8[>..] = [];
    var issuer_cn: u8[>..] = []; var issuer_org: u8[>..] = [];
    if !tls::x509_parse_p256(ca_cert_der, t0, t1, sig, pubk, ser, issuer_cn, issuer_org) {
        return false;
    }
    var ck: u8[121] = [0; 121];
    if !crypto::p256_keygen_sec1(ck[..]) { return false; }
    let now_s = kboot_ddd::now_ms() / 1000;
    let nb = now_s - 60;
    let na = now_s + (if valid_sec > 60 { valid_sec } else { 86400 });
    if !tls::x509_create_cert_p256(client_cn, client_org, issuer_cn[..], issuer_org[..],
                                   ck[56..121], ca_key_sec1, false, nb, na, cli_cert_der) {
        return false;
    }
    cli_key_sec1.append(ck[..]);
    return true;
}

// Cryptographically validate that `cert_der` matches `key_sec1` (and optional `ca_der` parses cleanly).
fn tls_validate_pair(cert_der: const u8[:], key_sec1: const u8[:], ca_der: const u8[:]) -> bool {
    if cert_der.len < 64 || cert_der.len > TLS_SLOT_CERT_MAX || key_sec1.len != 121 || ca_der.len > TLS_SLOT_CA_MAX {
        return false;
    }
    var t0: i64 = 0; var t1: i64 = 0;
    var sig: u8[>..] = []; var cert_pub: u8[>..] = []; var ser: u8[>..] = [];
    var cn: u8[>..] = []; var org: u8[>..] = [];
    if !tls::x509_parse_p256(cert_der, t0, t1, sig, cert_pub, ser, cn, org) || cert_pub.len != 65 {
        return false;
    }
    var derived: u8[65] = [0; 65];
    if !crypto::p256_public_from_secret(key_sec1[7..39], derived[..]) {
        return false;
    }
    if derived[..] != cert_pub[..] || derived[..] != key_sec1[56..121] {
        return false;
    }
    if ca_der.len > 0 {
        var ct0: i64 = 0; var ct1: i64 = 0;
        var csig: u8[>..] = []; var cpub: u8[>..] = []; var cser: u8[>..] = [];
        var ccn: u8[>..] = []; var corg: u8[>..] = [];
        if !tls::x509_parse_p256(ca_der, ct0, ct1, csig, cpub, cser, ccn, corg) {
            return false;
        }
    }
    return true;
}

fn tls_slot_base(store_ptr: u64, slot_idx: i64) -> u64 {
    return store_ptr + 24 + ((slot_idx as u64) * (TLS_SLOT_STRIDE as u64));
}

fn tls_write_slot(store_ptr: u64, slot_idx: i64,
                  cert_der: const u8[:], key_sec1: const u8[:], ca_der: const u8[:]) {
    let base = tls_slot_base(store_ptr, slot_idx);
    ffi::store_i64(base + 0, cert_der.len);
    ffi::store_i64(base + 8, key_sec1.len);
    ffi::store_i64(base + 16, ca_der.len);
    let _ = ffi::write_bytes(base + 24, cert_der);
    let _ = ffi::write_bytes(base + 24 + (TLS_SLOT_CERT_MAX as u64), key_sec1);
    if ca_der.len > 0 {
        let _ = ffi::write_bytes(base + 24 + (TLS_SLOT_CERT_MAX as u64) + (TLS_SLOT_KEY_MAX as u64), ca_der);
    }
}

// Initialize a thread-safe double-buffered certificate store (fails closed if cert/key mismatch).
fn tls_store_init(cert_der: const u8[:], key_sec1: const u8[:], ca_der: const u8[:] = "") -> TlsCertStore {
    if !tls_validate_pair(cert_der, key_sec1, ca_der) {
        return TlsCertStore { .. };
    }
    let ptr = ffi::alloc(TLS_STORE_BYTES);
    if ptr == 0 { return TlsCertStore { .. }; }
    let mu = ffi::mutex_new();
    if mu == 0 {
        ffi::free(ptr);
        return TlsCertStore { .. };
    }
    ffi::store_u64(ptr + 0, mu);
    ffi::store_i64(ptr + 8, 0);  // active slot = 0
    ffi::store_i64(ptr + 16, 1); // generation = 1
    tls_write_slot(ptr, 0, cert_der, key_sec1, ca_der);
    return TlsCertStore { ptr: ptr };
}

// Atomically rotate certificate/key into the inactive slot, validate BEFORE flipping, and bump generation.
// On any validation error, returns false without touching the active slot.
fn tls_store_rotate(store: const TlsCertStore&, cert_der: const u8[:],
                    key_sec1: const u8[:], ca_der: const u8[:] = "") -> bool {
    if store.ptr == 0 { return false; }
    if !tls_validate_pair(cert_der, key_sec1, ca_der) {
        return false;
    }
    let mu = ffi::load_u64(store.ptr + 0);
    ffi::mutex_lock(mu);
    let cur = ffi::load_i64(store.ptr + 8);
    let next_slot: i64 = if cur == 0 { 1 } else { 0 };
    tls_write_slot(store.ptr, next_slot, cert_der, key_sec1, ca_der);
    ffi::store_i64(store.ptr + 8, next_slot);
    let g = ffi::load_i64(store.ptr + 16);
    ffi::store_i64(store.ptr + 16, g + 1);
    ffi::mutex_unlock(mu);
    return true;
}

// Take a consistent, lock-protected snapshot of the currently active (cert, key, ca, generation).
fn tls_store_snapshot(store: const TlsCertStore&, cert_out: u8[>..]&, key_out: u8[>..]&,
                      ca_out: u8[>..]&, gen_out: i64&) -> bool {
    cert_out.clear(); key_out.clear(); ca_out.clear(); gen_out = 0;
    if store.ptr == 0 { return false; }
    let mu = ffi::load_u64(store.ptr + 0);
    ffi::mutex_lock(mu);
    let cur = ffi::load_i64(store.ptr + 8);
    let g = ffi::load_i64(store.ptr + 16);
    let base = tls_slot_base(store.ptr, cur);
    let clen = ffi::load_i64(base + 0);
    let klen = ffi::load_i64(base + 8);
    let calen = ffi::load_i64(base + 16);
    var ok = (clen >= 64 && clen <= TLS_SLOT_CERT_MAX && klen == 121 && calen >= 0 && calen <= TLS_SLOT_CA_MAX);
    if ok {
        ok = ffi::bytes(base + 24, clen, cert_out) &&
             ffi::bytes(base + 24 + (TLS_SLOT_CERT_MAX as u64), klen, key_out);
        if ok && calen > 0 {
            ok = ffi::bytes(base + 24 + (TLS_SLOT_CERT_MAX as u64) + (TLS_SLOT_KEY_MAX as u64), calen, ca_out);
        }
    }
    ffi::mutex_unlock(mu);
    if !ok {
        cert_out.clear(); key_out.clear(); ca_out.clear();
        return false;
    }
    gen_out = g;
    return true;
}

fn tls_store_gen(store: const TlsCertStore&) -> i64 {
    if store.ptr == 0 { return 0; }
    let mu = ffi::load_u64(store.ptr + 0);
    ffi::mutex_lock(mu);
    let g = ffi::load_i64(store.ptr + 16);
    ffi::mutex_unlock(mu);
    return g;
}

fn tls_store_free(store: TlsCertStore&) {
    if store.ptr == 0 { return; }
    let mu = ffi::load_u64(store.ptr + 0);
    // Wipe private key slots before releasing heap memory
    for s in 2 {
        let kbase = tls_slot_base(store.ptr, s) + 24 + (TLS_SLOT_CERT_MAX as u64);
        for i in TLS_SLOT_KEY_MAX { ffi::store_u8(kbase + (i as u64), 0); }
    }
    if mu != 0 { ffi::mutex_free(mu); }
    ffi::free(store.ptr);
    store.ptr = 0;
}

// Synchronous Pure-K RFC 8446 TLS 1.3 Server Handshake (enforces mTLS when `ca_der` is non-empty).
fn tls_server_handshake_mtls(fd: i64, store: const TlsCertStore&, ch: tls::Channel&,
                             client_cn: u8[>..]&, client_org: u8[>..]&,
                             cert_gen_out: i64&, timeout_ms: i32 = 10000) -> bool {
    var cert: u8[>..] = []; var key: u8[>..] = []; var ca: u8[>..] = [];
    if !tls_store_snapshot(store, cert, key, ca, cert_gen_out) { return false; }
    var local_ch = tls::Channel { .. };
    var cn: u8[>..] = []; var org: u8[>..] = [];
    var ok = false;
    task_scope(tls::server_handshake_async(fd, cert[..], key[..], ca[..], local_ch, cn, org, timeout_ms)) { scope =>
        ok = scope.join(0);
    }
    secure_zero(key[..]);
    if !ok { return false; }
    ch = local_ch;
    client_cn.clear(); client_cn.append(cn[..]);
    client_org.clear(); client_org.append(org[..]);
    return true;
}

// Serve a single HTTP/1.1 request over an accepted Pure-K RFC 8446 TLS 1.3 (+ optional mTLS) TCP socket.
// Populates `X-Kboot-Mtls-Cn`, `X-Kboot-Mtls-Org`, and `X-Kboot-Tls-Gen` on the RequestSync for handlers.
fn tls_serve_http_once<Handler>(peer: i64, store: const TlsCertStore&, timeout_ms: i32 = 5000) -> bool {
    let _ = net::set_timeout(peer, timeout_ms, timeout_ms);
    var ch = tls::Channel { .. };
    var c_cn: u8[>..] = []; var c_org: u8[>..] = [];
    var gen: i64 = 0;
    if !tls_server_handshake_mtls(peer, store, ch, c_cn, c_org, gen, timeout_ms) {
        return false;
    }
    defer { let _ = tls::shutdown(peer, ch); }

    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    loop {
        let rel = find(raw[..], "\r\n\r\n");
        if rel >= 0 { hdr_end = rel; break; }
        if raw.len > 65536 { return false; }
        var chunk: u8[>..] = [];
        if !tls::receive(peer, ch, chunk) || chunk.len == 0 { return false; }
        raw.append(chunk[..]);
    }

    var req = RequestSync { sock: peer, .. };
    let head = raw[..hdr_end];
    let first_nl = find(head, "\r\n");
    let req_line = if first_nl < 0 { head } else { head[..first_nl] };
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return false; }
    req.method = kboot_ddd::clip(req_line[..sp1], 15);
    let r2 = req_line[sp1 + 1..];
    let sp2 = find(r2, " ");
    let target = if sp2 < 0 { r2 } else { r2[..sp2] };
    req.raw_target = kboot_ddd::clip(target, 1023);
    let qm = find(target, "?");
    if qm >= 0 {
        req.path = kboot_ddd::clip(target[..qm], 511);
        req.query = kboot_ddd::clip(target[qm + 1..], 511);
    } else {
        req.path = kboot_ddd::clip(target, 511);
    }

    var content_len: i64 = 0;
    if first_nl >= 0 {
        var pos = first_nl + 2;
        while pos < head.len {
            let nl = find(head[pos..], "\r\n");
            let end = if nl < 0 { head.len } else { pos + nl };
            let line = head[pos..end];
            let col = find(line, ":");
            if col > 0 {
                let hk = trim(line[..col]);
                let hv = trim(line[col + 1..]);
                req.headers.push(HeaderKV {
                    name: kboot_ddd::clip(hk, 63),
                    value: kboot_ddd::clip(hv, 255),
                });
                if eq_fold(hk, "Content-Length") {
                    let cl, cok = parse_int(hv, 10);
                    if cok && cl > 0 { content_len = cl; }
                }
            }
            if nl < 0 { break; }
            pos = end + 2;
        }
    }
    if c_cn.len > 0 {
        req.headers.push(HeaderKV { name: "X-Kboot-Mtls-Cn", value: kboot_ddd::clip(c_cn[..], 255) });
    }
    if c_org.len > 0 {
        req.headers.push(HeaderKV { name: "X-Kboot-Mtls-Org", value: kboot_ddd::clip(c_org[..], 255) });
    }
    var gs: u8[>..] = []; format(gs, gen);
    req.headers.push(HeaderKV { name: "X-Kboot-Tls-Gen", value: kboot_ddd::clip(gs[..], 255) });

    let body_start = hdr_end + 4;
    if content_len > 0 && content_len <= 1048576 {
        while raw.len - body_start < content_len {
            var chunk: u8[>..] = [];
            if !tls::receive(peer, ch, chunk) || chunk.len == 0 { break; }
            raw.append(chunk[..]);
        }
        let avail = raw.len - body_start;
        let take = if avail > content_len { content_len } else { avail };
        if take > 0 { req.body.append(raw[body_start..body_start + take]); }
    }

    var resp = ResponseSync { .. };
    Handler(req, resp);

    var wire: u8[>..] = [];
    if resp.streamed { return true; }
    append_response_wire_opts(resp, false, req.method[..] == "HEAD", wire);
    return tls::send(peer, ch, wire[..]);
}

// Pure-K RFC 8446 TLS 1.3 (+ optional mTLS) HTTPS Client RequestSync.
fn tls_client_http_request(host: const u8[:], port: i32, sni_host: const u8[:],
                           ca_cert_der: const u8[:], client_cert_der: const u8[:],
                           client_key_sec1: const u8[:], method: const u8[:], target: const u8[:],
                           content_type: const u8[:], extra_headers: const u8[:], body: const u8[:],
                           timeout_ms: i32, resp_headers: u8[>..]&, resp_body: u8[>..]&) -> i32 {
    resp_headers.clear(); resp_body.clear();
    let sock = net::connect_tcp(host, port, timeout_ms);
    if sock <= 0 { return -2; }
    defer net::close(sock);
    let _ = net::set_timeout(sock, timeout_ms, timeout_ms);

    var ch = tls::Channel { .. };
    let eff_sni = if sni_host.len > 0 { sni_host } else { host };
    if !tls::client_handshake(sock, eff_sni, ca_cert_der, ch, client_cert_der, client_key_sec1) {
        return -3; // TLS / mTLS handshake rejected
    }
    defer { let _ = tls::shutdown(sock, ch); }

    var req: u8[>..] = [];
    format(req, method, " ", target, " HTTP/1.1\r\nHost: ", eff_sni, "\r\nConnection: close\r\n");
    if content_type.len > 0 { format(req, "Content-Type: ", content_type, "\r\n"); }
    if body.len > 0 || method == "POST" || method == "PUT" {
        format(req, "Content-Length: ", body.len, "\r\n");
    }
    if extra_headers.len > 0 {
        req.append(extra_headers);
        if !ends_with(extra_headers, "\r\n") { req.append("\r\n"); }
    }
    req.append("\r\n");
    if body.len > 0 { req.append(body); }
    if !tls::send(sock, ch, req[..]) { return -1; }

    var raw: u8[>..] = [];
    loop {
        var chunk: u8[>..] = [];
        if !tls::receive(sock, ch, chunk) { break; }
        if chunk.len == 0 { break; }
        raw.append(chunk[..]);
        if raw.len > 4194304 { break; }
    }
    let hdr_end = find(raw[..], "\r\n\r\n");
    if hdr_end < 0 { return -1; }
    let st_end = find(raw[..hdr_end], "\r\n");
    let st_line = if st_end < 0 { raw[..hdr_end] } else { raw[..st_end] };
    if !starts_with(st_line, "HTTP/1.") { return -1; }
    let sp1 = find(st_line, " ");
    if sp1 < 0 { return -1; }
    let rest = trim(st_line[sp1 + 1..]);
    let sp2 = find(rest, " ");
    let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
    let code, ok = parse_int(code_s, 10);
    if !ok || code < 100 || code > 599 { return -1; }
    if st_end >= 0 && st_end + 2 <= hdr_end {
        resp_headers.append(raw[st_end + 2..hdr_end]);
    }
    if hdr_end + 4 < raw.len {
        resp_body.append(raw[hdr_end + 4..]);
    }
    return code as! i32;
}

// ---------------------------------------------------------------------------
// Spring Actuator-Grade Ops Endpoints: /healthz, /readyz, /metrics, /_kboot/diagnostics
// ---------------------------------------------------------------------------

fn ops_ct_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff = diff | (a[i] ^ b[i]); }
    return diff == 0;
}

// Handle standard Kense OS / Actuator operational endpoints. Returns true if the path was handled.
// `/_kboot/diagnostics` requires a non-empty `ops_token` matched via `Authorization: Bearer <token>`.
fn handle_ops_endpoint(req: const RequestSync&, resp: ResponseSync&, service_name: const u8[:],
                       version: const u8[:], ready: bool, ops_token: const u8[:],
                       cfg: const kboot_config::Config&, m: const kboot_config::Metrics&) -> bool {
    let p = req.path[..];
    if p == "/healthz" {
        var out: u8[>..] = [];
        out.append("{\"status\":\"ok\",\"service\":");
        json::format_string(out, service_name);
        out.append(",\"version\":");
        json::format_string(out, version);
        out.push('}');
        resp_json(resp, 200, out[..]);
        return true;
    }
    if p == "/readyz" {
        var out: u8[>..] = [];
        out.append(if ready { "{\"status\":\"ready\",\"service\":" } else { "{\"status\":\"not_ready\",\"service\":" });
        json::format_string(out, service_name);
        out.push('}');
        resp_json(resp, if ready { 200 } else { 503 }, out[..]);
        return true;
    }
    if p == "/metrics" {
        var prom: u8[>..] = [];
        kboot_config::metrics_render_prometheus(m, prom);
        resp.content_type = "text/plain; version=0.0.4; charset=utf-8";
        resp.status = 200;
        resp.body.clear();
        resp.body.append(prom[..]);
        resp.handled = true;
        return true;
    }
    if p == "/_kboot/diagnostics" {
        if ops_token.len == 0 {
            resp_json(resp, 403, "{\"error\":\"diagnostics_disabled\"}");
            return true;
        }
        let auth = req_header(req, "Authorization");
        var expected: u8[>..] = [];
        format(expected, "Bearer ", ops_token);
        if !ops_ct_eq(auth, expected[..]) {
            resp_json(resp, 401, "{\"error\":\"unauthorized\"}");
            return true;
        }
        var snap: u8[>..] = [];
        kboot_config::diagnostics_snapshot_json(service_name, version, cfg, m, snap);
        resp_json(resp, 200, snap[..]);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Compile-Time TypeScript SDK Codegen, Interactive OpenAPI Docs,
// HTTP Byte-Range (206/416/304) & MockMvc-Style In-Process TestClient
// ---------------------------------------------------------------------------

fn ts_emit_route_method(out: u8[>..]&, method_upper: const u8[:], path: const u8[:], name: const u8[:]) {
    var params: u8[..63][>..<] = [];
    var pos: i64 = 0;
    while pos < path.len {
        let p_c = find(path[pos..], ":");
        let p_b = find(path[pos..], "{");
        var hit: i64 = -1;
        var is_b = false;
        if p_c >= 0 && (p_b < 0 || p_c < p_b) { hit = pos + p_c; }
        else if p_b >= 0 { hit = pos + p_b; is_b = true; }
        if hit < 0 { break; }
        let start = hit + 1;
        var ep = start;
        while ep < path.len && path[ep] != '/' && path[ep] != '}' { ep += 1; }
        if ep > start { params.push(kboot_ddd::clip(path[start..ep], 63)); }
        pos = if is_b && ep < path.len && path[ep] == '}' { ep + 1 } else { ep };
    }
    let has_body = (method_upper == "POST" || method_upper == "PUT" || method_upper == "PATCH");
    format(out, "  async ", name, "(");
    for i in params.len {
        if i > 0 { out.append(", "); }
        format(out, params[i][..], ": string");
    }
    if has_body {
        if params.len > 0 { out.append(", "); }
        out.append("body?: unknown");
    }
    out.append("): Promise<ResponseSync> {\n    const url = `${this.baseUrl}");
    // Interpolate :param / {param} into JS template literal
    var i: i64 = 0;
    while i < path.len {
        if path[i] == ':' {
            var ep = i + 1;
            while ep < path.len && path[ep] != '/' { ep += 1; }
            format(out, "${encodeURIComponent(", path[i + 1..ep], ")}");
            i = ep;
        } else if path[i] == '{' {
            var ep = i + 1;
            while ep < path.len && path[ep] != '}' { ep += 1; }
            format(out, "${encodeURIComponent(", path[i + 1..ep], ")}");
            i = if ep < path.len { ep + 1 } else { ep };
        } else {
            out.push(path[i]);
            i += 1;
        }
    }
    format(out, "`;\n    return this.request(\"", method_upper, "\", url",
           if has_body { ", body" } else { "" }, ");\n  }\n");
}

// Generate a zero-dependency typed TypeScript fetch SDK client directly from compile-time route decorators.
fn openapi_ts_sdk(client_name: const u8[:], out: u8[>..]&) {
    let cname = if client_name.len > 0 { client_name } else { "KBootClient" };
    format(out,
        "// Auto-generated by KBoot compile-time OpenAPI 3.1 route reflection\n",
        "export class ", cname, " {\n",
        "  constructor(private baseUrl: string, private token?: string) {}\n",
        "  private async request(method: string, url: string, body?: unknown): Promise<ResponseSync> {\n",
        "    const headers: Record<string, string> = { \"Accept\": \"application/json\" };\n",
        "    if (this.token) headers[\"Authorization\"] = `Bearer ${this.token}`;\n",
        "    if (body !== undefined) headers[\"Content-Type\"] = \"application/json\";\n",
        "    return fetch(url, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });\n",
        "  }\n"
    );
    const for <N, F, M> in decorated<Get, namespace kboot_routes> { ts_emit_route_method(out, "GET", M.path, N); }
    const for <N, F, M> in decorated<Post, namespace kboot_routes> { ts_emit_route_method(out, "POST", M.path, N); }
    const for <N, F, M> in decorated<Put, namespace kboot_routes> { ts_emit_route_method(out, "PUT", M.path, N); }
    const for <N, F, M> in decorated<Patch, namespace kboot_routes> { ts_emit_route_method(out, "PATCH", M.path, N); }
    const for <N, F, M> in decorated<Delete, namespace kboot_routes> { ts_emit_route_method(out, "DELETE", M.path, N); }
    const for <N, F, M> in decorated<Route, namespace kboot_routes> {
        if M.method != "*" { ts_emit_route_method(out, M.method, M.path, N); }
    }
    out.append("}\n");
}

// Serve `/openapi.json`, interactive `/docs` HTML viewer, and live `/sdk.ts` TypeScript client.
fn handle_openapi_endpoints(req: const RequestSync&, resp: ResponseSync&,
                            title: const u8[:], version: const u8[:],
                            client_name: const u8[:] = "KBootClient") -> bool {
    let p = req.path[..];
    if p == "/openapi.json" {
        var spec: u8[>..] = [];
        openapi_json(title, version, spec);
        resp_json(resp, 200, spec[..]);
        return true;
    }
    if p == "/sdk.ts" {
        var sdk: u8[>..] = [];
        openapi_ts_sdk(client_name, sdk);
        resp.content_type = "text/typescript; charset=utf-8";
        resp.status = 200;
        resp.body.clear();
        resp.body.append(sdk[..]);
        resp.handled = true;
        return true;
    }
    if p == "/docs" {
        var html: u8[>..] = [];
        format(html,
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>", title,
            " — API Docs</title><style>body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem}pre{background:#111;color:#eee;padding:1rem;border-radius:8px;overflow:auto}</style></head>",
            "<body><h1>", title, " <code>", version,
            "</code></h1><p><a href=\"/openapi.json\">OpenAPI 3.1 JSON</a> · <a href=\"/sdk.ts\">TypeScript SDK</a></p>",
            "<pre id=\"spec\">Loading /openapi.json...</pre>",
            "<script>fetch('/openapi.json').then(r=>r.json()).then(d=>document.getElementById('spec').textContent=JSON.stringify(d,null,2));</script></body></html>"
        );
        resp.content_type = "text/html; charset=utf-8";
        resp.status = 200;
        resp.body.clear();
        resp.body.append(html[..]);
        resp.handled = true;
        return true;
    }
    return false;
}

// Serve byte payload with RFC 9110 ETag (`304 Not Modified`) and Byte-Range (`206 Partial Content` / `416`).
fn resp_serve_bytes_range(req: const RequestSync&, resp: ResponseSync&,
                          content_type: const u8[:], data: const u8[:], etag: const u8[:]) {
    resp_set_header(resp, "Accept-Ranges", "bytes");
    if etag.len > 0 {
        resp_set_header(resp, "ETag", etag);
        let inm = trim(req_header(req, "If-None-Match"));
        if inm.len > 0 && inm == etag {
            resp.status = 304;
            resp.body.clear();
            resp.handled = true;
            return;
        }
    }
    let rng = trim(req_header(req, "Range"));
    if rng.len == 0 || !starts_with(rng, "bytes=") {
        resp.status = 200;
        resp.content_type = kboot_ddd::clip(content_type, 127);
        resp.body.clear();
        resp.body.append(data);
        resp.handled = true;
        return;
    }
    let spec = trim(rng[6..]);
    let dash = find(spec, "-");
    if dash < 0 || data.len == 0 || find(spec, ",") >= 0 {
        var cr: u8[>..] = []; format(cr, "bytes */", data.len);
        resp_set_header(resp, "Content-Range", cr[..]);
        resp.status = 416;
        resp.body.clear();
        resp.handled = true;
        return;
    }
    let left = trim(spec[..dash]);
    let right = trim(spec[dash + 1..]);
    var start: i64 = 0;
    var end_idx: i64 = data.len - 1;
    var valid = true;
    if left.len == 0 {
        // Suffix range: bytes=-N
        let suf, sok = parse_int(right, 10);
        if !sok || suf <= 0 { valid = false; }
        else {
            start = if suf >= data.len { 0 } else { data.len - suf };
            end_idx = data.len - 1;
        }
    } else {
        let s, sok = parse_int(left, 10);
        if !sok || s < 0 || s >= data.len { valid = false; }
        else {
            start = s;
            if right.len > 0 {
                let e, eok = parse_int(right, 10);
                if !eok || e < start { valid = false; }
                else { end_idx = if e >= data.len { data.len - 1 } else { e }; }
            }
        }
    }
    if !valid || start > end_idx || end_idx >= data.len {
        var cr: u8[>..] = []; format(cr, "bytes */", data.len);
        resp_set_header(resp, "Content-Range", cr[..]);
        resp.status = 416;
        resp.body.clear();
        resp.handled = true;
        return;
    }
    var cr: u8[>..] = [];
    format(cr, "bytes ", start, "-", end_idx, "/", data.len);
    resp_set_header(resp, "Content-Range", cr[..]);
    resp.status = 206;
    resp.content_type = kboot_ddd::clip(content_type, 127);
    resp.body.clear();
    resp.body.append(data[start..end_idx + 1]);
    resp.handled = true;
}

// MockMvc-style in-process RequestSync initializer and assertion helper for declarative HTTP tests.
fn test_req_init(req: RequestSync&, method: const u8[:], target: const u8[:], body: const u8[:], bearer: const u8[:] = "") {
    req_reset(req);
    req.method = kboot_ddd::clip(method, 15);
    req.raw_target = kboot_ddd::clip(target, 1023);
    let qm = find(target, "?");
    if qm >= 0 {
        req.path = kboot_ddd::clip(target[..qm], 511);
        req.query = kboot_ddd::clip(target[qm + 1..], 511);
    } else {
        req.path = kboot_ddd::clip(target, 511);
    }
    if body.len > 0 {
        req.body.append(body);
        req.headers.push(HeaderKV { name: "Content-Type", value: "application/json" });
    }
    if bearer.len > 0 {
        var auth: u8[>..] = [];
        format(auth, "Bearer ", bearer);
        req.headers.push(HeaderKV { name: "Authorization", value: kboot_ddd::clip(auth[..], 255) });
    }
}

fn test_dispatch_assert<Handler>(req: const RequestSync&, expect_status: i32,
                                 must_contain: const u8[:], resp_out: ResponseSync&) -> bool {
    resp_out.status = 200;
    resp_out.headers.clear();
    resp_out.body.clear();
    resp_out.handled = false;
    Handler(req, resp_out);
    if resp_out.status != expect_status { return false; }
    if must_contain.len > 0 && find(resp_out.body[..], must_contain) < 0 { return false; }
    return true;
}

// ---------------------------------------------------------------------------
// P2/P3: Full-Stack Observability Middleware (`obs_wrap_handler`),
// OpenAI-Compatible SSE Streaming Server & Client (`http_post_sse_stream`),
// and Lightweight TCP Transport Helpers for Mesh SMTP
// ---------------------------------------------------------------------------

fn tcp_connect(host: const u8[:], port: i32, timeout_ms: i32) -> i64 {
    let s = net::connect_tcp(host, port, timeout_ms);
    if s > 0 { let _ = net::set_timeout(s, timeout_ms, timeout_ms); }
    return s;
}
fn tcp_write_all(sock: i64, data: const u8[:]) -> bool { return net::write_all(sock, data); }
fn tcp_read(sock: i64, out: u8[>..]&, max_bytes: i64) -> i64 { return net::read(sock, out, max_bytes); }
fn tcp_close(sock: i64) { net::close(sock); }

// Auto-instrument an HTTP handler: extracts W3C traceparent, records latency histogram + metrics + OTLP span,
// echoes `traceparent` on response, and formats an MDC JSON log line into `log_line_out`.
fn obs_wrap_handler<Handler>(req: const RequestSync&, resp: ResponseSync&, service: const u8[:],
                             logger: const kboot_config::Logger&, hist: kboot_config::LatencyHist&,
                             metrics: kboot_config::Metrics&, batcher: kboot_config::OtlpBatcher&,
                             log_line_out: u8[>..]&) {
    var tctx = TraceContext { .. };
    let _ = req_extract_traceparent(req, tctx);
    let t0 = time_ns();
    Handler(req, resp);
    let t1 = time_ns();
    let dur_us = if t1 > t0 { (t1 - t0) / 1000 } else { 0 };
    resp_set_traceparent(resp, tctx);

    kboot_config::hist_observe_us(hist, dur_us);
    kboot_config::metric_inc(metrics, "http_requests_total", 1);
    if resp.status >= 500 { kboot_config::metric_inc(metrics, "http_errors_5xx_total", 1); }

    var sname: u8[>..] = [];
    format(sname, req.method[..], " ", req.path[..]);
    var st_s: u8[>..] = [];
    format(st_s, resp.status);
    let _ = kboot_config::otlp_batch_add(batcher, kboot_config::OtlpSpan {
        trace_id: kboot_ddd::clip(tctx.trace_id[..], 32),
        span_id: kboot_ddd::clip(tctx.span_id[..], 16),
        parent_span_id: kboot_ddd::clip(tctx.parent_span_id[..], 16),
        name: kboot_ddd::clip(sname[..], 63),
        service: kboot_ddd::clip(service, 63),
        start_ns: t0,
        end_ns: t1,
        status_code: if resp.status >= 500 { 2 } else { 1 },
        attr_key: "http.status_code",
        attr_val: kboot_ddd::clip(st_s[..], 127),
    });

    let mdc = kboot_config::MdcContext {
        trace_id: kboot_ddd::clip(tctx.trace_id[..], 32),
        span_id: kboot_ddd::clip(tctx.span_id[..], 16),
        org_id: kboot_ddd::clip(req_header(req, "X-Kense-Org"), 63),
        project_id: kboot_ddd::clip(req_header(req, "X-Kense-Project"), 63),
        request_id: kboot_ddd::clip(req_header(req, "X-RequestSync-Id"), 63),
        actor_id: kboot_ddd::clip(req_header(req, "X-Kense-Actor"), 63),
    };
    let lvl = if resp.status >= 500 { kboot_config::LOG_ERROR } else { kboot_config::LOG_INFO };
    let _ = kboot_config::log_mdc_format_json(logger, lvl, mdc, sname[..], "status", st_s[..], log_line_out);
}

// Server-side OpenAI-compatible SSE chunk streaming helpers (for KStack Playground / AI Assistant).
fn sse_begin_stream(sock: i64) -> bool {
    return net::write_all(sock,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n");
}

fn sse_send_openai_chunk(sock: i64, delta_content: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    frame.append("data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":");
    json::format_string(frame, delta_content);
    frame.append("}}]}\n\n");
    return net::write_all(sock, frame[..]);
}

fn sse_send_openai_done(sock: i64) -> bool {
    return net::write_all(sock, "data: [DONE]\n\n");
}

// Live streaming HTTP POST SSE client: invokes `OnData(data_line)` for every `data: ...` frame.
// Returning false from `OnData` immediately closes the TCP socket (instant mid-stream cancellation!).
fn http_post_sse_stream<OnData>(host: const u8[:], port: i32, target: const u8[:],
                                 extra_headers: const u8[:], body: const u8[:],
                                 timeout_ms: i32, status_out: i32&) -> bool {
    status_out = 0;
    let sock = net::connect_tcp(host, port, timeout_ms);
    if sock <= 0 { status_out = -2; return false; }
    defer net::close(sock);
    let _ = net::set_timeout(sock, timeout_ms, timeout_ms);

    var req: u8[>..] = [];
    format(req, "POST ", target, " HTTP/1.1\r\nHost: ", host, ":", port,
           "\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ",
           body.len, "\r\n");
    if extra_headers.len > 0 {
        req.append(extra_headers);
        if !ends_with(extra_headers, "\r\n") { req.append("\r\n"); }
    }
    req.append("\r\n");
    if !net::write_all(sock, req[..]) { return false; }
    if body.len > 0 && !net::write_all(sock, body) { return false; }

    var buf: u8[>..] = [];
    var hdr_end: i64 = -1;
    loop {
        let rel = find(buf[..], "\r\n\r\n");
        if rel >= 0 { hdr_end = rel; break; }
        if buf.len > 65536 { return false; }
        let n = net::read(sock, buf, 4096);
        if n <= 0 { return false; }
    }
    let st_end = find(buf[..hdr_end], "\r\n");
    let st_line = if st_end < 0 { buf[..hdr_end] } else { buf[..st_end] };
    let sp1 = find(st_line, " ");
    if sp1 < 0 { return false; }
    let rest = trim(st_line[sp1 + 1..]);
    let sp2 = find(rest, " ");
    let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
    let code, ok = parse_int(code_s, 10);
    if !ok { return false; }
    status_out = code as! i32;
    if code < 200 || code >= 300 { return false; }

    var stream_buf: u8[>..] = [];
    if hdr_end + 4 < buf.len { stream_buf.append(buf[hdr_end + 4..]); }
    var cursor: i64 = 0;
    loop {
        while cursor < stream_buf.len {
            let nl = find(stream_buf[cursor..], "\n");
            if nl < 0 { break; }
            var line_end = cursor + nl;
            if line_end > cursor && stream_buf[line_end - 1] == '\r' { line_end -= 1; }
            let line = stream_buf[cursor..line_end];
            cursor = cursor + nl + 1;
            if starts_with(line, "data:") {
                let pay = trim(line[5..]);
                if pay == "[DONE]" { return true; }
                if !OnData(pay) { return true; } // Caller requested clean mid-stream cancel!
            }
        }
        if cursor > 0 {
            var rem: u8[>..] = [];
            if cursor < stream_buf.len { rem.append(stream_buf[cursor..]); }
            stream_buf.clear();
            stream_buf.append(rem[..]);
            cursor = 0;
        }
        let n = net::read(sock, stream_buf, 4096);
        if n <= 0 { break; }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Idiomatic K `using` / `dispose()` Resource Handles & Async-First HTTP / TLS 1.3
// (Formally verified by specs/tla/AsyncTaskCancelDispose.tla)
// ---------------------------------------------------------------------------

// C#-style `using` disposable TCP socket handle (`using var sock = await tcp_socket_connect_async(...);`).
// Idempotent: safe across normal exit, early return, and async task cancellation.
struct TcpSocket {
    fd: i64 = -1,
}

fn tcp_socket_wrap(fd: i64) -> TcpSocket {
    return TcpSocket { fd: fd };
}

fn tcp_socket_valid(s: const TcpSocket&) -> bool {
    return s.fd > 0;
}

fn dispose(s: TcpSocket&) {
    if s.fd > 0 {
        net::close(s.fd);
        s.fd = -1;
    }
}

// Make TlsCertStore directly usable with `using var store = tls_store_init(...);`
fn dispose(store: TlsCertStore&) {
    tls_store_free(store);
}

async fn tcp_socket_connect_async(host: const u8[:], port: i32, timeout_ms: i32) -> TcpSocket {
    let fd = await net::connect_tcp_async(host, port, timeout_ms);
    if fd <= 0 { return TcpSocket { fd: -1 }; }
    return TcpSocket { fd: fd };
}

async fn tcp_socket_accept_async(listener_fd: i64, timeout_ms: i32) -> TcpSocket {
    let fd = await net::accept_async(listener_fd, timeout_ms);
    if fd <= 0 { return TcpSocket { fd: -1 }; }
    return TcpSocket { fd: fd };
}

// Fixed-layout (`AK_FIXED`), `using`-disposable Async-First Request & Response structs:
// 100% borrowable across `await` points in `async fn` handlers & `@Get/@Post/...` routes!
// Fast inline buffers (8 KB req / 16 KB resp) avoid heap allocation on 99.9% of requests,
// with automatic heap overflow (`body_ext_ptr`) deterministically freed by `dispose()`.
struct Request {
    method: u8[16] = [0; 16],
    method_len: i32 = 0,
    path: u8[256] = [0; 256],
    path_len: i32 = 0,
    query: u8[256] = [0; 256],
    query_len: i32 = 0,
    remote_ip: u8[64] = [0; 64],
    remote_ip_len: i32 = 0,
    auth: u8[256] = [0; 256],
    auth_len: i32 = 0,
    org_id: u8[64] = [0; 64],
    org_id_len: i32 = 0,
    project_id: u8[64] = [0; 64],
    project_id_len: i32 = 0,
    traceparent: u8[64] = [0; 64],
    traceparent_len: i32 = 0,
    mtls_cn: u8[64] = [0; 64],
    mtls_cn_len: i32 = 0,
    tls_gen: i64 = 0,
    sock: i64 = -1,
    param0: u8[128] = [0; 128],
    param0_len: i32 = 0,
    param_buf: u8[256] = [0; 256],
    param_buf_len: i32 = 0,
    param_k0: i32[8] = [0; 8],
    param_k1: i32[8] = [0; 8],
    param_v0: i32[8] = [0; 8],
    param_v1: i32[8] = [0; 8],
    param_count: i32 = 0,
    raw_hdrs: u8[1024] = [0; 1024],
    raw_hdrs_len: i32 = 0,
    body: u8[2048] = [0; 2048],
    body_len: i32 = 0,
    body_ext_ptr: u64 = 0,
    body_ext_len: i64 = 0,
}

struct Response {
    status: i32 = 200,
    content_type: u8[128] = [0; 128],
    content_type_len: i32 = 0,
    extra_headers: u8[512] = [0; 512],
    extra_headers_len: i32 = 0,
    body: u8[3072] = [0; 3072],
    body_len: i32 = 0,
    body_ext_ptr: u64 = 0,
    body_ext_len: i64 = 0,
    streamed: bool = false,
    handled: bool = false,
}

type AsyncRequest = Request;
type AsyncResponse = Response;

fn dispose(req: Request&) {
    if req.body_ext_ptr != 0 {
        ffi::free(req.body_ext_ptr);
        req.body_ext_ptr = 0;
        req.body_ext_len = 0;
    }
}

fn dispose(resp: Response&) {
    if resp.body_ext_ptr != 0 {
        ffi::free(resp.body_ext_ptr);
        resp.body_ext_ptr = 0;
        resp.body_ext_len = 0;
    }
}

fn async_copy_fixed(dst: u8[:], len_out: i32&, src: const u8[:]) {
    let n = if src.len > dst.len { dst.len } else { src.len };
    for i in n { dst[i] = src[i]; }
    len_out = n as! i32;
}

fn req_set_body(req: Request&, src: const u8[:]) {
    if req.body_ext_ptr != 0 {
        ffi::free(req.body_ext_ptr);
        req.body_ext_ptr = 0;
        req.body_ext_len = 0;
    }
    if src.len <= req.body.len {
        async_copy_fixed(req.body[..], req.body_len, src);
    } else {
        req.body_len = 0;
        let p = ffi::alloc(src.len);
        if p != 0 {
            for i in src.len { ffi::store_u8(p + (i as u64), src[i]); }
            req.body_ext_ptr = p;
            req.body_ext_len = src.len;
        }
    }
}

fn resp_set_body(resp: Response&, src: const u8[:]) {
    if resp.body_ext_ptr != 0 {
        ffi::free(resp.body_ext_ptr);
        resp.body_ext_ptr = 0;
        resp.body_ext_len = 0;
    }
    if src.len <= resp.body.len {
        async_copy_fixed(resp.body[..], resp.body_len, src);
    } else {
        resp.body_len = 0;
        let p = ffi::alloc(src.len);
        if p != 0 {
            for i in src.len { ffi::store_u8(p + (i as u64), src[i]); }
            resp.body_ext_ptr = p;
            resp.body_ext_len = src.len;
        }
    }
}

fn req_body_copy(req: const Request&, out: u8[>..]&) -> i64 {
    out.clear();
    if req.body_ext_ptr != 0 && req.body_ext_len > 0 {
        let _ = ffi::bytes(req.body_ext_ptr, req.body_ext_len, out);
        return out.len;
    }
    if req.body_len > 0 {
        out.append(req.body[..req.body_len]);
    }
    return out.len;
}

fn resp_body_copy(resp: const Response&, out: u8[>..]&) -> i64 {
    out.clear();
    if resp.body_ext_ptr != 0 && resp.body_ext_len > 0 {
        let _ = ffi::bytes(resp.body_ext_ptr, resp.body_ext_len, out);
        return out.len;
    }
    if resp.body_len > 0 {
        out.append(resp.body[..resp.body_len]);
    }
    return out.len;
}

fn method_str(req: const Request&) -> const u8[:] { return req.method[..req.method_len]; }
fn path_str(req: const Request&) -> const u8[:] { return req.path[..req.path_len]; }
fn body_str(req: const Request&) -> const u8[:] { return req.body[..req.body_len]; }

fn req_set_header(req: Request&, name: const u8[:], value: const u8[:]) {
    if eq_fold(name, "Authorization") { async_copy_fixed(req.auth[..], req.auth_len, value); }
    else if eq_fold(name, "X-Kense-Org") { async_copy_fixed(req.org_id[..], req.org_id_len, value); }
    else if eq_fold(name, "X-Kense-Project") { async_copy_fixed(req.project_id[..], req.project_id_len, value); }
    else if eq_fold(name, "traceparent") { async_copy_fixed(req.traceparent[..], req.traceparent_len, value); }
    var cur: u8[>..] = [];
    if req.raw_hdrs_len > 0 { cur.append(req.raw_hdrs[..req.raw_hdrs_len]); }
    format(cur, name, ": ", value, "\r\n");
    async_copy_fixed(req.raw_hdrs[..], req.raw_hdrs_len, cur[..]);
}

fn make_request(method: const u8[:], target: const u8[:], body: const u8[:] = "") -> Request {
    var req = Request { .. };
    async_copy_fixed(req.method[..], req.method_len, method);
    let qm = find(target, "?");
    if qm >= 0 {
        async_copy_fixed(req.path[..], req.path_len, target[..qm]);
        async_copy_fixed(req.query[..], req.query_len, target[qm + 1..]);
    } else {
        async_copy_fixed(req.path[..], req.path_len, target);
    }
    async_copy_fixed(req.remote_ip[..], req.remote_ip_len, "127.0.0.1");
    if body.len > 0 { req_set_body(req, body); }
    return req;
}

fn req_push_param(req: Request&, name: const u8[:], val: const u8[:]) {
    if req.param_count == 0 {
        async_copy_fixed(req.param0[..], req.param0_len, val);
    }
    if req.param_count >= 8 { return; }
    let need = name.len + val.len;
    let cur = req.param_buf_len as i64;
    if cur + need > req.param_buf.len { return; }
    let idx = req.param_count;
    let k0 = cur;
    for i in name.len { req.param_buf[k0 + i] = name[i]; }
    let k1 = k0 + name.len;
    let v0 = k1;
    for i in val.len { req.param_buf[v0 + i] = val[i]; }
    let v1 = v0 + val.len;
    req.param_k0[idx] = k0 as! i32;
    req.param_k1[idx] = k1 as! i32;
    req.param_v0[idx] = v0 as! i32;
    req.param_v1[idx] = v1 as! i32;
    req.param_buf_len = v1 as! i32;
    req.param_count = idx + 1;
}

fn param(req: const Request&, name: const u8[:]) -> const u8[:] {
    for i in req.param_count {
        if req.param_buf[req.param_k0[i]..req.param_k1[i]] == name {
            return req.param_buf[req.param_v0[i]..req.param_v1[i]];
        }
    }
    if name == "0" && req.param0_len > 0 { return req.param0[..req.param0_len]; }
    return "";
}

fn header(req: const Request&, name: const u8[:]) -> const u8[:] {
    if eq_fold(name, "Authorization") && req.auth_len > 0 { return req.auth[..req.auth_len]; }
    if eq_fold(name, "X-Kense-Org") && req.org_id_len > 0 { return req.org_id[..req.org_id_len]; }
    if eq_fold(name, "X-Kense-Project") && req.project_id_len > 0 { return req.project_id[..req.project_id_len]; }
    if eq_fold(name, "traceparent") && req.traceparent_len > 0 { return req.traceparent[..req.traceparent_len]; }
    if req.raw_hdrs_len <= 0 { return ""; }
    let raw = req.raw_hdrs[..req.raw_hdrs_len];
    var pos: i64 = 0;
    while pos < raw.len {
        let nl = find(raw[pos..], "\r\n");
        let end = if nl < 0 { raw.len } else { pos + nl };
        let line = raw[pos..end];
        let col = find(line, ":");
        if col > 0 && eq_fold(trim(line[..col]), name) {
            return trim(line[col + 1..]);
        }
        if nl < 0 { break; }
        pos = end + 2;
    }
    return "";
}

fn bearer_token(req: const Request&) -> const u8[:] {
    let h = trim(header(req, "Authorization"));
    if h.len > 7 && eq_fold(h[..7], "Bearer ") {
        return trim(h[7..]);
    }
    return "";
}

fn query_str(req: const Request&, key: const u8[:]) -> const u8[:] {
    if req.query_len <= 0 { return ""; }
    let qs = req.query[..req.query_len];
    var pos: i64 = 0;
    while pos < qs.len {
        let amp = find(qs[pos..], "&");
        let end = if amp < 0 { qs.len } else { pos + amp };
        let pair = qs[pos..end];
        let eq = find(pair, "=");
        if eq > 0 && pair[..eq] == key {
            return pair[eq + 1..];
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    return "";
}

fn query_int(req: const Request&, key: const u8[:], default_val: i64) -> i64 {
    let raw = trim(query_str(req, key));
    if raw.len == 0 { return default_val; }
    let v, ok = parse_int(raw, 10);
    return if ok { v } else { default_val };
}

fn set_status(resp: Response&, status: i32) -> Response& {
    resp.status = status;
    return resp;
}

fn header(resp: Response&, name: const u8[:], value: const u8[:]) -> Response& {
    if has_ctl_header_char(name) || has_ctl_header_char(value) { return resp; }
    var line: u8[>..] = [];
    format(line, name, ": ", value, "\r\n");
    async_resp_append_header(resp, line[..]);
    return resp;
}

fn async_resp_json(resp: Response&, status: i32, body: const u8[:]) {
    resp.status = status;
    async_copy_fixed(resp.content_type[..], resp.content_type_len, "application/json; charset=utf-8");
    resp_set_body(resp, body);
}

fn json(resp: Response&, status: i32, body: const u8[:]) -> Response& {
    async_resp_json(resp, status, body);
    return resp;
}

fn json_struct<T>(resp: Response&, status: i32, payload: T) -> Response& {
    var out: u8[>..] = [];
    kboot_validation::to_json(payload, out);
    async_resp_json(resp, status, out[..]);
    return resp;
}

fn text(resp: Response&, status: i32, body: const u8[:]) -> Response& {
    resp.status = status;
    async_copy_fixed(resp.content_type[..], resp.content_type_len, "text/plain; charset=utf-8");
    resp_set_body(resp, body);
    return resp;
}

fn html(resp: Response&, status: i32, body: const u8[:]) -> Response& {
    resp.status = status;
    async_copy_fixed(resp.content_type[..], resp.content_type_len, "text/html; charset=utf-8");
    resp_set_body(resp, body);
    return resp;
}

fn empty(resp: Response&, status: i32) -> Response& {
    resp.status = status;
    resp.content_type_len = 0;
    resp_set_body(resp, "");
    return resp;
}

fn error(resp: Response&, err: kboot_ddd::DomainError) -> Response& {
    var out: u8[>..] = [];
    kboot_ddd::format_error_json(err, out);
    async_resp_json(resp, kboot_ddd::error_http_status(err), out[..]);
    return resp;
}

fn bind_json<T>(req: const Request&, resp: Response&, target: T&) -> bool {
    var b: u8[>..] = [];
    let _ = req_body_copy(req, b);
    if !kboot_validation::from_json(b[..], target) {
        let _ = resp.json(400, "{\"code\":400,\"error\":\"bad_json\",\"message\":\"request body must be a valid JSON object\"}");
        return false;
    }
    return true;
}

fn bind_and_validate<T>(req: const Request&, resp: Response&, target: T&) -> bool {
    var b: u8[>..] = [];
    let _ = req_body_copy(req, b);
    var bag = kboot_validation::ValidationBag { .. };
    if !kboot_validation::bind_validate_json(b[..], target, bag) {
        var out: u8[>..] = [];
        kboot_validation::bag_format_422_json(bag, out);
        let _ = resp.json(422, out[..]);
        return false;
    }
    return true;
}

fn bind_query<T>(req: const Request&, target: T&) -> i64 {
    return kboot_validation::from_urlencoded(req.query[..req.query_len], target);
}

fn bind_form<T>(req: const Request&, target: T&) -> i64 {
    var b: u8[>..] = [];
    let _ = req_body_copy(req, b);
    return kboot_validation::from_urlencoded(b[..], target);
}

fn bind_form_and_validate<T>(req: const Request&, resp: Response&, target: T&) -> bool {
    var b: u8[>..] = [];
    let _ = req_body_copy(req, b);
    let _ = kboot_validation::from_urlencoded(b[..], target);
    var bag = kboot_validation::ValidationBag { .. };
    if !kboot_validation::validate(target, bag) {
        var out: u8[>..] = [];
        kboot_validation::bag_format_422_json(bag, out);
        let _ = resp.json(422, out[..]);
        return false;
    }
    return true;
}

fn req_extract_traceparent(req: const Request&, ctx_out: TraceContext&) -> bool {
    let hdr = trim(header(req, "traceparent"));
    var child_span: u8[>..] = [];
    http_random_hex(8, child_span);
    if hdr.len == 55 && hdr[0] == '0' && hdr[1] == '0' && hdr[2] == '-' &&
       hdr[35] == '-' && hdr[52] == '-' {
        let tid = hdr[3..35];
        let psid = hdr[36..52];
        let flg = hdr[53..55];
        if http_is_lower_hex(tid) && http_is_lower_hex(psid) &&
           ((flg[0] >= '0' && flg[0] <= '9') || (flg[0] >= 'a' && flg[0] <= 'f')) &&
           ((flg[1] >= '0' && flg[1] <= '9') || (flg[1] >= 'a' && flg[1] <= 'f')) {
            let f_lo = if flg[1] >= 'a' { (flg[1] - 'a' + 10) as i64 } else { (flg[1] - '0') as i64 };
            ctx_out = TraceContext {
                trace_id: kboot_ddd::clip(tid, 32),
                span_id: kboot_ddd::clip(child_span[..], 16),
                parent_span_id: kboot_ddd::clip(psid, 16),
                sampled: (f_lo & 1) != 0,
            };
            return true;
        }
    }
    var fresh_tid: u8[>..] = [];
    http_random_hex(16, fresh_tid);
    ctx_out = TraceContext {
        trace_id: kboot_ddd::clip(fresh_tid[..], 32),
        span_id: kboot_ddd::clip(child_span[..], 16),
        parent_span_id: "",
        sampled: true,
    };
    return false;
}

fn resp_set_traceparent(resp: Response&, ctx: const TraceContext&) {
    var val: u8[>..] = [];
    traceparent_format(ctx, val);
    let _ = resp.header("traceparent", val[..]);
}

fn req_extract_project_scope(req: const Request&, scope_out: kboot_ddd::ProjectScope&) -> kboot_ddd::DomainError {
    let org = trim(header(req, "X-Kense-Org"));
    let proj = trim(header(req, "X-Kense-Project"));
    let actor = trim(header(req, "X-Kense-Actor"));
    let epoch_s = trim(header(req, "X-Kense-Policy-Epoch"));
    let hdr_rid = trim(header(req, "X-Request-Id"));
    let idem = trim(header(req, "Idempotency-Key"));

    var epoch: i64 = 0;
    if epoch_s.len > 0 {
        let parsed, ok = parse_int(epoch_s, 10);
        if !ok || parsed < 0 {
            return kboot_ddd::err_validation("X-Kense-Policy-Epoch", "policy epoch must be a non-negative integer");
        }
        epoch = parsed;
    }

    var rid_buf: u8[>..] = [];
    if hdr_rid.len > 0 {
        rid_buf.append(hdr_rid);
    } else {
        let eid = kboot_ddd::entity_id_new("req");
        rid_buf.append(eid.raw[..]);
    }

    let s = kboot_ddd::project_scope_new(org, proj, actor, epoch, rid_buf[..], idem);
    let ve = kboot_ddd::project_scope_validate(s);
    if kboot_ddd::is_err(ve) { return ve; }
    scope_out = s;
    return kboot_ddd::ok_err();
}

fn resp_set_project_headers(resp: Response&, scope: const kboot_ddd::ProjectScope&) {
    let _ = resp.header("X-Kense-Org", scope.org_id[..]);
    let _ = resp.header("X-Kense-Project", scope.project_id[..]);
    var ep: u8[>..] = [];
    format(ep, scope.policy_epoch);
    let _ = resp.header("X-Kense-Policy-Epoch", ep[..]);
    if scope.request_id.len > 0 {
        let _ = resp.header("X-Request-Id", scope.request_id[..]);
    }
}

// ---------------------------------------------------------------------------
// One bounded table per server. Lookup and counter updates must be atomic
// together, including rollover and collision handling.
const THROTTLE_CAPACITY: i64 = 4096;
const THROTTLE_SLOT_BYTES: i64 = 32;

struct ThrottleLimiter {
    ptr: u64 = 0,
    mu: u64 = 0,
}

fn throttle_limiter_new() -> ThrottleLimiter {
    let mu = ffi::mutex_new();
    if mu == 0 { return ThrottleLimiter { .. }; }
    let p = ffi::alloc(THROTTLE_CAPACITY * THROTTLE_SLOT_BYTES);
    if p == 0 {
        ffi::mutex_free(mu);
        return ThrottleLimiter { .. };
    }
    for i in THROTTLE_CAPACITY {
        ffi::atomic_store_i64(p + ((i * THROTTLE_SLOT_BYTES) as u64) + 16, 0);
    }
    return ThrottleLimiter { ptr: p, mu: mu };
}

fn dispose(rl: ThrottleLimiter&) {
    if rl.ptr != 0 { ffi::free(rl.ptr); rl.ptr = 0; }
    if rl.mu != 0 { ffi::mutex_free(rl.mu); rl.mu = 0; }
}

fn throttle_allow(rl: ThrottleLimiter, key: const u8[:], max_req: i64, window_ms: i64, now_ms: i64) -> i64, bool {
    if rl.ptr == 0 || rl.mu == 0 || max_req <= 0 || window_ms <= 0 || now_ms < 0 { return 0, false; }
    let fingerprint = hash(key);
    let first = (fingerprint % (THROTTLE_CAPACITY as u64)) as i64;
    // The atomic storage is signed. Preserve all 64 fingerprint bits.
    let h = fingerprint as! i64;
    ffi::mutex_lock(rl.mu);
    defer ffi::mutex_unlock(rl.mu);
    var free_slot: u64 = 0;
    for i in THROTTLE_CAPACITY {
        let offset = ((first + i) % THROTTLE_CAPACITY) * THROTTLE_SLOT_BYTES;
        let base = rl.ptr + (offset as u64);
        let count = ffi::atomic_load_i64(base + 16);
        if count == 0 {
            if free_slot == 0 { free_slot = base; }
            break;
        }
        let start = ffi::atomic_load_i64(base + 8);
        let expired = now_ms >= start && now_ms - start >= ffi::atomic_load_i64(base + 24);
        if ffi::atomic_load_i64(base) == h {
            if expired { free_slot = base; break; }
            if count >= max_req { return 0, false; }
            ffi::atomic_store_i64(base + 16, count + 1);
            return max_req - count - 1, true;
        }
        // An expired collision may precede a matching live key in the probe chain.
        if expired && free_slot == 0 { free_slot = base; }
    }
    if free_slot == 0 { return 0, false; }
    ffi::atomic_store_i64(free_slot, h);
    ffi::atomic_store_i64(free_slot + 8, now_ms);
    ffi::atomic_store_i64(free_slot + 16, 1);
    ffi::atomic_store_i64(free_slot + 24, window_ms);
    return max_req - 1, true;
}

// 4 atomic i64s (32 bytes): 0=requests_total, 8=rate_limited_total, 16=duration_us_sum, 24=duration_us_count
struct MetricsHandle {
    ptr: u64 = 0,
}

fn metrics_handle_new() -> MetricsHandle {
    let p = ffi::alloc(32);
    if p != 0 {
        for i in 4 { ffi::atomic_store_i64(p + ((i * 8) as u64), 0); }
    }
    return MetricsHandle { ptr: p };
}

fn dispose(m: MetricsHandle&) {
    if m.ptr != 0 {
        ffi::free(m.ptr);
        m.ptr = 0;
    }
}

fn metrics_handle_inc_req(m: MetricsHandle) {
    if m.ptr != 0 { let _ = ffi::atomic_add_i64(m.ptr, 1); }
}

fn metrics_handle_inc_rate_limited(m: MetricsHandle) {
    if m.ptr != 0 { let _ = ffi::atomic_add_i64(m.ptr + 8, 1); }
}

fn metrics_handle_observe_us(m: MetricsHandle, us: i64) {
    if m.ptr != 0 {
        let _ = ffi::atomic_add_i64(m.ptr + 16, us);
        let _ = ffi::atomic_add_i64(m.ptr + 24, 1);
    }
}

fn metrics_handle_prometheus(m: MetricsHandle, out: u8[>..]&) {
    let reqs = if m.ptr != 0 { ffi::atomic_load_i64(m.ptr) } else { 0 };
    let rls = if m.ptr != 0 { ffi::atomic_load_i64(m.ptr + 8) } else { 0 };
    let dsum = if m.ptr != 0 { ffi::atomic_load_i64(m.ptr + 16) } else { 0 };
    let dcnt = if m.ptr != 0 { ffi::atomic_load_i64(m.ptr + 24) } else { 0 };
    format(out, "kboot_http_requests_total ", reqs, "\n");
    format(out, "kboot_http_rate_limited_total ", rls, "\n");
    format(out, "kboot_http_duration_us_sum ", dsum, "\n");
    format(out, "kboot_http_duration_us_count ", dcnt, "\n");
}

fn async_match_route(method: const u8[:], pattern: const u8[:], req: Request&) -> bool {
    let rm = req.method[..req.method_len];
    if method != "*" && rm != method && !(method == "GET" && rm == "HEAD") && !eq_fold(method, rm) {
        return false;
    }
    req.param_count = 0;
    req.param_buf_len = 0;
    req.param0_len = 0;
    let act = req.path[..req.path_len];
    if pattern == act { return true; }
    // Segment matcher supporting `:param`, `{param}`, `*wildcard`, and `{param...}`
    var pi: i64 = 0; var ai: i64 = 0;
    while pi < pattern.len && ai < act.len {
        let p_sl = find(pattern[pi..], "/");
        let a_sl = find(act[ai..], "/");
        let pe = if p_sl < 0 { pattern.len } else { pi + p_sl };
        let ae = if a_sl < 0 { act.len } else { ai + a_sl };
        let pseg = pattern[pi..pe];
        let aseg = act[ai..ae];
        if pseg.len > 1 && pseg[0] == '*' {
            req_push_param(req, pseg[1..], act[ai..]);
            return true;
        }
        if pseg.len > 5 && pseg[0] == '{' && ends_with(pseg, "...}") {
            req_push_param(req, pseg[1..pseg.len - 4], act[ai..]);
            return true;
        }
        if pseg.len > 1 && pseg[0] == ':' {
            if aseg.len == 0 { return false; }
            req_push_param(req, pseg[1..], aseg);
        } else if pseg.len > 2 && pseg[0] == '{' && pseg[pseg.len - 1] == '}' {
            if aseg.len == 0 { return false; }
            req_push_param(req, pseg[1..pseg.len - 1], aseg);
        } else if pseg != aseg {
            return false;
        }
        if p_sl < 0 && a_sl < 0 { return true; }
        if p_sl < 0 || a_sl < 0 { return false; }
        pi = pe + 1; ai = ae + 1;
    }
    return pi == pattern.len && ai == act.len;
}

fn async_match_route_pass(method: const u8[:], pattern: const u8[:], pass: i32, req: Request&) -> bool {
    if path_specificity(pattern) != pass { return false; }
    return async_match_route(method, pattern, req);
}

fn async_check_throttle(rl: ThrottleLimiter, metrics: MetricsHandle, req: const Request&,
                        resp: Response&, route_name: const u8[:], max_req: i64, window_ms: i64) -> bool {
    var k: u8[>..] = [];
    let client = if req.remote_ip_len > 0 { req.remote_ip[..req.remote_ip_len] } else { "local" };
    format(k, route_name, "|", client);
    let rem, allowed = throttle_allow(rl, k[..], max_req, window_ms, kboot_ddd::now_ms());
    var rem_s: u8[>..] = []; format(rem_s, rem);
    let _ = resp.header("X-RateLimit-Remaining", rem_s[..]);
    if !allowed {
        metrics_handle_inc_rate_limited(metrics);
        let retry_s = if window_ms >= 1000 { window_ms / 1000 } else { 1 };
        var rs: u8[>..] = []; format(rs, retry_s);
        let _ = resp.header("Retry-After", rs[..]);
        async_resp_security_headers(resp);
        let _ = resp.error(kboot_ddd::err_rate_limited("rate limit exceeded"));
        return false;
    }
    return true;
}

fn async_finish_route(metrics: MetricsHandle, resp: Response&, t0_ns: i64) {
    if !resp.streamed {
        async_resp_security_headers(resp);
    }
    let dt_us = (time_ns() - t0_ns) / 1000;
    metrics_handle_observe_us(metrics, if dt_us > 0 { dt_us } else { 1 });
}

async fn run_async_auth_guard<Ctx>(ctx: const Ctx&, req: Request&, resp: Response&, min_role: const u8[:]) -> bool {
    var has_guard = false;
    const for <GN, GF, GM> in decorated<AuthGuard, namespace kboot_middleware> {
        has_guard = true;
        if !(await GF(ctx, req, resp, min_role)) { return false; }
    }
    if !has_guard {
        let _ = resp.error(kboot_ddd::err_unauthorized("authentication required; declare @AuthGuard in namespace kboot_middleware"));
        return false;
    }
    return true;
}

async fn invoke_named_middleware<Ctx>(ctx: const Ctx&, req: Request&, resp: Response&, mw_name: const u8[:]) -> bool {
    const for <MN, MF, MM> in decorated<Middleware, namespace kboot_middleware> {
        if MM.name == mw_name {
            if !(await MF(ctx, req, resp)) { return false; }
        }
    }
    return true;
}

// Extract W3C Trace Context Level 1 (`traceparent`) from an async Request (starts a new root context if absent/invalid).
fn req_trace_context(req: const Request&) -> kboot_config::TraceContext {
    return kboot_config::w3c_child_context(req.header("traceparent"));
}

// Primary Compile-Time Async-First Route Dispatcher across `namespace kboot_routes`.
// Specificity: static -> parameterized -> wildcard.
// Compiles @Throttle, @RequireRole, @RequireAuth (via @AuthGuard), @CacheControl,
// @Deprecated, and @UseMiddleware (via @Middleware) ONLY onto decorated routes.
// Automatically propagates W3C `traceparent` + `X-Trace-Id` across every request.
async fn dispatch_routes_guarded<Ctx>(ctx: const Ctx&, rl: ThrottleLimiter, metrics: MetricsHandle,
                                      req: Request&, resp: Response&) -> bool {
    let t0_ns = time_ns();
    metrics_handle_inc_req(metrics);
    let tc = kboot_config::w3c_child_context(req.header("traceparent"));
    var tp_hdr: u8[>..] = [];
    kboot_config::w3c_format_traceparent(tc, tp_hdr);
    let _ = resp.header("traceparent", tp_hdr[..]);
    let _ = resp.header("X-Trace-Id", tc.trace_id[..]);

    for pass in 3 {
        let p_i32 = pass as! i32;
        let rm = req.method[..req.method_len];
        if rm == "GET" || rm == "HEAD" {
            const for <Name, Handler, Meta> in decorated<Get, namespace kboot_routes> {
                if async_match_route_pass("GET", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !async_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, RM.role)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, "")) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { let _ = resp.header("Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            let _ = resp.header("Deprecation", "true");
                            let _ = resp.header("X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !(await invoke_named_middleware(ctx, req, resp, WM.name)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    await Handler(ctx, req, resp);
                    async_finish_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if rm == "POST" {
            const for <Name, Handler, Meta> in decorated<Post, namespace kboot_routes> {
                if async_match_route_pass("POST", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !async_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, RM.role)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, "")) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { let _ = resp.header("Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            let _ = resp.header("Deprecation", "true");
                            let _ = resp.header("X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !(await invoke_named_middleware(ctx, req, resp, WM.name)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    await Handler(ctx, req, resp);
                    async_finish_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if rm == "PUT" {
            const for <Name, Handler, Meta> in decorated<Put, namespace kboot_routes> {
                if async_match_route_pass("PUT", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !async_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, RM.role)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, "")) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { let _ = resp.header("Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            let _ = resp.header("Deprecation", "true");
                            let _ = resp.header("X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !(await invoke_named_middleware(ctx, req, resp, WM.name)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    await Handler(ctx, req, resp);
                    async_finish_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if rm == "PATCH" {
            const for <Name, Handler, Meta> in decorated<Patch, namespace kboot_routes> {
                if async_match_route_pass("PATCH", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !async_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, RM.role)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, "")) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { let _ = resp.header("Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            let _ = resp.header("Deprecation", "true");
                            let _ = resp.header("X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !(await invoke_named_middleware(ctx, req, resp, WM.name)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    await Handler(ctx, req, resp);
                    async_finish_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if rm == "DELETE" {
            const for <Name, Handler, Meta> in decorated<Delete, namespace kboot_routes> {
                if async_match_route_pass("DELETE", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !async_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, RM.role)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !(await run_async_auth_guard(ctx, req, resp, "")) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { let _ = resp.header("Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            let _ = resp.header("Deprecation", "true");
                            let _ = resp.header("X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !(await invoke_named_middleware(ctx, req, resp, WM.name)) { async_finish_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    await Handler(ctx, req, resp);
                    async_finish_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        }

        const for <Name, Handler, Meta> in decorated<Route, namespace kboot_routes> {
            if async_match_route_pass(Meta.method, Meta.path, p_i32, req) {
                const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                    const if TN == Name {
                        if !async_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                    }
                }
                const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                    const if RN == Name {
                        if !(await run_async_auth_guard(ctx, req, resp, RM.role)) { async_finish_route(metrics, resp, t0_ns); return true; }
                    }
                }
                const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                    const if AN == Name {
                        if !(await run_async_auth_guard(ctx, req, resp, "")) { async_finish_route(metrics, resp, t0_ns); return true; }
                    }
                }
                const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                    const if CN == Name { let _ = resp.header("Cache-Control", CM.value); }
                }
                const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                    const if DN == Name {
                        let _ = resp.header("Deprecation", "true");
                        let _ = resp.header("X-Deprecated-Reason", DM.reason);
                    }
                }
                const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                    const if WN == Name {
                        if !(await invoke_named_middleware(ctx, req, resp, WM.name)) { async_finish_route(metrics, resp, t0_ns); return true; }
                    }
                }
                await Handler(ctx, req, resp);
                async_finish_route(metrics, resp, t0_ns);
                return true;
            }
        }
    }
    return false;
}

async fn dispatch_routes<Ctx>(ctx: const Ctx&, req: Request&, resp: Response&) -> bool {
    return await dispatch_routes_guarded(ctx, ThrottleLimiter { .. }, MetricsHandle { ptr: 0 }, req, resp);
}

async fn dispatch_async_routes<Ctx>(ctx: const Ctx&, req: Request&, resp: Response&) -> bool {
    return await dispatch_routes(ctx, req, resp);
}

// Parse raw HTTP/1.1 bytes into fixed-layout Request (shared by async HTTP & async TLS servers).
fn http_parse_raw_into_async_req(raw: const u8[:], hdr_end: i64, req: Request&, content_len_out: i64&) -> bool {
    dispose(req);
    req = Request { .. };
    async_copy_fixed(req.remote_ip[..], req.remote_ip_len, "127.0.0.1");
    content_len_out = 0;
    let head = raw[..hdr_end];
    let first_nl = find(head, "\r\n");
    let req_line = if first_nl < 0 { head } else { head[..first_nl] };
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return false; }
    async_copy_fixed(req.method[..], req.method_len, req_line[..sp1]);
    let r2 = req_line[sp1 + 1..];
    let sp2 = find(r2, " ");
    let target = if sp2 < 0 { r2 } else { r2[..sp2] };
    let qm = find(target, "?");
    if qm >= 0 {
        async_copy_fixed(req.path[..], req.path_len, target[..qm]);
        async_copy_fixed(req.query[..], req.query_len, target[qm + 1..]);
    } else {
        async_copy_fixed(req.path[..], req.path_len, target);
    }
    if first_nl >= 0 {
        let hdr_block = head[first_nl + 2..];
        async_copy_fixed(req.raw_hdrs[..], req.raw_hdrs_len, hdr_block);
        var pos = first_nl + 2;
        while pos < head.len {
            let nl = find(head[pos..], "\r\n");
            let end = if nl < 0 { head.len } else { pos + nl };
            let line = head[pos..end];
            let col = find(line, ":");
            if col > 0 {
                let hk = trim(line[..col]);
                let hv = trim(line[col + 1..]);
                if eq_fold(hk, "Content-Length") {
                    let cl, cok = parse_int(hv, 10);
                    if cok && cl > 0 { content_len_out = cl; }
                } else if eq_fold(hk, "Authorization") {
                    async_copy_fixed(req.auth[..], req.auth_len, hv);
                } else if eq_fold(hk, "X-Kense-Org") {
                    async_copy_fixed(req.org_id[..], req.org_id_len, hv);
                } else if eq_fold(hk, "X-Kense-Project") {
                    async_copy_fixed(req.project_id[..], req.project_id_len, hv);
                } else if eq_fold(hk, "traceparent") {
                    async_copy_fixed(req.traceparent[..], req.traceparent_len, hv);
                }
            }
            if nl < 0 { break; }
            pos = end + 2;
        }
    }
    return true;
}

fn http_serialize_async_response(resp: const Response&, wire: u8[>..]&) {
    wire.clear();
    let no_body = (resp.status >= 100 && resp.status < 200) || resp.status == 204 || resp.status == 304;
    var body_buf: u8[>..] = [];
    let blen = if no_body { 0 } else { resp_body_copy(resp, body_buf) };
    format(wire, "HTTP/1.1 ", resp.status, " ", status_reason(resp.status), "\r\n");
    if resp.content_type_len > 0 && !no_body {
        format(wire, "Content-Type: ", resp.content_type[..resp.content_type_len], "\r\n");
    }
    if !no_body { format(wire, "Content-Length: ", blen, "\r\n"); }
    wire.append("Connection: close\r\n");
    if resp.extra_headers_len > 0 { wire.append(resp.extra_headers[..resp.extra_headers_len]); }
    wire.append("\r\n");
    if !no_body && blen > 0 { wire.append(body_buf[..]); }
}

// Cancellable non-blocking HTTP/1.1 request reader into Request. Returns 1=ok, 0=EOF, -1=error/timeout.
async fn read_request_async(sock: i64, timeout_ms: i32, req: Request&) -> i32 {
    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    loop {
        let rel = find(raw[..], "\r\n\r\n");
        if rel >= 0 { hdr_end = rel; break; }
        if raw.len > 65536 { return -1; }
        let n = await net::read_async(sock, raw, 8192, timeout_ms);
        if n <= 0 { return if raw.len == 0 && n == 0 { 0 } else { -1 }; }
    }
    var cl: i64 = 0;
    if !http_parse_raw_into_async_req(raw[..], hdr_end, req, cl) { return -1; }
    req.sock = sock;
    let body_start = hdr_end + 4;
    if cl > 0 && cl <= 4194304 {
        while raw.len - body_start < cl {
            let n = await net::read_async(sock, raw, 8192, timeout_ms);
            if n <= 0 { break; }
        }
        let avail = raw.len - body_start;
        let take = if avail > cl { cl } else { avail };
        if take > 0 { req_set_body(req, raw[body_start..body_start + take]); }
    }
    return 1;
}

// Cancellable non-blocking HTTP/1.1 response writer for Response.
async fn write_response_async(sock: i64, resp: const Response&, timeout_ms: i32 = 5000) -> bool {
    var wire: u8[>..] = [];
    http_serialize_async_response(resp, wire);
    let w = await net::write_async(sock, wire[..], timeout_ms);
    return w == wire.len;
}

// Non-blocking async HTTP/1.1 single-connection server for `async fn` route handlers (compile-time async dispatch).
async fn serve_async_routes_once<Ctx>(ctx: const Ctx&, peer_fd: i64, timeout_ms: i32 = 5000) -> bool {
    using var peer = tcp_socket_wrap(peer_fd);
    if !tcp_socket_valid(peer) { return false; }
    using var req = Request { .. };
    if (await read_request_async(peer.fd, timeout_ms, req)) != 1 { return false; }
    using var resp = Response { .. };
    if !(await dispatch_routes(ctx, req, resp)) {
        let _ = resp.json(404, "{\"error\":\"not_found\"}");
    }
    return await write_response_async(peer.fd, resp, timeout_ms);
}

// Non-blocking cancellable HTTP/1.1 client built on `using var sock = await tcp_socket_connect_async(...)`.
// Composable with `tasks::join2` (concurrent fan-out) and `tasks::timeout` (cancel-safe socket disposal).
async fn client_request_async(host: const u8[:], port: i32, method: const u8[:], target: const u8[:],
                              content_type: const u8[:], extra_headers: const u8[:], body: const u8[:],
                              timeout_ms: i32, resp_headers: u8[>..]&, resp_body: u8[>..]&) -> i32 {
    if host.len == 0 || method.len == 0 || target.len == 0 || port <= 0 || port > 65535 ||
       has_ctl_header_char(host) || has_ctl_header_char(method) || has_ctl_header_char(target) {
        return -1;
    }
    using var sock = await tcp_socket_connect_async(host, port, timeout_ms);
    if !tcp_socket_valid(sock) { return -2; }

    var req: u8[>..] = [];
    format(req, method, " ", target, " HTTP/1.1\r\nHost: ", host, ":", port,
           "\r\nUser-Agent: kboot-http-async/1.1\r\nConnection: close\r\n");
    if content_type.len > 0 { format(req, "Content-Type: ", content_type, "\r\n"); }
    if body.len > 0 || method == "POST" || method == "PUT" || method == "PATCH" {
        format(req, "Content-Length: ", body.len, "\r\n");
    }
    if extra_headers.len > 0 {
        req.append(extra_headers);
        if !ends_with(extra_headers, "\r\n") { req.append("\r\n"); }
    }
    req.append("\r\n");
    if body.len > 0 { req.append(body); }
    let w = await net::write_async(sock.fd, req[..], timeout_ms);
    resp_headers.clear();
    resp_body.clear();
    if w != req.len { return -1; }

    var raw: u8[>..] = [];
    loop {
        let n = await net::read_async(sock.fd, raw, 16384, timeout_ms);
        if n == 0 { break; }
        if n < 0 {
            if raw.len == 0 { return -1; }
            break;
        }
        if raw.len > 4194304 { break; }
    }
    let hdr_end = find(raw[..], "\r\n\r\n");
    if hdr_end < 0 { return -1; }
    let st_end = find(raw[..hdr_end], "\r\n");
    let st_line = if st_end < 0 { raw[..hdr_end] } else { raw[..st_end] };
    if !starts_with(st_line, "HTTP/1.") { return -1; }
    let sp1 = find(st_line, " ");
    if sp1 < 0 { return -1; }
    let rest = trim(st_line[sp1 + 1..]);
    let sp2 = find(rest, " ");
    let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
    let code, ok = parse_int(code_s, 10);
    if !ok || code < 100 || code > 599 { return -1; }
    if st_end >= 0 && st_end + 2 <= hdr_end { resp_headers.append(raw[st_end + 2..hdr_end]); }
    if hdr_end + 4 < raw.len { resp_body.append(raw[hdr_end + 4..]); }
    return code as! i32;
}

// Non-blocking cancellable HTTP POST SSE stream client using `using var sock`.
// Appends each SSE `data:` frame (newline-separated) into `frames_out`.
// Set `max_events > 0` to cancel cleanly mid-stream after N events (0 = stream until `[DONE]`).
async fn http_post_sse_stream_async(host: const u8[:], port: i32, target: const u8[:],
                                    extra_headers: const u8[:], body: const u8[:],
                                    timeout_ms: i32, max_events: i64, status_out: i32&,
                                    frames_out: u8[>..]&, count_out: i64&) -> bool {
    status_out = 0;
    count_out = 0;
    using var sock = await tcp_socket_connect_async(host, port, timeout_ms);
    if !tcp_socket_valid(sock) { status_out = -2; return false; }

    var req: u8[>..] = [];
    format(req, "POST ", target, " HTTP/1.1\r\nHost: ", host, ":", port,
           "\r\nAccept: text/event-stream\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ",
           body.len, "\r\n");
    if extra_headers.len > 0 {
        req.append(extra_headers);
        if !ends_with(extra_headers, "\r\n") { req.append("\r\n"); }
    }
    req.append("\r\n");
    if body.len > 0 { req.append(body); }
    let w = await net::write_async(sock.fd, req[..], timeout_ms);
    frames_out.clear();
    if w != req.len { return false; }

    var buf: u8[>..] = [];
    var hdr_end: i64 = -1;
    loop {
        let rel = find(buf[..], "\r\n\r\n");
        if rel >= 0 { hdr_end = rel; break; }
        if buf.len > 65536 { return false; }
        let n = await net::read_async(sock.fd, buf, 4096, timeout_ms);
        if n <= 0 { return false; }
    }
    let st_end = find(buf[..hdr_end], "\r\n");
    let st_line = if st_end < 0 { buf[..hdr_end] } else { buf[..st_end] };
    let sp1 = find(st_line, " ");
    if sp1 < 0 { return false; }
    let rest = trim(st_line[sp1 + 1..]);
    let sp2 = find(rest, " ");
    let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
    let code, ok = parse_int(code_s, 10);
    if !ok { return false; }
    status_out = code as! i32;
    if code < 200 || code >= 300 { return false; }

    var stream_buf: u8[>..] = [];
    if hdr_end + 4 < buf.len { stream_buf.append(buf[hdr_end + 4..]); }
    var cursor: i64 = 0;
    loop {
        while cursor < stream_buf.len {
            let nl = find(stream_buf[cursor..], "\n");
            if nl < 0 { break; }
            var line_end = cursor + nl;
            if line_end > cursor && stream_buf[line_end - 1] == '\r' { line_end -= 1; }
            let line = stream_buf[cursor..line_end];
            cursor = cursor + nl + 1;
            if starts_with(line, "data:") {
                let pay = trim(line[5..]);
                if pay == "[DONE]" { return true; }
                if frames_out.len > 0 { frames_out.push('\n'); }
                frames_out.append(pay);
                count_out += 1;
                if max_events > 0 && count_out >= max_events { return true; }
            }
        }
        if cursor > 0 {
            var rem: u8[>..] = [];
            if cursor < stream_buf.len { rem.append(stream_buf[cursor..]); }
            stream_buf.clear();
            stream_buf.append(rem[..]);
            cursor = 0;
        }
        let n = await net::read_async(sock.fd, stream_buf, 4096, timeout_ms);
        if n <= 0 { break; }
    }
    return true;
}

// Native Async Pure-K RFC 8446 TLS 1.3 + mTLS Server Request Reader (zero blocking `task_scope`).
// Caller can `await` DB/Redis/Mesh calls before invoking `tls_server_write_response_async`!
async fn tls_server_read_request_async(peer_fd: i64, store: TlsCertStore, timeout_ms: i32,
                                       ch_out: tls::Channel&, req_out: AsyncRequest&) -> bool {
    var cert: u8[>..] = []; var key: u8[>..] = []; var ca: u8[>..] = [];
    var gen: i64 = 0;
    if !tls_store_snapshot(store, cert, key, ca, gen) { return false; }
    var c_cn: u8[>..] = []; var c_org: u8[>..] = [];
    let hs_ok = await tls::server_handshake_async(peer_fd, cert[..], key[..], ca[..], ch_out, c_cn, c_org, timeout_ms);
    secure_zero(key[..]);
    if !hs_ok { return false; }

    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    loop {
        let rel = find(raw[..], "\r\n\r\n");
        if rel >= 0 { hdr_end = rel; break; }
        if raw.len > 65536 { await tls::shutdown_async(peer_fd, ch_out, 1000); return false; }
        var chunk: u8[>..] = [];
        if !(await tls::receive_async(peer_fd, ch_out, chunk, timeout_ms)) || chunk.len == 0 {
            await tls::shutdown_async(peer_fd, ch_out, 1000);
            return false;
        }
        raw.append(chunk[..]);
    }
    var cl: i64 = 0;
    if !http_parse_raw_into_async_req(raw[..], hdr_end, req_out, cl) {
        await tls::shutdown_async(peer_fd, ch_out, 1000);
        return false;
    }
    if c_cn.len > 0 { async_copy_fixed(req_out.mtls_cn[..], req_out.mtls_cn_len, c_cn[..]); }
    req_out.tls_gen = gen;

    let body_start = hdr_end + 4;
    if cl > 0 && cl <= 2048 {
        while raw.len - body_start < cl {
            var chunk: u8[>..] = [];
            if !(await tls::receive_async(peer_fd, ch_out, chunk, timeout_ms)) || chunk.len == 0 { break; }
            raw.append(chunk[..]);
        }
        let avail = raw.len - body_start;
        let take = if avail > cl { cl } else { avail };
        if take > 0 { async_copy_fixed(req_out.body[..], req_out.body_len, raw[body_start..body_start + take]); }
    }
    return true;
}

// Native Async Pure-K RFC 8446 TLS 1.3 Server Response Writer + graceful close_notify shutdown.
async fn tls_server_write_response_async(peer_fd: i64, ch: tls::Channel&,
                                         resp: const AsyncResponse&, timeout_ms: i32 = 5000) -> bool {
    var wire: u8[>..] = [];
    http_serialize_async_response(resp, wire);
    let sent = await tls::send_async(peer_fd, ch, wire[..], timeout_ms);
    await tls::shutdown_async(peer_fd, ch, 1000);
    return sent;
}

// Native Async Pure-K RFC 8446 TLS 1.3 + mTLS HTTPS Client using `using var sock`.
async fn tls_client_http_request_async(host: const u8[:], port: i32, sni_host: const u8[:],
                                       ca_cert_der: const u8[:], client_cert_der: const u8[:],
                                       client_key_sec1: const u8[:], method: const u8[:], target: const u8[:],
                                       content_type: const u8[:], extra_headers: const u8[:], body: const u8[:],
                                       timeout_ms: i32, resp_headers: u8[>..]&, resp_body: u8[>..]&) -> i32 {
    using var sock = await tcp_socket_connect_async(host, port, timeout_ms);
    if !tcp_socket_valid(sock) { return -2; }

    var ch = tls::Channel { .. };
    let eff_sni = if sni_host.len > 0 { sni_host } else { host };
    if !(await tls::client_handshake_async(sock.fd, eff_sni, ca_cert_der, ch, client_cert_der, client_key_sec1, 0, timeout_ms)) {
        return -3;
    }

    var req: u8[>..] = [];
    format(req, method, " ", target, " HTTP/1.1\r\nHost: ", eff_sni, "\r\nConnection: close\r\n");
    if content_type.len > 0 { format(req, "Content-Type: ", content_type, "\r\n"); }
    if body.len > 0 || method == "POST" || method == "PUT" { format(req, "Content-Length: ", body.len, "\r\n"); }
    if extra_headers.len > 0 {
        req.append(extra_headers);
        if !ends_with(extra_headers, "\r\n") { req.append("\r\n"); }
    }
    req.append("\r\n");
    if body.len > 0 { req.append(body); }
    let sent_ok = await tls::send_async(sock.fd, ch, req[..], timeout_ms);
    resp_headers.clear();
    resp_body.clear();
    if !sent_ok {
        await tls::shutdown_async(sock.fd, ch, 1000);
        return -1;
    }

    var raw: u8[>..] = [];
    loop {
        var chunk: u8[>..] = [];
        if !(await tls::receive_async(sock.fd, ch, chunk, timeout_ms)) || chunk.len == 0 { break; }
        raw.append(chunk[..]);
        if raw.len > 4194304 { break; }
    }
    await tls::shutdown_async(sock.fd, ch, 1000);

    let hdr_end = find(raw[..], "\r\n\r\n");
    if hdr_end < 0 { return -1; }
    let st_end = find(raw[..hdr_end], "\r\n");
    let st_line = if st_end < 0 { raw[..hdr_end] } else { raw[..st_end] };
    if !starts_with(st_line, "HTTP/1.") { return -1; }
    let sp1 = find(st_line, " ");
    if sp1 < 0 { return -1; }
    let rest = trim(st_line[sp1 + 1..]);
    let sp2 = find(rest, " ");
    let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
    let code, ok = parse_int(code_s, 10);
    if !ok || code < 100 || code > 599 { return -1; }
    if st_end >= 0 && st_end + 2 <= hdr_end { resp_headers.append(raw[st_end + 2..hdr_end]); }
    if hdr_end + 4 < raw.len { resp_body.append(raw[hdr_end + 4..]); }
    return code as! i32;
}

// Value-only (`AK_FIXED`) async HTTP request descriptor — zero borrowed inputs!
// Enables direct composition with `tasks::join2`, `tasks::timeout`, `tasks::race`, and `task_scope`!
struct AsyncHttpCall {
    host: u8[128] = [0; 128],
    host_len: i32 = 0,
    port: i32 = 0,
    method: u8[16] = [0; 16],
    method_len: i32 = 0,
    target: u8[256] = [0; 256],
    target_len: i32 = 0,
    content_type: u8[96] = [0; 96],
    content_type_len: i32 = 0,
    extra_headers: u8[512] = [0; 512],
    extra_headers_len: i32 = 0,
    body: u8[2048] = [0; 2048],
    body_len: i32 = 0,
    timeout_ms: i32 = 5000,
}

fn async_http_call(host: const u8[:], port: i32, method: const u8[:], target: const u8[:],
                   content_type: const u8[:] = "", extra_headers: const u8[:] = "",
                   body: const u8[:] = "", timeout_ms: i32 = 5000) -> AsyncHttpCall {
    var c = AsyncHttpCall { port: port, timeout_ms: timeout_ms, .. };
    async_copy_fixed(c.host[..], c.host_len, host);
    async_copy_fixed(c.method[..], c.method_len, method);
    async_copy_fixed(c.target[..], c.target_len, target);
    async_copy_fixed(c.content_type[..], c.content_type_len, content_type);
    async_copy_fixed(c.extra_headers[..], c.extra_headers_len, extra_headers);
    async_copy_fixed(c.body[..], c.body_len, body);
    return c;
}

// Combinator-ready async HTTP/1.1 client (zero borrowed inputs -> directly usable in `tasks::join2` & `tasks::timeout`!).
async fn client_call_async(call: AsyncHttpCall) -> AsyncResponse {
    var resp = AsyncResponse { status: -1, .. };
    var rh: u8[>..] = [];
    var rb: u8[>..] = [];
    let st = await client_request_async(
        call.host[..call.host_len], call.port,
        call.method[..call.method_len], call.target[..call.target_len],
        call.content_type[..call.content_type_len], call.extra_headers[..call.extra_headers_len],
        call.body[..call.body_len], call.timeout_ms, rh, rb);
    resp.status = st;
    async_copy_fixed(resp.extra_headers[..], resp.extra_headers_len, rh[..]);
    async_copy_fixed(resp.body[..], resp.body_len, rb[..]);
    return resp;
}

// Async TCP read/write wrappers for sub-packages without direct `import net;`.
async fn tcp_read_async(sock: i64, out: u8[>..]&, max_bytes: i64, timeout_ms: i32) -> i64 {
    return await net::read_async(sock, out, max_bytes, timeout_ms);
}

async fn tcp_write_async(sock: i64, data: const u8[:], timeout_ms: i32) -> i64 {
    return await net::write_async(sock, data, timeout_ms);
}

// Disposable ReactorGuard (`using var r = kboot_http::reactor_open_using(...);`).
struct ReactorGuard {
    rh: u64 = 0,
}

fn reactor_guard_wrap(rh: u64) -> ReactorGuard {
    return ReactorGuard { rh: rh };
}

fn reactor_open_using(host: const u8[:], port: i32, reuse_port: i32 = 0) -> ReactorGuard {
    return ReactorGuard { rh: reactor_open_raw(host, port, reuse_port) };
}

fn dispose(r: ReactorGuard&) {
    if r.rh != 0 {
        reactor_close(r.rh);
        r.rh = 0;
    }
}

// ---------------------------------------------------------------------------
// Async-First HTTP Server Handle with Graceful Shutdown Drain
// (Formally verified by specs/tla/AsyncServerShutdownDrain.tla)
// Heap layout (4 x i64 = 32 bytes):
//   0: listen_fd, 8: draining (0/1), 16: active_conns, 24: closed (0/1)
// ---------------------------------------------------------------------------

struct AsyncServerHandle {
    ptr: u64 = 0,
}

fn async_server_open_using(host: const u8[:], port: i32) -> AsyncServerHandle {
    let fd = net::listen_tcp(host, port);
    if fd <= 0 { return AsyncServerHandle { ptr: 0 }; }
    let p = ffi::alloc(32);
    if p == 0 {
        net::close(fd);
        return AsyncServerHandle { ptr: 0 };
    }
    ffi::atomic_store_i64(p + 0, fd);
    ffi::atomic_store_i64(p + 8, 0);
    ffi::atomic_store_i64(p + 16, 0);
    ffi::atomic_store_i64(p + 24, 0);
    return AsyncServerHandle { ptr: p };
}

fn async_server_valid(s: AsyncServerHandle) -> bool {
    return s.ptr != 0 && ffi::atomic_load_i64(s.ptr + 0) > 0;
}

fn async_server_port(s: AsyncServerHandle) -> i32 {
    if s.ptr == 0 { return 0; }
    let fd = ffi::atomic_load_i64(s.ptr + 0);
    if fd <= 0 { return 0; }
    return net::local_port(fd);
}

fn async_server_is_draining(s: AsyncServerHandle) -> bool {
    return s.ptr == 0 || ffi::atomic_load_i64(s.ptr + 8) != 0;
}

fn async_server_active_conns(s: AsyncServerHandle) -> i64 {
    if s.ptr == 0 { return 0; }
    return ffi::atomic_load_i64(s.ptr + 16);
}

fn async_server_begin_drain(s: AsyncServerHandle) {
    if s.ptr != 0 {
        ffi::atomic_store_i64(s.ptr + 8, 1);
    }
}

async fn async_server_wait_drained(s: AsyncServerHandle, timeout_ms: i64 = 3000) -> bool {
    if s.ptr == 0 { return true; }
    let deadline = kboot_ddd::now_ms() + (if timeout_ms > 0 { timeout_ms } else { 3000 });
    while ffi::atomic_load_i64(s.ptr + 16) > 0 {
        if kboot_ddd::now_ms() >= deadline { return false; }
        let _ = await delay_ms(5);
    }
    return true;
}

fn dispose(s: AsyncServerHandle&) {
    if s.ptr != 0 {
        ffi::atomic_store_i64(s.ptr + 8, 1);
        if ffi::atomic_cas_i64(s.ptr + 24, 0, 1) {
            let fd = ffi::atomic_load_i64(s.ptr + 0);
            if fd > 0 {
                net::close(fd);
                ffi::atomic_store_i64(s.ptr + 0, -1);
            }
            ffi::free(s.ptr);
        }
        s.ptr = 0;
    }
}

// Disposable per-connection lease (`using var peer = await async_server_accept_lease_async(srv, 100);`).
// Guarantees socket close AND `active_conns -= 1` on normal exit, error, or mid-await cancellation!
struct AsyncPeerLease {
    srv: AsyncServerHandle = AsyncServerHandle { ptr: 0 },
    fd: i64 = -1,
    active: bool = false,
}

fn async_peer_valid(p: const AsyncPeerLease&) -> bool {
    return p.active && p.fd > 0;
}

fn dispose(p: AsyncPeerLease&) {
    if p.fd > 0 {
        net::close(p.fd);
        p.fd = -1;
    }
    if p.active {
        p.active = false;
        if p.srv.ptr != 0 {
            let _ = ffi::atomic_add_i64(p.srv.ptr + 16, -1);
        }
    }
}

async fn async_server_accept_lease_async(s: AsyncServerHandle, timeout_ms: i32 = 100) -> AsyncPeerLease {
    if s.ptr == 0 || ffi::atomic_load_i64(s.ptr + 8) != 0 {
        return AsyncPeerLease { .. };
    }
    let lfd = ffi::atomic_load_i64(s.ptr + 0);
    if lfd <= 0 { return AsyncPeerLease { .. }; }
    let peer = await net::accept_async(lfd, timeout_ms);
    if peer <= 0 { return AsyncPeerLease { .. }; }
    if ffi::atomic_load_i64(s.ptr + 8) != 0 {
        net::close(peer);
        return AsyncPeerLease { .. };
    }
    let _ = ffi::atomic_add_i64(s.ptr + 16, 1);
    return AsyncPeerLease { srv: s, fd: peer, active: true };
}

fn async_resp_append_header(resp: AsyncResponse&, line: const u8[:]) {
    var cur: u8[>..] = [];
    if resp.extra_headers_len > 0 { cur.append(resp.extra_headers[..resp.extra_headers_len]); }
    cur.append(line);
    if !ends_with(line, "\r\n") { cur.append("\r\n"); }
    async_copy_fixed(resp.extra_headers[..], resp.extra_headers_len, cur[..]);
}

fn async_resp_security_headers(resp: AsyncResponse&) {
    async_resp_append_header(resp, "X-Content-Type-Options: nosniff");
    async_resp_append_header(resp, "X-Frame-Options: DENY");
}

// ---------------------------------------------------------------------------
// Async-First HTTP/1.1 Keep-Alive Reuse, Pipelined Carry Buffer & HEAD Support
// Formally verified with `kboot::serve_peer_task` in specs/tla/AsyncKeepAliveDrain.tla
// ---------------------------------------------------------------------------

fn http_parse_raw_into_async_req_ka(raw: const u8[:], hdr_end: i64, req: Request&,
                                    content_len_out: i64&, keep_alive_out: bool&) -> bool {
    keep_alive_out = false;
    if !http_parse_raw_into_async_req(raw, hdr_end, req, content_len_out) { return false; }
    let head = raw[..hdr_end];
    let first_nl = find(head, "\r\n");
    let req_line = if first_nl < 0 { head } else { head[..first_nl] };
    let is_http11 = find(req_line, "HTTP/1.1") >= 0;
    var conn_close = false;
    var conn_ka = false;
    if first_nl >= 0 {
        var pos = first_nl + 2;
        while pos < head.len {
            let nl = find(head[pos..], "\r\n");
            let end = if nl < 0 { head.len } else { pos + nl };
            let line = head[pos..end];
            let col = find(line, ":");
            if col > 0 {
                let hk = trim(line[..col]);
                if eq_fold(hk, "Connection") {
                    let hv = trim(line[col + 1..]);
                    if find_fold(hv, "close") >= 0 { conn_close = true; }
                    if find_fold(hv, "keep-alive") >= 0 { conn_ka = true; }
                }
            }
            if nl < 0 { break; }
            pos = end + 2;
        }
    }
    keep_alive_out = if conn_close { false } else if is_http11 { true } else { conn_ka };
    return true;
}

fn http_serialize_async_response_opts(resp: const Response&, keep_alive: bool,
                                      suppress_body: bool, wire: u8[>..]&) {
    wire.clear();
    let status_no_body = (resp.status >= 100 && resp.status < 200) || resp.status == 204 || resp.status == 304;
    var body_buf: u8[>..] = [];
    let blen = if status_no_body { 0 } else { resp_body_copy(resp, body_buf) };
    format(wire, "HTTP/1.1 ", resp.status, " ", status_reason(resp.status), "\r\n");
    if resp.content_type_len > 0 && !status_no_body {
        format(wire, "Content-Type: ", resp.content_type[..resp.content_type_len], "\r\n");
    }
    if !status_no_body { format(wire, "Content-Length: ", blen, "\r\n"); }
    wire.append(if keep_alive { "Connection: keep-alive\r\n" } else { "Connection: close\r\n" });
    if resp.extra_headers_len > 0 { wire.append(resp.extra_headers[..resp.extra_headers_len]); }
    wire.append("\r\n");
    if !status_no_body && !suppress_body && blen > 0 { wire.append(body_buf[..]); }
}

// Non-blocking cancellable HTTP/1.1 Keep-Alive request reader preserving pipelined bytes in `carry`.
// Returns 1=request parsed, 0=clean EOF before next request, -1=malformed/timeout/body too large.
async fn read_request_async_ka(sock: i64, timeout_ms: i32, carry: u8[>..]&,
                               req: Request&, keep_alive_out: bool&) -> i32 {
    keep_alive_out = false;
    var hdr_end: i64 = -1;
    loop {
        let rel = find(carry[..], "\r\n\r\n");
        if rel >= 0 { hdr_end = rel; break; }
        if carry.len > 65536 { carry.clear(); return -1; }
        let n = await net::read_async(sock, carry, 8192, timeout_ms);
        if n <= 0 { return if carry.len == 0 && n == 0 { 0 } else { -1 }; }
    }
    var cl: i64 = 0;
    if !http_parse_raw_into_async_req_ka(carry[..], hdr_end, req, cl, keep_alive_out) {
        carry.clear();
        return -1;
    }
    if cl < 0 || cl > 4194304 {
        carry.clear();
        return -1;
    }
    req.sock = sock;
    let body_start = hdr_end + 4;
    let total_need = body_start + cl;
    while carry.len < total_need {
        let n = await net::read_async(sock, carry, 8192, timeout_ms);
        if n <= 0 { carry.clear(); return -1; }
    }
    if cl > 0 {
        req_set_body(req, carry[body_start..total_need]);
    }
    if carry.len > total_need {
        var rem: u8[>..] = [];
        rem.append(carry[total_need..]);
        carry.clear();
        carry.append(rem[..]);
    } else {
        carry.clear();
    }
    return 1;
}

// Non-blocking cancellable HTTP/1.1 Keep-Alive response writer with optional HEAD body suppression.
async fn write_response_async_ka(sock: i64, resp: const Response&, keep_alive: bool,
                                 suppress_body: bool = false, timeout_ms: i32 = 5000) -> bool {
    var wire: u8[>..] = [];
    http_serialize_async_response_opts(resp, keep_alive, suppress_body, wire);
    let w = await net::write_async(sock, wire[..], timeout_ms);
    return w == wire.len;
}

// ---------------------------------------------------------------------------
// Pure-K RFC 1952 Gzip Response Compression & Zip-Bomb-Capped Decompression
// ---------------------------------------------------------------------------

fn req_accepts_gzip(req: const Request&) -> bool {
    let ae = req.header("Accept-Encoding");
    if ae.len == 0 { return false; }
    if find_fold(ae, "gzip") < 0 { return false; }
    if find_fold(ae, "gzip;q=0") >= 0 || find_fold(ae, "gzip; q=0") >= 0 {
        // Allow q=0.x (non-zero) while rejecting exact q=0 / q=0.0
        if find_fold(ae, "gzip;q=0.1") < 0 && find_fold(ae, "gzip;q=0.2") < 0 &&
           find_fold(ae, "gzip;q=0.3") < 0 && find_fold(ae, "gzip;q=0.4") < 0 &&
           find_fold(ae, "gzip;q=0.5") < 0 && find_fold(ae, "gzip;q=0.6") < 0 &&
           find_fold(ae, "gzip;q=0.7") < 0 && find_fold(ae, "gzip;q=0.8") < 0 &&
           find_fold(ae, "gzip;q=0.9") < 0 {
            return false;
        }
    }
    return true;
}

fn is_compressible_content_type(ct: const u8[:]) -> bool {
    return find_fold(ct, "application/json") >= 0 ||
           find_fold(ct, "text/") >= 0 ||
           find_fold(ct, "application/javascript") >= 0 ||
           find_fold(ct, "application/xml") >= 0 ||
           find_fold(ct, "image/svg+xml") >= 0;
}

// Compress an HTTP response body with RFC 1952 gzip when the client accepts gzip,
// content-type is compressible, body >= `min_bytes`, and compressed output is strictly smaller.
fn resp_compress_gzip(req: const Request&, resp: Response&, min_bytes: i64 = 512, level: i32 = 6) -> bool {
    if !req_accepts_gzip(req) { return false; }
    if (resp.status >= 100 && resp.status < 200) || resp.status == 204 || resp.status == 304 { return false; }
    if resp.content_type_len == 0 || !is_compressible_content_type(resp.content_type[..resp.content_type_len]) {
        return false;
    }
    if resp.extra_headers_len > 0 && find_fold(resp.extra_headers[..resp.extra_headers_len], "Content-Encoding:") >= 0 {
        return false;
    }
    var plain: u8[>..] = [];
    let plen = resp_body_copy(resp, plain);
    let eff_min = if min_bytes > 0 { min_bytes } else { 512 };
    if plen < eff_min { return false; }
    var gz: u8[>..] = [];
    if !gzip::compress(plain[..], level, gz) || gz.len == 0 || gz.len >= plen {
        return false;
    }
    resp_set_body(resp, gz[..]);
    async_resp_append_header(resp, "Content-Encoding: gzip");
    async_resp_append_header(resp, "Vary: Accept-Encoding");
    return true;
}

// Zip-bomb-capped RFC 1952 gzip decompression (hard ceiling 16 MiB).
fn gzip_decompress_safe(src: const u8[:], max_output: i64, out: u8[>..]&) -> i64 {
    let cap = if max_output <= 0 { 1048576 } else if max_output > 16777216 { 16777216 } else { max_output };
    return gzip::decompress(src, cap, out);
}

// ---------------------------------------------------------------------------
// Async-First Server-Sent Events (`AsyncSseStream`) & HTTP/1.1 Chunked
// Transfer-Encoding Streaming (`AsyncChunkedStream`) with `using` RAII Guards
// ---------------------------------------------------------------------------

struct AsyncSseStream {
    sock: i64 = -1,
    open: bool = false,
    timeout_ms: i32 = 5000,
}

fn dispose(s: AsyncSseStream&) {
    s.open = false;
    s.sock = -1;
}

async fn sse_begin_async(sock: i64, origin: const u8[:], allow_origins: const u8[:],
                         timeout_ms: i32 = 5000) -> AsyncSseStream {
    if sock <= 0 { return AsyncSseStream { .. }; }
    var hdr: u8[>..] = [];
    hdr.append("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n");
    hdr.append("Cache-Control: no-cache, no-transform\r\nConnection: close\r\nX-Accel-Buffering: no\r\n");
    if origin.len > 0 && allow_origins.len > 0 && !has_ctl_header_char(origin) {
        if allow_origins == "*" {
            hdr.append("Access-Control-Allow-Origin: *\r\n");
        } else if find(allow_origins, origin) >= 0 {
            hdr.append("Access-Control-Allow-Origin: ");
            hdr.append(origin);
            hdr.append("\r\nVary: Origin\r\n");
        }
    }
    hdr.append("\r\n");
    if (await net::write_async(sock, hdr[..], timeout_ms)) != hdr.len {
        return AsyncSseStream { .. };
    }
    return AsyncSseStream { sock: sock, open: true, timeout_ms: timeout_ms };
}

async fn sse_send_async(s: AsyncSseStream&, event_name: const u8[:], data: const u8[:],
                        event_id: const u8[:] = "") -> bool {
    if !s.open || s.sock <= 0 { return false; }
    var frame: u8[>..] = [];
    if event_id.len > 0 && !has_ctl_header_char(event_id) {
        frame.append("id: ");
        frame.append(event_id);
        frame.push('\n');
    }
    if event_name.len > 0 && !has_ctl_header_char(event_name) {
        frame.append("event: ");
        frame.append(event_name);
        frame.push('\n');
    }
    // Split multi-line payloads into RFC-compliant `data: ...` lines (prevents header/frame injection).
    var pos: i64 = 0;
    loop {
        frame.append("data: ");
        var line_end = pos;
        while line_end < data.len && data[line_end] != '\n' && data[line_end] != '\r' {
            line_end += 1;
        }
        frame.append(data[pos..line_end]);
        frame.push('\n');
        pos = line_end;
        if pos >= data.len { break; }
        if data[pos] == '\r' && pos + 1 < data.len && data[pos + 1] == '\n' {
            pos += 2;
        } else {
            pos += 1;
        }
        if pos >= data.len { break; }
    }
    frame.push('\n');
    if (await net::write_async(s.sock, frame[..], s.timeout_ms)) != frame.len {
        s.open = false;
        return false;
    }
    return true;
}

async fn sse_keepalive_async(s: AsyncSseStream&) -> bool {
    if !s.open || s.sock <= 0 { return false; }
    let ping = ": keepalive\n\n";
    if (await net::write_async(s.sock, ping, s.timeout_ms)) != ping.len {
        s.open = false;
        return false;
    }
    return true;
}

struct AsyncChunkedStream {
    sock: i64 = -1,
    open: bool = false,
    finished: bool = false,
    timeout_ms: i32 = 5000,
}

fn push_hex_len(n: i64, out: u8[>..]&) {
    let hex = "0123456789abcdef";
    var tmp: u8[16] = [0; 16];
    var len: i64 = 0;
    var v = n;
    if v <= 0 {
        out.push('0');
        return;
    }
    while v > 0 && len < 16 {
        tmp[len] = hex[(v & 15) as i64];
        v = v >> 4;
        len += 1;
    }
    var i = len;
    while i > 0 {
        i -= 1;
        out.push(tmp[i]);
    }
}

async fn chunked_begin_async(sock: i64, status: i32 = 200,
                             content_type: const u8[:] = "application/x-ndjson",
                             timeout_ms: i32 = 5000) -> AsyncChunkedStream {
    if sock <= 0 || has_ctl_header_char(content_type) { return AsyncChunkedStream { .. }; }
    var hdr: u8[>..] = [];
    format(hdr, "HTTP/1.1 ", status, " ", status_reason(status), "\r\nContent-Type: ", content_type,
           "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    if (await net::write_async(sock, hdr[..], timeout_ms)) != hdr.len {
        return AsyncChunkedStream { .. };
    }
    return AsyncChunkedStream { sock: sock, open: true, finished: false, timeout_ms: timeout_ms };
}

async fn chunked_write_async(s: AsyncChunkedStream&, chunk: const u8[:]) -> bool {
    if !s.open || s.finished || s.sock <= 0 { return false; }
    if chunk.len == 0 { return true; }
    var frame: u8[>..] = [];
    push_hex_len(chunk.len, frame);
    frame.append("\r\n");
    frame.append(chunk);
    frame.append("\r\n");
    if (await net::write_async(s.sock, frame[..], s.timeout_ms)) != frame.len {
        s.open = false;
        return false;
    }
    return true;
}

async fn chunked_end_async(s: AsyncChunkedStream&) -> bool {
    if !s.open || s.finished || s.sock <= 0 { return false; }
    s.open = false;
    s.finished = true;
    let term = "0\r\n\r\n";
    return (await net::write_async(s.sock, term, s.timeout_ms)) == term.len;
}

fn dispose(s: AsyncChunkedStream&) {
    if s.open && !s.finished && s.sock > 0 {
        s.open = false;
        s.finished = true;
        let _ = net::write_all(s.sock, "0\r\n\r\n");
    }
    s.sock = -1;
}

// ---------------------------------------------------------------------------
// RFC 9457 `application/problem+json` Standard Error Responses &
// HTTP `Accept` Content Negotiation
// ---------------------------------------------------------------------------

fn problem_json_escape(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789abcdef";
    for i in s.len {
        let c = s[i];
        if c == '"' { out.append("\\\""); }
        else if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c < 32 {
            out.append("\\u00");
            out.push(hex[(c >> 4) & 15]);
            out.push(hex[c & 15]);
        } else {
            out.push(c);
        }
    }
}

// Emit an RFC 9457 `application/problem+json` response with `type`, `title`, `status`, `detail`,
// optional `instance` URI, optional `trace_id`, and optional raw JSON `extensions_json` fields.
fn resp_problem(resp: Response&, status: i32, problem_type: const u8[:], title: const u8[:],
                detail: const u8[:], instance: const u8[:] = "", trace_id: const u8[:] = "",
                extensions_json: const u8[:] = "") -> Response& {
    let eff_type = if problem_type.len > 0 { problem_type } else { "about:blank" };
    let eff_title = if title.len > 0 { title } else { status_reason(status) };
    var body: u8[>..] = [];
    body.append("{\"type\":\"");
    problem_json_escape(body, eff_type);
    body.append("\",\"title\":\"");
    problem_json_escape(body, eff_title);
    format(body, "\",\"status\":", status, ",\"detail\":\"");
    problem_json_escape(body, detail);
    body.push('"');
    if instance.len > 0 {
        body.append(",\"instance\":\"");
        problem_json_escape(body, instance);
        body.push('"');
    }
    if trace_id.len > 0 {
        body.append(",\"trace_id\":\"");
        problem_json_escape(body, trace_id);
        body.push('"');
    }
    if extensions_json.len > 0 {
        body.push(',');
        body.append(extensions_json);
    }
    body.push('}');
    resp.status = status;
    async_copy_fixed(resp.content_type[..], resp.content_type_len, "application/problem+json; charset=utf-8");
    resp_set_body(resp, body[..]);
    return resp;
}

// Map a `kboot_ddd::DomainError` directly into an RFC 9457 `application/problem+json` response.
fn resp_problem_domain_error(resp: Response&, req: const Request&, err: const kboot_ddd::DomainError&) -> Response& {
    let st = err.http_status();
    var ptype: u8[>..] = [];
    format(ptype, "urn:kboot:error:", err.code[..]);
    let inst = if req.path_len > 0 { req.path[..req.path_len] } else { "" };
    let tid = req.header("X-Trace-Id");
    return resp_problem(resp, st, ptype[..], status_reason(st), err.message[..], inst, tid);
}

// Check if `Accept` header accepts `media_type` (e.g. "application/json", "text/html", "text/event-stream").
// Respects explicit `;q=0` opt-out and wildcard `*/*` fallback.
fn req_accepts_media(req: const Request&, media_type: const u8[:]) -> bool {
    if media_type.len == 0 { return false; }
    let acc = req.header("Accept");
    if acc.len == 0 { return true; }
    let pos = find_fold(acc, media_type);
    if pos >= 0 {
        let after = acc[pos + media_type.len..];
        if starts_with(after, ";q=0") || starts_with(after, "; q=0") {
            if !starts_with(after, ";q=0.1") && !starts_with(after, ";q=0.2") &&
               !starts_with(after, ";q=0.3") && !starts_with(after, ";q=0.4") &&
               !starts_with(after, ";q=0.5") && !starts_with(after, ";q=0.6") &&
               !starts_with(after, ";q=0.7") && !starts_with(after, ";q=0.8") &&
               !starts_with(after, ";q=0.9") {
                return false;
            }
        }
        return true;
    }
    return find_fold(acc, "*/*") >= 0;
}

// Returns true when the client prefers JSON over HTML (API clients, fetch/XHR, default `*/*`).
fn req_prefers_json(req: const Request&) -> bool {
    let acc = req.header("Accept");
    if acc.len == 0 { return true; }
    let jpos = find_fold(acc, "application/json");
    let hpos = find_fold(acc, "text/html");
    if jpos >= 0 && (hpos < 0 || jpos < hpos) { return req_accepts_media(req, "application/json"); }
    if hpos >= 0 { return false; }
    return req_accepts_media(req, "application/json");
}

// KBoot HTTP — 100% Pure-K Native TCP HTTP/1.1 Server & Client, Compile-Time Route Decorators,
// Parameterized Segment-Trie Router (:param / {param} / *wildcard), Middleware, CORS, Rate Limit, and SSE.

namespace kboot_http;

import std;
import os;
import ffi;
import net;
import json;
import kboot_ddd;
import kboot_config;
import kboot_validation;

// ---------------------------------------------------------------------------
// Compile-Time Route, Policy, Throttle, Caching & OpenAPI Decorators (v0.4.0)
// ---------------------------------------------------------------------------

decorator Get(path: const u8[:]) on fn;
decorator Post(path: const u8[:]) on fn;
decorator Put(path: const u8[:]) on fn;
decorator Patch(path: const u8[:]) on fn;
decorator Delete(path: const u8[:]) on fn;
decorator Route(method: const u8[:], path: const u8[:]) on fn;
decorator Middleware(name: const u8[:]) on fn;
decorator UseMiddleware(name: const u8[:]) on fn;
decorator RequireAuth() on fn;
decorator RequireRole(role: const u8[:]) on fn;
decorator Throttle(max_requests: i64, window_ms: i64) on fn;
decorator CacheControl(value: const u8[:]) on fn;
decorator Deprecated(reason: const u8[:]) on fn;
decorator OpenApi(summary: const u8[:], tag: const u8[:]) on fn;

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
// Request & Response Types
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

var g_http_lock_mem: u64 = 0;

fn http_lock_acquire() {
    if g_http_lock_mem == 0 {
        g_http_lock_mem = ffi::alloc(8);
        ffi::atomic_store_i64(g_http_lock_mem, 0);
    }
    while !ffi::atomic_cas_i64(g_http_lock_mem, 0, 1) {}
}

fn http_lock_release() {
    if g_http_lock_mem != 0 {
        ffi::atomic_store_i64(g_http_lock_mem, 0);
    }
}

fn listen_open_raw(host: const u8[:], port: i32, reuse_port: i32) -> i32 {
    let _ = reuse_port;
    let fd = net::listen_tcp(host, port);
    if fd <= 0 { return -1; }
    return fd as! i32;
}

fn listen_close_raw(fd: i32) {
    if fd > 0 { net::close(fd); }
}

// Cache-line-spaced atomic least-connections pool (slot 0 = nworkers, slot 1+i = worker i count)
fn pool_create_raw(total_workers: i32) -> u64 {
    var nw = total_workers;
    if nw < 1 { nw = 1; }
    if nw > 64 { nw = 64; }
    let mem = ffi::alloc(65 * 64);
    if mem == 0 { return 0; }
    ffi::atomic_store_i64(mem, nw);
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
    peer_cnt: i32 = 0,
    peers: i64[512] = [-1; 512],
    peer_active_ms: i64[512] = [0; 512],
}

var g_reactors: PureReactor[64] = [PureReactor { .. }; 64];

fn reactor_active_conns(rh: u64) -> i32 {
    if rh == 0 || rh > 64 { return 0; }
    let idx = (rh - 1) as i64;
    return if g_reactors[idx].active { g_reactors[idx].peer_cnt } else { 0 };
}

fn reactor_set_keepalive_timeout(rh: u64, timeout_ms: i64) {
    if rh == 0 || rh > 64 { return; }
    let idx = (rh - 1) as i64;
    if g_reactors[idx].active && timeout_ms > 0 {
        g_reactors[idx].keepalive_timeout_ms = timeout_ms;
    }
}

fn reactor_attach_core(fd: i32, shared_listen: bool, pool: u64, worker_id: i32, owns_listen: bool) -> u64 {
    if fd <= 0 { return 0; }
    let lport = net::local_port(fd);
    http_lock_acquire();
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

fn reactor_attach_raw(listen_fd: i32, shared_listen: i32) -> u64 {
    return reactor_attach_core(listen_fd, shared_listen != 0, 0, 0, true);
}

fn reactor_attach_pool_raw(listen_fd: i32, pool: u64, worker_id: i32) -> u64 {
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
    if r == 0 || r > 64 { return 0; }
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

fn reactor_try_accept_idx(idx: i64) -> i32 {
    let shared = g_reactors[idx].shared_listen;
    if shared && !worker_should_accept_idx(idx) {
        if g_reactors[idx].accept_defer < 2 {
            g_reactors[idx].accept_defer += 1;
            return 0;
        }
    }
    g_reactors[idx].accept_defer = 0;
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
        g_reactors[idx].peer_cnt = pos + 1;
        if shared && g_reactors[idx].pool != 0 {
            let wid = g_reactors[idx].worker_id;
            let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, 1);
        }
        acc += 1;
    }
    return acc;
}

fn reactor_evict_idle_idx(idx: i64, now_ms: i64) {
    let ka_ms = g_reactors[idx].keepalive_timeout_ms;
    if ka_ms <= 0 || g_reactors[idx].peer_cnt <= 0 { return; }
    var i: i32 = 0;
    while i < g_reactors[idx].peer_cnt {
        let last = g_reactors[idx].peer_active_ms[i];
        if last > 0 && now_ms - last > ka_ms {
            let pfd = g_reactors[idx].peers[i];
            let end = g_reactors[idx].peer_cnt - 1;
            g_reactors[idx].peers[i] = g_reactors[idx].peers[end];
            g_reactors[idx].peer_active_ms[i] = g_reactors[idx].peer_active_ms[end];
            g_reactors[idx].peers[end] = -1;
            g_reactors[idx].peer_active_ms[end] = 0;
            g_reactors[idx].peer_cnt = end;
            if g_reactors[idx].shared_listen && g_reactors[idx].pool != 0 {
                let wid = g_reactors[idx].worker_id;
                let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, -1);
            }
            if pfd > 0 { net::close(pfd); }
            continue;
        }
        i += 1;
    }
}

fn reactor_wait_raw(rh: u64, timeout_ms: i32, out_fds: i64[128]&, max_out: i32) -> i32 {
    if rh == 0 || rh > 64 || max_out <= 0 { return 0; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return 0; }
    let lim = if max_out < 128 { max_out } else { 128 };
    let t_start_ns = clock_ns();
    let deadline_ns = if timeout_ms > 0 { t_start_ns + (timeout_ms as i64) * 1000000 } else { 0 };
    var idle_spins: i32 = 0;

    loop {
        let _ = reactor_try_accept_idx(idx);
        var ready_cnt: i32 = 0;
        let pcnt = g_reactors[idx].peer_cnt;
        var i: i32 = 0;
        while i < pcnt && ready_cnt < lim {
            let pfd = g_reactors[idx].peers[i];
            if pfd > 0 {
                let pr = net::poll_read(pfd, 0);
                if pr != 0 {
                    out_fds[ready_cnt] = pfd;
                    g_reactors[idx].peer_active_ms[i] = t_start_ns / 1000000;
                    ready_cnt += 1;
                }
            }
            i += 1;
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
            var wms = (rem_ns + 999999) / 1000000;
            if wms > 50 { wms = 50; }
            let p = net::accept(g_reactors[idx].listen_fd, wms as! i32);
            if p > 0 {
                let _ = net::set_timeout(p, 5000, 5000);
                g_reactors[idx].peers[0] = p;
                g_reactors[idx].peer_active_ms[0] = clock_ns() / 1000000;
                g_reactors[idx].peer_cnt = 1;
                if g_reactors[idx].shared_listen && g_reactors[idx].pool != 0 {
                    let wid = g_reactors[idx].worker_id;
                    let _ = ffi::atomic_add_i64(g_reactors[idx].pool + ((wid + 1) * 64) as u64, 1);
                }
                if net::poll_read(p, 1) != 0 {
                    out_fds[0] = p;
                    return 1;
                }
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
            if idle_spins > 16 {
                reactor_evict_idle_idx(idx, now_ns / 1000000);
                sleep_ms(1);
            }
        }
    }
    return 0;
}

fn reactor_close_peer(rh: u64, fd: i64) {
    if fd <= 0 { return; }
    if rh > 0 && rh <= 64 {
        let idx = (rh - 1) as i64;
        if g_reactors[idx].active {
            let pcnt = g_reactors[idx].peer_cnt;
            var i: i32 = 0;
            while i < pcnt {
                if g_reactors[idx].peers[i] == fd {
                    let last = pcnt - 1;
                    g_reactors[idx].peers[i] = g_reactors[idx].peers[last];
                    g_reactors[idx].peer_active_ms[i] = g_reactors[idx].peer_active_ms[last];
                    g_reactors[idx].peers[last] = -1;
                    g_reactors[idx].peer_active_ms[last] = 0;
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
    }
    net::close(fd);
}

fn reactor_close(rh: u64) {
    if rh == 0 || rh > 64 { return; }
    let idx = (rh - 1) as i64;
    if !g_reactors[idx].active { return; }
    var i: i32 = 0;
    while i < g_reactors[idx].peer_cnt {
        if g_reactors[idx].peers[i] > 0 { net::close(g_reactors[idx].peers[i]); }
        i += 1;
    }
    if g_reactors[idx].owns_listen && g_reactors[idx].listen_fd > 0 {
        net::close(g_reactors[idx].listen_fd);
    }
    http_lock_acquire();
    g_reactors[idx] = PureReactor { .. };
    http_lock_release();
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

fn fork_workers(total_workers: i32) -> i32 {
    let _ = total_workers;
    return 0;
}

fn stop_forked_workers() {}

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

// Pure-K RFC 9112 hardened single-pass HTTP/1.1 request head parser.
// Rejects duplicate Content-Length and Content-Length + Transfer-Encoding smuggling, and >64 header floods.
// Returns: 1 = complete head parsed, 0 = incomplete, -1 = malformed/smuggling.
fn http_parse_head_fast_raw(raw: const u8[:], out: i64[16]&) -> i32 {
    let n = raw.len;
    if n < 4 { return 0; }
    var p: i64 = 0;
    while p < n && raw[p] != ' ' && raw[p] != '\r' { p += 1; }
    if p == 0 || p >= n || raw[p] != ' ' { return if p >= n { 0 } else { -1 }; }
    let sp1 = p;
    p += 1;

    let target_start = p;
    var qm_off: i64 = -1;
    var flags: i64 = 0;
    while p < n {
        let c = raw[p];
        if c == ' ' { break; }
        if c == '\r' || c == '\n' { return -1; }
        if c == '?' && qm_off < 0 { qm_off = p - target_start; }
        else if c == '%' && qm_off < 0 { flags |= 16; }
        p += 1;
    }
    if p == target_start || p >= n { return if p >= n { 0 } else { -1 }; }
    let target_end = p;
    p += 1;

    let ver_start = p;
    while p < n && raw[p] != '\r' { p += 1; }
    if p + 1 >= n { return 0; }
    if raw[p + 1] != '\n' { return -1; }
    let ver_end = p;
    if ver_end - ver_start == 8 && raw[ver_start..ver_end] == "HTTP/1.1" {
        flags |= 32;
    }
    p += 2;

    let hdrs_start = p;
    var cl_val: i64 = 0;
    var orig_v0: i64 = -1; var orig_v1: i64 = -1;
    var auth_v0: i64 = -1; var auth_v1: i64 = -1;
    var trace_v0: i64 = -1; var trace_v1: i64 = -1;
    var hdr_end: i64 = -1;
    var hdr_count: i32 = 0;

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
        while cr < n && raw[cr] != '\r' { cr += 1; }
        if cr + 1 >= n { return 0; }
        if raw[cr + 1] != '\n' { return -1; }

        let k0 = raw[p] | 32;
        if k0 == 'c' || k0 == 'a' || k0 == 'o' || k0 == 't' || k0 == 'x' {
            let llen = cr - p;
            if k0 == 'c' {
                if llen > 15 && raw[p + 14] == ':' && eq_fold(raw[p..p + 14], "content-length") {
                    var vs = p + 15;
                    while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                    var ve = cr;
                    while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                    // RFC 9112 §6.3: reject duplicate Content-Length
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
                } else if llen > 11 && raw[p + 10] == ':' && eq_fold(raw[p..p + 10], "connection") {
                    var vs = p + 11;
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
            } else if k0 == 'a' && llen > 14 && raw[p + 13] == ':' && eq_fold(raw[p..p + 13], "authorization") {
                var vs = p + 14;
                while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                var ve = cr;
                while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                auth_v0 = vs - hdrs_start;
                auth_v1 = ve - hdrs_start;
            } else if k0 == 'o' && llen > 7 && raw[p + 6] == ':' && eq_fold(raw[p..p + 6], "origin") {
                var vs = p + 7;
                while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                var ve = cr;
                while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                orig_v0 = vs - hdrs_start;
                orig_v1 = ve - hdrs_start;
            } else if k0 == 't' && llen > 18 && raw[p + 17] == ':' && eq_fold(raw[p..p + 17], "transfer-encoding") {
                if find_fold(raw[p + 18..cr], "chunked") >= 0 { flags |= 2; }
            } else if k0 == 'x' {
                if llen > 11 && raw[p + 10] == ':' && eq_fold(raw[p..p + 10], "x-trace-id") {
                    var vs = p + 11;
                    while vs < cr && (raw[vs] == ' ' || raw[vs] == '\t') { vs += 1; }
                    var ve = cr;
                    while ve > vs && (raw[ve - 1] == ' ' || raw[ve - 1] == '\t') { ve -= 1; }
                    trace_v0 = vs - hdrs_start;
                    trace_v1 = ve - hdrs_start;
                } else if llen > 16 && raw[p + 15] == ':' && eq_fold(raw[p..p + 15], "x-forwarded-for") {
                    flags |= 64;
                }
            }
        }
        p = cr + 2;
    }
    if hdr_end < 0 { return 0; }
    // RFC 9112 §6.3: reject conflicting Content-Length + Transfer-Encoding (HTTP Request Smuggling)
    if (flags & 1) != 0 && (flags & 2) != 0 { return -1; }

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

var g_route_tables: PureRouteTable[16] = [PureRouteTable { .. }; 16];

fn rt_method_idx(m: const u8[:]) -> i32 {
    if m.len == 0 { return 7; }
    let c0 = m[0];
    if c0 == 'G' && m.len == 3 { return 0; }
    if c0 == 'P' {
        if m.len == 4 && m[1] == 'O' { return 1; }
        if m.len == 3 && m[1] == 'U' { return 2; }
        if m.len == 5 && m[1] == 'A' { return 3; }
    }
    if c0 == 'D' && m.len == 6 { return 4; }
    if c0 == 'H' && m.len == 4 { return 5; }
    if c0 == 'O' && m.len == 7 { return 6; }
    return 7;
}

fn rt_create() -> u64 {
    http_lock_acquire();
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
    if rt == 0 || rt > 16 { return; }
    http_lock_acquire();
    g_route_tables[(rt - 1) as i64] = PureRouteTable { .. };
    http_lock_release();
}

fn rt_add_raw(rt: u64, method: const u8[:], pattern: const u8[:], route_id: i32) -> i32 {
    if rt == 0 || rt > 16 || pattern.len <= 0 || pattern[0] != '/' { return 0; }
    let idx = (rt - 1) as i64;
    if !g_route_tables[idx].active { return 0; }
    let midx = rt_method_idx(method);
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

fn rt_match_raw(rt: u64, method: const u8[:], path: const u8[:],
                v0: i64[8]&, v1: i64[8]&, meta_out: i32[2]&) -> i32 {
    if rt == 0 || rt > 16 || path.len <= 0 || path[0] != '/' { return -1; }
    let idx = (rt - 1) as i64;
    if !g_route_tables[idx].active { return -1; }
    let midx = rt_method_idx(method);
    let pe = path.len;
    var cur: i32 = 0;
    var pcnt: i32 = 0;
    var sp: i64 = 1;
    loop {
        var ep = sp;
        while ep < pe && path[ep] != '/' { ep += 1; }
        let seg = path[sp..ep];
        var next_node: i32 = -1;
        var e = g_route_tables[idx].nodes[cur].first_edge;
        while e >= 0 {
            if g_route_tables[idx].edges[e].seg[..] == seg {
                next_node = g_route_tables[idx].edges[e].child_idx;
                break;
            }
            e = g_route_tables[idx].edges[e].next_edge;
        }
        if next_node < 0 {
            let pch = g_route_tables[idx].nodes[cur].param_child;
            if pch >= 0 && seg.len > 0 {
                if pcnt < 8 {
                    v0[pcnt] = sp;
                    v1[pcnt] = ep;
                    pcnt += 1;
                }
                next_node = pch;
            } else {
                return -1;
            }
        }
        cur = next_node;
        if ep >= pe { break; }
        sp = ep + 1;
    }
    var mi = g_route_tables[idx].nodes[cur].meta_by_method[midx];
    if mi < 0 { mi = g_route_tables[idx].nodes[cur].meta_by_method[7]; }
    if mi < 0 { return -1; }
    meta_out[0] = pcnt;
    meta_out[1] = mi;
    return g_route_tables[idx].metas[mi].route_id;
}

fn rt_param_idx_raw(rt: u64, meta_idx: i32, name: const u8[:]) -> i32 {
    if rt == 0 || rt > 16 || meta_idx < 0 || name.len == 0 { return -1; }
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

root struct Request {
    method: u8[..15] = "GET",
    raw_target: u8[..1023] = "/",
    path: u8[..511] = "/",
    query: u8[..511] = "",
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

root struct Response {
    status: i32 = 200,
    content_type: u8[..127] = "application/json; charset=utf-8",
    streamed: bool = false,
    handled: bool = false,
    headers: HeaderKV[>..<] = [],
    body: u8[>..] = [],
}

fn req_reset(req: Request&) {
    req.method = "GET";
    req.raw_target = "/";
    req.path = "/";
    req.query = "";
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

fn resp_reset(resp: Response&) {
    resp.status = 200;
    if resp.content_type.len != 31 || resp.content_type[0] != 'a' || resp.content_type[..] != "application/json; charset=utf-8" {
        resp.content_type = "application/json; charset=utf-8";
    }
    resp.streamed = false;
    resp.handled = false;
    if resp.headers.len > 0 { resp.headers.clear(); }
    if resp.body.len > 0 { resp.body.clear(); }
}

fn req_header(req: const Request&, name: const u8[:]) -> const u8[:] {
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

fn req_bearer(req: const Request&) -> const u8[:] {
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

fn req_cookie(req: const Request&, name: const u8[:]) -> const u8[:] {
    let raw = req_header(req, "Cookie");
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
    return "";
}

fn req_query(req: const Request&, name: const u8[:], out: u8[>..]&) -> bool {
    let q = req.query[..];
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

fn req_param(req: const Request&, name: const u8[:]) -> const u8[:] {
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

// Match `req` against a compiled RouteTable (O(1) static hash + O(depth) flat segment trie).
// Note: `rt` must outlive `req` while `req_param` is queried on the matched request.
fn rt_match(rt: u64, req: Request&) -> i32 {
    var meta: i32[2] = [0, -1];
    let rid = rt_match_raw(rt, req.method[..], req.path[..], req.fast_p_v0, req.fast_p_v1, meta);
    if rid < 0 { return -1; }
    if req.params.len > 0 { req.params.clear(); }
    req.fast_p_count = meta[0];
    req.fast_rt = rt;
    req.fast_rt_meta = meta[1];
    return rid;
}

fn resp_set_header(resp: Response&, name: const u8[:], value: const u8[:]) {
    let k = kboot_ddd::clip(name, 63);
    let v = kboot_ddd::clip(value, 511);
    for i in resp.headers.len {
        if eq_fold(resp.headers[i].name[..], k) {
            resp.headers[i].value = v;
            return;
        }
    }
    resp.headers.push(HeaderKV { name: k, value: v });
}

// OWASP enterprise security response headers helper
fn resp_security_headers(resp: Response&) {
    resp_set_header(resp, "X-Content-Type-Options", "nosniff");
    resp_set_header(resp, "X-Frame-Options", "DENY");
    resp_set_header(resp, "Referrer-Policy", "strict-origin-when-cross-origin");
    resp_set_header(resp, "X-XSS-Protection", "0");
}

// RFC 9110 Conditional GET ETag check: returns true and writes 304 Not Modified if If-None-Match matches.
fn resp_etag_check(req: const Request&, resp: Response&, etag: const u8[:]) -> bool {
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
fn resp_method_not_allowed(resp: Response&, allow_csv: const u8[:]) {
    resp_set_header(resp, "Allow", allow_csv);
    resp_json(resp, 405, "{\"error\":\"method_not_allowed\"}");
}

// Enterprise structured JSON HTTP access log formatter.
fn format_access_log_json(req: const Request&, resp: const Response&, latency_us: i64, out: u8[>..]&) {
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

fn resp_json(resp: Response&, status: i32, body: const u8[:]) {
    resp.status = status;
    resp.content_type = "application/json; charset=utf-8";
    resp.body.clear();
    resp.body.append(body);
    resp.handled = true;
}

fn resp_text(resp: Response&, status: i32, body: const u8[:]) {
    resp.status = status;
    resp.content_type = "text/plain; charset=utf-8";
    resp.body.clear();
    resp.body.append(body);
    resp.handled = true;
}

fn resp_html(resp: Response&, status: i32, body: const u8[:]) {
    resp.status = status;
    resp.content_type = "text/html; charset=utf-8";
    resp.body.clear();
    resp.body.append(body);
    resp.handled = true;
}

fn resp_bytes(resp: Response&, status: i32, content_type: const u8[:], data: const u8[:]) {
    resp.status = status;
    resp.content_type = kboot_ddd::clip(content_type, 127);
    resp.body.clear();
    resp.body.append(data);
    resp.handled = true;
}

fn resp_empty(resp: Response&, status: i32) {
    resp.status = status;
    resp.body.clear();
    resp.handled = true;
}

fn resp_redirect(resp: Response&, status: i32, location: const u8[:]) {
    resp.status = status;
    resp_set_header(resp, "Location", location);
    resp.body.clear();
    resp.handled = true;
}

fn resp_error(resp: Response&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    kboot_ddd::format_error_json(err, out);
    resp_json(resp, kboot_ddd::error_http_status(err), out[..]);
}

// Append a Set-Cookie header (supports multiple cookies via separate headers).
fn resp_set_cookie(resp: Response&, name: const u8[:], value: const u8[:],
                   path: const u8[:], max_age_sec: i64, http_only: bool,
                   secure: bool, same_site: const u8[:]) {
    var val: u8[>..] = [];
    format(val, name, "=", value);
    if path.len > 0 { format(val, "; Path=", path); }
    if max_age_sec >= 0 { format(val, "; Max-Age=", max_age_sec); }
    if http_only { val.append("; HttpOnly"); }
    if secure { val.append("; Secure"); }
    if same_site.len > 0 { format(val, "; SameSite=", same_site); }
    resp.headers.push(HeaderKV { name: "Set-Cookie", value: kboot_ddd::clip(val[..], 511) });
}

// Apply hardened OWASP security response headers.
fn resp_apply_security_headers(resp: Response&) {
    resp_set_header(resp, "X-Content-Type-Options", "nosniff");
    resp_set_header(resp, "X-Frame-Options", "DENY");
    resp_set_header(resp, "Referrer-Policy", "strict-origin-when-cross-origin");
    resp_set_header(resp, "Permissions-Policy", "camera=(), microphone=(), geolocation=()");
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
    let pos = find_fold(header_val, needle[..]);
    if pos < 0 { return false; }
    let rest = trim(header_val[pos + needle.len..]);
    if rest.len == 0 { return false; }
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

fn parse_multipart(content_type: const u8[:], body: const u8[:], form: MultipartForm&) -> bool {
    form.parts.clear();
    form.arena.clear();
    if find_fold(content_type, "multipart/form-data") < 0 { return false; }
    var boundary: u8[>..] = [];
    if !extract_quoted_param(content_type, "boundary", boundary) || boundary.len == 0 { return false; }

    var delim: u8[>..] = [];
    format(delim, "--", boundary[..]);
    var pos = find(body, delim[..]);
    if pos < 0 { return false; }

    loop {
        pos += delim.len;
        if pos + 2 <= body.len && body[pos] == '-' && body[pos + 1] == '-' { break; }
        if pos + 2 <= body.len && body[pos] == '\r' && body[pos + 1] == '\n' { pos += 2; }
        else if pos < body.len && body[pos] == '\n' { pos += 1; }
        else { break; }

        let next_pos = find(body[pos..], delim[..]);
        if next_pos < 0 { break; }
        var part_raw = body[pos..pos + next_pos];
        // Strip trailing CRLF or LF preceding next boundary
        if part_raw.len >= 2 && part_raw[part_raw.len - 2] == '\r' && part_raw[part_raw.len - 1] == '\n' {
            part_raw = part_raw[..part_raw.len - 2];
        } else if part_raw.len >= 1 && part_raw[part_raw.len - 1] == '\n' {
            part_raw = part_raw[..part_raw.len - 1];
        }

        let hdr_sep = find(part_raw, "\r\n\r\n");
        let sep_len: i64 = if hdr_sep >= 0 { 4 } else { 2 };
        let hdr_end = if hdr_sep >= 0 { hdr_sep } else { find(part_raw, "\n\n") };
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

fn mime_for_path(path: const u8[:]) -> const u8[:] {
    if ends_with(path, ".html") || ends_with(path, ".htm") { return "text/html; charset=utf-8"; }
    if ends_with(path, ".css") { return "text/css; charset=utf-8"; }
    if ends_with(path, ".js") || ends_with(path, ".mjs") { return "application/javascript; charset=utf-8"; }
    if ends_with(path, ".json") { return "application/json; charset=utf-8"; }
    if ends_with(path, ".svg") { return "image/svg+xml"; }
    if ends_with(path, ".png") { return "image/png"; }
    if ends_with(path, ".jpg") || ends_with(path, ".jpeg") { return "image/jpeg"; }
    if ends_with(path, ".webp") { return "image/webp"; }
    if ends_with(path, ".ico") { return "image/x-icon"; }
    if ends_with(path, ".wasm") { return "application/wasm"; }
    if ends_with(path, ".pdf") { return "application/pdf"; }
    if ends_with(path, ".md") || ends_with(path, ".txt") { return "text/plain; charset=utf-8"; }
    return "application/octet-stream";
}

fn is_safe_rel_path(rel: const u8[:]) -> bool {
    if rel.len == 0 || rel[0] == '/' || rel[0] == '\\' { return false; }
    if find(rel, "..") >= 0 || find(rel, "\\") >= 0 { return false; }
    for c in rel {
        if c == 0 { return false; }
    }
    return true;
}

fn serve_static_file(req: const Request&, resp: Response&, root_dir: const u8[:],
                     rel_path: const u8[:], cache_control: const u8[:]) -> bool {
    if !is_safe_rel_path(rel_path) {
        resp_error(resp, kboot_ddd::err_forbidden("invalid static path"));
        return false;
    }
    var full: u8[>..] = [];
    format(full, root_dir, "/", rel_path);
    var content: u8[>..] = [];
    if !read_file(full[..], content) {
        return false;
    }
    let h = hash(content[..]);
    var etag: u8[>..] = [];
    format(etag, "W/\"", content.len, "-", h, "\"");
    resp_set_header(resp, "ETag", etag[..]);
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

fn resp_apply_cors(resp: Response&, origin: const u8[:], allow_origins: const u8[:]) {
    if origin.len == 0 { return; }
    var allowed: u8[>..] = [];
    if allow_origins == "*" {
        allowed.append(origin);
    } else {
        var pos: i64 = 0;
        var matched = false;
        while pos <= allow_origins.len {
            let comma = find(allow_origins[pos..], ",");
            let end = if comma < 0 { allow_origins.len } else { pos + comma };
            if trim(allow_origins[pos..end]) == origin {
                matched = true;
                break;
            }
            if comma < 0 { break; }
            pos = end + 1;
        }
        if matched { allowed.append(origin); } else { return; }
    }
    resp_set_header(resp, "Access-Control-Allow-Origin", allowed[..]);
    resp_set_header(resp, "Access-Control-Allow-Credentials", "true");
    resp_set_header(resp, "Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    resp_set_header(resp, "Access-Control-Allow-Headers",
                    "Authorization, Content-Type, X-Workspace-Token, X-Agent-Name, X-Inertia, X-Inertia-Version, X-Inertia-Partial-Data, X-Inertia-Partial-Component, Accept");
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

fn scan_byte(s: const u8[:], start: i64, needle: u8) -> i64 {
    var i = start;
    while i < s.len {
        if s[i] == needle { return i; }
        i += 1;
    }
    return -1;
}

fn match_route(method: const u8[:], pattern: const u8[:], req: Request&) -> bool {
    if req.method[..] != method && method != "*" && !eq_fold(method, req.method[..]) { return false; }
    let actual = req.path[..];
    let plen = pattern.len;
    let alen = actual.len;
    if plen == alen && pattern == actual {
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
fn match_route_slow(pattern: const u8[:], actual: const u8[:], req: Request&) -> bool {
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
    if status == 400 { return "Bad Request"; }
    if status == 401 { return "Unauthorized"; }
    if status == 403 { return "Forbidden"; }
    if status == 404 { return "Not Found"; }
    if status == 405 { return "Method Not Allowed"; }
    if status == 409 { return "Conflict"; }
    if status == 413 { return "Payload Too Large"; }
    if status == 422 { return "Unprocessable Entity"; }
    if status == 429 { return "Too Many Requests"; }
    if status == 500 { return "Internal Server Error"; }
    if status == 502 { return "Bad Gateway"; }
    if status == 503 { return "Service Unavailable"; }
    return "OK";
}

fn decode_chunked_consumed(raw: const u8[:], out: u8[>..]&, consumed_out: i64&) -> bool {
    var pos: i64 = 0;
    while pos < raw.len {
        let crlf = find(raw[pos..], "\r\n");
        if crlf < 0 { return false; }
        var size_line = raw[pos..pos + crlf];
        let semi = find(size_line, ";");
        if semi >= 0 { size_line = size_line[..semi]; }
        let sz, ok = parse_int(trim(size_line), 16);
        if !ok || sz < 0 { return false; }
        pos = pos + crlf + 2;
        if sz == 0 {
            if pos + 2 <= raw.len && raw[pos] == '\r' && raw[pos + 1] == '\n' { pos += 2; }
            consumed_out = pos;
            return true;
        }
        if pos + sz > raw.len { return false; }
        out.append(raw[pos..pos + sz]);
        pos += sz;
        if pos + 2 <= raw.len && raw[pos] == '\r' && raw[pos + 1] == '\n' { pos += 2; }
    }
    return false;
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
fn read_request_buffered(sock: i64, max_body: i64, raw: u8[>..]&, req: Request&) -> i32 {
    req_reset(req);
    req.sock = sock;
    var hdr_end: i64 = -1;
    let max_hdr: i64 = 32768;
    var scan_from: i64 = 0;

    loop {
        if raw.len >= 4 {
            let rel = find(raw[scan_from..], "\r\n\r\n");
            if rel >= 0 { hdr_end = scan_from + rel; break; }
            scan_from = if raw.len > 3 { raw.len - 3 } else { 0 };
        }
        if raw.len >= max_hdr { return -2; }
        let n = net::read(sock, raw, 8192);
        if n == 0 { return if raw.len == 0 { 0 } else { -1 }; }
        if n < 0 { return if raw.len == 0 && n == -2 { 0 } else { -1 }; }
    }

    // Request line: METHOD TARGET HTTP/1.1
    let first_crlf = find(raw[..hdr_end], "\r\n");
    let req_line = if first_crlf < 0 { raw[..hdr_end] } else { raw[..first_crlf] };
    let sp1 = find(req_line, " ");
    if sp1 <= 0 { return -1; }
    let rest1 = req_line[sp1 + 1..];
    let sp2 = find(rest1, " ");
    if sp2 <= 0 { return -1; }

    req.method = kboot_ddd::clip(req_line[..sp1], 15);
    let target = rest1[..sp2];
    req.raw_target = kboot_ddd::clip(target, 1023);
    req.http_version = kboot_ddd::clip(trim(rest1[sp2 + 1..]), 15);

    let qm = find(target, "?");
    let raw_path = if qm >= 0 { target[..qm] } else { target };
    if find(raw_path, "%") < 0 {
        req.path = kboot_ddd::clip(raw_path, 511);
    } else {
        var clean_p: u8[>..] = [];
        url_decode(raw_path, clean_p, false);
        req.path = kboot_ddd::clip(clean_p[..], 511);
    }
    req.query = if qm >= 0 { kboot_ddd::clip(target[qm + 1..], 511) } else { "" };

    // Headers
    var hpos = if first_crlf < 0 { hdr_end } else { first_crlf + 2 };
    while hpos < hdr_end {
        let nl = find(raw[hpos..hdr_end], "\r\n");
        let end = if nl < 0 { hdr_end } else { hpos + nl };
        let line = raw[hpos..end];
        let colon = find(line, ":");
        if colon > 0 {
            let k = kboot_ddd::clip(trim(line[..colon]), 63);
            let v = kboot_ddd::clip(trim(line[colon + 1..]), 511);
            req.headers.push(HeaderKV { name: k, value: v });
        }
        if nl < 0 { break; }
        hpos = end + 2;
    }

    // Assign trace id (propagate incoming X-Trace-Id or generate zero-alloc trace ID)
    let incoming_trace = req_header(req, "X-Trace-Id");
    if incoming_trace.len > 0 {
        req.trace_id = kboot_ddd::clip(incoming_trace, 63);
    } else {
        req.trace_id = kboot_ddd::fast_trace_id_trc();
    }

    // Extract client IP if forwarded
    let xff = req_header(req, "X-Forwarded-For");
    if xff.len > 0 {
        let comma = find(xff, ",");
        let hop = if comma < 0 { trim(xff) } else { trim(xff[..comma]) };
        if hop.len > 0 { req.remote_ip = kboot_ddd::clip(hop, 63); }
    }

    // Body (Content-Length or Transfer-Encoding: chunked)
    let body_start = hdr_end + 4;
    let te = req_header(req, "Transfer-Encoding");
    let cl_s = req_header(req, "Content-Length");

    if te.len > 0 && find_fold(te, "chunked") >= 0 {
        loop {
            var decoded: u8[>..] = [];
            var chunk_consumed: i64 = 0;
            if decode_chunked_consumed(raw[body_start..], decoded, chunk_consumed) {
                if decoded.len > max_body { return -2; }
                req.body.append(decoded[..]);
                buf_consume_prefix(raw, body_start + chunk_consumed);
                return 1;
            }
            if raw.len - body_start > max_body + 65536 { return -2; }
            let n = net::read(sock, raw, 16384);
            if n <= 0 { return -1; }
        }
    } else if cl_s.len > 0 {
        let cl, ok = parse_int(trim(cl_s), 10);
        if !ok || cl < 0 { return -1; }
        if cl > max_body { return -2; }
        let target_len = body_start + cl;
        while raw.len < target_len {
            let need = target_len - raw.len;
            let n = net::read(sock, raw, if need > 65536 { 65536 } else { need });
            if n <= 0 { return -1; }
        }
        if cl > 0 {
            req.body.append(raw[body_start..target_len]);
        }
        buf_consume_prefix(raw, target_len);
    } else {
        buf_consume_prefix(raw, body_start);
    }
    return 1;
}

fn read_request(sock: i64, max_body: i64, req: Request&) -> i32 {
    var raw: u8[>..] = [];
    return read_request_buffered(sock, max_body, raw, req);
}

// Single-syscall coalesced response serializer supporting HTTP/1.1 Keep-Alive.
fn write_response_ex(sock: i64, resp: const Response&, keep_alive: bool, wire: u8[>..]&) -> bool {
    if resp.streamed { return true; }
    wire.clear();
    format(wire, "HTTP/1.1 ", resp.status, " ", status_reason(resp.status), "\r\n");
    if resp.content_type.len > 0 && resp.status != 204 && resp.status != 304 {
        format(wire, "Content-Type: ", resp.content_type[..], "\r\n");
    }
    format(wire, "Content-Length: ", resp.body.len, "\r\n");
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
    if resp.body.len > 0 && resp.body.len <= 65536 {
        // Coalesce headers + body into ONE write syscall (eliminates delayed-ACK stalls)
        wire.append(resp.body[..]);
        return net::write_all(sock, wire[..]);
    }
    if !net::write_all(sock, wire[..]) { return false; }
    if resp.body.len > 0 {
        if !net::write_all(sock, resp.body[..]) { return false; }
    }
    return true;
}

fn write_response(sock: i64, resp: const Response&) -> bool {
    var wire: u8[>..] = [];
    return write_response_ex(sock, resp, false, wire);
}

// ---------------------------------------------------------------------------
// SSE (Server-Sent Events) Live Stream Writer
// ---------------------------------------------------------------------------

fn sse_begin(sock: i64, origin: const u8[:], allow_origins: const u8[:], resp: Response&) -> bool {
    var head: u8[>..] = [];
    head.append("HTTP/1.1 200 OK\r\n");
    head.append("Content-Type: text/event-stream; charset=utf-8\r\n");
    head.append("Cache-Control: no-cache, no-transform\r\n");
    head.append("Connection: keep-alive\r\n");
    head.append("X-Accel-Buffering: no\r\n");
    if allow_origins == "*" {
        let ao = if origin.len > 0 { origin } else { "*" };
        format(head, "Access-Control-Allow-Origin: ", ao, "\r\n");
        head.append("Access-Control-Allow-Credentials: true\r\n");
    }
    head.append("\r\n");
    resp.streamed = true;
    resp.handled = true;
    return net::write_all(sock, head[..]);
}

fn sse_send(sock: i64, event_name: const u8[:], data: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    if event_name.len > 0 {
        format(frame, "event: ", event_name, "\n");
    }
    // Split multiline data per SSE spec
    var pos: i64 = 0;
    while pos <= data.len {
        let nl = find(data[pos..], "\n");
        let end = if nl < 0 { data.len } else { pos + nl };
        format(frame, "data: ", data[pos..end], "\n");
        if nl < 0 { break; }
        pos = end + 1;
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
    let sock = net::connect_tcp(host, port, timeout_ms);
    if sock <= 0 { return -1; }
    defer net::close(sock);
    let _ = net::set_timeout(sock, timeout_ms, timeout_ms);

    var req: u8[>..] = [];
    format(req, method, " ", target, " HTTP/1.1\r\n");
    format(req, "Host: ", host, ":", port, "\r\n");
    req.append("User-Agent: kboot-http/0.1\r\n");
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

    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    loop {
        let n = net::read(sock, raw, 16384);
        let idx = find(raw, "\r\n\r\n");
        if idx >= 0 { hdr_end = idx; break; }
        if n <= 0 { break; }
    }
    if hdr_end < 0 { return -1; }

    let st_end = find(raw[..hdr_end], "\r\n");
    let st_line = if st_end < 0 { raw[..hdr_end] } else { raw[..st_end] };
    let sp1 = find(st_line, " ");
    if sp1 < 0 { return -1; }
    let rest = trim(st_line[sp1 + 1..]);
    let sp2 = find(rest, " ");
    let code_s = if sp2 < 0 { rest } else { rest[..sp2] };
    let code, ok = parse_int(code_s, 10);
    if !ok { return -1; }

    if st_end >= 0 && st_end + 2 <= hdr_end {
        resp_headers.append(raw[st_end + 2..hdr_end]);
    }
    let body_start = hdr_end + 4;
    if code == 204 || code == 304 { return code as! i32; }

    loop {
        let n = net::read(sock, raw, 65536);
        if n <= 0 { break; }
    }
    if raw.len > body_start {
        if find_fold(resp_headers[..], "transfer-encoding: chunked") >= 0 {
            let _ = decode_chunked(raw[body_start..], resp_body);
        } else {
            resp_body.append(raw[body_start..]);
        }
    }
    return code as! i32;
}

// ---------------------------------------------------------------------------
// Fixed-Window Rate Limiter (Middleware Helper, O(1) Hash-Indexed)
// ---------------------------------------------------------------------------

struct RateBucket {
    key: u8[..127] = "",
    window_start_ms: i64 = 0,
    count: i64 = 0,
}

root struct RateLimiter {
    buckets: RateBucket[>..<] = [],
    index: i64[>..<] = [],
}

fn rl_reindex(rl: RateLimiter&, new_cap: i64) {
    rl.index.clear();
    rl.index.resize(new_cap, 0);
    let mask = new_cap - 1;
    for i in rl.buckets.len {
        var slot = (hash(rl.buckets[i].key[..]) & (mask as u64)) as i64;
        while rl.index[slot] != 0 { slot = (slot + 1) & mask; }
        rl.index[slot] = i + 1;
    }
}

fn rate_limit_allow(rl: RateLimiter&, key: const u8[:], max_requests: i64,
                    window_ms: i64, now_ms: i64) -> i64, bool {
    let k = kboot_ddd::clip(key, 127);
    var idx: i64 = -1;
    if rl.index.len > 0 {
        let mask = rl.index.len - 1;
        var slot = (hash(k) & (mask as u64)) as i64;
        loop {
            let v = rl.index[slot];
            if v == 0 { break; }
            if rl.buckets[v - 1].key[..] == k { idx = v - 1; break; }
            slot = (slot + 1) & mask;
        }
    }
    if idx < 0 {
        idx = rl.buckets.len;
        rl.buckets.push(RateBucket { key: k, window_start_ms: now_ms, count: 0 });
        if rl.index.len == 0 {
            rl_reindex(rl, 32);
        } else if (rl.buckets.len * 3) >= (rl.index.len * 2) {
            rl_reindex(rl, rl.index.len * 2);
        } else {
            let mask = rl.index.len - 1;
            var slot = (hash(k) & (mask as u64)) as i64;
            while rl.index[slot] != 0 { slot = (slot + 1) & mask; }
            rl.index[slot] = idx + 1;
        }
    }
    if now_ms - rl.buckets[idx].window_start_ms >= window_ms {
        rl.buckets[idx].window_start_ms = now_ms;
        rl.buckets[idx].count = 0;
    }
    if rl.buckets[idx].count >= max_requests {
        return 0, false;
    }
    rl.buckets[idx].count += 1;
    return max_requests - rl.buckets[idx].count, true;
}

// ---------------------------------------------------------------------------
// Server Configuration & Generic Serving Loops (Keep-Alive + Single-Request)
// ---------------------------------------------------------------------------

struct ServerConfig {
    host: u8[..63] = "0.0.0.0",
    port: i32 = 8000,
    max_body_bytes: i64 = 52428800, // 50 MB
    read_timeout_ms: i32 = 15000,
    write_timeout_ms: i32 = 30000,
    cors_origins: u8[..255] = "*",
    keepalive_enabled: bool = true,
    keepalive_max_requests: i32 = 1000,
    keepalive_timeout_ms: i32 = 5000,
}

fn should_keep_alive(req: const Request&, cfg: const ServerConfig&, served: i32) -> bool {
    if !cfg.keepalive_enabled || served >= cfg.keepalive_max_requests { return false; }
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
fn read_request_fast_cursor(fd: i64, max_body: i64, raw: u8[>..]&, raw_pos: i64&, req: Request&,
                            keep_alive_out: bool&, origin_v0: i64&, origin_v1: i64&) -> i32 {
    let max_hdr: i64 = 32768;
    var pinfo: i64[16] = [0; 16];

    if raw.len == raw_pos {
        let fr = recv_and_parse_head_raw(fd, raw, 16384, pinfo);
        if fr == 2 { return 2; }
        if fr == 0 { return 0; }
        if fr < 0 { return -1; }
        if fr != 1 {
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
    let has_xff = (flags & 64) != 0;
    let cl_val = pinfo[8];
    let qm_off = pinfo[9];
    origin_v0 = pinfo[10]; origin_v1 = pinfo[11];
    let auth_v0 = pinfo[12]; let auth_v1 = pinfo[13];
    let trace_v0 = pinfo[14]; let trace_v1 = pinfo[15];

    let body_start = hdr_end + 4;
    if has_cl {
        if cl_val > max_body { return -2; }
        let target_len = body_start + cl_val;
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
    if req.raw_hdrs.len > 0 { req.raw_hdrs.clear(); }
    if req.headers.len > 0 { req.headers.clear(); }
    if req.params.len > 0 { req.params.clear(); }
    if req.body.len > 0 { req.body.clear(); }
    if req.trace_id.len > 0 { req.trace_id = ""; }
    if req.query.len > 0 { req.query = ""; }

    let meth = raw[base..sp1];
    let target = raw[target_start..target_end];
    let ver = raw[ver_start..ver_end];
    req.method = if meth.len <= 15 { meth } else { meth[..15] };
    if !is_http11 || req.http_version.len != 8 || req.http_version[7] != '1' {
        req.http_version = if ver.len <= 15 { ver } else { ver[..15] };
    }

    let raw_path = if qm_off >= 0 { target[..qm_off] } else { target };
    if !has_pct {
        req.path = if raw_path.len <= 511 { raw_path } else { raw_path[..511] };
    } else {
        var clean_p: u8[>..] = [];
        url_decode(raw_path, clean_p, false);
        req.path = kboot_ddd::clip(clean_p[..], 511);
    }
    if qm_off >= 0 { req.query = kboot_ddd::clip(target[qm_off + 1..], 511); }

    if hdr_end > hdrs_start {
        req.raw_hdrs.append(raw[hdrs_start..hdr_end]);
    }
    if trace_v0 >= 0 {
        req.trace_id = kboot_ddd::clip(req.raw_hdrs[trace_v0..trace_v1], 63);
    }
    if has_xff {
        let xff = req_header(req, "X-Forwarded-For");
        if xff.len > 0 {
            let comma = find(xff, ",");
            let hop = if comma < 0 { trim(xff) } else { trim(xff[..comma]) };
            if hop.len > 0 { req.remote_ip = kboot_ddd::clip(hop, 63); }
        }
    }

    keep_alive_out = if conn_close { false } else if is_http11 { true } else { conn_ka };

    if is_chunked {
        loop {
            var decoded: u8[>..] = [];
            var chunk_consumed: i64 = 0;
            if decode_chunked_consumed(raw[body_start..], decoded, chunk_consumed) {
                if decoded.len > max_body { return -2; }
                req.body.append(decoded[..]);
                raw_pos = body_start + chunk_consumed;
                return 1;
            }
            if raw.len - body_start > max_body + 65536 { return -2; }
            let n = fast_recv(fd, raw, 16384);
            if n == -2 { return 2; }
            if n <= 0 { return -1; }
        }
    } else if has_cl {
        if cl_val > 0 { req.body.append(raw[body_start..body_start + cl_val]); }
        raw_pos = body_start + cl_val;
    } else {
        raw_pos = body_start;
    }
    return 1;
}

fn read_request_fast(fd: i64, max_body: i64, raw: u8[>..]&, req: Request&,
                     keep_alive_out: bool&, origin_v0: i64&, origin_v1: i64&) -> i32 {
    var pos: i64 = 0;
    let rc = read_request_fast_cursor(fd, max_body, raw, pos, req, keep_alive_out, origin_v0, origin_v1);
    if rc == 1 { buf_consume_prefix(raw, pos); }
    return rc;
}

// Append HTTP/1.1 response into `wire` (used for coalesced HTTP/1.1 pipelining burst flushes).
fn append_response_wire(resp: const Response&, keep_alive: bool, wire: u8[>..]&) {
    if resp.streamed { return; }
    if resp.status == 200 && resp.headers.len == 0 && resp.content_type[..] == "application/json; charset=utf-8" {
        append_200_json(wire, resp.body[..], if keep_alive { 1 } else { 0 });
        return;
    }
    wire.append("HTTP/1.1 ");
    append_dec_i64(wire, resp.status);
    wire.push(' ');
    wire.append(status_reason(resp.status));
    wire.append("\r\n");
    if resp.content_type.len > 0 && resp.status != 204 && resp.status != 304 {
        wire.append("Content-Type: ");
        wire.append(resp.content_type[..]);
        wire.append("\r\n");
    }
    wire.append("Content-Length: ");
    append_dec_i64(wire, resp.body.len);
    wire.append(if keep_alive { "\r\nConnection: keep-alive\r\n" } else { "\r\nConnection: close\r\n" });
    for i in resp.headers.len {
        wire.append(resp.headers[i].name[..]);
        wire.append(": ");
        wire.append(resp.headers[i].value[..]);
        wire.append("\r\n");
    }
    wire.append("\r\n");
    if resp.body.len > 0 { wire.append(resp.body[..]); }
}

// Single-syscall coalesced fast HTTP/1.1 response writer (1 C call + 1 send() on common 200 JSON path).
fn write_response_fast(fd: i64, resp: const Response&, keep_alive: bool, wire: u8[>..]&) -> bool {
    if resp.streamed { return true; }
    if resp.status == 200 && resp.headers.len == 0 && resp.content_type[..] == "application/json; charset=utf-8" {
        return fast_send_200_json(fd, resp.body[..], if keep_alive { 1 } else { 0 }) != 0;
    }
    wire.clear();

    wire.append("HTTP/1.1 ");
    append_dec_i64(wire, resp.status);
    wire.push(' ');
    wire.append(status_reason(resp.status));
    wire.append("\r\n");
    if resp.content_type.len > 0 && resp.status != 204 && resp.status != 304 {
        wire.append("Content-Type: ");
        wire.append(resp.content_type[..]);
        wire.append("\r\n");
    }
    wire.append("Content-Length: ");
    append_dec_i64(wire, resp.body.len);
    wire.append(if keep_alive { "\r\nConnection: keep-alive\r\n" } else { "\r\nConnection: close\r\n" });
    for i in resp.headers.len {
        wire.append(resp.headers[i].name[..]);
        wire.append(": ");
        wire.append(resp.headers[i].value[..]);
        wire.append("\r\n");
    }
    wire.append("\r\n");
    if resp.body.len > 0 && resp.body.len <= 65536 {
        wire.append(resp.body[..]);
        let ok = fast_send(fd, wire[..]) != 0;
        wire.clear();
        return ok;
    }
    let ok_h = fast_send(fd, wire[..]) != 0;
    wire.clear();
    if !ok_h { return false; }
    if resp.body.len > 0 { return fast_send(fd, resp.body[..]) != 0; }
    return true;
}

// Fast non-blocking Keep-Alive + Pipelined request step with O(1) cursor and coalesced response buffering.
// When `defer_flush` is true and more pipelined bytes remain in `read_buf[raw_pos..]`, appends to `wire_buf`
// so the caller flushes an entire pipelined burst in ONE single send() syscall!
fn serve_step_pipe<Handler>(fd: i64, cfg: const ServerConfig&, read_buf: u8[>..]&, raw_pos: i64&,
                            wire_buf: u8[>..]&, req: Request&, resp: Response&) -> i32 {
    var ka = true;
    var ov0: i64 = -1;
    var ov1: i64 = -1;
    let rc = read_request_fast_cursor(fd, cfg.max_body_bytes, read_buf, raw_pos, req, ka, ov0, ov1);
    if rc == 2 { return 2; }
    if rc == 0 { return 0; }
    resp_reset(resp);
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"Request body exceeds limit\"}");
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
    if ov0 >= 0 {
        resp_apply_cors(resp, req.raw_hdrs[ov0..ov1], cfg.cors_origins[..]);
    }
    if req.trace_id.len > 0 {
        resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);
    }

    if req.method[..] == "OPTIONS" {
        resp_empty(resp, 204);
        if wire_buf.len == 0 && raw_pos >= read_buf.len {
            if !write_response_fast(fd, resp, keep_alive, wire_buf) || !keep_alive { return 0; }
            return 1;
        }
        append_response_wire(resp, keep_alive, wire_buf);
        if !keep_alive { return 0; }
        return 1;
    }

    Handler(req, resp);
    if !resp.handled {
        resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
    }
    if resp.streamed { return 0; }

    // Single non-pipelined request fast path: 0 extra copy, 1 send() syscall
    if wire_buf.len == 0 && raw_pos >= read_buf.len {
        if !write_response_fast(fd, resp, keep_alive, wire_buf) || !keep_alive { return 0; }
        return 1;
    }
    // Pipelined burst path: coalesce multiple responses into wire_buf for 1 single send() syscall
    append_response_wire(resp, keep_alive, wire_buf);
    if !keep_alive { return 0; }
    return 1;
}

// Backwards-compatible wrapper for direct callers of `serve_step_fast`.
fn serve_step_fast<Handler>(fd: i64, cfg: const ServerConfig&, read_buf: u8[>..]&, wire_buf: u8[>..]&,
                            req: Request&, resp: Response&) -> i32 {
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
                       req: Request&, resp: Response&, served: i32&) -> i32 {
    let rc = read_request_buffered(peer, cfg.max_body_bytes, read_buf, req);
    if rc == 0 { return 0; }
    resp_reset(resp);
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"Request body exceeds limit\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return 0;
    }
    if rc < 0 {
        resp_json(resp, 400, "{\"error\":\"bad_request\",\"message\":\"Malformed HTTP request\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return 0;
    }

    served += 1;
    let keep_alive = should_keep_alive(req, cfg, served);
    let origin = req_header(req, "Origin");
    resp_apply_cors(resp, origin, cfg.cors_origins[..]);
    resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);

    if req.method[..] == "OPTIONS" {
        resp_empty(resp, 204);
        if !write_response_ex(peer, resp, keep_alive, wire_buf) || !keep_alive { return 0; }
        return 1;
    }

    Handler(req, resp);
    if !resp.handled {
        resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
    }
    if resp.streamed { return 0; }
    if !write_response_ex(peer, resp, keep_alive, wire_buf) || !keep_alive { return 0; }
    return 1;
}

// Serve up to `cfg.keepalive_max_requests` HTTP/1.1 requests over one TCP socket,
// reusing Request, Response, read, and write buffers with zero per-request re-allocation.
// Note: Call a helper function inside the trailing `Handler` block rather than `return;`.
fn serve_connection<Handler>(peer: i64, cfg: const ServerConfig&) -> i32 {
    let _ = net::set_timeout(peer, cfg.read_timeout_ms, cfg.write_timeout_ms);
    var req = Request { .. };
    var resp = Response { .. };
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
    var req = Request { .. };
    var resp = Response { .. };
    var wire_buf: u8[>..] = [];
    let rc = read_request(peer, cfg.max_body_bytes, req);
    if rc == 0 { return; }
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"Request body exceeds limit\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return;
    }
    if rc < 0 {
        resp_json(resp, 400, "{\"error\":\"bad_request\",\"message\":\"Malformed HTTP request\"}");
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return;
    }

    let origin = req_header(req, "Origin");
    resp_apply_cors(resp, origin, cfg.cors_origins[..]);
    resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);

    if req.method[..] == "OPTIONS" {
        resp_empty(resp, 204);
        let _ = write_response_ex(peer, resp, false, wire_buf);
        return;
    }

    Handler(req, resp);
    if !resp.handled {
        resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
    }
    let _ = write_response_ex(peer, resp, false, wire_buf);
}

// ---------------------------------------------------------------------------
// Zero-Boilerplate DTO Binding, Struct JSON Response & Declarative Router (v0.4.0)
// Controllers contribute functions to `namespace kboot_routes`:
//   @kboot_http::Post("/v1/orders")
//   @kboot_http::RequireRole("member")
//   @kboot_http::Throttle(60, 60000)
//   @kboot_http::OpenApi("Create order", "Orders")
//   fn kboot_routes::create_order(ctx: AppCtx&, req: kboot_http::Request&, resp: kboot_http::Response&)
// ---------------------------------------------------------------------------

fn bind_json<T>(req: const Request&, resp: Response&, target: T&) -> bool {
    if !kboot_validation::from_json(req.body[..], target) {
        resp_json(resp, 400, "{\"code\":400,\"error\":\"bad_json\",\"message\":\"request body must be a valid JSON object\"}");
        return false;
    }
    return true;
}

fn bind_and_validate<T>(req: const Request&, resp: Response&, target: T&) -> bool {
    var bag = kboot_validation::ValidationBag { .. };
    if !kboot_validation::bind_validate_json(req.body[..], target, bag) {
        var out: u8[>..] = [];
        kboot_validation::bag_format_422_json(bag, out);
        resp_json(resp, 422, out[..]);
        return false;
    }
    return true;
}

fn resp_json_struct<T>(resp: Response&, status: i32, payload: T) {
    var out: u8[>..] = [];
    kboot_validation::to_json(payload, out);
    resp_json(resp, status, out[..]);
}

// Conditional GET JSON response with weak ETag (`If-None-Match` -> 304 Not Modified).
fn resp_json_etag(req: const Request&, resp: Response&, status: i32, body: const u8[:]) {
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
fn bind_query<T>(req: const Request&, target: T&) -> i64 {
    return kboot_validation::from_urlencoded(req.query[..], target);
}

// Bind `application/x-www-form-urlencoded` body into typed struct T.
fn bind_form<T>(req: const Request&, target: T&) -> i64 {
    return kboot_validation::from_urlencoded(req.body[..], target);
}

// Bind URL-encoded form body into typed struct T + run all compile-time validation decorators.
fn bind_form_and_validate<T>(req: const Request&, resp: Response&, target: T&) -> bool {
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
fn invoke_named_middleware<Ctx>(ctx: Ctx&, req: Request&, resp: Response&, mw_name: const u8[:]) -> bool {
    const for <MN, MF, MM> in decorated<Middleware, namespace kboot_middleware> {
        if MM.name == mw_name {
            if !MF(ctx, req, resp) { return false; }
        }
    }
    return true;
}

// Route specificity: 0 = exact static path, 1 = parameterized (:x / {x}), 2 = wildcard (*x / {x...}).
fn path_specificity(pattern: const u8[:]) -> i32 {
    if find(pattern, "*") >= 0 || find(pattern, "...}") >= 0 { return 2; }
    if find(pattern, ":") >= 0 || find(pattern, "{") >= 0 { return 1; }
    return 0;
}

fn route_throttle_key(req: const Request&, route_name: const u8[:], out: u8[>..]&) {
    let xff = trim(req_header(req, "X-Forwarded-For"));
    let client = if xff.len > 0 { xff } else if req.remote_ip.len > 0 { req.remote_ip[..] } else { "local" };
    format(out, route_name, "|", client);
}

fn route_check_throttle(rl: RateLimiter&, metrics: kboot_config::Metrics&, req: const Request&,
                        resp: Response&, route_name: const u8[:], max_req: i64, window_ms: i64) -> bool {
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

fn finish_dispatched_route(metrics: kboot_config::Metrics&, resp: Response&, t0_ns: i64) {
    if !resp.streamed {
        resp_apply_security_headers(resp);
    }
    let dt_us = (time_ns() - t0_ns) / 1000;
    kboot_config::metric_observe(metrics, "kboot_http_duration_us", if dt_us > 0 { dt_us } else { 1 });
}

// Fast-path pass matcher: pass 0 checks direct `pattern == req.path` first (single memcmp!).
fn match_route_pass(method: const u8[:], pattern: const u8[:], pass: i32, req: Request&) -> bool {
    if pass == 0 {
        if pattern != req.path[..] { return false; }
        if path_specificity(pattern) != 0 { return false; }
        if method != "*" && req.method[..] != method && !eq_fold(method, req.method[..]) { return false; }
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
fn dispatch_routes_guarded<Ctx, CheckAuth>(ctx: Ctx&, rl: RateLimiter&, metrics: kboot_config::Metrics&,
                                           req: Request&, resp: Response&) -> bool {
    let t0_ns = time_ns();
    kboot_config::metric_inc(metrics, "kboot_http_requests_total", 1);

    for pass in 3 {
        let p_i32 = pass as! i32;
        if req.method[..] == "GET" {
            const for <Name, Handler, Meta> in decorated<Get, namespace kboot_routes> {
                if match_route_pass("GET", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "POST" {
            const for <Name, Handler, Meta> in decorated<Post, namespace kboot_routes> {
                if match_route_pass("POST", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "PUT" {
            const for <Name, Handler, Meta> in decorated<Put, namespace kboot_routes> {
                if match_route_pass("PUT", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "PATCH" {
            const for <Name, Handler, Meta> in decorated<Patch, namespace kboot_routes> {
                if match_route_pass("PATCH", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        } else if req.method[..] == "DELETE" {
            const for <Name, Handler, Meta> in decorated<Delete, namespace kboot_routes> {
                if match_route_pass("DELETE", Meta.path, p_i32, req) {
                    const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                        const if TN == Name {
                            if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                        }
                    }
                    const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                        const if RN == Name {
                            if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                        const if AN == Name {
                            if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                        const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                    }
                    const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                        const if DN == Name {
                            resp_set_header(resp, "Deprecation", "true");
                            resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                        }
                    }
                    const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                        const if WN == Name {
                            if !invoke_named_middleware(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                        }
                    }
                    Handler(ctx, req, resp);
                    finish_dispatched_route(metrics, resp, t0_ns);
                    return true;
                }
            }
        }

        const for <Name, Handler, Meta> in decorated<Route, namespace kboot_routes> {
            if match_route_pass(Meta.method, Meta.path, p_i32, req) {
                const for <TN, TF, TM> in decorated<Throttle, namespace kboot_routes> {
                    const if TN == Name {
                        if !route_check_throttle(rl, metrics, req, resp, Name, TM.max_requests, TM.window_ms) { return true; }
                    }
                }
                const for <RN, RF, RM> in decorated<RequireRole, namespace kboot_routes> {
                    const if RN == Name {
                        if !CheckAuth(ctx, req, resp, RM.role) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                    }
                }
                const for <AN, AF, AM> in decorated<RequireAuth, namespace kboot_routes> {
                    const if AN == Name {
                        if !CheckAuth(ctx, req, resp, "") { finish_dispatched_route(metrics, resp, t0_ns); return true; }
                    }
                }
                const for <CN, CF, CM> in decorated<CacheControl, namespace kboot_routes> {
                    const if CN == Name { resp_set_header(resp, "Cache-Control", CM.value); }
                }
                const for <DN, DF, DM> in decorated<Deprecated, namespace kboot_routes> {
                    const if DN == Name {
                        resp_set_header(resp, "Deprecation", "true");
                        resp_set_header(resp, "X-Deprecated-Reason", DM.reason);
                    }
                }
                const for <WN, WF, WM> in decorated<UseMiddleware, namespace kboot_routes> {
                    const if WN == Name {
                        if !invoke_named_middleware(ctx, req, resp, WM.name) { finish_dispatched_route(metrics, resp, t0_ns); return true; }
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

// Convenience dispatcher for public/simple apps without custom auth or rate-limiter state.
fn dispatch_routes<Ctx>(ctx: Ctx&, req: Request&, resp: Response&) -> bool {
    var rl = RateLimiter { .. };
    var metrics = kboot_config::Metrics { .. };
    return dispatch_routes_guarded(ctx, rl, metrics, req, resp) { c, rq, rs, role =>
        let _ = c; let _ = rq; let _ = rs; let _ = role;
        true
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
    out.push(']');
}

fn openapi_add_unique_path(paths: u8[..127][>..<]&, p: const u8[:]) {
    let clipped = kboot_ddd::clip(p, 127);
    for i in paths.len {
        if paths[i][..] == clipped { return; }
    }
    paths.push(clipped);
}

fn openapi_emit_op(out: u8[>..]&, op_count: i64&, method_lower: const u8[:], name: const u8[:]) {
    let m = collect_route_meta(name);
    if op_count > 0 { out.push(','); }
    json::format_string(out, method_lower);
    out.append(":{\"operationId\":"); json::format_string(out, name);
    out.append(",\"summary\":"); json::format_string(out, if m.summary.len > 0 { m.summary[..] } else { name });
    out.append(",\"tags\":["); json::format_string(out, m.tag[..]); out.push(']');
    if m.deprecated { out.append(",\"deprecated\":true"); }
    if m.requires_auth {
        out.append(",\"security\":[{\"bearerAuth\":[]}]");
        if m.role.len > 0 { out.append(",\"x-required-role\":"); json::format_string(out, m.role[..]); }
    }
    out.append(",\"responses\":{\"200\":{\"description\":\"OK\"}}}");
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
        const for <N, F, M> in decorated<Get, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "get", N); } }
        const for <N, F, M> in decorated<Post, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "post", N); } }
        const for <N, F, M> in decorated<Put, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "put", N); } }
        const for <N, F, M> in decorated<Patch, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "patch", N); } }
        const for <N, F, M> in decorated<Delete, namespace kboot_routes> { if M.path == p { openapi_emit_op(out, oc, "delete", N); } }
        const for <N, F, M> in decorated<Route, namespace kboot_routes> {
            if M.path == p {
                var lm: u8[>..] = [];
                for c in M.method { lm.push(ascii_lower(c)); }
                openapi_emit_op(out, oc, lm[..], N);
            }
        }
        out.push('}');
    }
    out.append("}}");
}

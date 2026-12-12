// KBoot HTTP — Native TCP HTTP/1.1 Server & Client, Compile-Time Route Decorators,
// Parameterized Route Matching (:param / {param} / *wildcard), Middleware, CORS, and SSE.

namespace kboot_http;

import std;
import os;
import net;
import json;
import kboot_ddd;
import kboot_config;

// ---------------------------------------------------------------------------
// Compile-Time Route & Middleware Decorators (Laravel-for-Rust style)
// ---------------------------------------------------------------------------

decorator Get(path: const u8[:]) on fn;
decorator Post(path: const u8[:]) on fn;
decorator Put(path: const u8[:]) on fn;
decorator Patch(path: const u8[:]) on fn;
decorator Delete(path: const u8[:]) on fn;
decorator Route(method: const u8[:], path: const u8[:]) on fn;
decorator Middleware(name: const u8[:]) on fn;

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

root struct Request {
    method: u8[..15] = "GET",
    raw_target: u8[..1023] = "/",
    path: u8[..511] = "/",
    query: u8[..511] = "",
    http_version: u8[..15] = "HTTP/1.1",
    remote_ip: u8[..63] = "127.0.0.1",
    trace_id: u8[..63] = "",
    sock: i64 = -1,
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
    req.headers.clear();
    req.params.clear();
    req.body.clear();
}

fn resp_reset(resp: Response&) {
    resp.status = 200;
    resp.content_type = "application/json; charset=utf-8";
    resp.streamed = false;
    resp.handled = false;
    resp.headers.clear();
    resp.body.clear();
}

fn req_header(req: const Request&, name: const u8[:]) -> const u8[:] {
    for i in req.headers.len {
        if eq_fold(req.headers[i].name[..], name) {
            return req.headers[i].value[..];
        }
    }
    return "";
}

fn req_bearer(req: const Request&) -> const u8[:] {
    let auth = trim(req_header(req, "Authorization"));
    if auth.len > 7 && eq_fold(auth[..7], "Bearer ") {
        return trim(auth[7..]);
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
    for i in req.params.len {
        if req.params[i].name[..] == name {
            return req.params[i].value[..];
        }
    }
    return "";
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

fn resp_apply_cors(resp: Response&, origin: const u8[:], allow_origins: const u8[:]) {
    var allowed: u8[>..] = [];
    if allow_origins == "*" {
        allowed.append(if origin.len > 0 { origin } else { "*" });
    } else if origin.len > 0 {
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
    } else {
        allowed.append("*");
    }
    resp_set_header(resp, "Access-Control-Allow-Origin", allowed[..]);
    resp_set_header(resp, "Access-Control-Allow-Credentials", "true");
    resp_set_header(resp, "Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    resp_set_header(resp, "Access-Control-Allow-Headers",
                    "Authorization, Content-Type, X-Workspace-Token, X-Agent-Name, X-Inertia, X-Inertia-Version, X-Inertia-Partial-Data, X-Inertia-Partial-Component, Accept");
    resp_set_header(resp, "Access-Control-Expose-Headers", "Content-Disposition, X-Trace-Id, X-Inertia");
}

// ---------------------------------------------------------------------------
// Parameterized Route Matching (:id, {id}, *rest / {path...})
// ---------------------------------------------------------------------------

fn match_route(method: const u8[:], pattern: const u8[:], req: Request&) -> bool {
    if method != "*" && !eq_fold(method, req.method[..]) { return false; }
    let actual = req.path[..];
    if pattern == actual {
        req.params.clear();
        return true;
    }
    if !starts_with(pattern, "/") || !starts_with(actual, "/") { return false; }

    var tmp_params: ParamKV[>..<] = [];
    var pi: i64 = 1;
    var ai: i64 = 1;
    loop {
        let p_slash = find(pattern[pi..], "/");
        let p_end = if p_slash < 0 { pattern.len } else { pi + p_slash };
        let p_seg = pattern[pi..p_end];

        // Trailing wildcard segment: `*name` or `{name...}`
        if starts_with(p_seg, "*") && p_slash < 0 {
            let pname = if p_seg.len > 1 { p_seg[1..] } else { "wildcard" };
            var decoded: u8[>..] = [];
            url_decode(actual[ai..], decoded, false);
            tmp_params.push(ParamKV { name: kboot_ddd::clip(pname, 63), value: kboot_ddd::clip(decoded[..], 255) });
            req.params.clear();
            for k in tmp_params.len { req.params.push(tmp_params[k]); }
            return true;
        }
        if starts_with(p_seg, "{") && ends_with(p_seg, "...}") && p_slash < 0 {
            let pname = p_seg[1..p_seg.len - 4];
            var decoded: u8[>..] = [];
            url_decode(actual[ai..], decoded, false);
            tmp_params.push(ParamKV { name: kboot_ddd::clip(pname, 63), value: kboot_ddd::clip(decoded[..], 255) });
            req.params.clear();
            for k in tmp_params.len { req.params.push(tmp_params[k]); }
            return true;
        }

        let a_slash = find(actual[ai..], "/");
        let a_end = if a_slash < 0 { actual.len } else { ai + a_slash };
        let a_seg = actual[ai..a_end];

        let p_more = p_slash >= 0;
        let a_more = a_slash >= 0;
        if p_more != a_more { return false; }

        if starts_with(p_seg, ":") && p_seg.len > 1 {
            if a_seg.len == 0 { return false; }
            var decoded: u8[>..] = [];
            url_decode(a_seg, decoded, false);
            tmp_params.push(ParamKV { name: kboot_ddd::clip(p_seg[1..], 63), value: kboot_ddd::clip(decoded[..], 255) });
        } else if starts_with(p_seg, "{") && ends_with(p_seg, "}") && p_seg.len > 2 {
            if a_seg.len == 0 { return false; }
            var decoded: u8[>..] = [];
            url_decode(a_seg, decoded, false);
            tmp_params.push(ParamKV { name: kboot_ddd::clip(p_seg[1..p_seg.len - 1], 63), value: kboot_ddd::clip(decoded[..], 255) });
        } else if p_seg != a_seg {
            return false;
        }

        if !p_more { break; }
        pi = p_end + 1;
        ai = a_end + 1;
    }

    req.params.clear();
    for k in tmp_params.len { req.params.push(tmp_params[k]); }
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

fn decode_chunked(raw: const u8[:], out: u8[>..]&) -> bool {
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
        if sz == 0 { return true; }
        if pos + sz > raw.len { return false; }
        out.append(raw[pos..pos + sz]);
        pos += sz;
        if pos + 2 <= raw.len && raw[pos] == '\r' && raw[pos + 1] == '\n' { pos += 2; }
    }
    return false;
}

// Parse an HTTP/1.1 request from socket `sock` into `req`. Returns 1=ok, 0=EOF/empty, -1=bad, -2=too large.
fn read_request(sock: i64, max_body: i64, req: Request&) -> i32 {
    req_reset(req);
    req.sock = sock;
    var raw: u8[>..] = [];
    var hdr_end: i64 = -1;
    let max_hdr: i64 = 32768;

    loop {
        let idx = find(raw, "\r\n\r\n");
        if idx >= 0 { hdr_end = idx; break; }
        if raw.len >= max_hdr { return -2; }
        let n = net::read(sock, raw, 8192);
        if n == 0 { return if raw.len == 0 { 0 } else { -1 }; }
        if n < 0 { return -1; }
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
    if qm >= 0 {
        var clean_p: u8[>..] = [];
        url_decode(target[..qm], clean_p, false);
        req.path = kboot_ddd::clip(clean_p[..], 511);
        req.query = kboot_ddd::clip(target[qm + 1..], 511);
    } else {
        var clean_p: u8[>..] = [];
        url_decode(target, clean_p, false);
        req.path = kboot_ddd::clip(clean_p[..], 511);
        req.query = "";
    }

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

    // Assign trace id (propagate incoming X-Trace-Id or generate one)
    let incoming_trace = req_header(req, "X-Trace-Id");
    if incoming_trace.len > 0 {
        req.trace_id = kboot_ddd::clip(incoming_trace, 63);
    } else {
        let tid = kboot_ddd::entity_id_new("trc");
        req.trace_id = tid.raw;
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

    if find_fold(te, "chunked") >= 0 {
        loop {
            var decoded: u8[>..] = [];
            if decode_chunked(raw[body_start..], decoded) {
                if decoded.len > max_body { return -2; }
                req.body.append(decoded[..]);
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
    }
    return 1;
}

fn write_response(sock: i64, resp: const Response&) -> bool {
    if resp.streamed { return true; }
    var head: u8[>..] = [];
    format(head, "HTTP/1.1 ", resp.status, " ", status_reason(resp.status), "\r\n");
    if resp.content_type.len > 0 && resp.status != 204 && resp.status != 304 {
        format(head, "Content-Type: ", resp.content_type[..], "\r\n");
    }
    format(head, "Content-Length: ", resp.body.len, "\r\n");
    head.append("Connection: close\r\n");
    var has_cache_ctrl = false;
    for i in resp.headers.len {
        let h = resp.headers[i];
        if eq_fold(h.name[..], "Cache-Control") { has_cache_ctrl = true; }
        format(head, h.name[..], ": ", h.value[..], "\r\n");
    }
    if !has_cache_ctrl {
        head.append("Cache-Control: private, no-transform, max-age=0\r\n");
    }
    head.append("\r\n");
    if !net::write_all(sock, head[..]) { return false; }
    if resp.body.len > 0 {
        if !net::write_all(sock, resp.body[..]) { return false; }
    }
    return true;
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
// Server Configuration & Generic Serving Loop
// ---------------------------------------------------------------------------

struct ServerConfig {
    host: u8[..63] = "0.0.0.0",
    port: i32 = 8000,
    max_body_bytes: i64 = 52428800, // 50 MB
    read_timeout_ms: i32 = 15000,
    write_timeout_ms: i32 = 30000,
    cors_origins: u8[..255] = "*",
}

fn serve_one<Handler>(peer: i64, cfg: const ServerConfig&) {
    let _ = net::set_timeout(peer, cfg.read_timeout_ms, cfg.write_timeout_ms);
    var req = Request { .. };
    var resp = Response { .. };
    let rc = read_request(peer, cfg.max_body_bytes, req);
    if rc == 0 { return; }
    if rc == -2 {
        resp_json(resp, 413, "{\"error\":\"payload_too_large\",\"message\":\"Request body exceeds limit\"}");
        let _ = write_response(peer, resp);
        return;
    }
    if rc < 0 {
        resp_json(resp, 400, "{\"error\":\"bad_request\",\"message\":\"Malformed HTTP request\"}");
        let _ = write_response(peer, resp);
        return;
    }

    let origin = req_header(req, "Origin");
    resp_apply_cors(resp, origin, cfg.cors_origins[..]);
    resp_set_header(resp, "X-Trace-Id", req.trace_id[..]);

    if req.method[..] == "OPTIONS" {
        resp_empty(resp, 204);
        let _ = write_response(peer, resp);
        return;
    }

    Handler(req, resp);
    if !resp.handled {
        resp_json(resp, 404, "{\"error\":\"not_found\",\"message\":\"Route not found\"}");
    }
    let _ = write_response(peer, resp);
}

import std;
import net;
import kboot_http from "..";
import kboot_ddd;

struct BindDto {
    name: u8[..63] = "",
    age: i64 = 0,
}

struct DummyCtx {
    tag: i64 = 0,
}

@kboot_http::GetSync("/v1/ctx-ping")
fn kboot_routes::ctx_ping(ctx: DummyCtx&, req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) {
    let _ = req;
    ctx.tag += 1;
    kboot_http::resp_json(resp, 200, "{\"ctx\":true}");
}

@kboot_http::GetSync("/v1/workspaces/{id}/channels/{channel}")
fn show_channel(req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) {
    let ws = kboot_http::req_param(req, "id");
    let ch = kboot_http::req_param(req, "channel");
    var q: u8[>..] = [];
    let has_q = kboot_http::req_query(req, "limit", q);
    var body: u8[>..] = [];
    format(body, "{\"ws\":\"", ws, "\",\"ch\":\"", ch, "\",\"limit\":\"", if has_q { q[..] } else { "20" }, "\"}");
    kboot_http::resp_json(resp, 200, body[..]);
}

@kboot_http::PostSync("/v1/echo")
fn echo_handler(req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) {
    kboot_http::resp_json(resp, 201, req.body[..]);
}

fn dispatch(req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&) {
    const for <Name, Handler, Meta> in decorated<kboot_http::GetSync, namespace ::> {
        if !resp.handled && kboot_http::match_route("GET", Meta.path, req) {
            Handler(req, resp);
        }
    }
    const for <Name, Handler, Meta> in decorated<kboot_http::PostSync, namespace ::> {
        if !resp.handled && kboot_http::match_route("POST", Meta.path, req) {
            Handler(req, resp);
        }
    }
}


struct AsyncDemoCtx {
    api_token: u8[..63] = "secret-tok",
}

@kboot_http::AuthGuard
async fn kboot_middleware::test_auth_guard(ctx: const AsyncDemoCtx&, req: kboot_http::Request&,
                                           resp: kboot_http::Response&, min_role: const u8[:]) -> bool {
    await yield_now();
    let tok = req.bearer_token();
    if tok != ctx.api_token[..] {
        let _ = resp.error(kboot_ddd::err_unauthorized("missing or invalid bearer token"));
        return false;
    }
    if min_role.len > 0 && min_role == "superadmin" {
        let _ = resp.error(kboot_ddd::err_forbidden("insufficient role"));
        return false;
    }
    return true;
}

@kboot_http::Get("/v1/async-orders/{id}")
@kboot_http::RequireAuth
@kboot_http::CacheControl("private, max-age=10")
@kboot_http::OpenApi("Get order async", "Orders")
async fn kboot_routes::get_async_order(ctx: const AsyncDemoCtx&, req: kboot_http::Request&, resp: kboot_http::Response&) {
    let _ = ctx;
    await yield_now();
    let id = req.param("id");
    let page = req.query_int("page", 1);
    var out: u8[>..] = [];
    format(out, "{\"id\":\"", id, "\",\"page\":", page, "}");
    let _ = resp.json(200, out[..]);
}

@kboot_http::Post("/v1/async-orders")
@kboot_http::RequireRole("operator")
@kboot_http::Throttle(2, 60000)
@kboot_http::OpenApi("Create order async", "Orders")
async fn kboot_routes::create_async_order(ctx: const AsyncDemoCtx&, req: kboot_http::Request&, resp: kboot_http::Response&) {
    let _ = ctx;
    await yield_now();
    var dto = BindDto { .. };
    if !kboot_http::bind_json(req, resp, dto) { return; }
    let _ = resp.json_struct(201, dto);
}

async fn run_async_first_http_tests() -> bool {
    let ctx = AsyncDemoCtx { api_token: "secret-tok" };
    using var rl = kboot_http::throttle_limiter_new();
    using var mh = kboot_http::metrics_handle_new();

    // 1. Unauthorized fails closed via @AuthGuard -> 401
    {
        using var req = kboot_http::make_request("GET", "/v1/async-orders/ord_7?page=3");
        using var resp = kboot_http::Response { .. };
        assert(await kboot_http::dispatch_routes_guarded(ctx, rl, mh, req, resp));
        assert(resp.status == 401);
    }

    // 2. Authorized GET captures named {id}, query_int, Cache-Control, security headers
    {
        using var req = kboot_http::make_request("GET", "/v1/async-orders/ord_7?page=3");
        kboot_http::req_set_header(req, "Authorization", "Bearer secret-tok");
        using var resp = kboot_http::Response { .. };
        assert(await kboot_http::dispatch_routes_guarded(ctx, rl, mh, req, resp));
        assert(resp.status == 200);
        var b: u8[>..] = [];
        let _ = kboot_http::resp_body_copy(resp, b);
        assert(b[..] == "{\"id\":\"ord_7\",\"page\":3}");
        assert(find(resp.extra_headers[..resp.extra_headers_len], "Cache-Control: private, max-age=10") >= 0);
    }

    // 3. POST bind_json + json_struct + @Throttle(2, 60000) -> 201, 201, then 429!
    for i in 3 {
        using var req = kboot_http::make_request("POST", "/v1/async-orders", "{\"name\":\"alice\",\"age\":30}");
        kboot_http::req_set_header(req, "Authorization", "Bearer secret-tok");
        using var resp = kboot_http::Response { .. };
        assert(await kboot_http::dispatch_routes_guarded(ctx, rl, mh, req, resp));
        if i < 2 {
            assert(resp.status == 201);
        } else {
            assert(resp.status == 429);
        }
    }

    // 4. OpenAPI & route manifest include BOTH async (@Get/@Post) and sync (@GetSync) routes!
    var oa: u8[>..] = [];
    kboot_http::openapi_json("TestAPI", "1.0.0", oa);
    assert(find(oa[..], "/v1/async-orders/{id}") >= 0 && find(oa[..], "/v1/ctx-ping") >= 0);

    var prom: u8[>..] = [];
    kboot_http::metrics_handle_prometheus(mh, prom);
    assert(find(prom[..], "kboot_http_requests_total 5") >= 0);
    assert(find(prom[..], "kboot_http_rate_limited_total 1") >= 0);
    return true;
}

fn main() {
    // 1. Unit test route matching (:param, {param}, wildcard)
    var req = kboot_http::RequestSync { .. };
    req.method = "GET";
    req.path = "/v1/files/ws_1/docs/sub/report.md";
    assert(kboot_http::match_route("GET", "/v1/files/{ws}/*filepath", req));
    assert(kboot_http::req_param(req, "ws") == "ws_1");
    assert(kboot_http::req_param(req, "filepath") == "docs/sub/report.md");

    // 2. Live loopback TCP HTTP/1.1 test with compile-time decorated routes!
    let listener = net::listen_tcp("127.0.0.1", 0);
    assert(listener > 0);
    defer net::close(listener);
    let port = net::local_port(listener);
    let cfg = kboot_http::ServerConfig { host: "127.0.0.1", port: port, cors_origins: "https://kspace.kense.ai", .. };

    // Test GET with path params + query + CORS
    let c1 = net::connect_tcp("127.0.0.1", port, 1000);
    let p1 = net::accept(listener, 1000);
    assert(c1 > 0 && p1 > 0);
    assert(net::write_all(c1, "GET /v1/workspaces/ws_42/channels/general?limit=50 HTTP/1.1\r\nHost: localhost\r\nOrigin: https://kspace.kense.ai\r\n\r\n"));
    kboot_http::serve_one(p1, cfg) { rq, rs => dispatch(rq, rs); }
    net::close(p1);
    var raw1: u8[>..] = [];
    loop {
        let n = net::read(c1, raw1, 4096);
        if n <= 0 { break; }
    }
    net::close(c1);
    assert(find(raw1, "HTTP/1.1 200 OK") >= 0);
    assert(find(raw1, "{\"ws\":\"ws_42\",\"ch\":\"general\",\"limit\":\"50\"}") >= 0);
    assert(find(raw1, "Access-Control-Allow-Origin: https://kspace.kense.ai") >= 0);
    assert(find(raw1, "Vary: Origin") >= 0);

    // Wildcard CORS must NEVER reflect arbitrary Origin with Allow-Credentials: true
    var wc_resp = kboot_http::ResponseSync { .. };
    kboot_http::resp_apply_cors(wc_resp, "https://evil.example", "*");
    var saw_wc_star = false;
    var saw_wc_creds = false;
    for hi in wc_resp.headers.len {
        if wc_resp.headers[hi].name[..] == "Access-Control-Allow-Origin" && wc_resp.headers[hi].value[..] == "*" { saw_wc_star = true; }
        if wc_resp.headers[hi].name[..] == "Access-Control-Allow-Credentials" { saw_wc_creds = true; }
    }
    assert(saw_wc_star && !saw_wc_creds);

    // CRLF header injection stripped in resp_set_header & bare LF smuggling rejected in parser
    var crlf_resp = kboot_http::ResponseSync { .. };
    kboot_http::resp_set_header(crlf_resp, "X-Test", "ok\r\nSet-Cookie: evil=1");
    assert(find(crlf_resp.headers[0].value[..], "\r") < 0 && find(crlf_resp.headers[0].value[..], "\n") < 0);

    // Chunked decoder rejects 64-bit integer overflow (-1), enforces max_body (-2), & consumes trailers
    var ch_out: u8[>..] = [];
    var ch_cons: i64 = 0;
    assert(kboot_http::decode_chunked_status("7fffffffffffffff\r\nhello\r\n", 1024, ch_out, ch_cons) == -1);
    assert(kboot_http::decode_chunked_status("1000\r\nhello\r\n", 1024, ch_out, ch_cons) == -2);
    assert(kboot_http::decode_chunked_status("5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n", 1024, ch_out, ch_cons) == 1);
    assert(ch_out[..] == "hello" && ch_cons == 29);

    // PureRouteTable exact method matching (no DXXXXX -> DELETE or unknown -> wildcard aliasing)
    let rt_sec = kboot_http::rt_create();
    defer kboot_http::rt_free(rt_sec);
    assert(kboot_http::rt_add(rt_sec, "DELETE", "/v1/item", 99));
    assert(kboot_http::rt_add(rt_sec, "GET", "/v1/items/{id}", 42));
    assert(!kboot_http::rt_add(rt_sec, "PROPFIND", "/v1/item", 77));
    var rq_bogus = kboot_http::RequestSync { method: "DXXXXX", path: "/v1/item", .. };
    assert(kboot_http::rt_match(rt_sec, rq_bogus) < 0);

    // Path normalization: %2F does not forge segments, %252F is single-decoded, // & trailing / collapse, %0d%0a rejected
    var np: u8[>..] = [];
    assert(!kboot_http::normalize_request_path("/v1/a%0d%0aX:1", np));
    assert(kboot_http::normalize_request_path("//v1//item/", np) && np[..] == "/v1/item");
    assert(kboot_http::normalize_request_path("/v1/items/a%2Fb", np) && np[..] == "/v1/items/a%2Fb");
    var rq_pct = kboot_http::RequestSync { method: "GET", path: "/v1/items/a%252Fb", .. };
    assert(kboot_http::rt_match(rt_sec, rq_pct) == 42);
    assert(kboot_http::req_param(rq_pct, "id") == "a%2Fb"); // single decode only!
    var rq_slash = kboot_http::RequestSync { method: "GET", path: "/v1/items/a%2Fb", .. };
    assert(kboot_http::match_route("GET", "/v1/items/{id}", rq_slash));
    assert(kboot_http::req_param(rq_slash, "id") == "a/b");

    // A multi-GiB object should require only a metadata lookup on HEAD.
    let head_client = net::connect_tcp("127.0.0.1", port, 1000);
    let head_peer = net::accept(listener, 1000);
    assert(net::write_all(head_client, "HEAD /v1/items/42 HTTP/1.1\r\nHost: localhost\r\n\r\n"));
    kboot_http::serve_one(head_peer, cfg) { rq, rs =>
        assert(rq.method[..] == "HEAD");
        rs.head_content_length = 8589934593;
        rs.handled = true;
    }
    net::close(head_peer);
    var head_wire: u8[>..] = [];
    while net::read(head_client, head_wire, 4096) > 0 {}
    net::close(head_client);
    assert(find(head_wire[..], "Content-Length: 8589934593\r\n") >= 0);
    assert(find(head_wire[..], "\r\n\r\n") == head_wire.len - 4);

    // Test POST with JSON body
    let c2 = net::connect_tcp("127.0.0.1", port, 1000);
    let p2 = net::accept(listener, 1000);
    assert(net::write_all(c2, "POST /v1/echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\n\r\n{\"ok\":true}"));
    kboot_http::serve_one(p2, cfg) { rq, rs => dispatch(rq, rs); }
    net::close(p2);
    var raw2: u8[>..] = [];
    loop {
        let n = net::read(c2, raw2, 4096);
        if n <= 0 { break; }
    }
    net::close(c2);
    assert(find(raw2, "HTTP/1.1 201 Created") >= 0);
    assert(find(raw2, "{\"ok\":true}") >= 0);

    // Test SSE streaming frame
    let c3 = net::connect_tcp("127.0.0.1", port, 1000);
    let p3 = net::accept(listener, 1000);
    var sse_resp = kboot_http::ResponseSync { .. };
    assert(kboot_http::sse_begin(p3, "https://kspace.kense.ai", "*", sse_resp));
    assert(kboot_http::sse_send(p3, "wake", "{\"kinds\":[\"message\"]}"));
    assert(kboot_http::sse_keepalive(p3));
    net::close(p3);
    var raw3: u8[>..] = [];
    loop {
        let n = net::read(c3, raw3, 4096);
        if n <= 0 { break; }
    }
    net::close(c3);
    assert(find(raw3, "text/event-stream") >= 0);
    assert(find(raw3, "event: wake\ndata: {\"kinds\":[\"message\"]}\n\n") >= 0);

    // Test Enterprise RFC 9112 Request Smuggling & Header Flood protection
    var pinfo: i64[16] = [0; 16];
    let dup_cl = "POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello";
    assert(kboot_http::http_parse_head_fast_raw(dup_cl, pinfo) == -1);
    let cl_te = "POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert(kboot_http::http_parse_head_fast_raw(cl_te, pinfo) == -1);
    let bare_lf = "GET /api HTTP/1.1\r\nX-A: 1\nContent-Length: 5\r\n\r\n";
    assert(kboot_http::http_parse_head_fast_raw(bare_lf, pinfo) == -1);
    let sp_colon = "GET /api HTTP/1.1\r\nContent-Length : 5\r\n\r\n";
    assert(kboot_http::http_parse_head_fast_raw(sp_colon, pinfo) == -1);
    var flood: u8[>..] = [];
    flood.append("GET / HTTP/1.1\r\n");
    for hi in 65 { format(flood, "X-H-", hi, ": v\r\n"); }
    flood.append("\r\n");
    assert(kboot_http::http_parse_head_fast_raw(flood[..], pinfo) == -1);

    // Test Pure-K Segment-Trie RouteTable & OWASP Security Headers
    let rt = kboot_http::rt_create();
    defer kboot_http::rt_free(rt);
    assert(kboot_http::rt_add(rt, "GET", "/v1/users/me", 10));
    assert(kboot_http::rt_add(rt, "GET", "/v1/users/{id}", 20));
    assert(kboot_http::rt_add(rt, "POST", "/v1/users/{id}", 30));
    var rq_static = kboot_http::RequestSync { method: "GET", path: "/v1/users/me", .. };
    assert(kboot_http::rt_match(rt, rq_static) == 10);
    var rq_param = kboot_http::RequestSync { method: "GET", path: "/v1/users/usr_99", .. };
    assert(kboot_http::rt_match(rt, rq_param) == 20);
    assert(kboot_http::req_param(rq_param, "id") == "usr_99");
    var rq_post = kboot_http::RequestSync { method: "POST", path: "/v1/users/usr_99", .. };
    assert(kboot_http::rt_match(rt, rq_post) == 30);
    var sec_resp = kboot_http::ResponseSync { .. };
    kboot_http::resp_security_headers(sec_resp);
    assert(sec_resp.headers.len == 4);

    // Test RFC 9110 ETag / 304 Not Modified, 405 Allow, & Structured JSON Access Log
    var rq_etag = kboot_http::RequestSync { method: "GET", path: "/v1/items", trace_id: "trc_ga1", .. };
    rq_etag.headers.push(kboot_http::HeaderKV { name: "If-None-Match", value: "\"v1-abc\"" });
    var rs_etag = kboot_http::ResponseSync { .. };
    assert(kboot_http::resp_etag_check(rq_etag, rs_etag, "\"v1-abc\""));
    assert(rs_etag.status == 304);
    var rs_405 = kboot_http::ResponseSync { .. };
    kboot_http::resp_method_not_allowed(rs_405, "GET, HEAD");
    assert(rs_405.status == 405);
    var alog: u8[>..] = [];
    kboot_http::format_access_log_json(rq_etag, rs_etag, 145, alog);
    assert(find(alog, "\"status\":304") >= 0 && find(alog, "\"trace_id\":\"trc_ga1\"") >= 0);

    // Test PureReactor idle keep-alive eviction tracking (prevents FD-reuse smuggling) & peer request caps
    let r = kboot_http::reactor_open_raw("127.0.0.1", 0, 0);
    assert(r != 0);
    defer kboot_http::reactor_close(r);
    kboot_http::reactor_set_keepalive_timeout(r, 15);
    let rport = kboot_http::reactor_local_port(r);
    let rc_idle = net::connect_tcp("127.0.0.1", rport, 1000);
    assert(rc_idle > 0);
    defer net::close(rc_idle);
    var rfds: i64[128] = [0; 128];
    var efds: i64[128] = [0; 128];
    let _ = kboot_http::reactor_wait_raw(r, 10, rfds, 128);
    assert(kboot_http::reactor_active_conns(r) == 1);
    // Sleep past 15ms keepalive timeout + force eviction window
    var evicted_total: i32 = 0;
    for _ in 30 {
        let _ = kboot_http::reactor_wait_raw(r, 50, rfds, 128);
        evicted_total += kboot_http::reactor_take_evicted(r, efds);
        if evicted_total > 0 { break; }
    }
    assert(evicted_total == 1 && kboot_http::reactor_active_conns(r) == 0);

    // Pass-2 regressions: RFC 9112 smuggling, dot segments, trie backtrack, rightmost XFF, cookie truncation, HEAD/204/304, Vary exact match, chunked strictness
    var pinfo: i64[16] = [0; 16];
    assert(kboot_http::http_parse_head_fast_raw("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", pinfo) == -1);
    assert(kboot_http::http_parse_head_fast_raw("GET / HTTP/1.1\r\n Bad-Header: 1\r\n\r\n", pinfo) == -1);
    assert(kboot_http::http_parse_head_fast_raw("GET / HTTP/1.1\nHost: x\r\n\r\n", pinfo) == -1);
    var np: u8[>..] = [];
    assert(!kboot_http::normalize_request_path("/a/../b", np));
    assert(!kboot_http::normalize_request_path("/a/%2e%2e/b", np));
    assert(!kboot_http::normalize_request_path("/a/./b", np));
    assert(kboot_http::normalize_request_path("/.well-known/jwks.json", np) && np[..] == "/.well-known/jwks.json");

    // Trie backtracking: literal `/users/me` + param `/users/:id/settings` must match `/users/me/settings`!
    let bt_rt = kboot_http::rt_create();
    defer kboot_http::rt_free(bt_rt);
    assert(kboot_http::rt_add(bt_rt, "GET", "/users/me", 1));
    assert(kboot_http::rt_add(bt_rt, "GET", "/users/:id/settings", 2));
    var bt_req = kboot_http::RequestSync { method: "GET", path: "/users/me/settings", .. };
    assert(kboot_http::rt_match(bt_rt, bt_req) == 2);
    assert(kboot_http::req_param(bt_req, "id") == "me");

    // Rightmost XFF hop prevents spoofing leftmost client IP
    var xff_req = kboot_http::RequestSync { .. };
    xff_req.headers.push(kboot_http::HeaderKV { name: "X-Forwarded-For", value: "1.1.1.1, 10.0.0.5" });
    var tcfg = kboot_http::ServerConfig { trust_proxy: true, .. };
    kboot_http::apply_trusted_proxy_ip(-1, xff_req, tcfg);
    assert(xff_req.remote_ip[..] == "10.0.0.5");

    // Cookie > 511B must NOT silently drop HttpOnly; Secure
    var ck_resp = kboot_http::ResponseSync { .. };
    var big_v: u8[>..] = [];
    for _ in 505 { big_v.push('a'); }
    kboot_http::resp_set_cookie(ck_resp, "sid", big_v[..], "/", 3600, true, true, "Strict");
    assert(ck_resp.headers.len == 0);

    // Vary exact token match & HEAD/204/304 wire serialization
    var v_resp = kboot_http::ResponseSync { .. };
    kboot_http::resp_append_vary(v_resp, "Accept-Encoding");
    kboot_http::resp_append_vary(v_resp, "Accept");
    assert(v_resp.headers[0].value[..] == "Accept-Encoding, Accept");
    kboot_http::resp_json(v_resp, 200, "{\"ok\":1}");
    var hw: u8[>..] = [];
    kboot_http::append_response_wire_opts(v_resp, true, true, hw);
    assert(find(hw[..], "Content-Length: 8\r\n") >= 0 && find(hw[..], "{\"ok\":1}") < 0);
    v_resp.head_content_length = 8589934593;
    hw.clear();
    kboot_http::append_response_wire_opts(v_resp, true, true, hw);
    assert(find(hw[..], "Content-Length: 8589934593\r\n") >= 0);
    assert(find(hw[..], "\r\n\r\n") == hw.len - 4);
    hw.clear();
    kboot_http::append_response_wire_opts(v_resp, true, false, hw);
    assert(find(hw[..], "Content-Length: 8\r\n") >= 0 && find(hw[..], "{\"ok\":1}") >= 0);
    kboot_http::resp_reset(v_resp);
    assert(v_resp.head_content_length == -1);
    var r204 = kboot_http::ResponseSync { head_content_length: 99, .. };
    kboot_http::resp_empty(r204, 204);
    var w204: u8[>..] = [];
    kboot_http::append_response_wire_opts(r204, true, false, w204);
    assert(find(w204[..], "Content-Length:") < 0);

    // Chunked decoder strictness: reject leading whitespace & malformed trailers
    var ch_out: u8[>..] = [];
    var ch_cons: i64 = 0;
    assert(kboot_http::decode_chunked_status(" 5\r\nhello\r\n0\r\n\r\n", 1024, ch_out, ch_cons) == -1);
    assert(kboot_http::decode_chunked_status("0\r\nNotAHeader\r\n\r\n", 1024, ch_out, ch_cons) == -1);

    // Pass-3 regressions: multi-line XFF, request-line space smuggling, client extra_headers CRLF/bare-CR, resp_set_header framing/CT, literal param-like route match
    var xff2 = kboot_http::RequestSync { .. };
    xff2.headers.push(kboot_http::HeaderKV { name: "X-Forwarded-For", value: "9.9.9.9" });
    xff2.headers.push(kboot_http::HeaderKV { name: "X-Forwarded-For", value: "10.0.0.8" });
    kboot_http::apply_trusted_proxy_ip(-1, xff2, tcfg);
    assert(xff2.remote_ip[..] == "10.0.0.8");
    assert(kboot_http::http_parse_head_fast_raw("GET /admin /public HTTP/1.1\r\nHost: x\r\n\r\n", pinfo) == -1);
    assert(kboot_http::http_parse_head_fast_raw("GET / HTTP/2.0\r\nHost: x\r\n\r\n", pinfo) == -1);
    var chdr: u8[>..] = [];
    var cbody: u8[>..] = [];
    assert(kboot_http::client_request("127.0.0.1", 1, "GET", "/", "", "\r\nX-Evil: 1", "", 50, chdr, cbody) == -1);
    assert(kboot_http::client_request("127.0.0.1", 1, "GET", "/", "", "X-A: 1\rX-B: 2\r\n", "", 50, chdr, cbody) == -1);
    var hdr_resp = kboot_http::ResponseSync { .. };
    kboot_http::resp_set_header(hdr_resp, "Content-Length", "999");
    kboot_http::resp_set_header(hdr_resp, "Transfer-Encoding", "chunked");
    kboot_http::resp_set_header(hdr_resp, "Connection", "close");
    kboot_http::resp_set_header(hdr_resp, "Content-Type", "text/plain; charset=utf-8");
    assert(hdr_resp.headers.len == 0 && hdr_resp.content_type[..] == "text/plain; charset=utf-8");
    var lit_param_req = kboot_http::RequestSync { method: "GET", path: "/users/:id", .. };
    assert(kboot_http::match_route("GET", "/users/:id", lit_param_req));
    assert(kboot_http::req_param(lit_param_req, "id") == ":id");

    // Pass-4 regressions: HTTP/1.1 mandatory single Host, multipart earliest separator (\n\n vs \r\n\r\n),
    // resp_set_header tchar bypass, resp_set_cookie token name, Vary: Origin on non-wildcard CORS without Origin,
    // multi-line req_cookie, 1xx suppresses Content-Length, Slowloris monotonic eviction
    assert(kboot_http::http_parse_head_fast_raw("GET / HTTP/1.1\r\n\r\n", pinfo) == -1);
    assert(kboot_http::http_parse_head_fast_raw("GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n", pinfo) == -1);
    assert(kboot_http::http_parse_head_fast_raw("GET / HTTP/1.0\r\n\r\n", pinfo) == 1);
    var mp_form = kboot_http::MultipartForm { .. };
    let mp_raw = "--b\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\nContent-Type: text/plain\n\nContent-Disposition: form-data; name=\"f\"; filename=\"x.html\"\nContent-Type: text/html\r\n\r\n<svg/>\n--b--";
    assert(kboot_http::parse_multipart("multipart/form-data; boundary=b", mp_raw, mp_form));
    assert(mp_form.parts.len == 1 && mp_form.parts[0].filename[..] == "a.txt" && mp_form.parts[0].content_type[..] == "text/plain");
    var sec_r = kboot_http::ResponseSync { .. };
    kboot_http::resp_set_header(sec_r, "Transfer-Encoding ", "chunked");
    kboot_http::resp_set_cookie(sec_r, "a=b", "1", "/", -1, true, true, "Lax");
    assert(sec_r.headers.len == 0);
    kboot_http::resp_apply_cors(sec_r, "", "https://app.example.com");
    assert(sec_r.headers.len == 1 && sec_r.headers[0].name[..] == "Vary" && sec_r.headers[0].value[..] == "Origin");
    var mc_req = kboot_http::RequestSync { .. };
    mc_req.headers.push(kboot_http::HeaderKV { name: "Cookie", value: "a=1" });
    mc_req.headers.push(kboot_http::HeaderKV { name: "Cookie", value: "sid=xyz" });
    assert(kboot_http::req_cookie(mc_req, "sid") == "xyz");
    var r103 = kboot_http::ResponseSync { status: 103, .. };
    var w103: u8[>..] = [];
    kboot_http::append_response_wire_opts(r103, true, false, w103);
    assert(find(w103[..], "Content-Length:") < 0);
    // Slowloris monotonic clock eviction test: keepalive=5000ms, read_timeout=20ms, partial peer evicted within ~20ms
    let r_sl = kboot_http::reactor_open_raw("127.0.0.1", 0, 0);
    assert(r_sl != 0);
    defer kboot_http::reactor_close(r_sl);
    kboot_http::reactor_set_keepalive_timeout(r_sl, 5000);
    kboot_http::reactor_set_read_timeout(r_sl, 20);
    let sl_cli = net::connect_tcp("127.0.0.1", kboot_http::reactor_local_port(r_sl), 1000);
    assert(sl_cli > 0);
    defer net::close(sl_cli);
    assert(net::write_all(sl_cli, "GET /"));
    var sl_fds: i64[128] = [0; 128];
    var sl_ev: i64[128] = [0; 128];
    var got_sl_fd: i64 = -1;
    for _ in 20 {
        let nr = kboot_http::reactor_wait_raw(r_sl, 20, sl_fds, 128);
        if nr > 0 { got_sl_fd = sl_fds[0]; break; }
    }
    assert(got_sl_fd > 0);
    var sl_buf: u8[>..] = [];
    let _ = kboot_http::fast_recv(got_sl_fd, sl_buf, 64);
    kboot_http::reactor_mark_peer_partial(r_sl, got_sl_fd, 1);
    var sl_evicted: i32 = 0;
    for _ in 30 {
        let _ = kboot_http::reactor_wait_raw(r_sl, 30, sl_fds, 128);
        sl_evicted += kboot_http::reactor_take_evicted(r_sl, sl_ev);
        if sl_evicted > 0 { break; }
    }
    assert(sl_evicted == 1);

    // Wave-3 HTTP coverage: url_encode, resp_redirect, decode_chunked, mime types, bind_json/bind_form,
    // dispatch_routes, fast_send_200_json, read_request_fast/write_response_fast/serve_step_fast/serve_step_pipe,
    // RateLimiter O(1) ring-eviction & backward-shift hash delete (>8192 keys), and client_request 100/chunked/EOF/HEAD
    var enc: u8[>..] = [];
    kboot_http::url_encode("a b+c/d~_.-1", enc);
    assert(enc[..] == "a%20b%2Bc%2Fd~_.-1");
    var r_red = kboot_http::ResponseSync { .. };
    kboot_http::resp_redirect(r_red, 302, "/login");
    assert(r_red.status == 302);
    var dec_c: u8[>..] = [];
    var cons_c: i64 = 0;
    assert(kboot_http::decode_chunked_consumed("5\r\nhello\r\n0\r\n\r\n", dec_c, cons_c) && dec_c[..] == "hello");
    dec_c.clear();
    assert(kboot_http::decode_chunked("4\r\ntest\r\n0\r\n\r\n", dec_c) && dec_c[..] == "test");

    assert(kboot_http::mime_for_path("a.png") == "image/png");
    assert(kboot_http::mime_for_path("a.jpg") == "image/jpeg");
    assert(kboot_http::mime_for_path("a.webp") == "image/webp");
    assert(kboot_http::mime_for_path("a.svg") == "image/svg+xml");
    assert(kboot_http::mime_for_path("a.ico") == "image/x-icon");
    assert(kboot_http::mime_for_path("a.pdf") == "application/pdf");
    assert(kboot_http::mime_for_path("a.wasm") == "application/wasm");
    assert(kboot_http::mime_for_path("a.txt") == "text/plain; charset=utf-8");
    assert(kboot_http::mime_for_path("a.bin") == "application/octet-stream");

    var bj_req = kboot_http::RequestSync { body: "{\"name\":\"alice\",\"age\":30}", .. };
    var bj_resp = kboot_http::ResponseSync { .. };
    var bj_dto = BindDto { .. };
    assert(kboot_http::bind_json(bj_req, bj_resp, bj_dto) && bj_dto.name[..] == "alice" && bj_dto.age == 30);
    var bf_req = kboot_http::RequestSync { body: "name=bob&age=25", .. };
    var bf_dto = BindDto { .. };
    assert(kboot_http::bind_form(bf_req, bf_dto) == 2 && bf_dto.name[..] == "bob" && bf_dto.age == 25);

    var dctx = DummyCtx { .. };
    var drq = kboot_http::RequestSync { method: "GET", path: "/v1/ctx-ping", .. };
    var drs = kboot_http::ResponseSync { .. };
    assert(kboot_http::dispatch_routes_sync(dctx, drq, drs) && dctx.tag == 1 && drs.status == 200);

    // reactor_attach_raw + fast_send_200_json + read_request_fast + write_response_fast + serve_step_fast
    let fl = net::listen_tcp("127.0.0.1", 0);
    assert(fl > 0);
    let r_att = kboot_http::reactor_attach_raw(fl, 0);
    assert(r_att != 0);
    kboot_http::reactor_close(r_att);

    let fl2 = net::listen_tcp("127.0.0.1", 0);
    defer net::close(fl2);
    let fc1 = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp1 = net::accept(fl2, 1000);
    assert(net::write_all(fc1, "GET /items?a=1&b=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\nAuthorization: Bearer tok99\r\nOrigin: https://app.example\r\nX-Request-Id: req-7\r\nCookie: sid=abc; theme=dark\r\n\r\n"));
    var frq = kboot_http::RequestSync { .. };
    var fraw: u8[>..] = [];
    var fka = false; var fov0: i64 = -1; var fov1: i64 = -1;
    var fscfg = kboot_http::ServerConfig { keepalive_enabled: true, .. };
    assert(net::poll_read(fp1, 500) > 0);
    assert(kboot_http::read_request_fast(fp1, 65536, fraw, frq, fka, fov0, fov1) == 1);
    assert(kboot_http::req_bearer(frq) == "tok99");
    assert(kboot_http::req_header(frq, "Origin") == "https://app.example");
    assert(kboot_http::req_header(frq, "X-Request-Id") == "req-7");
    assert(kboot_http::req_cookie(frq, "theme") == "dark");
    var qv_b: u8[>..] = [];
    assert(kboot_http::req_query(frq, "b", qv_b) && qv_b[..] == "2");
    // A split percent escape and a later parameter must survive both parsers.
    // Reusing the same request must forget the previous long query.
    var extended: u8[>..] = [];
    extended.append("GET /items?q=");
    for i in 508 { extended.push('x'); }
    extended.append("%41&limit=27 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    for mode in 2 {
        for pass in 2 {
            if pass == 0 { assert(net::write_all(fc1,extended[..])); }
            else { assert(net::write_all(fc1,"GET /items?q=s HTTP/1.1\r\nHost: localhost\r\n\r\n")); }
            assert(net::poll_read(fp1,500)>0);
            if mode == 0 { assert(kboot_http::read_request_fast(fp1,65536,fraw,frq,fka,fov0,fov1)==1); }
            else { assert(kboot_http::read_request_buffered(fp1,65536,fraw,frq)==1); }
            var term:u8[>..]=[];
            var bound:u8[>..]=[];
            assert(kboot_http::req_query(frq,"q",term));
            let found_limit=kboot_http::req_query(frq,"limit",bound);
            if pass == 0 {
                assert(term.len==509 && term[508]=='A');
                assert(found_limit && bound[..]=="27");
            } else { assert(term[..]=="s" && !found_limit); }
        }
    }
    var frs = kboot_http::ResponseSync { .. };
    kboot_http::resp_json(frs, 200, "{\"fast\":true}");
    var fw_buf: u8[>..] = [];
    assert(kboot_http::write_response_fast(fp1, frs, true, fw_buf));
    assert(kboot_http::fast_send_200_json(fp1, "{\"fast2\":true}", 0) == 1);
    net::close(fp1); net::close(fc1);

    // serve_step_fast + serve_step_pipe error paths (400 malformed, 413 oversized, 414 URI too long, Expect 100-continue)
    let fc2 = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp2 = net::accept(fl2, 1000);
    assert(net::write_all(fc2, "POST /up HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\nhi"));
    assert(net::poll_read(fp2, 500) > 0);
    var sf_raw: u8[>..] = []; var sf_wire: u8[>..] = []; var sf_rq = kboot_http::RequestSync { .. }; var sf_rs = kboot_http::ResponseSync { .. };
    assert(kboot_http::serve_step_fast(fp2, fscfg, sf_raw, sf_wire, sf_rq, sf_rs) { rq, rs =>
        let _ = rq; kboot_http::resp_json(rs, 200, "{\"up\":true}");
    } == 1);
    net::close(fp2); net::close(fc2);

    // 414 URI too long, 413 payload too large, 400 malformed through serve_step_pipe
    var small_cfg = kboot_http::ServerConfig { max_body_bytes: 8, .. };
    var p_wire: u8[>..] = [];
    var p_pos: i64 = 0;
    var p_buf400: u8[>..] = [];
    p_buf400.append("BADREQUEST\r\n\r\n");
    let fc_err = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_err = net::accept(fl2, 1000);
    assert(kboot_http::serve_step_pipe(fp_err, small_cfg, p_buf400, p_pos, p_wire, sf_rq, sf_rs) { rq, rs => let _ = rq; let _ = rs; } == 0);
    var err_got: u8[>..] = [];
    let _ = net::read(fc_err, err_got, 256);
    assert(find(err_got, "400 Bad Request") >= 0);
    net::close(fp_err); net::close(fc_err);

    let fc_err2 = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_err2 = net::accept(fl2, 1000);
    p_wire.clear(); p_pos = 0;
    var p_buf413: u8[>..] = [];
    p_buf413.append("POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n");
    assert(kboot_http::serve_step_pipe(fp_err2, small_cfg, p_buf413, p_pos, p_wire, sf_rq, sf_rs) { rq, rs => let _ = rq; let _ = rs; } == 0);
    err_got.clear();
    let _ = net::read(fc_err2, err_got, 256);
    assert(find(err_got, "413 Payload Too Large") >= 0);
    net::close(fp_err2); net::close(fc_err2);

    let fc_err3 = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_err3 = net::accept(fl2, 1000);
    p_wire.clear(); p_pos = 0;
    var p_buf414: u8[>..] = [];
    p_buf414.append("GET /");
    for _ in 9000 { p_buf414.push('a'); }
    p_buf414.append(" HTTP/1.1\r\nHost: x\r\n\r\n");
    assert(kboot_http::serve_step_pipe(fp_err3, small_cfg, p_buf414, p_pos, p_wire, sf_rq, sf_rs) { rq, rs => let _ = rq; let _ = rs; } == 0);
    err_got.clear();
    let _ = net::read(fc_err3, err_got, 256);
    assert(find(err_got, "414 URI Too Long") >= 0);
    net::close(fp_err3); net::close(fc_err3);

    // RateLimiter stress: >8192 distinct keys exercises rl_evict_expired, O(1) evict_cursor ring eviction,
    // rl_index_remove backward-shift hash deletion, and expired-window reset!
    var rl_big = kboot_http::RateLimiter { .. };
    for i in 8220 {
        var rk: u8[>..] = [];
        format(rk, "k", i);
        let _, ok_r = kboot_http::rate_limit_allow(rl_big, rk[..], 5, 1000, 1000);
        assert(ok_r);
    }
    assert(rl_big.buckets.len == 8192);
    // Window reset on existing key + expired eviction on next wave
    let _, ok_rst = kboot_http::rate_limit_allow(rl_big, "k8219", 5, 1000, 5000);
    assert(ok_rst);
    let _, ok_ev = kboot_http::rate_limit_allow(rl_big, "brand_new_after_expire", 5, 1000, 6000);
    assert(ok_ev && rl_big.buckets.len < 8192);

    // Wave-4 final HTTP polish: trust_proxy X-Forwarded-For on raw_hdrs, {rest...} wildcard route match,
    // malformed chunked body on buffered & fast readers, and >64KB chunked response error
    var tp_cfg = kboot_http::ServerConfig { trust_proxy: true, cors_origins: "https://app.example", keepalive_enabled: true, .. };
    let fc_tp = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_tp = net::accept(fl2, 1000);
    assert(net::write_all(fc_tp, "OPTIONS /v1/x HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://app.example\r\nX-Forwarded-For: 1.1.1.1, 2.2.2.2\r\n\r\n"));
    assert(net::poll_read(fp_tp, 500) > 0);
    var tp_raw: u8[>..] = []; var tp_wire: u8[>..] = []; var tp_rq = kboot_http::RequestSync { .. }; var tp_rs = kboot_http::ResponseSync { .. };
    assert(kboot_http::serve_step_fast(fp_tp, tp_cfg, tp_raw, tp_wire, tp_rq, tp_rs) { rq, rs => let _ = rq; let _ = rs; } == 1);
    assert(tp_rq.remote_ip[..] == "2.2.2.2");
    net::close(fp_tp); net::close(fc_tp);

    // Malformed chunked body through serve_step_pipe & read_request_buffered
    let fc_bc = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_bc = net::accept(fl2, 1000);
    var bc_buf: u8[>..] = [];
    bc_buf.append("POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n");
    var bc_pos: i64 = 0; var bc_wire: u8[>..] = [];
    assert(kboot_http::serve_step_pipe(fp_bc, fscfg, bc_buf, bc_pos, bc_wire, tp_rq, tp_rs) { rq, rs => let _ = rq; let _ = rs; } == 0);
    net::close(fp_bc); net::close(fc_bc);

    let fc_bc2 = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_bc2 = net::accept(fl2, 1000);
    var bc_buf2: u8[>..] = [];
    bc_buf2.append("POST /c HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n");
    assert(kboot_http::read_request_buffered(fp_bc2, 65536, bc_buf2, tp_rq) < 0);
    net::close(fp_bc2); net::close(fc_bc2);

    // {rest...} catch-all wildcard route syntax (lines 2085-2097) + :param empty segment rejection
    var wc_req = kboot_http::RequestSync { method: "GET", path: "/files/ws1/a/b/c.txt", .. };
    assert(kboot_http::match_route("GET", "/files/{ws}/{rest...}", wc_req));
    assert(kboot_http::req_param(wc_req, "ws") == "ws1" && kboot_http::req_param(wc_req, "rest") == "a/b/c.txt");
    var emp_req = kboot_http::RequestSync { method: "GET", path: "/u//profile", .. };
    assert(!kboot_http::match_route("GET", "/u/:id/profile", emp_req));

    // Pass-5 regressions: req_cookie scans 2nd+ Cookie header on raw_hdrs fast path, sse_begin does not set
    // resp.streamed on write failure, and serve_step_pipe_ex emits 100 Continue at most once across EAGAIN wakeups
    var ck_req = kboot_http::RequestSync { .. };
    ck_req.raw_hdrs.append("Host: x\r\nCookie: a=1\r\nCookie: b=2; sid=xyz99\r\n");
    assert(kboot_http::req_cookie(ck_req, "a") == "1" && kboot_http::req_cookie(ck_req, "sid") == "xyz99");

    var sse_fail_resp = kboot_http::ResponseSync { .. };
    assert(!kboot_http::sse_begin(-1, "", "*", sse_fail_resp));
    assert(!sse_fail_resp.streamed && !sse_fail_resp.handled);

    let fc_100 = net::connect_tcp("127.0.0.1", net::local_port(fl2), 1000);
    let fp_100 = net::accept(fl2, 1000);
    assert(net::write_all(fc_100, "POST /up HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nContent-Length: 10\r\n\r\n"));
    assert(net::poll_read(fp_100, 500) > 0);
    var b100: u8[>..] = []; var p100: i64 = 0; var w100: u8[>..] = []; var s100 = false;
    w100.append("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    assert(kboot_http::serve_step_pipe_ex(fp_100, fscfg, b100, p100, w100, tp_rq, tp_rs, s100) { rq, rs => let _ = rq; let _ = rs; } == 2);
    assert(s100 && w100.len == 0); // prior pipelined response flushed BEFORE 100 Continue!
    assert(net::write_all(fc_100, "hello"));
    assert(net::poll_read(fp_100, 500) > 0);
    assert(kboot_http::serve_step_pipe_ex(fp_100, fscfg, b100, p100, w100, tp_rq, tp_rs, s100) { rq, rs => let _ = rq; let _ = rs; } == 2);
    assert(net::write_all(fc_100, "world"));
    assert(net::poll_read(fp_100, 500) > 0);
    assert(kboot_http::serve_step_pipe_ex(fp_100, fscfg, b100, p100, w100, tp_rq, tp_rs, s100) { rq, rs =>
        kboot_http::resp_text(rs, 200, rq.body[..]);
    } == 1);
    assert(!s100);
    net::close(fp_100);
    var out100: u8[>..] = [];
    loop { let n = net::read(fc_100, out100, 4096); if n <= 0 { break; } }
    net::close(fc_100);
    let pos_ok = find(out100, "200 OK");
    let pos_100 = find(out100, "100 Continue");
    assert(pos_ok >= 0 && pos_100 > pos_ok);
    assert(find(out100[pos_100 + 12..], "100 Continue") < 0); // strictly at most ONE 100 Continue!
    assert(find(out100, "helloworld") >= 0);

    // Fluent UFCS Response chaining E2E verification
    var fl_resp = kboot_http::ResponseSync { .. };
    fl_resp.reset()
        .header("X-Req", "r1")
        .vary("Accept-Encoding")
        .security_headers()
        .cookie("sid", "tok1", "/", 3600, true, true, "Lax")
        .json(201, "{\"created\":true}");
    assert(fl_resp.status == 201 && fl_resp.handled && fl_resp.body[..] == "{\"created\":true}");
    assert(fl_resp.text(200, "hi").body[..] == "hi");
    assert(fl_resp.html(200, "<b>ok</b>").content_type[..] == "text/html; charset=utf-8");
    assert(fl_resp.bytes(200, "application/octet-stream", "raw").body[..] == "raw");
    assert(fl_resp.empty(204).status == 204 && fl_resp.body.len == 0);
    assert(fl_resp.redirect(302, "/next").status == 302);
    assert(fl_resp.error(kboot_ddd::err_not_found("item", "missing")).status == 404);
    assert(fl_resp.cors("https://app.k.dev", "*").method_not_allowed("GET, POST").status == 405);
    let fl_dto = kboot_ddd::SpecResult { satisfied: true, reason: "ok" };
    assert(fl_resp.json_struct(200, fl_dto).status == 200 && find(fl_resp.body, "\"satisfied\":true") >= 0);

    var fl_req = kboot_http::RequestSync { .. };
    fl_req.reset();
    fl_req.query = "page=3&bad=xyz";
    fl_req.params.push(kboot_http::ParamKV { name: "id", value: "ord_7" });
    fl_req.raw_hdrs.append("Authorization: Bearer tok_abc\r\nX-Dup: v1\r\nX-Dup: v2\r\nCookie: sid=s9\r\n");
    assert(fl_req.header("X-Dup") == "v1" && fl_req.header_last("X-Dup") == "v2");
    assert(fl_req.bearer() == "tok_abc" && fl_req.cookie("sid") == "s9" && fl_req.param("id") == "ord_7");
    var qtmp: u8[>..] = [];
    assert(fl_req.query_param("page", qtmp) && qtmp[..] == "3");
    assert(fl_req.query_int("page", 1) == 3 && fl_req.query_int("bad", 9) == 9 && fl_req.query_int("miss", 5) == 5);

    var fl_rl = kboot_http::RateLimiter { .. };
    let rem_fl, ok_fl = fl_rl.allow("ip:1", 2, 1000, 100);
    assert(ok_fl && rem_fl == 1);

    // Kense OS ProjectScope headers + W3C traceparent extraction & response echoing
    var treq = kboot_http::RequestSync { .. };
    treq.raw_hdrs.append("X-Kense-Org: orgA\r\nX-Kense-Project: hub\r\nX-Kense-Actor: alice\r\nX-Kense-Policy-Epoch: 5\r\nIdempotency-Key: ik_1\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n");
    var tscope = kboot_ddd::ProjectScope { .. };
    assert(kboot_http::req_extract_project_scope(treq, tscope).is_ok());
    assert(tscope.org_id[..] == "orgA" && tscope.project_id[..] == "hub" && tscope.policy_epoch == 5 && tscope.request_id.len > 0);
    var tctx = kboot_http::TraceContext { .. };
    assert(kboot_http::req_extract_traceparent(treq, tctx));
    assert(tctx.trace_id[..] == "4bf92f3577b34da6a3ce929d0e0e4736" && tctx.parent_span_id[..] == "00f067aa0ba902b7" && tctx.span_id.len == 16 && tctx.sampled);

    var tresp = kboot_http::ResponseSync { .. };
    kboot_http::resp_set_project_headers(tresp, tscope);
    kboot_http::resp_set_traceparent(tresp, tctx);
    assert(tresp.headers.len >= 5);

    var bad_treq = kboot_http::RequestSync { .. };
    bad_treq.raw_hdrs.append("X-Kense-Org: ../bad\r\nX-Kense-Project: hub\r\n");
    assert(kboot_http::req_extract_project_scope(bad_treq, tscope).is_err());
    assert(!kboot_http::req_extract_traceparent(bad_treq, tctx) && tctx.trace_id.len == 32);

    // Pure-K RFC 8446 TLS 1.3 PKI + Double-Buffered TlsCertStore + Ops Endpoints
    var ca_c: u8[>..] = []; var ca_k: u8[>..] = [];
    var s1_c: u8[>..] = []; var s1_k: u8[>..] = [];
    assert(kboot_http::tls_generate_self_signed_pki("localhost", "KenseOS", 3600, ca_c, ca_k, s1_c, s1_k));
    var c1_c: u8[>..] = []; var c1_k: u8[>..] = [];
    assert(kboot_http::tls_issue_client_cert("svc-a", "KenseOS", ca_c[..], ca_k[..], 3600, c1_c, c1_k));
    // Mismatched cert/key must fail closed at init
    var bad_store = kboot_http::tls_store_init(s1_c[..], c1_k[..], ca_c[..]);
    assert(bad_store.ptr == 0);
    var store = kboot_http::tls_store_init(s1_c[..], s1_k[..], ca_c[..]);
    assert(store.ptr != 0 && kboot_http::tls_store_gen(store) == 1);
    // Invalid rotation preserves active slot and generation 1
    assert(!kboot_http::tls_store_rotate(store, s1_c[..], c1_k[..], ca_c[..]));
    assert(kboot_http::tls_store_gen(store) == 1);
    // Valid rotation swaps inactive slot and bumps generation to 2
    var s2_c: u8[>..] = []; var s2_k: u8[>..] = [];
    assert(kboot_http::tls_issue_client_cert("localhost", "KenseOS", ca_c[..], ca_k[..], 3600, s2_c, s2_k));
    assert(kboot_http::tls_store_rotate(store, s2_c[..], s2_k[..], ca_c[..]));
    var snap_c: u8[>..] = []; var snap_k: u8[>..] = []; var snap_ca: u8[>..] = []; var snap_g: i64 = 0;
    assert(kboot_http::tls_store_snapshot(store, snap_c, snap_k, snap_ca, snap_g));
    assert(snap_g == 2 && snap_c[..] == s2_c[..] && snap_k[..] == s2_k[..]);
    kboot_http::tls_store_free(store);
    assert(store.ptr == 0);

    // Ops endpoints (/healthz, /readyz, /metrics, /_kboot/diagnostics)
    var ocfg = kboot_config::Config { .. };
    kboot_config::config_set(ocfg, "app.env", "prod");
    kboot_config::config_set(ocfg, "db.password", "super-secret-42");
    var omet = kboot_config::Metrics { .. };
    kboot_config::metric_inc(omet, "http_requests_total", 7);
    var oreq = kboot_http::RequestSync { path: "/healthz", .. };
    var oresp = kboot_http::ResponseSync { .. };
    assert(kboot_http::handle_ops_endpoint(oreq, oresp, "khub", "1.0.0", true, "ops-tok", ocfg, omet));
    assert(oresp.status == 200 && find(oresp.body[..], "\"status\":\"ok\"") >= 0);
    oreq.path = "/readyz";
    assert(kboot_http::handle_ops_endpoint(oreq, oresp, "khub", "1.0.0", false, "ops-tok", ocfg, omet));
    assert(oresp.status == 503);
    oreq.path = "/metrics";
    assert(kboot_http::handle_ops_endpoint(oreq, oresp, "khub", "1.0.0", true, "ops-tok", ocfg, omet));
    assert(oresp.status == 200 && find(oresp.body[..], "http_requests_total") >= 0);
    oreq.path = "/_kboot/diagnostics";
    assert(kboot_http::handle_ops_endpoint(oreq, oresp, "khub", "1.0.0", true, "", ocfg, omet) && oresp.status == 403);
    assert(kboot_http::handle_ops_endpoint(oreq, oresp, "khub", "1.0.0", true, "ops-tok", ocfg, omet) && oresp.status == 401);
    oreq.raw_hdrs.append("Authorization: Bearer ops-tok\r\n");
    assert(kboot_http::handle_ops_endpoint(oreq, oresp, "khub", "1.0.0", true, "ops-tok", ocfg, omet));
    assert(oresp.status == 200 && find(oresp.body[..], "[REDACTED]") >= 0 && find(oresp.body[..], "super-secret-42") < 0);

    // OpenAPI /docs + /sdk.ts + HTTP Byte-Range (206/416/304) + MockMvc TestClient
    var ts_out: u8[>..] = [];
    kboot_http::openapi_ts_sdk("OrdersSdk", ts_out);
    assert(find(ts_out[..], "export class OrdersSdk") >= 0);
    var dreq = kboot_http::RequestSync { .. };
    var dresp = kboot_http::ResponseSync { .. };
    kboot_http::test_req_init(dreq, "GET", "/docs", "");
    assert(kboot_http::handle_openapi_endpoints(dreq, dresp, "KBoot API", "1.0", "OrdersSdk") && dresp.status == 200);
    kboot_http::test_req_init(dreq, "GET", "/sdk.ts", "");
    assert(kboot_http::handle_openapi_endpoints(dreq, dresp, "KBoot API", "1.0", "OrdersSdk") && find(dresp.body[..], "OrdersSdk") >= 0);

    let payload10 = "0123456789";
    var rreq = kboot_http::RequestSync { .. };
    var rresp = kboot_http::ResponseSync { .. };
    kboot_http::test_req_init(rreq, "GET", "/blob", "");
    kboot_http::resp_serve_bytes_range(rreq, rresp, "text/plain", payload10, "\"v1\"");
    assert(rresp.status == 200 && rresp.body[..] == "0123456789");
    rreq.headers.push(kboot_http::HeaderKV { name: "If-None-Match", value: "\"v1\"" });
    kboot_http::resp_serve_bytes_range(rreq, rresp, "text/plain", payload10, "\"v1\"");
    assert(rresp.status == 304 && rresp.body.len == 0);
    kboot_http::test_req_init(rreq, "GET", "/blob", "");
    rreq.headers.push(kboot_http::HeaderKV { name: "Range", value: "bytes=2-5" });
    kboot_http::resp_serve_bytes_range(rreq, rresp, "text/plain", payload10, "\"v1\"");
    assert(rresp.status == 206 && rresp.body[..] == "2345");
    kboot_http::test_req_init(rreq, "GET", "/blob", "");
    rreq.headers.push(kboot_http::HeaderKV { name: "Range", value: "bytes=-3" });
    kboot_http::resp_serve_bytes_range(rreq, rresp, "text/plain", payload10, "\"v1\"");
    assert(rresp.status == 206 && rresp.body[..] == "789");
    kboot_http::test_req_init(rreq, "GET", "/blob", "");
    rreq.headers.push(kboot_http::HeaderKV { name: "Range", value: "bytes=99-120" });
    kboot_http::resp_serve_bytes_range(rreq, rresp, "text/plain", payload10, "\"v1\"");
    assert(rresp.status == 416);

    assert(kboot_http::test_dispatch_assert(rreq, 200, "\"ok\":true", rresp) { q, s =>
        let _ = q;
        kboot_http::resp_json(s, 200, "{\"ok\":true}");
    });

    // P2: Full-stack ObsMiddleware (`obs_wrap_handler`) auto-instrumentation
    var ol = kboot_config::Logger { component: "orders", min_level: kboot_config::LOG_INFO, json_format: true };
    var oh = kboot_config::LatencyHist { .. };
    var om = kboot_config::Metrics { .. };
    var ob = kboot_config::OtlpBatcher { service: "orders", .. };
    var olog: u8[>..] = [];
    var mreq = kboot_http::RequestSync { .. };
    kboot_http::test_req_init(mreq, "GET", "/v1/orders", "");
    mreq.headers.push(kboot_http::HeaderKV { name: "X-Kense-Org", value: "orgA" });
    var mresp = kboot_http::ResponseSync { .. };
    kboot_http::obs_wrap_handler(mreq, mresp, "orders", ol, oh, om, ob, olog) { q, s =>
        let _ = q;
        kboot_http::resp_json(s, 200, "{\"orders\":[]}");
    };
    assert(mresp.status == 200 && oh.count == 1 && ob.spans.len == 1);
    assert(find(olog[..], "\"org_id\":\"orgA\"") >= 0 && find(olog[..], "\"status\":\"200\"") >= 0);

    // Idiomatic `using` / `dispose()` for TcpSocket & TlsCertStore + AsyncRequest/AsyncResponse helpers
    {
        var ca_c: u8[>..] = []; var ca_k: u8[>..] = []; var sv_c: u8[>..] = []; var sv_k: u8[>..] = [];
        assert(kboot_http::tls_generate_self_signed_pki("127.0.0.1", "KBoot", 3600, ca_c, ca_k, sv_c, sv_k));
        using var tstore = kboot_http::tls_store_init(sv_c[..], sv_k[..], ca_c[..]);
        assert(tstore.ptr != 0);
    }
    {
        let ul = net::listen_tcp("127.0.0.1", 0);
        assert(ul > 0);
        using var lsock = kboot_http::tcp_socket_wrap(ul);
        assert(kboot_http::tcp_socket_valid(lsock));
        let uport = net::local_port(lsock.fd);
        let cfd = net::connect_tcp("127.0.0.1", uport, 1000);
        assert(cfd > 0);
        {
            using var csock = kboot_http::tcp_socket_wrap(cfd);
            assert(kboot_http::tcp_socket_valid(csock));
        }
    }
    {
        var areq = kboot_http::AsyncRequest { .. };
        var acl: i64 = 0;
        let raw_http = "POST /v1/items/ord_42?limit=5 HTTP/1.1\r\nHost: local\r\nX-Kense-Org: orgA\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
        let hdr_e = find(raw_http, "\r\n\r\n");
        assert(kboot_http::http_parse_raw_into_async_req(raw_http, hdr_e, areq, acl));
        assert(acl == 7 && areq.method[..areq.method_len] == "POST");
        assert(areq.path[..areq.path_len] == "/v1/items/ord_42" && areq.query[..areq.query_len] == "limit=5");
        assert(areq.org_id[..areq.org_id_len] == "orgA");
        assert(kboot_http::async_match_route("POST", "/v1/items/:id", areq));
        assert(areq.param0[..areq.param0_len] == "ord_42");
        assert(!kboot_http::async_match_route("GET", "/v1/items/:id", areq));
        var aresp = kboot_http::AsyncResponse { .. };
        kboot_http::async_resp_json(aresp, 201, "{\"ok\":true}");
        var wire: u8[>..] = [];
        kboot_http::http_serialize_async_response(aresp, wire);
        assert(find(wire[..], "HTTP/1.1 201 Created") >= 0 && find(wire[..], "{\"ok\":true}") >= 0);
    }

    assert(run_async_first_http_tests().join());
    // W3C traceparent automatic propagation in Async-First dispatch_routes_guarded
    {
        using var rl_tp = kboot_http::throttle_limiter_new();
        using var m_tp = kboot_http::metrics_handle_new();
        using var rq_tp = kboot_http::make_request("GET", "/v1/async-orders/ord_tp");
        kboot_http::req_set_header(rq_tp, "Authorization", "Bearer secret-tok");
        kboot_http::req_set_header(rq_tp, "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        using var rs_tp = kboot_http::Response { .. };
        let tctx = AsyncDemoCtx { api_token: "secret-tok" };
        let matched = kboot_http::dispatch_routes_guarded(tctx, rl_tp, m_tp, rq_tp, rs_tp).join();
        assert(matched && rs_tp.status == 200);
        var wire_tp: u8[>..] = [];
        kboot_http::http_serialize_async_response(rs_tp, wire_tp);
        assert(find(wire_tp[..], "traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-") >= 0);
        assert(find(wire_tp[..], "X-Trace-Id: 4bf92f3577b34da6a3ce929d0e0e4736") >= 0);
    }

    // Async HTTP/1.1 Keep-Alive parsing, HEAD body suppression & pipelined multi-request carry buffer
    {
        var req_ka = kboot_http::Request { .. };
        var cl_ka: i64 = 0;
        var ka_flag = false;
        let raw_ka = "GET /v1/ping HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert(kboot_http::http_parse_raw_into_async_req_ka(raw_ka, raw_ka.len - 4, req_ka, cl_ka, ka_flag));
        assert(ka_flag);
        let raw_cl = "GET /v1/ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        assert(kboot_http::http_parse_raw_into_async_req_ka(raw_cl, raw_cl.len - 4, req_ka, cl_ka, ka_flag));
        assert(!ka_flag);

        using var resp_ka = kboot_http::Response { .. };
        let _ = resp_ka.json(200, "{\"ok\":true}");
        var w_ka: u8[>..] = [];
        kboot_http::http_serialize_async_response_opts(resp_ka, true, false, w_ka);
        assert(find(w_ka[..], "Connection: keep-alive\r\n") >= 0 && find(w_ka[..], "{\"ok\":true}") >= 0);
        var w_head: u8[>..] = [];
        kboot_http::http_serialize_async_response_opts(resp_ka, true, true, w_head);
        assert(find(w_head[..], "Content-Length: 11\r\n") >= 0 && find(w_head[..], "{\"ok\":true}") < 0);

        // Pre-loaded pipelined buffer (2 requests in carry) -> read_request_async_ka decodes both cleanly!
        var carry: u8[>..] = [];
        carry.append("POST /v1/a HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi");
        carry.append("GET /v1/b HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        using var r1 = kboot_http::Request { .. };
        var ka1 = false;
        assert(kboot_http::read_request_async_ka(-1, 50, carry, r1, ka1).join() == 1);
        assert(ka1 && r1.path[..r1.path_len] == "/v1/a" && r1.body[..r1.body_len] == "hi");
        using var r2 = kboot_http::Request { .. };
        var ka2 = true;
        assert(kboot_http::read_request_async_ka(-1, 50, carry, r2, ka2).join() == 1);
        assert(!ka2 && r2.path[..r2.path_len] == "/v1/b" && carry.len == 0);
    }

    // Pure-K RFC 1952 Gzip response compression + Accept-Encoding negotiation + zip-bomb cap
    {
        using var grq = kboot_http::make_request("GET", "/v1/items");
        kboot_http::req_set_header(grq, "Accept-Encoding", "br, gzip");
        assert(kboot_http::req_accepts_gzip(grq));
        using var grq_no = kboot_http::make_request("GET", "/v1/items");
        kboot_http::req_set_header(grq_no, "Accept-Encoding", "gzip;q=0");
        assert(!kboot_http::req_accepts_gzip(grq_no));

        var big_json: u8[>..] = [];
        big_json.append("{\"items\":[");
        for i in 0..40 {
            if i > 0 { big_json.push(','); }
            big_json.append("{\"id\":\"ord_123456\",\"status\":\"created\",\"currency\":\"USD\"}");
        }
        big_json.append("]}");
        using var grs = kboot_http::Response { .. };
        let _ = grs.json(200, big_json[..]);
        assert(kboot_http::resp_compress_gzip(grq, grs, 256, 6));
        var wire_gz: u8[>..] = [];
        kboot_http::http_serialize_async_response_opts(grs, true, false, wire_gz);
        assert(find(wire_gz[..], "Content-Encoding: gzip\r\n") >= 0);
        assert(find(wire_gz[..], "Vary: Accept-Encoding\r\n") >= 0);
        var comp_body: u8[>..] = [];
        let clen = kboot_http::resp_body_copy(grs, comp_body);
        assert(clen > 0 && clen < big_json.len / 4);
        // Round-trip decompress verifies exact original JSON; tiny cap rejects zip-bomb!
        var inflated: u8[>..] = [];
        assert(kboot_http::gzip_decompress_safe(comp_body[..], 65536, inflated) == big_json.len);
        assert(inflated[..] == big_json[..]);
        var bomb_out: u8[>..] = [];
        assert(kboot_http::gzip_decompress_safe(comp_body[..], 64, bomb_out) < 0);
    }

    // Real peer_addr extraction (`trust_proxy=false`) + Async SSE & Chunked Transfer-Encoding Streaming
    {
        let lsrv = net::listen_tcp("127.0.0.1", 0);
        assert(lsrv > 0);
        defer net::close(lsrv);
        let lport = net::local_port(lsrv);

        // 1. Peer IP resolved from socket when trust_proxy=false
        {
            let cfd = net::connect_tcp("127.0.0.1", lport, 1000);
            let sfd = net::accept(lsrv, 1000);
            assert(cfd > 0 && sfd > 0);
            defer net::close(cfd);
            defer net::close(sfd);
            var rq_ip = kboot_http::RequestSync { .. };
            let cfg_no_proxy = kboot_http::ServerConfig { trust_proxy: false, .. };
            kboot_http::apply_trusted_proxy_ip(sfd, rq_ip, cfg_no_proxy);
            assert(rq_ip.remote_ip[..] == "127.0.0.1");
        }

        // 2. AsyncSseStream multi-line CRLF-safe events + keepalive
        {
            let cfd = net::connect_tcp("127.0.0.1", lport, 1000);
            let sfd = net::accept(lsrv, 1000);
            assert(cfd > 0 && sfd > 0);
            defer net::close(cfd);
            {
                using var sse = kboot_http::sse_begin_async(sfd, "https://app.kense.ai", "https://app.kense.ai", 1000).join();
                assert(sse.open);
                assert(kboot_http::sse_send_async(sse, "token", "hello\nworld", "ev-1").join());
                assert(kboot_http::sse_keepalive_async(sse).join());
            }
            net::close(sfd);
            var raw_sse: u8[>..] = [];
            while net::read(cfd, raw_sse, 2048) > 0 {}
            assert(raw_sse.len > 0);
            assert(find(raw_sse[..], "Content-Type: text/event-stream") >= 0);
            assert(find(raw_sse[..], "Access-Control-Allow-Origin: https://app.kense.ai") >= 0);
            assert(find(raw_sse[..], "id: ev-1\nevent: token\ndata: hello\ndata: world\n\n") >= 0);
            assert(find(raw_sse[..], ": keepalive\n\n") >= 0);
        }

        // 3. AsyncChunkedStream hex framing + RAII auto-termination (`0\r\n\r\n`) + round-trip decode
        {
            let cfd = net::connect_tcp("127.0.0.1", lport, 1000);
            let sfd = net::accept(lsrv, 1000);
            assert(cfd > 0 && sfd > 0);
            defer net::close(cfd);
            {
                using var ch = kboot_http::chunked_begin_async(sfd, 200, "application/x-ndjson", 1000).join();
                assert(ch.open);
                assert(kboot_http::chunked_write_async(ch, "{\"seq\":1}\n").join());
                assert(kboot_http::chunked_write_async(ch, "{\"seq\":2}\n").join());
                // Drop scope without calling chunked_end_async -> dispose() sends `0\r\n\r\n`!
            }
            net::close(sfd);
            var raw_ch: u8[>..] = [];
            while net::read(cfd, raw_ch, 2048) > 0 {}
            assert(raw_ch.len > 0);
            let hdr_end = find(raw_ch[..], "\r\n\r\n");
            assert(hdr_end > 0 && find(raw_ch[..hdr_end], "Transfer-Encoding: chunked") >= 0);
            var decoded: u8[>..] = [];
            var consumed: i64 = 0;
            assert(kboot_http::decode_chunked_consumed(raw_ch[hdr_end + 4..], decoded, consumed));
            assert(decoded[..] == "{\"seq\":1}\n{\"seq\":2}\n");
        }
    }

    // RFC 9457 application/problem+json & HTTP Accept content negotiation
    {
        using var prq = kboot_http::make_request("POST", "/v1/orders");
        kboot_http::req_set_header(prq, "Accept", "application/json, text/html;q=0.8");
        assert(kboot_http::req_accepts_media(prq, "application/json"));
        assert(kboot_http::req_prefers_json(prq));
        using var hrq = kboot_http::make_request("GET", "/orders");
        kboot_http::req_set_header(hrq, "Accept", "text/html, application/json;q=0.5");
        assert(!kboot_http::req_prefers_json(hrq));
        using var no_json = kboot_http::make_request("GET", "/orders");
        kboot_http::req_set_header(no_json, "Accept", "application/json;q=0, text/plain");
        assert(!kboot_http::req_accepts_media(no_json, "application/json"));
        assert(kboot_http::req_accepts_media(no_json, "text/plain"));

        using var prs = kboot_http::Response { .. };
        let derr = kboot_ddd::err_conflict("order_exists", "Order \"ord_1\" already exists");
        let _ = kboot_http::resp_problem_domain_error(prs, prq, derr);
        assert(prs.status == 409);
        assert(prs.content_type[..prs.content_type_len] == "application/problem+json; charset=utf-8");
        var pbody: u8[>..] = [];
        let _ = kboot_http::resp_body_copy(prs, pbody);
        assert(find(pbody[..], "\"type\":\"urn:kboot:error:order_exists\"") >= 0);
        assert(find(pbody[..], "\"status\":409") >= 0);
        assert(find(pbody[..], "\"instance\":\"/v1/orders\"") >= 0);
        assert(find(pbody[..], "Order \\\"ord_1\\\" already exists") >= 0);
    }
    print("kboot_http tests passed");
}

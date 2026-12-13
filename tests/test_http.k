import std;
import net;
import kboot_http from "..";
import kboot_ddd;

@kboot_http::Get("/v1/workspaces/{id}/channels/{channel}")
fn show_channel(req: kboot_http::Request&, resp: kboot_http::Response&) {
    let ws = kboot_http::req_param(req, "id");
    let ch = kboot_http::req_param(req, "channel");
    var q: u8[>..] = [];
    let has_q = kboot_http::req_query(req, "limit", q);
    var body: u8[>..] = [];
    format(body, "{\"ws\":\"", ws, "\",\"ch\":\"", ch, "\",\"limit\":\"", if has_q { q[..] } else { "20" }, "\"}");
    kboot_http::resp_json(resp, 200, body[..]);
}

@kboot_http::Post("/v1/echo")
fn echo_handler(req: kboot_http::Request&, resp: kboot_http::Response&) {
    kboot_http::resp_json(resp, 201, req.body[..]);
}

fn dispatch(req: kboot_http::Request&, resp: kboot_http::Response&) {
    const for <Name, Handler, Meta> in decorated<kboot_http::Get, namespace ::> {
        if !resp.handled && kboot_http::match_route("GET", Meta.path, req) {
            Handler(req, resp);
        }
    }
    const for <Name, Handler, Meta> in decorated<kboot_http::Post, namespace ::> {
        if !resp.handled && kboot_http::match_route("POST", Meta.path, req) {
            Handler(req, resp);
        }
    }
}

fn main() {
    // 1. Unit test route matching (:param, {param}, wildcard)
    var req = kboot_http::Request { .. };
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
    let cfg = kboot_http::ServerConfig { host: "127.0.0.1", port: port, .. };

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
    var sse_resp = kboot_http::Response { .. };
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
    var rq_static = kboot_http::Request { method: "GET", path: "/v1/users/me", .. };
    assert(kboot_http::rt_match(rt, rq_static) == 10);
    var rq_param = kboot_http::Request { method: "GET", path: "/v1/users/usr_99", .. };
    assert(kboot_http::rt_match(rt, rq_param) == 20);
    assert(kboot_http::req_param(rq_param, "id") == "usr_99");
    var rq_post = kboot_http::Request { method: "POST", path: "/v1/users/usr_99", .. };
    assert(kboot_http::rt_match(rt, rq_post) == 30);
    var sec_resp = kboot_http::Response { .. };
    kboot_http::resp_security_headers(sec_resp);
    assert(sec_resp.headers.len == 4);

    // Test RFC 9110 ETag / 304 Not Modified, 405 Allow, & Structured JSON Access Log
    var rq_etag = kboot_http::Request { method: "GET", path: "/v1/items", trace_id: "trc_ga1", .. };
    rq_etag.headers.push(kboot_http::HeaderKV { name: "If-None-Match", value: "\"v1-abc\"" });
    var rs_etag = kboot_http::Response { .. };
    assert(kboot_http::resp_etag_check(rq_etag, rs_etag, "\"v1-abc\""));
    assert(rs_etag.status == 304);
    var rs_405 = kboot_http::Response { .. };
    kboot_http::resp_method_not_allowed(rs_405, "GET, HEAD");
    assert(rs_405.status == 405);
    var alog: u8[>..] = [];
    kboot_http::format_access_log_json(rq_etag, rs_etag, 145, alog);
    assert(find(alog, "\"status\":304") >= 0 && find(alog, "\"trace_id\":\"trc_ga1\"") >= 0);

    print("kboot_http tests passed");
}

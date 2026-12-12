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

    print("kboot_http tests passed");
}

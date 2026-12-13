# kboot-http

100% Pure-K HTTP/1.1 Keep-Alive server, client, and compile-time declarative router for [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack web and microservices framework for the [K programming language](https://github.com/kense-labs/klang).

## Core Capabilities

- **Module**: `kboot_http` (`kboot_http.k`) — zero custom C/C++ wrappers, cross-platform via K `std::net`.
- **Declarative Routing & OpenAPI 3.1**: Specificity-ordered `@Get`, `@Post`, `@Put`, `@Patch`, `@Delete`, `@Route`, `@RequireAuth`, `@RequireRole`, `@Throttle`, `@UseMiddleware`, `@CacheControl`, `@Deprecated`, and `@OpenApi` with live `/openapi.json` generation.
- **Enterprise HTTP Runtime**: 512-connection Keep-Alive reactor with per-peer idle timeout eviction (`keepalive_timeout_ms`) and adaptive low-latency polling, `bind_and_validate`, RFC 9110 weak ETag `304`, `405 Method Not Allowed` + `Allow`, OWASP security headers, structured JSON access logs, RFC 7578 multipart parsing, CORS, SSE, and O(1) `RateLimiter`.

## Development & Testing

Mounted as a Git submodule at `packages/kboot-http` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-http
k test --locked
```

## License

MIT © Kense Labs

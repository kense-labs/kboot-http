# kboot-http

Part of [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack DDD web framework for the [K programming language](https://github.com/kense-labs/klang) (inspired by Laravel for Rust).

## Overview

- **Module**: `kboot_http` (`kboot_http.k`)
- **Description**: Native TCP HTTP/1.1 Keep-Alive server & client, compile-time `@Get/@Post/@Put/@Patch/@Delete` decorators, zero-alloc parameterized route matching, single-syscall coalesced responses, CORS, SSE streaming, and O(1) rate limiting.

## Development & Testing

This repository is mounted as a Git submodule at `packages/kboot-http` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-http
k test --locked
```

## License

MIT © Kense Labs

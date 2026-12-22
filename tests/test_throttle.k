import std;
import kboot_http from "..";

fn main() {
    using var limiter = kboot_http::throttle_limiter_new();
    for i in 128 {
        let key = str("orders|", i);
        let remaining, allowed = kboot_http::throttle_allow(limiter, key[..], 1, 1000, 100);
        assert(allowed && remaining == 0);
    }
    for i in 128 {
        let key = str("orders|", i);
        let remaining, allowed = kboot_http::throttle_allow(limiter, key[..], 1, 1000, 1099);
        assert(!allowed && remaining == 0);
        let _, backwards = kboot_http::throttle_allow(limiter, key[..], 1, 1000, 90);
        assert(!backwards);
        let left, reset = kboot_http::throttle_allow(limiter, key[..], 2, 1000, 1100);
        assert(reset && left == 1);
        let last, allowed_last = kboot_http::throttle_allow(limiter, key[..], 2, 1000, 1100);
        assert(allowed_last && last == 0);
    }
}

#![forbid(unsafe_code)]

use ferrum_core::EntityPath;
use ferrum_core::auth::SessionToken;
use ferrum_core::oidc::{IdTokenClaims, OidcTransaction};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            0
        } else {
            (self.next_u64() as usize) % max
        }
    }
}

#[test]
fn core_parsers_never_panic_on_malformed_or_random_inputs() {
    let secret = b"0123456789abcdef0123456789abcdef";

    let corpus = [
        "",
        "/",
        "//",
        "/root",
        "root/",
        "/root//fr/",
        "/root/../etc/",
        "/root/-bad/",
        "/root/UPPER/",
        "not.a.jwt",
        "a.b",
        "a.b.c.d",
        "eyJ.eyJ.sig",
        "e30.e30.sig",
        "deadbeef.00",
        "00000000-0000-0000-0000-000000000000.9999999999999999999999.00",
        "éàü🚀\0",
    ];

    for raw in corpus {
        let _ = EntityPath::parse(raw);
        let _ = IdTokenClaims::from_jwt(raw);
        assert!(OidcTransaction::verify(raw, secret).is_err());
        assert!(SessionToken::verify(raw, secret).is_err());
    }

    let chunks = [
        "/",
        "root",
        "fr",
        "-",
        ".",
        "a",
        "..",
        "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9",
        "e30",
        "deadbeef",
        "123456789",
        "00000000-0000-0000-0000-000000000000",
        "=",
        "_",
        "!",
        "\0",
        "é",
    ];

    let mut rng = XorShift64(0x9e37_79b9_7f4a_7c15);
    for _ in 0..450 {
        let mut s = String::new();
        let parts = 1 + rng.next_usize(12);
        for _ in 0..parts {
            s.push_str(chunks[rng.next_usize(chunks.len())]);
        }
        let _ = EntityPath::parse(&s);
        let _ = IdTokenClaims::from_jwt(&s);
        assert!(OidcTransaction::verify(&s, secret).is_err());
        assert!(SessionToken::verify(&s, secret).is_err());
    }
}

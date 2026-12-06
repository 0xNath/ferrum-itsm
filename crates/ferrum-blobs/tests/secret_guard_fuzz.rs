#![forbid(unsafe_code)]

use ferrum_blobs::{SecretGuard, SecretGuardPolicy};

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
fn secret_guard_never_panics_and_redact_is_idempotent() {
    let corpus = [
        "",
        "\0\0\0",
        "FR76 3000 6000 0112 3456 7890 189",
        "DE89370400440532013000",
        "2A9999999999999",
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
        "-----BEGIN RSA PRIVATE KEY-----",
        "postgres://ferrum:supersecret@db.internal:5432/ferrum_itsm",
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def",
        "ghp_1234567890abcdef1234567890abcdef1234",
        "AKIAIOSFODNN7EXAMPLE",
        "éàü🚀🔒💳 4111-1111-1111-1111 \t\n 1 90 01 2A 123 456 78",
        "sk-1234567890abcdef123456-----BEGIN PRIVATE KEY-----secret",
        &"9".repeat(256),
        &" ".repeat(256),
    ];

    let policies = [
        SecretGuardPolicy::Off,
        SecretGuardPolicy::Warn,
        SecretGuardPolicy::Redact,
        SecretGuardPolicy::Block,
    ];

    for input in corpus {
        for policy in policies {
            let guard = SecretGuard::new(policy);
            let outcome = guard.scan(input);
            if policy == SecretGuardPolicy::Redact {
                let second = guard.scan(&outcome.output);
                assert!(
                    second.findings.is_empty(),
                    "redacted output must not still trigger findings: {:?}",
                    second.findings
                );
            }
        }
    }

    let fragments = [
        "FR76",
        "3000",
        "4111",
        "1111",
        "2A",
        "2B",
        "19001",
        "Bearer ",
        "postgres://u:p@h/d",
        "-----BEGIN PRIVATE KEY-----",
        "-----END PRIVATE KEY-----",
        "sk-",
        "ghp_",
        "AKIA",
        " ",
        "-",
        "\n",
        "\0",
        "é",
        "🔐",
        "0123456789",
        "ABCDEF",
    ];

    let mut rng = XorShift64(0xdead_beef_cafe_babe);
    let redact_guard = SecretGuard::new(SecretGuardPolicy::Redact);
    for _ in 0..450 {
        let mut s = String::new();
        let chunks = 1 + rng.next_usize(16);
        for _ in 0..chunks {
            s.push_str(fragments[rng.next_usize(fragments.len())]);
        }
        for policy in policies {
            let outcome = SecretGuard::new(policy).scan(&s);
            if policy == SecretGuardPolicy::Redact {
                let second = redact_guard.scan(&outcome.output);
                assert!(
                    second.findings.is_empty(),
                    "Redact must be idempotent for input {s:?}, remaining: {:?}",
                    second.findings
                );
            }
        }
    }
}

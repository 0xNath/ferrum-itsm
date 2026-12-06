#![forbid(unsafe_code)]

use ferrum_mail::{check_auto_reply, decode_rfc2047, extract_thread_ref, parse_email};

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
fn mail_parsers_never_panic_on_adversarial_or_random_bytes() {
    let corpus: &[&[u8]] = &[
        b"",
        b"\x00\x01\xff\xfe\xfd",
        b"\r\n\r\n",
        b"From: \nSubject: =?utf-8?B?!!!?=\n\n",
        b"From: user@example.org\r\nContent-Type: multipart/mixed; boundary=\r\n\r\n----",
        b"From: =?iso-8859-1?Q?=FF=FE=00?= <a@b.c>\nContent-Type: multipart/alternative; boundary=\"b1\"\n\n--b1\nContent-Type: text/plain\n\nhello\n--b1--",
        b"From: mailer-daemon@example.org\nReturn-Path: <>\nAuto-Submitted: auto-replied\nX-Auto-Response-Suppress: OOF\nPrecedence: bulk\nSubject: Out of Office: Re: [FERRUM #42]\n\nAway",
        b"From: a@b.c\nIn-Reply-To: <ticket-not-a-uuid@local>\nReferences: <ticket-00000000-0000-0000-0000-000000000001@ferrum.local>\nSubject: [FERRUM #999999999999999999999999]\n\n",
        b"From: a@b.c\nSubject: =?UTF-8?B?SGVsbG8=?= =?UTF-8?Q?World_=ZZ_?=\n\nBody",
        "From: a@b.c\nSubject: =?UTF-8?Q?=\u{FFFD}?=\n\n=\u{FFFD}".as_bytes(),
    ];

    for raw in corpus {
        if let Ok(parsed) = parse_email(raw) {
            let _ = check_auto_reply(&parsed);
            let _ = extract_thread_ref(&parsed);
        }
        let lossy = String::from_utf8_lossy(raw);
        let _ = decode_rfc2047(&lossy);
    }

    let tokens: &[&[u8]] = &[
        b"From: ",
        b"To: ",
        b"Subject: ",
        b"In-Reply-To: ",
        b"References: ",
        b"Content-Type: multipart/mixed; boundary=\"bnd\"\r\n",
        b"Content-Transfer-Encoding: base64\r\n",
        b"=?UTF-8?B?",
        b"=?utf-8?Q?",
        b"?=",
        b"--bnd\r\n",
        b"--bnd--\r\n",
        b"\r\n\r\n",
        b"\n",
        b"<ticket-",
        b"[FERRUM #",
        b"]",
        b">",
        b"\x00",
        b"\xff\xfe",
        b"user@example.org",
    ];

    let mut rng = XorShift64(0x5eed_cafe_1234_5678);
    for _ in 0..450 {
        let mut raw = Vec::new();
        let parts = 1 + rng.next_usize(18);
        for _ in 0..parts {
            if rng.next_usize(4) == 0 {
                let len = rng.next_usize(24);
                for _ in 0..len {
                    raw.push((rng.next_u64() & 0xff) as u8);
                }
            } else {
                let tok = tokens[rng.next_usize(tokens.len())];
                raw.extend_from_slice(tok);
            }
        }
        if let Ok(parsed) = parse_email(&raw) {
            let _ = check_auto_reply(&parsed);
            let _ = extract_thread_ref(&parsed);
        }
        let lossy = String::from_utf8_lossy(&raw);
        let _ = decode_rfc2047(&lossy);
    }
}

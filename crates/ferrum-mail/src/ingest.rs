#![forbid(unsafe_code)]

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Default replay window for HMAC-signed mail ingestion requests: 300 seconds (5 minutes).
pub const INGEST_MAX_SKEW_SECS: i64 = 300;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IngestAuthError {
    #[error("missing or invalid X-Ferrum-Timestamp header")]
    InvalidTimestamp,
    #[error("timestamp outside allowed replay window")]
    TimestampExpired,
    #[error("missing or invalid X-Ferrum-Signature header")]
    InvalidSignature,
}

/// Computes `sha256=<hex>` over `"{timestamp}.{body}"`.
pub fn sign_ingest_payload(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Verifies `X-Ferrum-Signature` + `X-Ferrum-Timestamp` in constant time with replay protection.
pub fn verify_ingest_signature(
    secret: &[u8],
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    now_unix_secs: i64,
    max_skew_secs: i64,
) -> Result<(), IngestAuthError> {
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| IngestAuthError::InvalidTimestamp)?;

    if (now_unix_secs - ts).abs() > max_skew_secs {
        return Err(IngestAuthError::TimestampExpired);
    }

    let provided_hex = signature_header
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(signature_header.trim());
    let provided = hex::decode(provided_hex).map_err(|_| IngestAuthError::InvalidSignature)?;

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let expected = mac.finalize().into_bytes();

    if provided.len() == expected.len()
        && bool::from(provided.as_slice().ct_eq(expected.as_slice()))
    {
        Ok(())
    } else {
        Err(IngestAuthError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_ingest_signature_and_replay_window() {
        let secret = b"super-secret-ingest-key";
        let body = b"From: user@example.org\r\nSubject: Help\r\n\r\nBroken";
        let now = 1_750_000_000i64;
        let sig = sign_ingest_payload(secret, now, body);

        assert!(
            verify_ingest_signature(
                secret,
                &now.to_string(),
                &sig,
                body,
                now + 10,
                INGEST_MAX_SKEW_SECS
            )
            .is_ok()
        );

        // Expired (> 300s skew)
        assert_eq!(
            verify_ingest_signature(
                secret,
                &(now - 301).to_string(),
                &sign_ingest_payload(secret, now - 301, body),
                body,
                now,
                INGEST_MAX_SKEW_SECS
            ),
            Err(IngestAuthError::TimestampExpired)
        );

        // Tampered body
        assert_eq!(
            verify_ingest_signature(
                secret,
                &now.to_string(),
                &sig,
                b"tampered",
                now,
                INGEST_MAX_SKEW_SECS
            ),
            Err(IngestAuthError::InvalidSignature)
        );
    }
}

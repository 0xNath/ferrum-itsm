#![forbid(unsafe_code)]

//! Pluggable content-addressed blob storage (`LocalFsBlobStore`, `S3BlobStore`)
//! and pure-Rust zero-egress `SecretGuard` for scanning and redacting sensitive
//! data (IBAN, payment cards, French NIR including Corsican 2A/2B, API tokens,
//! private keys, and connection strings) before storage or transmission.

pub mod guard;
pub mod store;

pub use guard::{
    ScanOutcome, SecretFinding, SecretGuard, SecretGuardPolicy, SecretKind, is_scannable_text,
};
pub use store::{
    BlobError, BlobMeta, BlobStore, DEFAULT_MAX_BLOB_BYTES, LocalFsBlobStore, S3BlobStore,
    S3Config, SigV4Headers, sigv4_sign_request, validate_sha256,
};

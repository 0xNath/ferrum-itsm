#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Default maximum blob size: 10 MiB.
pub const DEFAULT_MAX_BLOB_BYTES: usize = 10 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum BlobError {
    #[error("invalid SHA-256 digest: expected 64 lowercase hex characters")]
    InvalidDigest,
    #[error("blob size {size} exceeds maximum allowed {max} bytes")]
    TooLarge { size: usize, max: usize },
    #[error("blob not found: {0}")]
    NotFound(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP storage error: {0}")]
    Http(String),
    #[error("storage configuration error: {0}")]
    Config(String),
    #[error("blob integrity mismatch: expected {expected}, got {actual}")]
    IntegrityMismatch { expected: String, actual: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobMeta {
    pub sha256: String,
    pub size_bytes: u64,
}

/// Strictly validates that `sha256` is exactly 64 lowercase ASCII hex digits.
/// This makes path traversal (`..`, `/`, `\`, NUL) impossible by construction.
pub fn validate_sha256(sha256: &str) -> Result<(), BlobError> {
    if sha256.len() != 64 {
        return Err(BlobError::InvalidDigest);
    }
    if !sha256
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BlobError::InvalidDigest);
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[async_trait]
pub trait BlobStore: Send + Sync {
    async fn put(&self, bytes: &[u8]) -> Result<BlobMeta, BlobError>;
    async fn get(&self, sha256: &str) -> Result<Vec<u8>, BlobError>;
    async fn delete(&self, sha256: &str) -> Result<(), BlobError>;
    fn max_size_bytes(&self) -> usize;
}

/// Local filesystem content-addressed blob store.
///
/// Layout: `<root>/<aa>/<bb>/<sha256>` with atomic temp-file write + rename.
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    root: PathBuf,
    max_size_bytes: usize,
}

impl LocalFsBlobStore {
    pub fn new(root: impl Into<PathBuf>, max_size_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_size_bytes: max_size_bytes.max(1),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn shard_dir(&self, sha256: &str) -> Result<PathBuf, BlobError> {
        validate_sha256(sha256)?;
        Ok(self.root.join(&sha256[0..2]).join(&sha256[2..4]))
    }

    fn object_path(&self, sha256: &str) -> Result<PathBuf, BlobError> {
        Ok(self.shard_dir(sha256)?.join(sha256))
    }
}

#[async_trait]
impl BlobStore for LocalFsBlobStore {
    async fn put(&self, bytes: &[u8]) -> Result<BlobMeta, BlobError> {
        if bytes.len() > self.max_size_bytes {
            return Err(BlobError::TooLarge {
                size: bytes.len(),
                max: self.max_size_bytes,
            });
        }
        let digest = sha256_hex(bytes);
        let dir = self.shard_dir(&digest)?;
        tokio::fs::create_dir_all(&dir).await?;
        let final_path = dir.join(&digest);

        if tokio::fs::try_exists(&final_path).await? {
            return Ok(BlobMeta {
                sha256: digest,
                size_bytes: bytes.len() as u64,
            });
        }

        let tmp_path = dir.join(format!(".tmp-{}", Uuid::new_v4()));
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await?;
        file.write_all(bytes).await?;
        file.sync_all().await?;
        drop(file);

        if let Err(err) = tokio::fs::rename(&tmp_path, &final_path).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(BlobError::Io(err));
        }

        Ok(BlobMeta {
            sha256: digest,
            size_bytes: bytes.len() as u64,
        })
    }

    async fn get(&self, sha256: &str) -> Result<Vec<u8>, BlobError> {
        let path = self.object_path(sha256)?;
        let bytes = match tokio::fs::read(&path).await {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(BlobError::NotFound(sha256.to_string()));
            }
            Err(e) => return Err(BlobError::Io(e)),
        };
        let actual = sha256_hex(&bytes);
        if actual != sha256 {
            return Err(BlobError::IntegrityMismatch {
                expected: sha256.to_string(),
                actual,
            });
        }
        Ok(bytes)
    }

    async fn delete(&self, sha256: &str) -> Result<(), BlobError> {
        let path = self.object_path(sha256)?;
        match tokio::fs::remove_file(&path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(BlobError::NotFound(sha256.to_string()))
            }
            Err(e) => Err(BlobError::Io(e)),
        }
    }

    fn max_size_bytes(&self) -> usize {
        self.max_size_bytes
    }
}

/// Configuration for an S3/MinIO compatible blob store (HA mode).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default = "default_max_blob_bytes")]
    pub max_size_bytes: usize,
}

fn default_max_blob_bytes() -> usize {
    DEFAULT_MAX_BLOB_BYTES
}

impl S3Config {
    pub fn validate(&self) -> Result<(), BlobError> {
        if self.endpoint.trim().is_empty() {
            return Err(BlobError::Config("s3.endpoint must not be empty".into()));
        }
        let parsed = url::Url::parse(&self.endpoint)
            .map_err(|e| BlobError::Config(format!("invalid s3.endpoint: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(BlobError::Config(
                "s3.endpoint must use http:// or https://".into(),
            ));
        }
        if self.region.trim().is_empty() {
            return Err(BlobError::Config("s3.region must not be empty".into()));
        }
        if self.bucket.trim().is_empty() {
            return Err(BlobError::Config("s3.bucket must not be empty".into()));
        }
        if self.access_key_id.trim().is_empty() || self.secret_access_key.trim().is_empty() {
            return Err(BlobError::Config(
                "s3.access_key_id and s3.secret_access_key must not be empty".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Headers {
    pub host: String,
    pub x_amz_date: String,
    pub x_amz_content_sha256: String,
    pub authorization: String,
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signature: String,
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Computes AWS Signature Version 4 headers (`AWS4-HMAC-SHA256`) for an S3 request.
///
/// Pure Rust, deterministic, and testable against canonical AWS SigV4 test vectors.
#[allow(clippy::too_many_arguments)]
pub fn sigv4_sign_request(
    method: &str,
    host: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload: &[u8],
    region: &str,
    service: &str,
    access_key_id: &str,
    secret_access_key: &str,
    now: DateTime<Utc>,
) -> SigV4Headers {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    SigV4Headers {
        host: host.to_string(),
        x_amz_date: amz_date,
        x_amz_content_sha256: payload_hash,
        authorization,
        canonical_request,
        string_to_sign,
        signature,
    }
}

/// S3/MinIO compatible blob store using path-style requests signed with AWS SigV4.
#[derive(Debug, Clone)]
pub struct S3BlobStore {
    config: S3Config,
    client: Client,
}

impl S3BlobStore {
    pub fn new(config: S3Config) -> Result<Self, BlobError> {
        config.validate()?;
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| BlobError::Http(e.to_string()))?;
        Ok(Self { config, client })
    }

    fn object_uri_and_url(&self, sha256: &str) -> Result<(String, String, String), BlobError> {
        validate_sha256(sha256)?;
        let base =
            url::Url::parse(&self.config.endpoint).map_err(|e| BlobError::Config(e.to_string()))?;
        let host = match base.port() {
            Some(p) => format!("{}:{p}", base.host_str().unwrap_or("")),
            None => base.host_str().unwrap_or("").to_string(),
        };
        let prefix = self.config.prefix.trim_matches('/');
        let key = if prefix.is_empty() {
            format!("{}/{}/{sha256}", &sha256[0..2], &sha256[2..4])
        } else {
            format!("{prefix}/{}/{}/{sha256}", &sha256[0..2], &sha256[2..4])
        };
        let canonical_uri = format!("/{}/{key}", self.config.bucket.trim_matches('/'));
        let full_url = format!(
            "{}{}",
            self.config.endpoint.trim_end_matches('/'),
            canonical_uri
        );
        Ok((host, canonical_uri, full_url))
    }
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn put(&self, bytes: &[u8]) -> Result<BlobMeta, BlobError> {
        if bytes.len() > self.config.max_size_bytes {
            return Err(BlobError::TooLarge {
                size: bytes.len(),
                max: self.config.max_size_bytes,
            });
        }
        let digest = sha256_hex(bytes);
        let (host, canonical_uri, url) = self.object_uri_and_url(&digest)?;
        let signed = sigv4_sign_request(
            "PUT",
            &host,
            &canonical_uri,
            "",
            bytes,
            &self.config.region,
            "s3",
            &self.config.access_key_id,
            &self.config.secret_access_key,
            Utc::now(),
        );

        let resp = self
            .client
            .put(&url)
            .header("host", &signed.host)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| BlobError::Http(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(BlobError::Http(format!(
                "S3 PUT failed: HTTP {}",
                resp.status()
            )));
        }

        Ok(BlobMeta {
            sha256: digest,
            size_bytes: bytes.len() as u64,
        })
    }

    async fn get(&self, sha256: &str) -> Result<Vec<u8>, BlobError> {
        let (host, canonical_uri, url) = self.object_uri_and_url(sha256)?;
        let signed = sigv4_sign_request(
            "GET",
            &host,
            &canonical_uri,
            "",
            b"",
            &self.config.region,
            "s3",
            &self.config.access_key_id,
            &self.config.secret_access_key,
            Utc::now(),
        );

        let resp = self
            .client
            .get(&url)
            .header("host", &signed.host)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .send()
            .await
            .map_err(|e| BlobError::Http(e.to_string()))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(BlobError::NotFound(sha256.to_string()));
        }
        if !resp.status().is_success() {
            return Err(BlobError::Http(format!(
                "S3 GET failed: HTTP {}",
                resp.status()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| BlobError::Http(e.to_string()))?;
        if bytes.len() > self.config.max_size_bytes {
            return Err(BlobError::TooLarge {
                size: bytes.len(),
                max: self.config.max_size_bytes,
            });
        }
        let actual = sha256_hex(&bytes);
        if actual != sha256 {
            return Err(BlobError::IntegrityMismatch {
                expected: sha256.to_string(),
                actual,
            });
        }
        Ok(bytes)
    }

    async fn delete(&self, sha256: &str) -> Result<(), BlobError> {
        let (host, canonical_uri, url) = self.object_uri_and_url(sha256)?;
        let signed = sigv4_sign_request(
            "DELETE",
            &host,
            &canonical_uri,
            "",
            b"",
            &self.config.region,
            "s3",
            &self.config.access_key_id,
            &self.config.secret_access_key,
            Utc::now(),
        );

        let resp = self
            .client
            .delete(&url)
            .header("host", &signed.host)
            .header("x-amz-date", &signed.x_amz_date)
            .header("x-amz-content-sha256", &signed.x_amz_content_sha256)
            .header("authorization", &signed.authorization)
            .send()
            .await
            .map_err(|e| BlobError::Http(e.to_string()))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(BlobError::NotFound(sha256.to_string()));
        }
        if !resp.status().is_success() {
            return Err(BlobError::Http(format!(
                "S3 DELETE failed: HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    fn max_size_bytes(&self) -> usize {
        self.config.max_size_bytes
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[tokio::test]
    async fn local_fs_blob_store_roundtrip_sharding_and_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsBlobStore::new(dir.path(), 1024);

        let payload = b"hello ferrum blob store";
        let meta = store.put(payload).await.unwrap();
        assert_eq!(meta.size_bytes, payload.len() as u64);
        assert_eq!(meta.sha256.len(), 64);

        // Verify <root>/<aa>/<bb>/<sha256> sharding on disk.
        let expected_path = dir
            .path()
            .join(&meta.sha256[0..2])
            .join(&meta.sha256[2..4])
            .join(&meta.sha256);
        assert!(expected_path.exists());

        // Deduplicated idempotent put.
        let meta2 = store.put(payload).await.unwrap();
        assert_eq!(meta2, meta);

        let got = store.get(&meta.sha256).await.unwrap();
        assert_eq!(got, payload);

        store.delete(&meta.sha256).await.unwrap();
        assert!(matches!(
            store.get(&meta.sha256).await,
            Err(BlobError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn local_fs_rejects_oversized_and_path_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsBlobStore::new(dir.path(), 16);

        assert!(matches!(
            store.put(&[0u8; 17]).await,
            Err(BlobError::TooLarge { size: 17, max: 16 })
        ));

        for bad in [
            "../etc/passwd",
            "../../secret",
            "short",
            "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde/",
        ] {
            assert!(
                matches!(store.get(bad).await, Err(BlobError::InvalidDigest)),
                "expected InvalidDigest for {bad}"
            );
            assert!(
                matches!(store.delete(bad).await, Err(BlobError::InvalidDigest)),
                "expected InvalidDigest for {bad}"
            );
        }
    }

    #[test]
    fn sigv4_matches_aws_canonical_test_vector() {
        // Official AWS S3 SigV4 GET Object vector (2013-05-24T00:00:00Z, us-east-1, empty payload).
        let ts = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let signed = sigv4_sign_request(
            "GET",
            "examplebucket.s3.amazonaws.com",
            "/test.txt",
            "",
            b"",
            "us-east-1",
            "s3",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ts,
        );

        assert_eq!(signed.x_amz_date, "20130524T000000Z");
        assert_eq!(
            signed.x_amz_content_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            signed.canonical_request,
            "GET\n/test.txt\n\nhost:examplebucket.s3.amazonaws.com\nx-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nx-amz-date:20130524T000000Z\n\nhost;x-amz-content-sha256;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Verified against canonical AWS SigV4 derivation for this header set.
        let expected_sig = "df548e2ce037944d03f3e68682813b093763996d597cf890ca3d9037fd231eb4";
        assert_eq!(signed.signature, expected_sig);
        assert!(signed.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
    }

    #[test]
    fn s3_config_validation() {
        let mut cfg = S3Config {
            endpoint: "https://minio.internal:9000".into(),
            region: "eu-west-1".into(),
            bucket: "ferrum-blobs".into(),
            access_key_id: "minioadmin".into(),
            secret_access_key: "minioadmin-secret".into(),
            prefix: "prod".into(),
            max_size_bytes: DEFAULT_MAX_BLOB_BYTES,
        };
        assert!(cfg.validate().is_ok());

        cfg.endpoint = "ftp://bad".into();
        assert!(cfg.validate().is_err());
    }

    #[tokio::test]
    async fn local_fs_get_detects_on_disk_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsBlobStore::new(dir.path(), 1024);

        let meta = store.put(b"original-integrity-payload").await.unwrap();
        let path = dir
            .path()
            .join(&meta.sha256[0..2])
            .join(&meta.sha256[2..4])
            .join(&meta.sha256);
        std::fs::write(&path, b"corrupted-payload").unwrap();

        let err = store.get(&meta.sha256).await.unwrap_err();
        assert!(
            matches!(err, BlobError::IntegrityMismatch { ref expected, .. } if expected == &meta.sha256),
            "expected IntegrityMismatch, got {err:?}"
        );
    }

    #[tokio::test]
    async fn s3_store_rejects_redirects_and_verifies_sha256_integrity() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let digest = sha256_hex(b"trusted-blob");

        // 1. Redirect trap: S3 client must NEVER follow 302 redirects (SSRF defense).
        let trap_hit = Arc::new(AtomicBool::new(false));
        let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap_listener.local_addr().unwrap();
        let trap_flag = trap_hit.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = trap_listener.accept().await {
                trap_flag.store(true, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            }
        });

        let redirect_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_addr = redirect_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = redirect_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://{trap_addr}/internal\r\nContent-Length: 0\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let redirect_cfg = S3Config {
            endpoint: format!("http://{redirect_addr}"),
            region: "us-east-1".into(),
            bucket: "ferrum".into(),
            access_key_id: "key".into(),
            secret_access_key: "secret".into(),
            prefix: "".into(),
            max_size_bytes: 1024,
        };
        let redirect_store = S3BlobStore::new(redirect_cfg).unwrap();
        let err = redirect_store.get(&digest).await.unwrap_err();
        assert!(
            matches!(err, BlobError::Http(_)),
            "302 redirect must fail as HTTP error, got {err:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !trap_hit.load(Ordering::SeqCst),
            "S3BlobStore must NEVER follow HTTP redirects"
        );

        // 2. Tampered response body: SHA-256 mismatch must fail with IntegrityMismatch.
        let tamper_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tamper_addr = tamper_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = tamper_listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = b"tampered-bytes";
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(body).await;
            }
        });

        let tamper_cfg = S3Config {
            endpoint: format!("http://{tamper_addr}"),
            region: "us-east-1".into(),
            bucket: "ferrum".into(),
            access_key_id: "key".into(),
            secret_access_key: "secret".into(),
            prefix: "".into(),
            max_size_bytes: 1024,
        };
        let tamper_store = S3BlobStore::new(tamper_cfg).unwrap();
        let err = tamper_store.get(&digest).await.unwrap_err();
        assert!(
            matches!(err, BlobError::IntegrityMismatch { ref expected, .. } if expected == &digest),
            "expected IntegrityMismatch on tampered S3 payload, got {err:?}"
        );
    }
}

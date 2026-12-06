#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;
use std::time::Instant;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::{ACCEPT, CACHE_CONTROL, HOST, HeaderName, ORIGIN};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use crate::state::AppState;

pub const CSP_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'";
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=()";
/// Prevent cross-origin referrer leakage while preserving `Origin` on same-origin HTML form `POST`s
/// (under `no-referrer`, browsers strip `Origin` to `"null"` on `<form method="post">`, triggering `csrf_guard`).
pub const REFERRER_POLICY: &str = "same-origin";
pub const COOP_POLICY: &str = "same-origin";
pub const HSTS_POLICY: &str = "max-age=31536000; includeSubDomains";

fn is_safe_request_id(val: &str) -> bool {
    (1..=64).contains(&val.len())
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub async fn security_headers(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    state.http_requests_total.fetch_add(1, Ordering::Relaxed);
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| is_safe_request_id(v))
        .map(str::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let started = Instant::now();
    let mut response = next.run(request).await;
    state.http_latency.record(started.elapsed());
    if response.status().is_server_error() {
        state
            .http_responses_5xx_total
            .fetch_add(1, Ordering::Relaxed);
    }
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(CSP_POLICY),
    );
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static(REFERRER_POLICY),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(PERMISSIONS_POLICY),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static(COOP_POLICY),
    );
    if state.config.server.cookie_secure {
        headers.insert(
            HeaderName::from_static("strict-transport-security"),
            HeaderValue::from_static(HSTS_POLICY),
        );
    }
    if !headers.contains_key(CACHE_CONTROL) {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if let Ok(req_id_val) = HeaderValue::from_str(&request_id) {
        headers.insert(HeaderName::from_static("x-request-id"), req_id_val);
    }
    response
}

fn origin_matches_request_host(origin_str: &str, host_str: &str) -> bool {
    let trimmed = origin_str.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let host_trimmed = host_str.trim();
    let origin_authority = match parsed.port() {
        Some(port) => format!("{origin_host}:{port}"),
        None => origin_host.to_string(),
    };
    if origin_authority.eq_ignore_ascii_case(host_trimmed) {
        return true;
    }
    if let Some(default_port) = parsed.port_or_known_default() {
        let with_port = format!("{origin_host}:{default_port}");
        if with_port.eq_ignore_ascii_case(host_trimmed) {
            return true;
        }
    }
    false
}

fn csrf_reject_response(request: &Request, reason: &'static str) -> Response {
    let wants_json = request.uri().path().starts_with("/api/")
        || request
            .headers()
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"));
    if wants_json {
        (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "csrf_rejected", "reason": reason })),
        )
            .into_response()
    } else {
        (StatusCode::FORBIDDEN, reason).into_response()
    }
}

/// CSRF defense-in-depth middleware using Fetch Metadata (`Sec-Fetch-Site`) and `Origin` checks
/// on state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
pub async fn csrf_guard(request: Request, next: Next) -> Response {
    if !matches!(
        *request.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return next.run(request).await;
    }

    // Machine-to-machine HMAC-authenticated ingest endpoints are exempt from browser CSRF checks.
    if matches!(
        request.uri().path(),
        "/api/v1/mail/ingest" | "/api/v1/cmdb/ingest"
    ) {
        return next.run(request).await;
    }

    if let Some(sec_fetch_site) = request
        .headers()
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        && sec_fetch_site.trim().eq_ignore_ascii_case("cross-site")
    {
        return csrf_reject_response(&request, "cross-site request rejected");
    }

    if let Some(origin_hdr) = request.headers().get(ORIGIN) {
        let Ok(origin_str) = origin_hdr.to_str() else {
            return csrf_reject_response(&request, "invalid origin header");
        };
        let Some(host_str) = request.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
            return csrf_reject_response(&request, "missing host header");
        };
        if !origin_matches_request_host(origin_str, host_str) {
            return csrf_reject_response(&request, "cross-origin request rejected");
        }
    }

    next.run(request).await
}

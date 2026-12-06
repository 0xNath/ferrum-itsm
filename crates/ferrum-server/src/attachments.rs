#![forbid(unsafe_code)]

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Multipart, Path, State};
use axum::http::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, ETAG, HeaderName, IF_NONE_MATCH,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::Utc;
use ferrum_blobs::{BlobError, is_scannable_text};
use ferrum_core::Permission;
use ferrum_db::{AttachmentRecord, AttachmentRepo, AuditRepo, NewAuditEntry};
use ferrum_tickets::TicketError;
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, is_technician};

fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("attachment.bin")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|c| {
            (c.is_ascii_graphic() || *c == ' ') && !matches!(c, '"' | '\'' | ';' | '\\' | '/')
        })
        .take(180)
        .collect();
    if cleaned.is_empty() {
        "attachment.bin".to_string()
    } else {
        cleaned
    }
}

fn safe_download_content_type(raw: &str) -> HeaderValue {
    let base = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if base.is_empty()
        || matches!(
            base.as_str(),
            "text/html"
                | "application/xhtml+xml"
                | "image/svg+xml"
                | "text/javascript"
                | "application/javascript"
                | "application/ecmascript"
                | "text/xml"
                | "application/xml"
        )
    {
        return HeaderValue::from_static("application/octet-stream");
    }
    HeaderValue::from_str(raw)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"))
}

fn if_none_match_matches(headers: &HeaderMap, etag: &str) -> bool {
    let Some(val) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    val.split(',').any(|candidate| {
        let trimmed = candidate.trim();
        trimmed == "*" || trimmed == etag || trimmed.strip_prefix("W/") == Some(etag)
    })
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"))
}

fn ticket_error_status(err: TicketError) -> (StatusCode, String) {
    match err {
        TicketError::Authz(e) => (StatusCode::FORBIDDEN, e.to_string()),
        TicketError::NotFound | TicketError::EntityNotFound => {
            (StatusCode::NOT_FOUND, err.to_string())
        }
        TicketError::InvalidTransition { .. } | TicketError::Validation(_) => {
            (StatusCode::BAD_REQUEST, err.to_string())
        }
        TicketError::Db(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn store_ticket_attachment(
    state: &AppState,
    ctx: &ferrum_core::AuthorizedContext,
    ticket: &ferrum_tickets::Ticket,
    raw_filename: &str,
    content_type: String,
    mut data: Vec<u8>,
    is_private: bool,
) -> Result<AttachmentRecord, (StatusCode, String)> {
    let filename = sanitize_filename(raw_filename);
    if data.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "empty attachment not allowed".into(),
        ));
    }

    let mut redacted_count = 0i32;
    if is_scannable_text(&filename, &content_type)
        && let Ok(text) = std::str::from_utf8(&data)
    {
        match state.scan_text(ticket.entity_path.as_str(), text) {
            Ok((clean, count)) => {
                data = clean.into_bytes();
                redacted_count = count as i32;
            }
            Err(reason) => {
                return Err((StatusCode::UNPROCESSABLE_ENTITY, reason));
            }
        }
    }

    let meta = state.blobs.put(&data).await.map_err(|e| match e {
        BlobError::TooLarge { size, max } => (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("attachment size {size} exceeds limit {max} bytes"),
        ),
        other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
    })?;

    let now = Utc::now();
    let record = AttachmentRecord {
        id: Uuid::new_v4(),
        ticket_id: ticket.id,
        entity_id: ticket.entity_id,
        uploaded_by: ctx.user_id,
        filename: filename.clone(),
        content_type,
        size_bytes: meta.size_bytes as i64,
        sha256: meta.sha256.clone(),
        is_private,
        redacted_count,
        created_at: now,
    };

    state
        .db
        .create_attachment(&record)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let _ = state
        .db
        .append_audit(NewAuditEntry {
            actor_id: Some(ctx.user_id),
            entity_path: ticket.entity_path.as_str().to_string(),
            action: "attachment.upload".into(),
            target_type: "attachment".into(),
            target_id: record.id.to_string(),
            payload_json: json!({
                "ticket_id": ticket.id,
                "filename": record.filename,
                "size_bytes": record.size_bytes,
                "sha256": record.sha256,
                "is_private": record.is_private,
                "redacted_count": record.redacted_count,
            })
            .to_string(),
            created_at: now,
        })
        .await;

    Ok(record)
}

async fn handle_upload(
    state: AppState,
    headers: HeaderMap,
    ticket_id: Uuid,
    mut multipart: Multipart,
    portal_mode: bool,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return if wants_json(&headers) {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized" })),
            )
                .into_response()
        } else {
            Redirect::to("/login").into_response()
        };
    };

    let ticket = match state.tickets.get_ticket(&ctx, ticket_id).await {
        Ok(t) => t,
        Err(e) => {
            let (code, msg) = ticket_error_status(e);
            return (code, msg).into_response();
        }
    };

    if let Err(e) = ctx.require(Permission::TicketWrite, &ticket.entity_path) {
        return (StatusCode::FORBIDDEN, e.to_string()).into_response();
    }
    if (portal_mode || !is_technician(&ctx)) && ticket.requester_id != ctx.user_id {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }

    let mut filename = String::from("attachment.bin");
    let mut content_type = String::from("application/octet-stream");
    let mut file_bytes: Option<Vec<u8>> = None;
    let mut is_private = false;

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "is_private" {
            if let Ok(val) = field.text().await {
                is_private = matches!(val.trim(), "true" | "1" | "on");
            }
        } else if name == "file" {
            if let Some(fname) = field.file_name() {
                filename = sanitize_filename(fname);
            }
            if let Some(ct) = field.content_type() {
                content_type = ct.to_string();
            }
            match field.bytes().await {
                Ok(b) => file_bytes = Some(b.to_vec()),
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, format!("upload error: {e}")).into_response();
                }
            }
        }
    }

    if portal_mode {
        is_private = false;
    }
    if is_private && let Err(e) = ctx.require(Permission::TicketReadPrivate, &ticket.entity_path) {
        return (StatusCode::FORBIDDEN, e.to_string()).into_response();
    }

    let Some(data) = file_bytes else {
        return (StatusCode::BAD_REQUEST, "missing 'file' multipart field").into_response();
    };
    let record = match store_ticket_attachment(
        &state,
        &ctx,
        &ticket,
        &filename,
        content_type,
        data,
        is_private,
    )
    .await
    {
        Ok(r) => r,
        Err((status, msg)) => return (status, msg).into_response(),
    };

    if wants_json(&headers) {
        return (StatusCode::CREATED, Json(record)).into_response();
    }

    let target = if portal_mode {
        format!("/portal/tickets/{ticket_id}")
    } else {
        format!("/tickets/{ticket_id}")
    };
    Redirect::to(&target).into_response()
}

pub async fn upload_ticket_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    multipart: Multipart,
) -> Response {
    handle_upload(state, headers, ticket_id, multipart, false).await
}

pub async fn upload_portal_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ticket_id): Path<Uuid>,
    multipart: Multipart,
) -> Response {
    handle_upload(state, headers, ticket_id, multipart, true).await
}

pub async fn download_attachment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(attachment_id): Path<Uuid>,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    };

    let att = match state.db.get_attachment(attachment_id).await {
        Ok(Some(a)) => a,
        Ok(None) => return (StatusCode::NOT_FOUND, "attachment not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    // Enforce entity-scoped TicketRead via AuthorizedContext.
    let ticket = match state.tickets.get_ticket(&ctx, att.ticket_id).await {
        Ok(t) => t,
        Err(e) => {
            let (code, msg) = ticket_error_status(e);
            return (code, msg).into_response();
        }
    };

    // Requesters can only download attachments on tickets they opened.
    if !is_technician(&ctx) && ticket.requester_id != ctx.user_id {
        return (StatusCode::FORBIDDEN, "forbidden").into_response();
    }

    // Private attachments require TicketReadPrivate on the ticket's entity.
    if att.is_private && !ctx.can(Permission::TicketReadPrivate, &ticket.entity_path) {
        return (StatusCode::FORBIDDEN, "private attachment").into_response();
    }

    let etag = format!("\"{}\"", att.sha256);
    let etag_val =
        HeaderValue::from_str(&etag).unwrap_or_else(|_| HeaderValue::from_static("\"0\""));
    let cache_val = HeaderValue::from_static("private, max-age=300");
    let noopen_name = HeaderName::from_static("x-download-options");
    let noopen_val = HeaderValue::from_static("noopen");

    if if_none_match_matches(&headers, &etag) {
        return (
            StatusCode::NOT_MODIFIED,
            [
                (ETAG, etag_val),
                (CACHE_CONTROL, cache_val),
                (noopen_name, noopen_val),
            ],
        )
            .into_response();
    }

    let bytes = match state.blobs.get(&att.sha256).await {
        Ok(b) => b,
        Err(BlobError::NotFound(_)) => {
            return (StatusCode::NOT_FOUND, "blob missing from store").into_response();
        }
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let safe_name = sanitize_filename(&att.filename);
    let disposition = format!("attachment; filename=\"{safe_name}\"");
    let ct_val = safe_download_content_type(&att.content_type);
    let disp_val = HeaderValue::from_str(&disposition)
        .unwrap_or_else(|_| HeaderValue::from_static("attachment"));

    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, ct_val),
            (CONTENT_DISPOSITION, disp_val),
            (ETAG, etag_val),
            (CACHE_CONTROL, cache_val),
            (noopen_name, noopen_val),
        ],
        Bytes::from(bytes),
    )
        .into_response()
}

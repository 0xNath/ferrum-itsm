#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use ferrum_core::{AuthorizedContext, Permission, RoleAssignment};
use ferrum_db::{AuditRepo, EntityRepo, NewAuditEntry, TicketRepo, UserRecord, UserRepo};
use ferrum_mail::{
    TicketRef, check_auto_reply, extract_thread_ref, parse_email, verify_ingest_signature,
};
use ferrum_tickets::{CreateTicketInput, Impact, TicketKind, Urgency};
use serde_json::json;
use uuid::Uuid;

use crate::state::{AppState, is_technician};

/// `POST /api/v1/mail/ingest` — HMAC-SHA256 authenticated inbound RFC 5322 mail ingestion.
pub async fn api_mail_ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(ingest_cfg) = state.config.mail.ingest.as_ref().filter(|c| c.enabled) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "mail ingestion is disabled" })),
        )
            .into_response();
    };

    let ts_header = headers
        .get("x-ferrum-timestamp")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig_header = headers
        .get("x-ferrum-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if let Err(err) = verify_ingest_signature(
        ingest_cfg.secret.as_bytes(),
        ts_header,
        sig_header,
        &body,
        Utc::now().timestamp(),
        ingest_cfg.max_skew_secs,
    ) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let parsed = match parse_email(&body) {
        Ok(p) => p,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };

    // Strict Out-Of-Office / Auto-Reply anti-loop guard: ignore cleanly with zero bounce.
    if let Some(reason) = check_auto_reply(&parsed) {
        state
            .mail_auto_replies_ignored
            .fetch_add(1, Ordering::Relaxed);
        let _ = state
            .db
            .append_audit(NewAuditEntry {
                actor_id: None,
                entity_path: ingest_cfg.default_entity_path.clone(),
                action: "mail.auto_reply_ignored".into(),
                target_type: "mail".into(),
                target_id: parsed.message_id.clone().unwrap_or_else(|| "none".into()),
                payload_json: json!({
                    "from": parsed.from_address,
                    "subject": parsed.subject,
                    "reason": reason.to_string(),
                })
                .to_string(),
                created_at: Utc::now(),
            })
            .await;

        return (
            StatusCode::ACCEPTED,
            Json(json!({
                "status": "ignored",
                "reason": reason.to_string(),
            })),
        )
            .into_response();
    }

    // Attempt thread matching via In-Reply-To / References / [#number].
    let matched_ticket = match extract_thread_ref(&parsed) {
        Some(TicketRef::Uuid(id)) => state.db.get_ticket(id).await.ok().flatten(),
        Some(TicketRef::Number(num)) => state.db.get_ticket_by_number(num).await.ok().flatten(),
        None => None,
    };

    let target_entity = if let Some(ref ticket) = matched_ticket {
        match state.db.get_entity(ticket.entity_id).await {
            Ok(Some(e)) => e,
            _ => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": "ticket entity not found" })),
                )
                    .into_response();
            }
        }
    } else {
        match state
            .db
            .get_entity_by_path(&ingest_cfg.default_entity_path)
            .await
        {
            Ok(Some(e)) => e,
            Ok(None) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({
                        "error": format!("default entity '{}' not found", ingest_cfg.default_entity_path)
                    })),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    };

    // Resolve existing sender and enforce account status + thread-reply authorization
    // BEFORE running SecretGuard or provisioning a new user (prevents disabled-account
    // access, cross-tenant [#number] thread injection, and 422 policy/existence oracles).
    let existing_sender = match state.db.get_user_by_email(&parsed.from_address).await {
        Ok(u) => u,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response();
        }
    };
    if let Some(ref u) = existing_sender
        && !u.active
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "sender account is disabled" })),
        )
            .into_response();
    }
    if let Some(ref existing) = matched_ticket {
        let Some(ref u) = existing_sender else {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "sender is not authorized to reply to this ticket" })),
            )
                .into_response();
        };
        let is_participant = existing.requester_id == u.id || existing.assignee_id == Some(u.id);
        let has_entity_write = if is_participant {
            true
        } else {
            let assignments = state
                .db
                .list_role_assignments(u.id)
                .await
                .unwrap_or_default();
            let real_ctx = AuthorizedContext::new(u.id, &u.username, &u.display_name, assignments);
            is_technician(&real_ctx) && real_ctx.can(Permission::TicketWrite, &target_entity.path)
        };
        if !has_entity_write {
            return (
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "sender is not authorized to reply to this ticket" })),
            )
                .into_response();
        }
    }

    // Scan incoming subject and body with SecretGuard before provisioning or storing anything.
    let (clean_subject, subj_redacted) =
        match state.scan_text(target_entity.path.as_str(), &parsed.subject) {
            Ok(res) => res,
            Err(reason) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "error": reason })),
                )
                    .into_response();
            }
        };
    let (clean_body, body_redacted) =
        match state.scan_text(target_entity.path.as_str(), &parsed.body) {
            Ok(res) => res,
            Err(reason) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "error": reason })),
                )
                    .into_response();
            }
        };

    // Provision a new sender account only for brand-new tickets after SecretGuard passes.
    let sender_user = match existing_sender {
        Some(u) => u,
        None => {
            let username = format!(
                "mail-{}",
                Uuid::new_v4()
                    .simple()
                    .to_string()
                    .get(..10)
                    .unwrap_or("user")
            );
            let display_name = parsed
                .from_name
                .clone()
                .unwrap_or_else(|| parsed.from_address.clone());
            let new_user = UserRecord {
                id: Uuid::new_v4(),
                username,
                display_name,
                email: parsed.from_address.clone(),
                password_hash: "!mail".into(),
                active: true,
                created_at: Utc::now(),
            };
            if let Err(e) = state.db.create_user(&new_user).await {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
            new_user
        }
    };

    // Build an entity-scoped requester context for the mail sender.
    let ctx = AuthorizedContext::new(
        sender_user.id,
        &sender_user.username,
        &sender_user.display_name,
        vec![RoleAssignment {
            user_id: sender_user.id,
            entity_id: target_entity.id,
            entity_path: target_entity.path.clone(),
            recursive: false,
            role_id: Uuid::nil(),
            permissions: BTreeSet::from([Permission::TicketRead, Permission::TicketWrite]),
        }],
    );

    if let Some(existing) = matched_ticket {
        let body_text = if clean_body.trim().is_empty() {
            "(empty email body)".to_string()
        } else {
            clean_body
        };
        match state
            .tickets
            .add_followup(&ctx, existing.id, body_text, false)
            .await
        {
            Ok(followup) => (
                StatusCode::OK,
                Json(json!({
                    "status": "followup_added",
                    "ticket_id": existing.id,
                    "ticket_number": existing.number,
                    "followup_id": followup.id,
                    "redacted_count": subj_redacted + body_redacted,
                })),
            )
                .into_response(),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    } else {
        let title = if clean_subject.trim().is_empty() {
            format!("Email from {}", parsed.from_address)
        } else {
            clean_subject
        };
        let input = CreateTicketInput {
            entity_id: target_entity.id,
            kind: TicketKind::Incident,
            impact: Impact::Medium,
            urgency: Urgency::Medium,
            title,
            description: clean_body,
        };
        match state.tickets.create_ticket(&ctx, input).await {
            Ok(ticket) => {
                state.notify_ticket_created(&ticket).await;
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "status": "ticket_created",
                        "ticket_id": ticket.id,
                        "ticket_number": ticket.number,
                        "redacted_count": subj_redacted + body_redacted,
                    })),
                )
                    .into_response()
            }
            Err(e) => (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string() })),
            )
                .into_response(),
        }
    }
}

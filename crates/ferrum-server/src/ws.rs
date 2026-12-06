#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade, close_code};
use axum::extract::{Query, State};
use axum::http::header::{HOST, ORIGIN};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use ferrum_core::{AuthorizedContext, DomainEvent, EntityPath, EventBus, Permission};
use ferrum_tickets::TicketError;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::state::AppState;

const WS_PING_INTERVAL_SECS: u64 = 30;

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub room: Option<String>,
}

/// Rejects cross-origin browser WebSocket upgrades (CSWSH defense).
/// Allows requests with no `Origin` header (CLI / non-browser clients).
fn origin_matches_host(headers: &HeaderMap) -> bool {
    let Some(origin_hdr) = headers.get(ORIGIN) else {
        return true;
    };
    let Ok(origin_str) = origin_hdr.to_str() else {
        return false;
    };
    let Ok(parsed) = Url::parse(origin_str) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let Some(host_str) = headers.get(HOST).and_then(|v| v.to_str().ok()) else {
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

fn is_valid_room(room: &str) -> bool {
    (1..=128).contains(&room.len())
        && room
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
}

struct WsConnectionGuard {
    counter: Arc<AtomicU64>,
}

impl WsConnectionGuard {
    fn new(counter: Arc<AtomicU64>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn ws_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if state.is_draining() {
        return (StatusCode::SERVICE_UNAVAILABLE, "server draining").into_response();
    }
    if !origin_matches_host(&headers) {
        return (
            StatusCode::FORBIDDEN,
            "cross-origin WebSocket upgrade rejected",
        )
            .into_response();
    }
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let room = match query.room.as_deref().map(str::trim) {
        None | Some("") => "tickets".to_string(),
        Some(r) if is_valid_room(r) => r.to_string(),
        Some(_) => return (StatusCode::BAD_REQUEST, "invalid WebSocket room").into_response(),
    };
    let room_entity_path = if let Some(ticket_raw) = room.strip_prefix("ticket:")
        && let Ok(ticket_id) = Uuid::parse_str(ticket_raw)
    {
        match state.tickets.get_ticket(&ctx, ticket_id).await {
            Ok(ticket) => ticket.entity_path.as_str().to_string(),
            Err(TicketError::Authz(_)) => {
                return (StatusCode::FORBIDDEN, "forbidden for ticket room").into_response();
            }
            Err(TicketError::NotFound | TicketError::EntityNotFound) => {
                return (StatusCode::NOT_FOUND, "ticket not found").into_response();
            }
            Err(_) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, "ticket lookup failed").into_response();
            }
        }
    } else {
        "/root/".to_string()
    };
    ws.on_upgrade(move |socket| handle_socket(state, ctx, room, room_entity_path, socket))
}

/// Strictly filters every `DomainEvent` against the authenticated WebSocket caller's
/// `AuthorizedContext` (entity materialized path + `ticket:read_private`!).
pub fn event_visible_to(ctx: &AuthorizedContext, event: &DomainEvent) -> bool {
    let Ok(path) = EntityPath::parse(event.entity_path()) else {
        return false;
    };
    match event {
        DomainEvent::AuditRecorded { .. } => ctx.can(Permission::AuditRead, &path),
        DomainEvent::TicketFollowupAdded { is_private, .. } => {
            if !ctx.can(Permission::TicketRead, &path) {
                return false;
            }
            if *is_private {
                ctx.can(Permission::TicketReadPrivate, &path)
            } else {
                true
            }
        }
        DomainEvent::PresenceChanged { .. } => {
            // Scoped rooms (e.g. ticket:<uuid>) require TicketRead on the room's entity path;
            // global rooms (/root/) require TicketRead somewhere.
            if path.as_str() == "/root/" {
                ctx.can_anywhere(Permission::TicketRead)
            } else {
                ctx.can(Permission::TicketRead, &path)
            }
        }
        DomainEvent::TicketCreated { .. }
        | DomainEvent::TicketUpdated { .. }
        | DomainEvent::TicketSlaBreached { .. } => ctx.can(Permission::TicketRead, &path),
        DomainEvent::CmdbCiCreated { .. }
        | DomainEvent::CmdbCiUpdated { .. }
        | DomainEvent::CmdbRelationAdded { .. }
        | DomainEvent::CmdbDriftDetected { .. }
        | DomainEvent::CmdbDriftReconciled { .. }
        | DomainEvent::CmdbAgentIngested { .. } => ctx.can(Permission::CmdbRead, &path),
        DomainEvent::WorkflowStarted { .. }
        | DomainEvent::WorkflowApproved { .. }
        | DomainEvent::WorkflowRejected { .. }
        | DomainEvent::WorkflowEscalated { .. }
        | DomainEvent::FormSubmitted { .. }
        | DomainEvent::ProjectStageAdvanced { .. } => {
            ctx.can(Permission::WorkflowRead, &path)
                || ctx.can(Permission::WorkflowManage, &path)
                || ctx.can(Permission::ChangeApprove, &path)
                || ctx.can(Permission::ProjectManage, &path)
        }
        DomainEvent::VaultSecretCreated { .. }
        | DomainEvent::VaultSecretApproved { .. }
        | DomainEvent::VaultSecretBurned { .. } => {
            ctx.can(Permission::VaultRead, &path) || ctx.can(Permission::VaultApprove, &path)
        }
        DomainEvent::SiemLegalHoldPlaced { .. } => {
            ctx.can(Permission::SiemRead, &path) || ctx.can(Permission::AuditRead, &path)
        }
    }
}

async fn wait_until_draining(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn handle_socket(
    state: AppState,
    ctx: AuthorizedContext,
    room: String,
    room_entity_path: String,
    socket: WebSocket,
) {
    let _conn_guard = WsConnectionGuard::new(state.ws_connections_active.clone());
    let mut rx = state.bus.subscribe();

    // Register ref-counted presence so multi-tab users remain present until their last tab closes.
    let active_users = {
        let mut map = state.presence.write().await;
        let counts = map.entry(room.clone()).or_default();
        *counts.entry(ctx.username.clone()).or_insert(0) += 1;
        counts.keys().cloned().collect::<Vec<_>>()
    };

    let presence_event = DomainEvent::PresenceChanged {
        room: room.clone(),
        entity_path: room_entity_path.clone(),
        username: ctx.username.clone(),
        active_users,
        occurred_at: Utc::now(),
    };
    state.bus.publish(presence_event.clone()).await;

    let (mut sender, mut receiver) = socket.split();

    // Send initial presence snapshot to the connecting client
    if let Ok(text) = serde_json::to_string(&presence_event) {
        let _ = sender.send(Message::Text(text.into())).await;
    }

    let send_ctx = ctx.clone();
    let send_room = room.clone();
    let mut send_drain_rx = state.subscribe_drain();
    let mut recv_drain_rx = state.subscribe_drain();
    let send_task = tokio::spawn(async move {
        let mut ping_interval = tokio::time::interval(Duration::from_secs(WS_PING_INTERVAL_SECS));
        ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ping_interval.tick().await;
        loop {
            tokio::select! {
                () = wait_until_draining(&mut send_drain_rx) => {
                    let _ = sender
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::AWAY,
                            reason: "server shutting down".into(),
                        })))
                        .await;
                    let _ = sender.close().await;
                    break;
                }
                res = rx.recv() => {
                    match res {
                        Ok(event) => {
                            if let DomainEvent::PresenceChanged {
                                room: ref event_room,
                                ..
                            } = event
                                && event_room != &send_room
                            {
                                continue;
                            }
                            if !event_visible_to(&send_ctx, &event) {
                                continue;
                            }
                            if let Ok(json) = serde_json::to_string(&event)
                                && sender.send(Message::Text(json.into())).await.is_err()
                            {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = ping_interval.tick() => {
                    if sender.send(Message::Ping(Vec::new().into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut drained = false;
    loop {
        tokio::select! {
            () = wait_until_draining(&mut recv_drain_rx) => {
                drained = true;
                break;
            }
            frame = receiver.next() => {
                match frame {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }

    if drained {
        let _ = tokio::time::timeout(Duration::from_secs(2), send_task).await;
    } else {
        send_task.abort();
    }

    // Decrement ref-counted presence and remove only when last tab disconnects.
    let remaining_users = {
        let mut map = state.presence.write().await;
        if let Some(counts) = map.get_mut(&room) {
            if let Some(count) = counts.get_mut(&ctx.username) {
                if *count <= 1 {
                    counts.remove(&ctx.username);
                } else {
                    *count -= 1;
                }
            }
            let users = counts.keys().cloned().collect::<Vec<_>>();
            if counts.is_empty() {
                map.remove(&room);
            }
            users
        } else {
            Vec::new()
        }
    };

    state
        .bus
        .publish(DomainEvent::PresenceChanged {
            room,
            entity_path: room_entity_path,
            username: ctx.username,
            active_users: remaining_users,
            occurred_at: Utc::now(),
        })
        .await;
}

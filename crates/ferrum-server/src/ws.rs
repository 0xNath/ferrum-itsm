#![forbid(unsafe_code)]

use std::sync::atomic::Ordering;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use ferrum_core::{AuthorizedContext, DomainEvent, EntityPath, EventBus, Permission};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;

use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct WsQuery {
    pub room: Option<String>,
}

pub async fn ws_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<WsQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    let Some(ctx) = state.authenticate_headers(&headers).await else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let room = query
        .room
        .filter(|r| !r.trim().is_empty())
        .unwrap_or_else(|| "tickets".to_string());
    ws.on_upgrade(move |socket| handle_socket(state, ctx, room, socket))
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
            // Presence room broadcasts are visible to any authenticated user in the room
            // whose entity scope covers the presence path (or /root/ global room).
            ctx.can(Permission::TicketRead, &path) || ctx.can_anywhere(Permission::TicketRead)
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

async fn handle_socket(state: AppState, ctx: AuthorizedContext, room: String, socket: WebSocket) {
    state.ws_connections_active.fetch_add(1, Ordering::Relaxed);
    let mut rx = state.bus.subscribe();

    // Register presence
    let active_users = {
        let mut map = state.presence.write().await;
        let set = map.entry(room.clone()).or_default();
        set.insert(ctx.username.clone());
        set.iter().cloned().collect::<Vec<_>>()
    };

    let presence_event = DomainEvent::PresenceChanged {
        room: room.clone(),
        entity_path: "/root/".to_string(),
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
    let send_task = tokio::spawn(async move {
        while let Ok(event) = rx.recv().await {
            if !event_visible_to(&send_ctx, &event) {
                continue;
            }
            if let Ok(json) = serde_json::to_string(&event)
                && sender.send(Message::Text(json.into())).await.is_err()
            {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = receiver.next().await {
        if matches!(msg, Message::Close(_)) {
            break;
        }
    }

    send_task.abort();

    // Remove presence
    let remaining_users = {
        let mut map = state.presence.write().await;
        if let Some(set) = map.get_mut(&room) {
            set.remove(&ctx.username);
            let users = set.iter().cloned().collect::<Vec<_>>();
            if users.is_empty() {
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
            entity_path: "/root/".to_string(),
            username: ctx.username,
            active_users: remaining_users,
            occurred_at: Utc::now(),
        })
        .await;

    state.ws_connections_active.fetch_sub(1, Ordering::Relaxed);
}

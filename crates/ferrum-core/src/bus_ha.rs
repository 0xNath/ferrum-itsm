#![forbid(unsafe_code)]

//! Pure-Rust multi-node HA `EventBus` adapters for Valkey/Redis Pub/Sub (RESP2/RESP3)
//! and NATS (text protocol) over Tokio TCP or rustls TLS — zero unsafe code, zero C bindings.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use async_trait::async_trait;
use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, broadcast, mpsc};
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use url::Url;

use crate::config::EventBusConfig;
use crate::event_bus::{DomainEvent, EventBus, InMemoryBus};

#[derive(Debug, Error)]
pub enum EventBusError {
    #[error("invalid event bus URL: {0}")]
    InvalidUrl(String),
    #[error("TLS configuration error: {0}")]
    Tls(String),
    #[error("event bus I/O error: {0}")]
    Io(#[from] std::io::Error),
}

enum BrokerStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for BrokerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for BrokerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone)]
struct BrokerEndpoint {
    host: String,
    port: u16,
    use_tls: bool,
    username: Option<String>,
    password: Option<String>,
}

impl BrokerEndpoint {
    fn parse(raw: &str, default_port: u16, tls_schemes: &[&str]) -> Result<Self, EventBusError> {
        let parsed = Url::parse(raw).map_err(|e| EventBusError::InvalidUrl(e.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| EventBusError::InvalidUrl("missing host".into()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = parsed.port().unwrap_or(default_port);
        let use_tls = tls_schemes.contains(&parsed.scheme());
        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(parsed.username().to_string())
        };
        let password = parsed.password().map(ToString::to_string);
        Ok(Self {
            host,
            port,
            use_tls,
            username,
            password,
        })
    }

    async fn connect(&self) -> Result<BrokerStream, EventBusError> {
        let addr = format!("{}:{}", self.host, self.port);
        let tcp = TcpStream::connect(&addr).await?;
        let _ = tcp.set_nodelay(true);
        if !self.use_tls {
            return Ok(BrokerStream::Plain(tcp));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let server_name = ServerName::try_from(self.host.clone())
            .map_err(|e| EventBusError::Tls(e.to_string()))?;
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| EventBusError::Tls(e.to_string()))?;
        Ok(BrokerStream::Tls(Box::new(tls)))
    }
}

fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

#[derive(Debug)]
enum RespValue {
    Simple(String),
    Error(String),
    Integer,
    Bulk(Option<Vec<u8>>),
    Array(Vec<RespValue>),
}

async fn read_resp_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> std::io::Result<String> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "broker closed connection",
        ));
    }
    while line.ends_with(['\r', '\n']) {
        line.pop();
    }
    Ok(line)
}

fn read_resp_value<'a, R: AsyncBufReadExt + AsyncReadExt + Unpin + Send>(
    reader: &'a mut R,
) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<RespValue>> + Send + 'a>> {
    Box::pin(async move {
        let header = read_resp_line(reader).await?;
        let (prefix, rest) = header.split_at(1.min(header.len()));
        match prefix {
            "+" => Ok(RespValue::Simple(rest.to_string())),
            "-" => Ok(RespValue::Error(rest.to_string())),
            ":" => {
                let _ = rest.parse::<i64>().map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                Ok(RespValue::Integer)
            }
            "$" => {
                let len = rest.parse::<isize>().map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                if len < 0 {
                    return Ok(RespValue::Bulk(None));
                }
                let mut buf = vec![0u8; len as usize];
                reader.read_exact(&mut buf).await?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
                Ok(RespValue::Bulk(Some(buf)))
            }
            "*" | ">" => {
                let count = rest.parse::<isize>().map_err(|e| {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
                })?;
                if count <= 0 {
                    return Ok(RespValue::Array(Vec::new()));
                }
                let mut items = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    items.push(read_resp_value(reader).await?);
                }
                Ok(RespValue::Array(items))
            }
            other => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("unexpected RESP prefix '{other}'"),
            )),
        }
    })
}

async fn valkey_auth_if_needed(
    stream: &mut BrokerStream,
    endpoint: &BrokerEndpoint,
) -> Result<(), EventBusError> {
    if let Some(pass) = &endpoint.password {
        let cmd = if let Some(user) = &endpoint.username {
            encode_resp_command(&[b"AUTH", user.as_bytes(), pass.as_bytes()])
        } else {
            encode_resp_command(&[b"AUTH", pass.as_bytes()])
        };
        stream.write_all(&cmd).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let reply = read_resp_value(&mut reader).await?;
        if let RespValue::Error(msg) = reply {
            return Err(EventBusError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("Valkey AUTH failed: {msg}"),
            )));
        }
    }
    Ok(())
}

/// Pure-Rust Valkey / Redis Pub/Sub `EventBus` adapter (RESP2/RESP3 over TCP or rustls TLS).
#[derive(Clone)]
pub struct ValkeyEventBus {
    endpoint: BrokerEndpoint,
    channel: String,
    sender: broadcast::Sender<DomainEvent>,
    pub_conn: Arc<Mutex<Option<BufReader<BrokerStream>>>>,
}

impl std::fmt::Debug for ValkeyEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValkeyEventBus")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("use_tls", &self.endpoint.use_tls)
            .field("channel", &self.channel)
            .finish()
    }
}

impl ValkeyEventBus {
    pub fn new(url: &str, channel_prefix: &str, capacity: usize) -> Result<Self, EventBusError> {
        let endpoint = BrokerEndpoint::parse(url, 6379, &["rediss", "valkeys"])?;
        let channel = format!("{}.domain", channel_prefix.trim_end_matches('.'));
        let (sender, _) = broadcast::channel(capacity.max(16));
        let bus = Self {
            endpoint,
            channel,
            sender,
            pub_conn: Arc::new(Mutex::new(None)),
        };
        bus.spawn_subscriber();
        Ok(bus)
    }

    fn spawn_subscriber(&self) {
        let endpoint = self.endpoint.clone();
        let channel = self.channel.clone();
        let sender = self.sender.clone();
        tokio::spawn(async move {
            let mut backoff_ms = 50u64;
            loop {
                match endpoint.connect().await {
                    Ok(mut stream) => {
                        if let Err(err) = valkey_auth_if_needed(&mut stream, &endpoint).await {
                            warn!(error = %err, "Valkey subscriber AUTH error");
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            backoff_ms = (backoff_ms * 2).min(2_000);
                            continue;
                        }
                        let sub_cmd = encode_resp_command(&[b"SUBSCRIBE", channel.as_bytes()]);
                        if let Err(err) = stream.write_all(&sub_cmd).await {
                            warn!(error = %err, "Valkey SUBSCRIBE write failed");
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            backoff_ms = (backoff_ms * 2).min(2_000);
                            continue;
                        }
                        let _ = stream.flush().await;
                        backoff_ms = 50;
                        let mut reader = BufReader::new(stream);
                        loop {
                            match read_resp_value(&mut reader).await {
                                Ok(RespValue::Array(items)) if items.len() == 3 => {
                                    let is_msg = matches!(
                                        &items[0],
                                        RespValue::Bulk(Some(b)) if b.eq_ignore_ascii_case(b"message")
                                    ) || matches!(
                                        &items[0],
                                        RespValue::Simple(s) if s.eq_ignore_ascii_case("message")
                                    );
                                    if is_msg && let RespValue::Bulk(Some(payload)) = &items[2] {
                                        match serde_json::from_slice::<DomainEvent>(payload) {
                                            Ok(ev) => {
                                                let _ = sender.send(ev);
                                            }
                                            Err(err) => {
                                                debug!(error = %err, "Ignoring non-DomainEvent Valkey message");
                                            }
                                        }
                                    }
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    debug!(error = %err, "Valkey subscriber connection closed; reconnecting");
                                    break;
                                }
                            }
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "Valkey subscriber connect failed; retrying");
                    }
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(2_000);
            }
        });
    }

    async fn publish_raw(&self, payload: &[u8]) -> Result<(), EventBusError> {
        let cmd = encode_resp_command(&[b"PUBLISH", self.channel.as_bytes(), payload]);
        let mut guard = self.pub_conn.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                let mut stream = self.endpoint.connect().await?;
                valkey_auth_if_needed(&mut stream, &self.endpoint).await?;
                *guard = Some(BufReader::new(stream));
            }
            if let Some(conn) = guard.as_mut() {
                let write_res = async {
                    conn.get_mut().write_all(&cmd).await?;
                    conn.get_mut().flush().await?;
                    let _ = read_resp_value(conn).await?;
                    Ok::<(), std::io::Error>(())
                }
                .await;
                match write_res {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(EventBusError::Io(err));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl EventBus for ValkeyEventBus {
    async fn publish(&self, event: DomainEvent) {
        match serde_json::to_vec(&event) {
            Ok(bytes) => {
                if let Err(err) = self.publish_raw(&bytes).await {
                    warn!(error = %err, "ValkeyEventBus publish failed; delivering locally only");
                    let _ = self.sender.send(event);
                }
            }
            Err(err) => {
                warn!(error = %err, "Failed to serialize DomainEvent for ValkeyEventBus");
            }
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<DomainEvent> {
        self.sender.subscribe()
    }
}

/// Pure-Rust NATS text-protocol `EventBus` adapter (`PUB`/`SUB`/`PING`/`PONG`) over TCP or rustls TLS.
#[derive(Clone)]
pub struct NatsEventBus {
    endpoint: BrokerEndpoint,
    subject: String,
    sender: broadcast::Sender<DomainEvent>,
    outbound_tx: mpsc::Sender<Vec<u8>>,
}

impl std::fmt::Debug for NatsEventBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NatsEventBus")
            .field("host", &self.endpoint.host)
            .field("port", &self.endpoint.port)
            .field("use_tls", &self.endpoint.use_tls)
            .field("subject", &self.subject)
            .finish()
    }
}

impl NatsEventBus {
    pub fn new(url: &str, channel_prefix: &str, capacity: usize) -> Result<Self, EventBusError> {
        let endpoint = BrokerEndpoint::parse(url, 4222, &["tls", "natss"])?;
        let subject = format!("{}.domain", channel_prefix.trim_end_matches('.'));
        let (sender, _) = broadcast::channel(capacity.max(16));
        let (outbound_tx, outbound_rx) = mpsc::channel(capacity.max(64));
        let bus = Self {
            endpoint,
            subject,
            sender,
            outbound_tx,
        };
        bus.spawn_loop(outbound_rx);
        Ok(bus)
    }

    fn build_connect_line(endpoint: &BrokerEndpoint) -> String {
        let mut obj = serde_json::json!({
            "verbose": false,
            "pedantic": false,
            "lang": "rust",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": 1
        });
        if let Some(map) = obj.as_object_mut() {
            match (&endpoint.username, &endpoint.password) {
                (Some(u), Some(p)) => {
                    map.insert("user".into(), serde_json::json!(u));
                    map.insert("pass".into(), serde_json::json!(p));
                }
                (Some(token), None) => {
                    map.insert("auth_token".into(), serde_json::json!(token));
                }
                _ => {}
            }
        }
        format!("CONNECT {obj}\r\n")
    }

    fn spawn_loop(&self, mut outbound_rx: mpsc::Receiver<Vec<u8>>) {
        let endpoint = self.endpoint.clone();
        let subject = self.subject.clone();
        let sender = self.sender.clone();
        tokio::spawn(async move {
            let mut backoff_ms = 50u64;
            loop {
                match endpoint.connect().await {
                    Ok(stream) => {
                        let (read_half, mut write_half) = tokio::io::split(stream);
                        let mut reader = BufReader::new(read_half);

                        // Send CONNECT + SUB immediately (NATS allows pipelining or after INFO).
                        let connect_line = Self::build_connect_line(&endpoint);
                        let sub_line = format!("SUB {subject} 1\r\n");
                        if write_half.write_all(connect_line.as_bytes()).await.is_err()
                            || write_half.write_all(sub_line.as_bytes()).await.is_err()
                            || write_half.flush().await.is_err()
                        {
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            backoff_ms = (backoff_ms * 2).min(2_000);
                            continue;
                        }
                        backoff_ms = 50;

                        let mut line = String::new();
                        loop {
                            tokio::select! {
                                read_res = reader.read_line(&mut line) => {
                                    match read_res {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {
                                            let trimmed = line.trim_end_matches(['\r', '\n']);
                                            if trimmed.eq_ignore_ascii_case("PING") {
                                                if write_half.write_all(b"PONG\r\n").await.is_err()
                                                    || write_half.flush().await.is_err()
                                                {
                                                    break;
                                                }
                                            } else if let Some(rest) = trimmed.strip_prefix("MSG ") {
                                                // Format: MSG <subject> <sid> [reply-to] <#bytes>
                                                let parts: Vec<&str> = rest.split_whitespace().collect();
                                                if let Some(len_str) = parts.last()
                                                    && let Ok(nbytes) = len_str.parse::<usize>()
                                                {
                                                    let mut payload = vec![0u8; nbytes];
                                                    let mut crlf = [0u8; 2];
                                                    if reader.read_exact(&mut payload).await.is_err()
                                                        || reader.read_exact(&mut crlf).await.is_err()
                                                    {
                                                        break;
                                                    }
                                                    match serde_json::from_slice::<DomainEvent>(&payload) {
                                                        Ok(ev) => {
                                                            let _ = sender.send(ev);
                                                        }
                                                        Err(err) => {
                                                            debug!(error = %err, "Ignoring non-DomainEvent NATS MSG");
                                                        }
                                                    }
                                                }
                                            }
                                            line.clear();
                                        }
                                    }
                                }
                                maybe_frame = outbound_rx.recv() => {
                                    match maybe_frame {
                                        Some(frame) => {
                                            if write_half.write_all(&frame).await.is_err()
                                                || write_half.flush().await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                        None => return,
                                    }
                                }
                            }
                        }
                    }
                    Err(err) => {
                        debug!(error = %err, "NATS connect failed; retrying");
                    }
                }
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(2_000);
            }
        });
    }
}

#[async_trait]
impl EventBus for NatsEventBus {
    async fn publish(&self, event: DomainEvent) {
        match serde_json::to_vec(&event) {
            Ok(payload) => {
                let mut frame = Vec::with_capacity(self.subject.len() + payload.len() + 24);
                frame.extend_from_slice(
                    format!("PUB {} {}\r\n", self.subject, payload.len()).as_bytes(),
                );
                frame.extend_from_slice(&payload);
                frame.extend_from_slice(b"\r\n");
                match self.outbound_tx.try_send(frame) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        warn!(
                            subject = %self.subject,
                            "NatsEventBus outbound queue full; dropping outbound frame and delivering locally only"
                        );
                        let _ = self.sender.send(event);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        let _ = self.sender.send(event);
                    }
                }
            }
            Err(err) => {
                warn!(error = %err, "Failed to serialize DomainEvent for NatsEventBus");
            }
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<DomainEvent> {
        self.sender.subscribe()
    }
}

/// Runtime-selectable `EventBus` supporting single-node `InMemoryBus`,
/// multi-node `ValkeyEventBus`, and multi-node `NatsEventBus`.
#[derive(Debug, Clone)]
pub enum DynamicEventBus {
    InMemory(InMemoryBus),
    Valkey(ValkeyEventBus),
    Nats(NatsEventBus),
}

impl DynamicEventBus {
    pub fn in_memory(capacity: usize) -> Self {
        Self::InMemory(InMemoryBus::new(capacity))
    }

    pub fn from_config(cfg: &EventBusConfig) -> Result<Self, EventBusError> {
        match cfg.backend.as_str() {
            "valkey" => {
                let url = cfg
                    .url
                    .as_deref()
                    .ok_or_else(|| EventBusError::InvalidUrl("missing event_bus.url".into()))?;
                Ok(Self::Valkey(ValkeyEventBus::new(
                    url,
                    &cfg.channel_prefix,
                    cfg.capacity,
                )?))
            }
            "nats" => {
                let url = cfg
                    .url
                    .as_deref()
                    .ok_or_else(|| EventBusError::InvalidUrl("missing event_bus.url".into()))?;
                Ok(Self::Nats(NatsEventBus::new(
                    url,
                    &cfg.channel_prefix,
                    cfg.capacity,
                )?))
            }
            _ => Ok(Self::InMemory(InMemoryBus::new(cfg.capacity))),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self {
            Self::InMemory(_) => "memory",
            Self::Valkey(_) => "valkey",
            Self::Nats(_) => "nats",
        }
    }
}

#[async_trait]
impl EventBus for DynamicEventBus {
    async fn publish(&self, event: DomainEvent) {
        match self {
            Self::InMemory(b) => b.publish(event).await,
            Self::Valkey(b) => b.publish(event).await,
            Self::Nats(b) => b.publish(event).await,
        }
    }

    fn subscribe(&self) -> broadcast::Receiver<DomainEvent> {
        match self {
            Self::InMemory(b) => b.subscribe(),
            Self::Valkey(b) => b.subscribe(),
            Self::Nats(b) => b.subscribe(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::Utc;
    use tokio::net::TcpListener;
    use uuid::Uuid;

    use super::*;

    struct MockBrokerControl {
        addr: std::net::SocketAddr,
        drop_subscribers: broadcast::Sender<()>,
        sub_count: Arc<AtomicUsize>,
    }

    async fn wait_for_subs(sub_count: &AtomicUsize, target: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while sub_count.load(Ordering::SeqCst) < target {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {target} broker subscriptions (got {})",
                sub_count.load(Ordering::SeqCst)
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Spawns a lightweight in-process TCP RESP2 Pub/Sub broker supporting SUBSCRIBE, PUBLISH, and chaos disconnects.
    async fn spawn_mock_valkey_broker() -> MockBrokerControl {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (fanout_tx, _) = broadcast::channel::<(String, Vec<u8>)>(64);
        let (drop_tx, _) = broadcast::channel::<()>(16);
        let drop_tx_bg = drop_tx.clone();
        let sub_count = Arc::new(AtomicUsize::new(0));
        let sub_count_bg = Arc::clone(&sub_count);

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = fanout_tx.clone();
                let mut rx = fanout_tx.subscribe();
                let mut drop_rx = drop_tx_bg.subscribe();
                let sub_count_conn = Arc::clone(&sub_count_bg);
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let mut subscribed_channel: Option<String> = None;

                    loop {
                        if let Some(ref ch) = subscribed_channel {
                            tokio::select! {
                                _ = drop_rx.recv() => {
                                    break;
                                }
                                recv = rx.recv() => {
                                    if let Ok((msg_ch, payload)) = recv
                                        && &msg_ch == ch
                                    {
                                        let frame = encode_resp_command(&[
                                            b"message",
                                            msg_ch.as_bytes(),
                                            &payload,
                                        ]);
                                        if w.write_all(&frame).await.is_err() || w.flush().await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                cmd = read_resp_value(&mut reader) => {
                                    if cmd.is_err() {
                                        break;
                                    }
                                }
                            }
                        } else {
                            let Ok(RespValue::Array(items)) = read_resp_value(&mut reader).await
                            else {
                                break;
                            };
                            if items.is_empty() {
                                continue;
                            }
                            let cmd_name = match &items[0] {
                                RespValue::Bulk(Some(b)) => {
                                    String::from_utf8_lossy(b).to_ascii_uppercase()
                                }
                                _ => continue,
                            };
                            match cmd_name.as_str() {
                                "SUBSCRIBE" if items.len() >= 2 => {
                                    if let RespValue::Bulk(Some(ch)) = &items[1] {
                                        let ch_str = String::from_utf8_lossy(ch).to_string();
                                        subscribed_channel = Some(ch_str.clone());
                                        let ack = format!(
                                            "*3\r\n$9\r\nsubscribe\r\n${}\r\n{}\r\n:1\r\n",
                                            ch_str.len(),
                                            ch_str
                                        );
                                        let _ = w.write_all(ack.as_bytes()).await;
                                        let _ = w.flush().await;
                                        sub_count_conn.fetch_add(1, Ordering::SeqCst);
                                    }
                                }
                                "PUBLISH" if items.len() >= 3 => {
                                    if let (
                                        RespValue::Bulk(Some(ch)),
                                        RespValue::Bulk(Some(payload)),
                                    ) = (&items[1], &items[2])
                                    {
                                        let ch_str = String::from_utf8_lossy(ch).to_string();
                                        let _ = tx.send((ch_str, payload.clone()));
                                        let _ = w.write_all(b":1\r\n").await;
                                        let _ = w.flush().await;
                                    }
                                }
                                _ => {
                                    let _ = w.write_all(b"+OK\r\n").await;
                                    let _ = w.flush().await;
                                }
                            }
                        }
                    }
                });
            }
        });

        MockBrokerControl {
            addr,
            drop_subscribers: drop_tx,
            sub_count,
        }
    }

    /// Spawns a lightweight in-process TCP NATS broker supporting INFO, CONNECT, SUB, PING/PONG, PUB, and chaos disconnects.
    async fn spawn_mock_nats_broker() -> MockBrokerControl {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (fanout_tx, _) = broadcast::channel::<(String, Vec<u8>)>(64);
        let (drop_tx, _) = broadcast::channel::<()>(16);
        let drop_tx_bg = drop_tx.clone();
        let sub_count = Arc::new(AtomicUsize::new(0));
        let sub_count_bg = Arc::clone(&sub_count);

        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tx = fanout_tx.clone();
                let mut rx = fanout_tx.subscribe();
                let mut drop_rx = drop_tx_bg.subscribe();
                let sub_count_conn = Arc::clone(&sub_count_bg);
                tokio::spawn(async move {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut reader = BufReader::new(r);
                    let _ = w
                        .write_all(b"INFO {\"server_id\":\"mock-nats\",\"version\":\"2.10.0\"}\r\nPING\r\n")
                        .await;
                    let _ = w.flush().await;

                    let mut subscribed_subject: Option<String> = None;
                    let mut line = String::new();
                    loop {
                        tokio::select! {
                            _ = drop_rx.recv(), if subscribed_subject.is_some() => {
                                break;
                            }
                            recv = rx.recv(), if subscribed_subject.is_some() => {
                                if let Ok((subj, payload)) = recv
                                    && subscribed_subject.as_deref() == Some(subj.as_str())
                                {
                                    let hdr = format!("MSG {subj} 1 {}\r\n", payload.len());
                                    if w.write_all(hdr.as_bytes()).await.is_err()
                                        || w.write_all(&payload).await.is_err()
                                        || w.write_all(b"\r\n").await.is_err()
                                        || w.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                            read_res = reader.read_line(&mut line) => {
                                match read_res {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        let trimmed = line.trim_end_matches(['\r', '\n']);
                                        if let Some(rest) = trimmed.strip_prefix("SUB ") {
                                            if let Some(subj) = rest.split_whitespace().next() {
                                                subscribed_subject = Some(subj.to_string());
                                                sub_count_conn.fetch_add(1, Ordering::SeqCst);
                                            }
                                        } else if let Some(rest) = trimmed.strip_prefix("PUB ") {
                                            let parts: Vec<&str> = rest.split_whitespace().collect();
                                            if parts.len() >= 2
                                                && let Ok(nbytes) = parts[parts.len() - 1].parse::<usize>()
                                            {
                                                let subj = parts[0].to_string();
                                                let mut payload = vec![0u8; nbytes];
                                                let mut crlf = [0u8; 2];
                                                if reader.read_exact(&mut payload).await.is_err()
                                                    || reader.read_exact(&mut crlf).await.is_err()
                                                {
                                                    break;
                                                }
                                                let _ = tx.send((subj, payload));
                                            }
                                        } else if trimmed.eq_ignore_ascii_case("PING") {
                                            let _ = w.write_all(b"PONG\r\n").await;
                                            let _ = w.flush().await;
                                        }
                                        line.clear();
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });

        MockBrokerControl {
            addr,
            drop_subscribers: drop_tx,
            sub_count,
        }
    }

    #[tokio::test]
    async fn valkey_event_bus_cross_node_fanout() {
        let broker = spawn_mock_valkey_broker().await;
        let url = format!("valkey://{}", broker.addr);

        let node_a = ValkeyEventBus::new(&url, "ferrum.ha", 64).unwrap();
        let node_b = ValkeyEventBus::new(&url, "ferrum.ha", 64).unwrap();
        let mut rx_b = node_b.subscribe();

        wait_for_subs(&broker.sub_count, 2).await;

        let tid = Uuid::new_v4();
        node_a
            .publish(DomainEvent::TicketCreated {
                ticket_id: tid,
                entity_path: "/root/corp/fr/".into(),
                title: "HA Valkey Cross-Node Event".into(),
                priority: "High".into(),
                occurred_at: Utc::now(),
            })
            .await;

        let received = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for Valkey event")
            .expect("broadcast recv");

        match received {
            DomainEvent::TicketCreated {
                ticket_id, title, ..
            } => {
                assert_eq!(ticket_id, tid);
                assert_eq!(title, "HA Valkey Cross-Node Event");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn nats_event_bus_cross_node_fanout() {
        let broker = spawn_mock_nats_broker().await;
        let url = format!("nats://{}", broker.addr);

        let node_a = NatsEventBus::new(&url, "ferrum.ha", 64).unwrap();
        let node_b = NatsEventBus::new(&url, "ferrum.ha", 64).unwrap();
        let mut rx_b = node_b.subscribe();

        wait_for_subs(&broker.sub_count, 2).await;

        let sid = Uuid::new_v4();
        node_a
            .publish(DomainEvent::VaultSecretCreated {
                secret_id: sid,
                entity_path: "/root/corp/fr/".into(),
                require_second_approver: true,
                occurred_at: Utc::now(),
            })
            .await;

        let received = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for NATS event")
            .expect("broadcast recv");

        match received {
            DomainEvent::VaultSecretCreated {
                secret_id,
                require_second_approver,
                ..
            } => {
                assert_eq!(secret_id, sid);
                assert!(require_second_approver);
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[tokio::test]
    async fn valkey_event_bus_recovers_after_broker_disconnect() {
        let broker = spawn_mock_valkey_broker().await;
        let url = format!("valkey://{}", broker.addr);

        let node_a = ValkeyEventBus::new(&url, "ferrum.chaos", 64).unwrap();
        let node_b = ValkeyEventBus::new(&url, "ferrum.chaos", 64).unwrap();
        let mut rx_b = node_b.subscribe();

        wait_for_subs(&broker.sub_count, 2).await;

        let tid_before = Uuid::new_v4();
        node_a
            .publish(DomainEvent::TicketCreated {
                ticket_id: tid_before,
                entity_path: "/root/".into(),
                title: "Before Valkey disconnect".into(),
                priority: "Medium".into(),
                occurred_at: Utc::now(),
            })
            .await;
        let ev1 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for initial Valkey event")
            .expect("broadcast recv");
        assert!(matches!(
            ev1,
            DomainEvent::TicketCreated { ticket_id, .. } if ticket_id == tid_before
        ));

        // Forcibly drop subscriber TCP connections from broker side and verify auto-reconnect.
        let subs_before = broker.sub_count.load(Ordering::SeqCst);
        let _ = broker.drop_subscribers.send(());
        wait_for_subs(&broker.sub_count, subs_before + 2).await;

        let tid_after = Uuid::new_v4();
        node_a
            .publish(DomainEvent::TicketCreated {
                ticket_id: tid_after,
                entity_path: "/root/".into(),
                title: "After Valkey reconnect".into(),
                priority: "High".into(),
                occurred_at: Utc::now(),
            })
            .await;
        let ev2 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for post-reconnect Valkey event")
            .expect("broadcast recv");
        match ev2 {
            DomainEvent::TicketCreated {
                ticket_id, title, ..
            } => {
                assert_eq!(ticket_id, tid_after);
                assert_eq!(title, "After Valkey reconnect");
            }
            other => panic!("unexpected event after Valkey reconnect: {other:?}"),
        }
    }

    #[tokio::test]
    async fn nats_event_bus_recovers_after_broker_disconnect() {
        let broker = spawn_mock_nats_broker().await;
        let url = format!("nats://{}", broker.addr);

        let node_a = NatsEventBus::new(&url, "ferrum.chaos", 64).unwrap();
        let node_b = NatsEventBus::new(&url, "ferrum.chaos", 64).unwrap();
        let mut rx_b = node_b.subscribe();

        wait_for_subs(&broker.sub_count, 2).await;

        let sid_before = Uuid::new_v4();
        node_a
            .publish(DomainEvent::VaultSecretCreated {
                secret_id: sid_before,
                entity_path: "/root/".into(),
                require_second_approver: false,
                occurred_at: Utc::now(),
            })
            .await;
        let ev1 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for initial NATS event")
            .expect("broadcast recv");
        assert!(matches!(
            ev1,
            DomainEvent::VaultSecretCreated { secret_id, .. } if secret_id == sid_before
        ));

        // Forcibly drop broker TCP connections and verify automatic reconnect + re-SUB.
        let subs_before = broker.sub_count.load(Ordering::SeqCst);
        let _ = broker.drop_subscribers.send(());
        wait_for_subs(&broker.sub_count, subs_before + 2).await;

        let sid_after = Uuid::new_v4();
        node_a
            .publish(DomainEvent::VaultSecretCreated {
                secret_id: sid_after,
                entity_path: "/root/".into(),
                require_second_approver: true,
                occurred_at: Utc::now(),
            })
            .await;
        let ev2 = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("timeout waiting for post-reconnect NATS event")
            .expect("broadcast recv");
        match ev2 {
            DomainEvent::VaultSecretCreated {
                secret_id,
                require_second_approver,
                ..
            } => {
                assert_eq!(secret_id, sid_after);
                assert!(require_second_approver);
            }
            other => panic!("unexpected event after NATS reconnect: {other:?}"),
        }
    }

    #[tokio::test]
    async fn nats_event_bus_bounded_queue_drops_instead_of_blocking_when_broker_down() {
        // Bind then drop an ephemeral port so connect attempts fail immediately.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);

        let bus = NatsEventBus::new(&format!("nats://{closed_addr}"), "ferrum.oom", 64).unwrap();
        let mut rx = bus.subscribe();

        // Publish more than the bounded queue capacity (64) without any connected broker.
        for i in 0..100 {
            bus.publish(DomainEvent::TicketCreated {
                ticket_id: Uuid::new_v4(),
                entity_path: "/root/".into(),
                title: format!("Storm event {i}"),
                priority: "Low".into(),
                occurred_at: Utc::now(),
            })
            .await;
        }

        // Overflowed frames must have fallen back to local delivery without blocking or OOM.
        let fallback_ev = tokio::time::timeout(Duration::from_millis(500), rx.recv())
            .await
            .expect("expected local fallback delivery on queue saturation")
            .expect("broadcast recv");
        assert!(matches!(fallback_ev, DomainEvent::TicketCreated { .. }));
    }
}

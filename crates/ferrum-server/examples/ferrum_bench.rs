#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use clap::Parser;
use ferrum_core::{AppConfig, ModuleId};
use ferrum_db::Database;
use ferrum_server::build_router;
use ferrum_server::seed::seed_demo;
use ferrum_server::state::AppState;
use futures_util::StreamExt;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

#[derive(Debug, Parser)]
#[command(
    name = "ferrum_bench",
    about = "Self-contained HTTP/FTS/WebSocket load benchmark"
)]
struct BenchArgs {
    /// Number of Ticket Create + Get pairs to run
    #[arg(long, default_value_t = 200)]
    tickets: usize,

    /// Number of ACL-first full-text search requests to run
    #[arg(long, default_value_t = 200)]
    fts_queries: usize,

    /// Number of concurrent WebSocket connections to hold simultaneously
    #[arg(long, default_value_t = 1000)]
    ws_clients: usize,

    /// Worker concurrency for CRUD and FTS phases
    #[arg(long, default_value_t = 16)]
    concurrency: usize,

    /// Optional p99 latency threshold in milliseconds for CRUD & FTS
    #[arg(long)]
    assert_p99_ms: Option<f64>,
}

struct LatencyStats {
    count: usize,
    total_secs: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    rps: f64,
}

fn summarize_latencies(mut samples_ms: Vec<f64>, total_elapsed: Duration) -> LatencyStats {
    samples_ms.sort_by(|a, b| a.total_cmp(b));
    let count = samples_ms.len();
    let pct = |p: f64| -> f64 {
        if count == 0 {
            return 0.0;
        }
        let idx = ((p / 100.0) * (count.saturating_sub(1)) as f64).round() as usize;
        samples_ms[idx.min(count - 1)]
    };
    let total_secs = total_elapsed.as_secs_f64().max(1e-6);
    LatencyStats {
        count,
        total_secs,
        p50_ms: pct(50.0),
        p95_ms: pct(95.0),
        p99_ms: pct(99.0),
        rps: count as f64 / total_secs,
    }
}

fn print_stats(label: &str, stats: &LatencyStats) {
    println!(
        "{label:<22} n={:<5} rps={:>7.1}  p50={:>6.2}ms  p95={:>6.2}ms  p99={:>6.2}ms  ({:.2}s)",
        stats.count, stats.rps, stats.p50_ms, stats.p95_ms, stats.p99_ms, stats.total_secs
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = BenchArgs::parse();
    let tmp = tempfile::tempdir()?;
    let db_path = tmp.path().join("bench.db");

    let mut cfg = AppConfig::default();
    cfg.database.url = format!("sqlite://{}?mode=rwc", db_path.display());
    cfg.database.max_connections = 10;
    cfg.event_bus.capacity = 4096;

    let db = Database::connect(&cfg.database.url, cfg.database.max_connections).await?;
    let state = AppState::new(cfg, db);
    if state.modules.is_enabled(ModuleId::Cmdb) {
        state.cmdb.seed_builtin_types().await?;
    }
    seed_demo(&state).await?;

    let app = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let base = format!("http://{addr}");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let login_resp = client
        .post(format!("{base}/api/v1/auth/login"))
        .json(&json!({ "username": "admin", "password": "Admin1234!" }))
        .send()
        .await?;
    if login_resp.status() != 200 {
        return Err(format!("login failed with status {}", login_resp.status()).into());
    }
    let cookie = login_resp
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .ok_or("missing session cookie")?
        .to_string();

    let entities: Vec<serde_json::Value> = client
        .get(format!("{base}/api/v1/entities"))
        .header("cookie", &cookie)
        .send()
        .await?
        .json()
        .await?;
    let entity_id = entities[0]["id"]
        .as_str()
        .ok_or("missing entity id")?
        .to_string();

    println!(
        "Ferrum ITSM Load Benchmark (concurrency={}, tickets={}, fts={}, ws_clients={})",
        args.concurrency, args.tickets, args.fts_queries, args.ws_clients
    );
    println!("{}", "-".repeat(82));

    // 1. Ticket CRUD (POST + GET)
    let sem = Arc::new(Semaphore::new(args.concurrency.max(1)));
    let crud_start = Instant::now();
    let mut handles = Vec::with_capacity(args.tickets);
    for idx in 0..args.tickets {
        let permit = sem.clone().acquire_owned().await?;
        let c = client.clone();
        let b = base.clone();
        let ck = cookie.clone();
        let eid = entity_id.clone();
        handles.push(tokio::spawn(async move {
            let _p = permit;
            let t0 = Instant::now();
            let created: serde_json::Value = c
                .post(format!("{b}/api/v1/tickets"))
                .header("cookie", &ck)
                .json(&json!({
                    "entity_id": eid,
                    "kind": "Incident",
                    "impact": "Medium",
                    "urgency": "Medium",
                    "title": format!("Benchmark VPN latency #{idx}"),
                    "description": "Automated benchmark payload verifying write+read throughput"
                }))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let id = created["id"].as_str().ok_or("created ticket missing id")?;
            c.get(format!("{b}/api/v1/tickets/{id}"))
                .header("cookie", &ck)
                .send()
                .await?
                .error_for_status()?;
            Ok::<f64, Box<dyn std::error::Error + Send + Sync>>(t0.elapsed().as_secs_f64() * 1000.0)
        }));
    }
    let mut crud_samples = Vec::with_capacity(args.tickets);
    for h in handles {
        crud_samples.push(h.await?.map_err(|e| e.to_string())?);
    }
    let crud_stats = summarize_latencies(crud_samples, crud_start.elapsed());
    print_stats("Ticket CRUD (POST+GET)", &crud_stats);

    // 2. Full-Text Search
    let fts_start = Instant::now();
    let mut fts_handles = Vec::with_capacity(args.fts_queries);
    for _ in 0..args.fts_queries {
        let permit = sem.clone().acquire_owned().await?;
        let c = client.clone();
        let b = base.clone();
        let ck = cookie.clone();
        fts_handles.push(tokio::spawn(async move {
            let _p = permit;
            let t0 = Instant::now();
            c.get(format!("{b}/api/v1/tickets?q=vpn"))
                .header("cookie", &ck)
                .send()
                .await?
                .error_for_status()?;
            Ok::<f64, Box<dyn std::error::Error + Send + Sync>>(t0.elapsed().as_secs_f64() * 1000.0)
        }));
    }
    let mut fts_samples = Vec::with_capacity(args.fts_queries);
    for h in fts_handles {
        fts_samples.push(h.await?.map_err(|e| e.to_string())?);
    }
    let fts_stats = summarize_latencies(fts_samples, fts_start.elapsed());
    print_stats("ACL FTS Search", &fts_stats);

    // 3. Concurrent WebSockets
    if args.ws_clients > 0 {
        let ws_base = base.replace("http://", "ws://");
        let ws_start = Instant::now();
        let mut sockets = Vec::with_capacity(args.ws_clients);
        let batch_size = 64usize;
        for chunk_start in (0..args.ws_clients).step_by(batch_size) {
            let chunk_end = (chunk_start + batch_size).min(args.ws_clients);
            let mut batch = Vec::with_capacity(chunk_end - chunk_start);
            for _ in chunk_start..chunk_end {
                let mut req = format!("{ws_base}/ws?room=tickets").into_client_request()?;
                req.headers_mut()
                    .insert("cookie", HeaderValue::from_str(&cookie)?);
                batch.push(tokio::spawn(async move {
                    let (mut ws, _) = tokio_tungstenite::connect_async(req).await?;
                    let _ = tokio::time::timeout(Duration::from_secs(5), ws.next()).await;
                    Ok::<_, Box<dyn std::error::Error + Send + Sync>>(ws)
                }));
            }
            for h in batch {
                sockets.push(h.await?.map_err(|e| e.to_string())?);
            }
        }

        let active = state.ws_connections_active.load(Ordering::Relaxed);
        if (active as usize) < args.ws_clients {
            return Err(format!(
                "expected >= {} active WebSockets, observed {active}",
                args.ws_clients
            )
            .into());
        }
        let connect_ms = ws_start.elapsed().as_secs_f64() * 1000.0;
        println!(
            "Concurrent WebSockets  connected={active} in {connect_ms:.1}ms ({:.0} conn/s)",
            active as f64 / ws_start.elapsed().as_secs_f64().max(1e-6)
        );

        state.set_draining(true);
        drop(sockets);
    }

    if let Some(limit_ms) = args.assert_p99_ms {
        if crud_stats.p99_ms > limit_ms {
            return Err(format!(
                "CRUD p99 {:.2}ms exceeded threshold {limit_ms:.2}ms",
                crud_stats.p99_ms
            )
            .into());
        }
        if fts_stats.p99_ms > limit_ms {
            return Err(format!(
                "FTS p99 {:.2}ms exceeded threshold {limit_ms:.2}ms",
                fts_stats.p99_ms
            )
            .into());
        }
    }

    Ok(())
}

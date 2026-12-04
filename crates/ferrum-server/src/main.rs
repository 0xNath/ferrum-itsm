#![forbid(unsafe_code)]

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use ferrum_core::{AppConfig, ModuleId};
use ferrum_db::Database;
use ferrum_server::build_router;
use ferrum_server::seed::{
    BootstrapAdminInput, bootstrap_admin, generate_random_password, seed_demo,
};
use ferrum_server::state::AppState;
use ferrum_webhooks::WebhookDispatcher;
use tokio::net::TcpListener;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ferrum-itsm",
    version,
    about = "KISS, memory-safe modular ITSM server"
)]
struct Cli {
    /// Path to TOML configuration file
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Validate configuration and exit 0
    #[arg(long)]
    check: bool,

    /// Seed demo entity hierarchy, roles, users, and sample tickets
    #[arg(long)]
    seed_demo: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Bootstrap /root/, base roles, and an initial administrator account (no demo data)
    BootstrapAdmin {
        /// Administrator username
        #[arg(long, default_value = "admin")]
        username: String,

        /// Administrator display name
        #[arg(long, default_value = "System Administrator")]
        display_name: String,

        /// Administrator email address
        #[arg(long, default_value = "admin@localhost")]
        email: String,

        /// Administrator password (min 12 chars); falls back to FERRUM_ADMIN_PASSWORD or a generated password
        #[arg(long)]
        password: Option<String>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let mut config = AppConfig::load(cli.config.as_deref())?;
    if cli.seed_demo && cli.config.is_none() {
        config.modules.cmdb = true;
        config.modules.workflows = true;
        config.modules.knowledge_base = true;
        config.modules.sovereign_ai = true;
        config.modules.vault = true;
        config.modules.siem = true;
    }

    if cli.check {
        println!(
            "Configuration OK (bind={}, db_backend={}, bus={})",
            config.server.bind,
            if config.database.url.starts_with("sqlite:") {
                "sqlite"
            } else {
                "postgres"
            },
            config.event_bus.backend
        );
        return Ok(());
    }

    let db = Database::connect(&config.database.url, config.database.max_connections).await?;

    if let Some(Command::BootstrapAdmin {
        username,
        display_name,
        email,
        password,
    }) = cli.command
    {
        let password = password
            .or_else(|| std::env::var("FERRUM_ADMIN_PASSWORD").ok())
            .filter(|s| !s.is_empty());
        let (pw, generated) = match password {
            Some(p) => (p, false),
            None => (generate_random_password(), true),
        };
        let res = bootstrap_admin(
            &db,
            BootstrapAdminInput {
                username,
                display_name,
                email,
                password: pw.clone(),
            },
        )
        .await?;
        if res.user_created {
            println!(
                "Bootstrapped administrator '{}' on /root/ (recursive).",
                res.username
            );
            if generated {
                println!("Generated password (save it now, not shown again): {pw}");
            }
        } else {
            println!(
                "Administrator '{}' already exists; ensured admin role on /root/ (password unchanged).",
                res.username
            );
        }
        return Ok(());
    }

    let bind_addr = config.server.bind.clone();
    let webhooks_cfg = config.webhooks.clone();
    let allow_private = config.security.allow_private_webhooks_dev;

    let state = AppState::new(config, db);

    if state.modules.is_enabled(ModuleId::Cmdb) {
        state.cmdb.seed_builtin_types().await?;
    }

    if cli.seed_demo {
        seed_demo(&state).await?;
        info!("Demo data seeded (admin/Admin1234!, tech-fr/Tech1234!, req-fr/Req1234!)");
    }

    if state.modules.is_enabled(ModuleId::Webhooks) && !webhooks_cfg.is_empty() {
        let dispatcher = WebhookDispatcher::new(webhooks_cfg, allow_private)?;
        dispatcher.spawn(state.bus.clone());
    }

    let app = build_router(state.clone());
    let listener = TcpListener::bind(&bind_addr).await?;
    info!(bind = %bind_addr, db = state.db.backend_name(), "ferrum-itsm listening");

    let shutdown_state = state.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            info!("Shutdown signal received, entering draining state");
            shutdown_state.set_draining(true);
        })
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

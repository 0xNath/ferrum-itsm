# Ferrum ITSM

[![CI](https://github.com/0xNath/ferrum-itsm/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/ferrum-itsm/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-2024%20%7C%20forbid(unsafe__code)-orange)
![Database](https://img.shields.io/badge/Database-PostgreSQL%20%7C%20SQLite-blue)
![License](https://img.shields.io/badge/License-GPL--3.0--or--later-green)

**A fast, memory-safe (`#![forbid(unsafe_code)]`), single-binary modular ITSM & CMDB server written from scratch in Rust.**

## Why Ferrum ITSM

- **Zero-debt greenfield Rust**: Modular Cargo workspace with `#![forbid(unsafe_code)]` enforced everywhere.
- **SQLite or PostgreSQL 16+**: Run one self-contained binary with embedded migrations for edge/evaluation, or PostgreSQL + Valkey/NATS for multi-node HA.
- **Security by construction**: Type-enforced hierarchical RBAC (`AuthorizedContext`), Argon2id passwords, OIDC+PKCE SSO, SHA-256 tamper-evident audit chain, offline `SecretGuard` redaction, and SSRF-guarded outbound webhooks.
- **Fast, accessible SSR UI**: Askama compile-time escaped HTML, light/dark themes, keyboard shortcuts (`/`, `?`, `g` chords), live WebSocket updates, print-ready audit CSS, and strict CSP (`script-src 'self'`, `style-src 'self'`, zero CDN, zero inline JS/CSS, zero `innerHTML`).

## Quick Start

### 1. Instant local demo (SQLite)

```bash
cargo run --bin ferrum-itsm -- --seed-demo
# Open http://127.0.0.1:8080/login
# Demo accounts: admin / Admin1234! | tech-fr / Tech1234! | req-fr / Req1234! | tech-de / Tech1234!
```

### 2. Clean production bootstrap (PostgreSQL)

```bash
export DATABASE_URL="postgres://ferrum:secret@127.0.0.1:5432/ferrum_itsm"
export FERRUM_SESSION_SECRET="$(openssl rand -hex 32)"
export FERRUM_VAULT_MASTER_KEY="$(openssl rand -hex 32)"

# Validate configuration (`--check` prints warnings and exits 0; `--check --strict` fails closed on insecure production defaults)
ferrum-itsm --config /etc/ferrum-itsm/config.toml --check --strict

# Create /root/, base roles, and an initial admin (idempotent, zero demo data)
ferrum-itsm --config /etc/ferrum-itsm/config.toml bootstrap-admin \
  --username admin --email admin@example.org

# Start server
ferrum-itsm --config /etc/ferrum-itsm/config.toml
```

### 3. Container Compose (PostgreSQL + Distroless image)

```bash
FERRUM_SESSION_SECRET="$(openssl rand -hex 32)" \
FERRUM_VAULT_MASTER_KEY="$(openssl rand -hex 32)" \
  docker compose -f deploy/compose.yml up --build
```

## Installation & Distribution Packages

Prebuilt binaries (`.deb`, `.rpm`, `.tar.gz`, `SHA256SUMS` for `x86_64` and `aarch64`) are published on [GitHub Releases](https://github.com/0xNath/ferrum-itsm/releases).

| Distribution | Package / Method | Build locally |
| --- | --- | --- |
| **Debian / Ubuntu** | `.deb` + hardened `systemd` unit | `make pkg-deb` (`deploy/build-deb.sh`) |
| **Fedora / RHEL / Rocky / openSUSE** | `.rpm` + hardened `systemd` unit | `make pkg-rpm` (`deploy/build-rpm.sh`) |
| **Arch Linux** | `PKGBUILD` + `systemd` unit | `cd deploy/packaging/arch && makepkg -si` |
| **Alpine Linux** | `APKBUILD` + OpenRC service | `deploy/packaging/alpine/APKBUILD` |
| **Container (OCI)** | Distroless non-root `Containerfile` | `make container` |
| **From source** | Rust `1.89+` (`cargo build --release --locked`) | `cargo install --path crates/ferrum-server` |

## Modules at a Glance

Every optional module can be toggled in `[modules]` (`deploy/config.example.toml`):

| Area | Crate | Key Capabilities |
| --- | --- | --- |
| **Core & HA** | `ferrum-core`, `ferrum-db` | Materialized-path entities, RBAC, OIDC+PKCE, SHA-256 audit chain, Valkey/NATS `EventBus` |
| **ITIL Tickets** | `ferrum-tickets` | Incidents/Requests/Changes, Impact×Urgency matrix, business-hours SLA (TTO/TTR), private notes, ACL-first FTS |
| **CMDB & Impact** | `ferrum-cmdb` | Typed CIs, cycle-safe BFS blast radius (`0–100`), HMAC agent ingest, Dynatrace adapter, HITL drift queue |
| **Workflows & Forms** | `ferrum-workflows` | Kahn-validated DAG engine, SVG visual designer, N-of-M approvals, change freeze/risk guard, dynamic forms, projects |
| **KB & Sovereign AI** | `ferrum-kb`, `ferrum-ai` | Versioned Markdown KB, portal deflection, local Ollama/vLLM + Sovereign Lock, ACL-before-LLM RAG, FinOps caps |
| **Vault & SIEM** | `ferrum-vault`, `ferrum-siem` | XChaCha20Poly1305 burn-after-reading secrets, 2-person break-glass, NIS2/ISO 27001/SOC 2 export, Legal Hold |
| **Blobs, Mail, Hooks** | `ferrum-blobs`, `ferrum-mail`, `ferrum-webhooks` | Local/S3 content-addressed storage, offline `SecretGuard`, TLS SMTP/IMAP threading, SSRF-guarded HMAC webhooks |

## Screenshots

### Technician Console (`/tickets`)
![Technician Console](docs/img/technician-console.png)

### Self-Service Portal (`/portal`)
![Self-Service Portal](docs/img/self-service-portal.png)

<details>
<summary>More screenshots (Ticket Detail, CMDB, Workflows, Forms, KB, FinOps, Vault, SIEM, Audit)</summary>

- **Ticket Detail & Live Timeline** (`/tickets/{id}`)  
  ![Ticket Detail](docs/img/ticket-detail.png)
- **CMDB Explorer & Blast Radius** (`/cmdb`, `/cmdb/{id}`)  
  ![CMDB Explorer](docs/img/cmdb-explorer.png)  
  ![CMDB Detail](docs/img/cmdb-detail.png)
- **DAG Workflow Designer & Dynamic Forms** (`/workflows`, `/forms`)  
  ![Workflow Designer](docs/img/workflow-designer.png)  
  ![Dynamic Forms](docs/img/forms-portal.png)
- **Knowledge Base & AI FinOps** (`/kb`, `/admin/finops`)  
  ![Knowledge Base](docs/img/kb-explorer.png)  
  ![FinOps Dashboard](docs/img/finops-dashboard.png)
- **Ephemeral Vault, SIEM Compliance & Audit Chain** (`/vault`, `/admin/siem`, `/admin/audit`)  
  ![Vault Workbench](docs/img/vault-workbench.png)  
  ![SIEM Compliance](docs/img/siem-compliance.png)  
  ![Audit Hash Chain](docs/img/audit-chain.png)

</details>

## Development

```bash
make help       # List all targets
make check      # Format, Clippy (-D warnings), tests, strict CSP & packaging checks
make run-demo   # Launch local demo instance
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for engineering invariants and pull request guidelines.

## Documentation

- [Production Operations Runbook](docs/OPERATIONS.md)
- [Architecture Decision Record](docs/ARCHITECTURE.md)
- [Security Policy](docs/SECURITY.md)
- [Long-Term Roadmap](docs/ROADMAP.md)
- [CMDB Native Agent Protocol](docs/CMDB-PROTOCOL.md)
- [Changelog](CHANGELOG.md)

## License

GNU General Public License v3.0 or later ([LICENSE](LICENSE)).

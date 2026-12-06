# Production Operations Runbook

Guide for operating, backing up, restoring, monitoring, and reverse-proxying **Ferrum ITSM** in production.

---

## 1. Pre-Flight Security & Config Validation

Always validate your configuration with `--strict` before starting or reloading a production node:

```bash
ferrum-itsm --config /etc/ferrum-itsm/config.toml --check --strict
```

`--check --strict` exits non-zero if any production warning is detected (default dev `session_secret` / `vault.master_key`, non-loopback `cookie_secure = false`, plaintext HA event bus URLs, or `allow_private_webhooks_dev = true`).

Initialize an empty database cleanly without demo data:

```bash
ferrum-itsm --config /etc/ferrum-itsm/config.toml bootstrap-admin \
  --username admin --email admin@example.org
```

---

## 2. Backup, Restore & Audit-Chain Verification

### Verify Audit Integrity Anytime

```bash
ferrum-itsm --config /etc/ferrum-itsm/config.toml verify-audit
```

Exits `0` with `Audit chain OK (entries=N, tip=<sha256>)`, or non-zero if any `audit_log` row was altered or truncated.

### SQLite + Local BlobStore Backup

```bash
ferrum-itsm --config /etc/ferrum-itsm/config.toml backup --output /var/backups/ferrum/$(date +%F-%H%M)
```

This verifies the SHA-256 `audit_log` chain, runs an atomic SQLite `VACUUM INTO` snapshot, copies `storage.local_path`, and writes `MANIFEST.json` with SHA-256 digests.

**Restore (SQLite):**

```bash
systemctl stop ferrum-itsm
cp /var/backups/ferrum/<snapshot>/ferrum-itsm.db /var/lib/ferrum-itsm/ferrum-itsm.db
rsync -a /var/backups/ferrum/<snapshot>/blobs/ /var/lib/ferrum-itsm/blobs/
ferrum-itsm --config /etc/ferrum-itsm/config.toml verify-audit
systemctl start ferrum-itsm
```

### PostgreSQL 16+ Backup & Restore

```bash
# 1. Verify audit chain and snapshot local blobs + MANIFEST.json
ferrum-itsm --config /etc/ferrum-itsm/config.toml backup --output /var/backups/ferrum/$(date +%F-%H%M)

# 2. Consistent PostgreSQL dump
pg_dump --format=custom --no-owner --file=/var/backups/ferrum/$(date +%F-%H%M)/ferrum-itsm.pgdump "$DATABASE_URL"
```

*(If `[storage] backend = "s3"`, sync your S3/MinIO bucket with object versioning or `mc mirror` alongside the `pg_dump`.)*

**Restore (PostgreSQL):**

```bash
systemctl stop ferrum-itsm
pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_URL" /var/backups/ferrum/<snapshot>/ferrum-itsm.pgdump
ferrum-itsm --config /etc/ferrum-itsm/config.toml verify-audit
systemctl start ferrum-itsm
```

---

## 3. Observability, Structured Logging & Graceful Drain

- **Structured JSON logs** (for Loki, OpenSearch, Splunk, Dynatrace):
  Set `log_format = "json"` under `[server]` or `export FERRUM_LOG_FORMAT=json`.
- **Health & Metrics**:
  - `GET /healthz` — liveness (`200 OK`)
  - `GET /readyz` — readiness + DB ping (`200 OK`, or `503` during draining/DB outage)
  - `GET /metrics` — Prometheus counters, active `/ws` gauge, and HTTP latency histograms (`ferrum_http_request_duration_seconds`)
- **Zero-Downtime Restarts**:
  Sending `SIGTERM` triggers `draining = true`: `/readyz` flips to `503`, new `/ws` upgrades return `503`, and active `/ws` clients receive WebSocket `Close(1001, "server shutting down")` so browsers reconnect cleanly after the new instance is ready.

---

## 4. Reverse Proxy Examples (TLS + WebSockets + BREACH-Safe Compression)

`ferrum-itsm` compresses embedded `/static/*` assets (`gzip`/`br`) automatically while leaving dynamic HTML/API uncompressed by default (`[server] compression = false`) to mitigate BREACH side-channel attacks over TLS.

### Caddy

```caddyfile
itsm.example.org {
    reverse_proxy 127.0.0.1:8080
}
```

### nginx

```nginx
server {
    listen 443 ssl http2;
    server_name itsm.example.org;

    # TLS config omitted; set server.cookie_secure = true in config.toml
    client_max_body_size 12m;

    location /ws {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

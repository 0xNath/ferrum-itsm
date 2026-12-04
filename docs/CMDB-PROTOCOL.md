# Ferrum CMDB Native Agent Protocol (`POST /api/v1/cmdb/ingest`)

This document specifies the canonical wire contract between **`glpi-agent-rs`** (in native Ferrum mode) and **`ferrum-itsm`** (`v0.3.0+`) for authenticated, tamper-resistant live telemetry ingestion into `ferrum-cmdb`.

---

## 1. Endpoint & Transport

- **Method & Path**: `POST /api/v1/cmdb/ingest`
- **Content-Type**: `application/json`
- **Transport**: HTTPS strongly recommended in production (behind TLS-terminating reverse proxy).
- **Module Gate**: Requires `[modules] cmdb = true` and `[cmdb.agent_ingest] enabled = true` in `config.toml`. Returns `404 Not Found` if CMDB is disabled, or `503 Service Unavailable` if agent ingestion is not enabled.

---

## 2. Authentication & Anti-Replay (HMAC-SHA256)

Every request MUST include two headers:

| Header | Format | Description |
|---|---|---|
| `X-Ferrum-Agent-Timestamp` | Unix epoch seconds (ASCII integer, e.g. `1764835200`) | Timestamp when the agent signed the request. Must be within `±max_skew_secs` (default **300 seconds**) of server UTC time. |
| `X-Ferrum-Agent-Signature` | Lowercase hex HMAC-SHA256 (optional `sha256=` prefix accepted) | `HMAC-SHA256(secret, "{timestamp}.{raw_http_body}")` |

### Signing Algorithm

1. Serialize the JSON payload to exact UTF-8 bytes `raw_body`.
2. Obtain current UTC Unix timestamp in seconds as decimal ASCII string `ts`.
3. Compute `mac = HMAC-SHA256(key = secret_bytes, message = ts + "." + raw_body)`.
4. Hex-encode `mac` in lowercase and send as `X-Ferrum-Agent-Signature`.
5. The server verifies the timestamp window (`|now - ts| <= 300`) and compares the MAC in **constant time** (`subtle::ConstantTimeEq`).

Any invalid/missing timestamp, expired replay window, or mismatched signature returns **`401 Unauthorized`**.

---

## 3. Canonical JSON Payload (`AgentTelemetryPayload`)

```json
{
  "agent_id": "glpi-agent-rs-par-01",
  "hostname": "prd-db-01",
  "fqdn": "prd-db-01.fr.corp.local",
  "serial": "SRV-FR-88412",
  "os_name": "Debian",
  "os_version": "12.9",
  "cpu_cores": 16,
  "memory_mb": 131072,
  "ip_addresses": ["10.10.1.10"],
  "listening_ports": [5432, 6432, 9100],
  "storage_summary": "4 TB NVMe RAID-10",
  "container_runtime": "podman 4.9",
  "cert_alerts": [],
  "tags": ["postgres", "tier-0"],
  "observed_at": "2026-12-04T07:30:00Z"
}
```

### Field Reference

| Field | JSON Type | Required | Notes |
|---|---|---|---|
| `agent_id` | `string` | Yes | Stable unique identifier of the agent instance. |
| `hostname` | `string` | Yes | Non-empty host name (used as CI display name). |
| `fqdn` | `string \| null` | No | Preferred correlation key (`external_key`, lowercased). |
| `serial` | `string \| null` | No | Fallback correlation key if `fqdn` is absent. |
| `os_name` | `string \| null` | No | Operating system name (e.g. `Debian`, `Ubuntu`, `Windows Server`). |
| `os_version` | `string \| null` | No | OS version string. |
| `cpu_cores` | `integer \| null` | No | Logical CPU core count. |
| `memory_mb` | `integer \| null` | No | Total RAM in MiB. |
| `ip_addresses` | `string[]` | No (default `[]`) | Sorted and deduplicated server-side. |
| `listening_ports` | `integer[]` (`u16`) | No (default `[]`) | Sorted, deduplicated, and stored as string list for schema parity. |
| `storage_summary` | `string \| null` | No | Human-readable disk/RAID summary. |
| `container_runtime` | `string \| null` | No | Detected runtime (`podman`, `docker`, `containerd`, etc.). |
| `cert_alerts` | `string[]` | No (default `[]`) | Expiring/invalid local TLS certificate notices. |
| `tags` | `string[]` | No (default `[]`) | Free-form operational tags. |
| `observed_at` | RFC 3339 timestamp | Yes | UTC timestamp when telemetry was collected. |

---

## 4. Correlation, Drift Classification & Zero Blind Deletes

1. **Entity Mapping**: The payload is scoped to `[cmdb.agent_ingest].default_entity_path` (e.g. `/root/corp/fr/`).
2. **External Key**: Derived deterministically as `fqdn` (lowercased) → `serial` → `hostname` (lowercased).
3. **Drift Classification** (respecting `[cmdb].ignored_fields`):
   - **No matching CI in entity** → `ShadowIt` finding with HITL proposal `CreateCi`.
   - **Matching CI with diverged attributes** → `last_seen_at` is refreshed AND an `AttributeDrift` finding with HITL proposal `UpdateAttributes` is created.
   - **Matching CI with identical attributes** → `InSync`, `last_seen_at` refreshed, no drift finding created.
4. **Zero Blind Deletes**: Ingestion NEVER deletes or silently overwrites CI attributes. Operators with `cmdb:reconcile` explicitly approve or dismiss proposals in `/cmdb` or via `POST /api/v1/cmdb/drift/{id}/reconcile`, and every action is sealed in the SHA-256 audit hash chain (`cmdb.agent_ingested`, `cmdb.drift_reconciled`).

---

## 5. Response (`200 OK`)

```json
{
  "entity_path": "/root/corp/fr/",
  "external_key": "prd-db-01.fr.corp.local",
  "drift_kind": "AttributeDrift",
  "ci_id": "a4f72c08-ed9b-4a4c-9fa2-bfcdf5f3cec3",
  "finding_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7"
}
```

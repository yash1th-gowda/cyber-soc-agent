# CYBER-SOC AGENT

An AI-assisted security incident **detection, correlation, investigation, and response-simulation** system
(student mini-project). The AI is a decision-support layer over deterministic security logic; it is not an
autonomous SOC and does not replace analysts.

```
events -> validation -> detection rules (+ anomaly signal) -> alerts -> correlation -> incident
       -> timeline / attack chain / MITRE / risk -> retrieval + triage summary
       -> HUMAN review / recommendations -> HUMAN approval -> SIMULATED response -> report -> audit trail
```

**Every response action requires explicit human approval and is simulation-only.** No code path touches a real
network, host, firewall, or identity provider (enforced by a static test).

## Implemented capabilities
- JSON event ingestion with validation; duplicate-ID integrity checks; tolerant of unknown fields
- **Windows Security Event Log adapter**: converts Event IDs 4624 (successful logon) and 4625
  (failed logon) from the Windows Security channel into canonical events with account,
  source IP, host, logon type, and raw event data preserved. Uses the existing Windows
  Security event parser and alert normalization layer.
- 7 deterministic detections: brute force, credential compromise, suspicious PowerShell, credential dumping,
  privilege escalation, suspicious external connection, lateral movement (each cites its evidence event IDs)
- IsolationForest anomaly **signal** (secondary only; reports `demo_mode` when too little data)
- Time-window + shared-entity correlation (window measured on event timestamps)
- Incident timeline, attack chain, deterministic ATT&CK candidate mapping (detected vs suspected; analyst validation required), 0-100 risk score
- One evidence-grounded investigation agent (mock provider by default)
- Deterministic mitigation recommendations -> approve/reject -> simulated response
- Markdown + JSON reports; audit log of system and human actions; SOC dashboard
- 6 synthetic scenarios, including one benign false-positive check

## Not implemented
By design/scope: authentication/RBAC, real RAG (embedding models / vector DB), attack-graph UI, WebSocket live feed, real LLM call, real response actions. `OpenAIProvider` is an unimplemented, untested extension point that fails closed. Playbook retrieval is keyword/similarity based (no embeddings, no network).

## Run
```bash
pip install -r requirements.txt
python -m backend.api.app            # http://127.0.0.1:5000  (binds localhost; no auth!)
python3 scripts/replay.py --list
python3 scripts/replay.py --scenario credential_compromise --db cyber_soc.db   # same DB as the server -> visible in dashboard
python3 scripts/replay.py --all

Demo flow:
```bash
# 1. Start the server
python -m backend.api.app
# 2. Ingest a scenario into the running server (credential compromise primary demo)
python3 - <<'PY'
import json, urllib.request as u
ev = json.load(open("data/scenarios/02_credential_compromise.json"))["events"]
u.urlopen(u.Request("http://127.0.0.1:5000/events/upload", json.dumps({"events": ev}).encode(), {"Content-Type": "application/json"}))
PY
# 3. Open http://127.0.0.1:5000 in a browser, click "Triage" on an incident to see
#    its evidence-grounded summary, retrieved playbook citations, and prioritized
#    recommendations; or:
# 4. Get a triage summary via API:
# curl http://127.0.0.1:5000/incidents/<incident_id>/triage
```
python -m unittest discover -s tests -p "test_*.py"  # dependency-light test runner
```
Triage example (`GET /incidents/{id}/triage`) returns: evidence event descriptions, retrieved
playbook chunks with stable citations, prioritized recommendations (each `requires_approval: true`),
an explainable summary, and confidence/rationale.

Or load a scenario into a running server:
```python
import json, urllib.request as u
ev = json.load(open("data/scenarios/02_credential_compromise.json"))["events"]
u.urlopen(u.Request("http://127.0.0.1:5000/events/upload", json.dumps({"events": ev}).encode(), {"Content-Type": "application/json"}))
```
Config via env (`.env.example`): `LLM_PROVIDER=mock`, `DB_PATH`, `PORT`, `HOST`, `FLASK_DEBUG` (off by default),
`SOC_PLAYBOOK_DIR` (default `docs/playbooks`), and `DEMO_RESET_ENABLED` (off by default). JSON requests are limited to
1 MiB. The destructive `POST /demo/reset` route returns 404 unless `DEMO_RESET_ENABLED=1` is explicitly set.

## API
`POST /events`, `POST /events/upload`, `GET /events|/alerts|/incidents`, `GET /incidents/{id}[/timeline|/evidence|/mitre|/risk|/triage]`,
`POST /incidents/{id}/investigate`, `POST /incidents/{id}/actions` (`{"recommendation_index": n}`),
`POST /actions/{id}/approve|reject`, `GET /reports/{id}?format=markdown|json`, `GET /dashboard/summary`, `GET /audit`, `GET /health`. `POST /demo/reset` is disabled by default and intended only for disposable local demo data.
Errors are JSON; 409 for duplicate/conflicting state, 422 validation, 413 oversized request, 400 malformed request; stack traces are never returned.

## Windows Security Event Integration

The project includes a Windows Security Event Log adapter (`backend/ingestion/windows_adapter.py`)
that converts Windows Security channel Event IDs 4624 (successful logon) and 4625 (failed logon)
into canonical SecurityEvents. The adapter uses the existing Windows Security event parser
(`backend/ingestion/windows_security_collector.py`) to parse XML and the alert normalization
layer to validate and normalize the output.

**Supported event shapes:**
- Event ID 4624 (successful logon) with Logon Types 2 (interactive), 3 (network), 10 (remote interactive)
- Event ID 4625 (failed logon) with Logon Types 2, 3, 10
- Only events from the "Security" channel with provider "Microsoft-Windows-Security-Auditing"

**Preserved fields:**
- Account (`TargetUserName` → `username`)
- Source IP (`IpAddress` → `source_ip`)
- Host (`Computer` → `hostname`)
- Logon type (`LogonType` → `raw_event.logon_type`)
- Process (`ProcessName` → `process`)
- Source event ID (`EventID` → `raw_event.windows_event_id`)
- Record ID (`EventRecordID` → `raw_event.record_id`)
- Provider (`Provider/@Name` → `raw_event.provider`)
- Full raw XML preserved under `raw_event.xml`

**Limitations:**
- Service logons (LogonType 5), batch, unlock, and other logon types are ignored
- Non-Security channel events are rejected
- Non-Microsoft-Windows-Security-Auditing providers are rejected
- No XML ingestion endpoint is exposed; use `scripts/replay.py` with custom events or
  extend the API with a dedicated endpoint for production use
- Severity defaults to "informational" (Windows events have no inherent severity)

**Usage:**
```python
from backend.ingestion.windows_adapter import adapt_windows_security_event

xml = "<Event>...</Event>"  # Raw Windows Security event XML
event = adapt_windows_security_event(xml)
if event:
    # event is a canonical SecurityEvent dict ready for ingestion
    pipeline.ingest_event(event)
```

## Windows Security Event XML Ingestion Endpoint (`POST /events/windows`)

The `POST /events/windows` endpoint accepts Windows Security event XML (Event IDs 4624/4625) directly
via HTTP. It uses the same adapter and normalization pipeline as the Python API.

**Request formats:**

*Raw XML (Content-Type: `application/xml` or `text/xml`):*
```bash
curl -X POST http://127.0.0.1:5000/events/windows \
  -H "Content-Type: application/xml" \
  -d '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"/>
      <EventID>4624</EventID>
      <TimeCreated SystemTime="2026-11-21T11:00:00.0000000Z"/>
      <EventRecordID>1002</EventRecordID>
      <Channel>Security</Channel>
      <Computer>TEST-PC</Computer>
    </System>
    <EventData>
      <Data Name="TargetUserName">admin</Data>
      <Data Name="LogonType">2</Data>
      <Data Name="IpAddress">192.168.1.11</Data>
      <Data Name="ProcessName">C:\Windows\System32\test.exe</Data>
    </EventData>
  </Event>'
```

*JSON with `xml` field (Content-Type: `application/json`):*
```bash
curl -X POST http://127.0.0.1:5000/events/windows \
  -H "Content-Type: application/json" \
  -d '{"xml": "<Event>...</Event>"}'
```

*JSON with `events` array (multiple events):*
```bash
curl -X POST http://127.0.0.1:5000/events/windows \
  -H "Content-Type: application/json" \
  -d '{"events": ["<Event>...</Event>", "<Event>...</Event>"]}'
```

**Supported Windows event IDs and logon types:**
- Event ID 4624 (successful logon) — Logon Types 2 (interactive), 3 (network), 10 (remote interactive)
- Event ID 4625 (failed logon) — Logon Types 2, 3, 10
- Must be from the "Security" channel with provider "Microsoft-Windows-Security-Auditing"

**Response fields (JSON):**
```json
{
  "ingested": 1,
  "unsupported": 0,
  "parse_errors": [],
  "validation_errors": [],
  "events": [
    {
      "event_id": "evt_...",
      "event_type": "login_success",
      "severity": "informational"
    }
  ],
  "alerts": 0
}
```

**Error codes:**
- `201` — At least one event ingested successfully
- `200` — No events ingested, no errors (e.g., all events had unsupported logon types)
- `400` — Malformed XML (raw XML body), empty XML body, invalid JSON, no XML records provided, or oversized request
- `413` — Request body exceeds 1 MiB limit
- `415` — Unsupported media type (must be `application/xml`, `text/xml`, or `application/json`)
- `422` — Malformed XML in JSON body, or validation errors during normalization

**Limitations:**
- Service logons (LogonType 5), batch, unlock, and other logon types are ignored (counted in `unsupported`)
- Non-Security channel events are rejected
- Non-Microsoft-Windows-Security-Auditing providers are rejected
- Severity defaults to "informational" (Windows events have no inherent severity)
- No authentication; do not expose to untrusted callers or the public internet
- Request body capped at 1 MiB (not a substitute for authentication or rate limiting)

## Architecture status (stated plainly)
Preferred stack was FastAPI + PostgreSQL/SQLAlchemy + Pydantic. The build sandbox had **no network access**, so the
project uses **Flask + stdlib sqlite3 + validated dataclasses**. This is deliberate and documented; migration is future work.

## Security model and limitations
- **No authentication/RBAC. Do not expose to untrusted callers or the public internet.** `approved_by` is an unverified free-text field.
- Prompt injection: log text is data; the default provider never calls an LLM. The OpenAI prompt boundary is a design, unverified.
- Dashboard escapes all event/human-derived text (`esc()`); verified by static tests and inspection, not a browser test.
- Evaluated on 6 hand-built synthetic scenarios; this is **not** real-world accuracy. See `docs/evaluation.md`.
- Anomaly detector runs in demo mode on every bundled scenario (1 entity each).
- Incident confidence is the mean of alert confidences (can understate multi-stage incidents).
- JSON request bodies are capped at 1 MiB; this is not a substitute for authentication or rate limiting.
- SQLite + one locked connection: demo scale only; no rate limiting.

## Contributing and security
See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, testing, and pull-request guidance. See [SECURITY.md](SECURITY.md) for safe-use boundaries and vulnerability reporting.

## Docs
`docs/architecture.md`, `docs/evaluation.md`, `docs/security.md`, `docs/engineering_report.md`,
`docs/sample_incident_report.md` (generated by the live run), `docs/reference-audit/` (audit of the 8 reference repos).

# Backend API contract

The dashboard connects to the FastAPI service on port 8000. Requests to the
admin lab endpoints require an app JWT in `Authorization: Bearer <token>`.
Lab authorization is checked against `ADMIN_EMAILS` for every request; a
frontend role badge or hidden control is not an authorization boundary.

## Public endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Backend health check; returns `{"status":"ok"}`. |
| `POST` | `/auth/google` | Verify a Google credential and issue an app JWT. |
| `POST` | `/auth/dev` | Local development sign-in; registered only when both `AUTH_MODE=mock` and `ENVIRONMENT=local` are set. |
| `GET` | `/ws?token=<app-jwt>` | Authenticated event stream. Invalid or missing tokens are closed with WebSocket code `4401`. |

Each WebSocket message is a JSON risk event with `flow_id`, `timestamp`,
`risk_level`, `final_score`, `source`, and optional `src_ip`, `dst_ip`, and
`protocol`. Admin streams also include `model_breakdown` and
`attack_category`; these fields are omitted from regular-user payloads.
`source` is `replay`, `live`, or `pcap`; live and playback scores are rolling
flagged-window shares, not per-flow scores. Replay `attack_category` is dataset
ground truth, not a model prediction. Stream roles are recalculated from the
verified token email and `ADMIN_EMAILS`, not trusted from a token role claim.

## Admin-only isolated-lab endpoints

These operations accept no caller-provided interface, namespace, command, or
traffic target. The root helper and its five fixed actions must be installed
manually as described in `docs/RUN_LIVE.md`.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/admin/lab/status` | Read helper, namespace, capture, and engine status. |
| `POST` | `/api/admin/lab/up` | Start the fixed isolated lab. |
| `POST` | `/api/admin/lab/down` | Stop capture and tear down the isolated lab. |
| `POST` | `/api/admin/lab/capture/start` | Start fixed-interface capture and attach live scoring. |
| `POST` | `/api/admin/lab/capture/stop` | Stop capture and restore the configured default event source. |

Status returns `helper_installed`, `privileges_ready`, `lab_up`,
`capture_running`, `engine_mode`, and an optional operator-facing `message`.
Missing helper or sudo authorization is reported in status; action failures use
HTTP error responses. Traffic generation remains CLI-only.
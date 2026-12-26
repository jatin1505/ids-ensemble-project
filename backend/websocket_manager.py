"""
WebSocket connection management.

Two things live here:
1. ConnectionManager -- tracks which dashboard clients are currently
   connected, so we can push a new result to all of them at once.
2. The /ws route -- what happens when a client connects.

backend/replay_engine.py owns "where results come from": it's started
as a background task by backend/main.py's lifespan handler (not from
this file) and calls manager.broadcast(event) directly, once per
replayed flow. This file only owns "how to talk to connected clients."
The /ws route below just accepts a connection and blocks, keeping it
open until the client disconnects -- it does not generate any events
itself.

FIX (was previously wrong): this file used to contain a Phase-0
placeholder (_make_dummy_event()) that the /ws loop called every 2
seconds, forever -- including a stale "lstm" key in model_breakdown
left over from before the LSTM->GMM swap. That loop ran unconditionally
regardless of whether replay_engine.py / model_runtime.py were wired
up, so it was silently masking the fact that real data was never
reaching the dashboard. Both the dummy generator and the loop that
called it are removed; broadcasting is now driven entirely by
replay_engine.py's own async loop calling manager.broadcast().
"""

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from shared.schemas import RiskEvent

router = APIRouter()


class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []
        self.connection_roles: dict[WebSocket, str] = {}

    async def connect(self, websocket: WebSocket, role: str = "user"):
        await websocket.accept()
        self.active_connections.append(websocket)
        self.connection_roles[websocket] = role

    def disconnect(self, websocket: WebSocket):
        # Guard the removal: broadcast() below can already have dropped
        # a dead connection before this gets called a second time from
        # the except block. Without this check, the second call raises
        # ValueError.
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)
        self.connection_roles.pop(websocket, None)

    async def broadcast(self, event: RiskEvent):
        dead_connections = []
        for connection in self.active_connections:
            try:
                role = self.connection_roles.get(connection, "user")
                excluded = None if role == "admin" else {"model_breakdown", "attack_category"}
                message = event.model_dump_json(exclude=excluded)
                await connection.send_text(message)
            except Exception:
                # A client can vanish between us listing connections and
                # actually sending to them. Don't let one dead client
                # break the broadcast for everyone else -- just mark it
                # for cleanup and move on.
                dead_connections.append(connection)
        for connection in dead_connections:
            self.disconnect(connection)


manager = ConnectionManager()


WS_UNAUTHORIZED = 4401   # the close code frontend/dashboard.html expects for a rejected token


def _token_claims(token: str | None) -> dict | None:
    """Return verified app-token claims, or None when the token is invalid."""
    if not token:
        return None
    from backend.auth import verify_app_token
    try:
        claims = verify_app_token(token)
    except Exception:
        return None
    return claims if isinstance(claims, dict) else None


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    # Reject a missing or invalid login token BEFORE registering the connection. The dashboard
    # already sends ?token=... and shows its sign-in screen on code 4401. Without this check
    # anyone who could reach the server could read the live stream.
    claims = _token_claims(websocket.query_params.get("token"))
    if claims is None:
        await websocket.accept()
        await websocket.close(code=WS_UNAUTHORIZED)
        return
    email = claims.get("email")
    from backend.auth import role_for_email
    role = role_for_email(email) if isinstance(email, str) else "user"
    await manager.connect(websocket, role)
    try:
        # The dashboard isn't expected to send us anything -- this just
        # blocks here so the connection stays registered, and so we
        # find out the MOMENT the client disconnects (tab closed, dev
        # server restarted, etc.) via WebSocketDisconnect, instead of
        # only discovering it later when broadcast() tries to send to a
        # dead socket and fails.
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
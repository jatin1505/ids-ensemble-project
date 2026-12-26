"""
tests/test_websocket_auth.py

The /ws stream must refuse a connection that has no valid app login token (backend/auth.py).
The dashboard already sends ?token=... and shows its sign-in screen when the server closes with
code 4401; until this check existed, the server accepted anyone.

    python -m pytest tests/test_websocket_auth.py
"""
import os
import time
import asyncio
import json

# backend.auth reads this when it is first imported, so it must be set first.
os.environ.setdefault("APP_JWT_SECRET", "test-secret-for-the-websocket-auth-test-0123456789")

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.websocket_manager import ConnectionManager, WS_UNAUTHORIZED, manager, router
from shared.schemas import RiskEvent

SECRET = os.environ["APP_JWT_SECRET"]


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def token(secret=SECRET, expires_in=3600, email=None, role=None):
    claims = {"sub": "tester", "exp": int(time.time()) + expires_in}
    if email is not None:
        claims["email"] = email
    if role is not None:
        claims["role"] = role
    return jwt.encode(claims, secret, algorithm="HS256")


def closed_with(client, url):
    with client.websocket_connect(url) as ws:
        message = ws.receive()
    return message["type"], message.get("code")


def test_a_connection_without_a_token_is_closed_with_4401(client):
    assert closed_with(client, "/ws") == ("websocket.close", WS_UNAUTHORIZED)
    assert WS_UNAUTHORIZED == 4401


def test_a_garbage_token_is_closed_with_4401(client):
    assert closed_with(client, "/ws?token=not-a-jwt") == ("websocket.close", 4401)


def test_a_token_signed_with_the_wrong_secret_is_rejected(client):
    assert closed_with(client, f"/ws?token={token(secret='another-secret-entirely-0123456789abcdef')}") == (
        "websocket.close", 4401)


def test_an_expired_token_is_rejected(client):
    assert closed_with(client, f"/ws?token={token(expires_in=-60)}") == ("websocket.close", 4401)


def test_a_valid_token_is_accepted_and_registered(client):
    before = len(manager.active_connections)
    with client.websocket_connect(f"/ws?token={token()}"):
        assert len(manager.active_connections) == before + 1
    assert len(manager.active_connections) == before


def test_rejected_connections_are_never_registered(client):
    before = len(manager.active_connections)
    closed_with(client, "/ws?token=bad")
    assert len(manager.active_connections) == before


def test_websocket_role_is_rechecked_from_the_allowlisted_email(client, monkeypatch):
    from backend import auth

    monkeypatch.setattr(auth, "ADMIN_EMAILS", {"admin@example.com"})
    before = len(manager.active_connections)
    admin_token = token(email="admin@example.com", role="user")
    with client.websocket_connect(f"/ws?token={admin_token}"):
        connection = manager.active_connections[-1]
        assert manager.connection_roles[connection] == "admin"
    assert len(manager.active_connections) == before


def test_broadcast_hides_model_internals_and_labels_from_regular_users():
    class FakeWebSocket:
        def __init__(self):
            self.messages = []

        async def accept(self):
            pass

        async def send_text(self, message):
            self.messages.append(message)

    async def run():
        connections = ConnectionManager()
        admin, user = FakeWebSocket(), FakeWebSocket()
        await connections.connect(admin, "admin")
        await connections.connect(user, "user")
        event = RiskEvent(
            flow_id="flow-1",
            timestamp=1.0,
            risk_level="High",
            final_score=0.8,
            model_breakdown={"isolation_forest": 0.8, "autoencoder": 0.7, "gmm": 0.9},
            attack_category="DDoS-SYN_Flood",
        )

        await connections.broadcast(event)
        admin_payload = json.loads(admin.messages[0])
        user_payload = json.loads(user.messages[0])
        assert "model_breakdown" in admin_payload
        assert admin_payload["attack_category"] == "DDoS-SYN_Flood"
        assert "model_breakdown" not in user_payload
        assert "attack_category" not in user_payload
        assert user_payload["final_score"] == 0.8

    asyncio.run(run())

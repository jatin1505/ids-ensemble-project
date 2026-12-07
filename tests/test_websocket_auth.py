"""
tests/test_websocket_auth.py

The /ws stream must refuse a connection that has no valid app login token (backend/auth.py).
The dashboard already sends ?token=... and shows its sign-in screen when the server closes with
code 4401; until this check existed, the server accepted anyone.

    python -m pytest tests/test_websocket_auth.py
"""
import os
import time

# backend.auth reads this when it is first imported, so it must be set first.
os.environ.setdefault("APP_JWT_SECRET", "test-secret-for-the-websocket-auth-test-0123456789")

import jwt
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.websocket_manager import WS_UNAUTHORIZED, manager, router

SECRET = os.environ["APP_JWT_SECRET"]


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def token(secret=SECRET, expires_in=3600):
    return jwt.encode({"sub": "tester", "exp": int(time.time()) + expires_in}, secret, algorithm="HS256")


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

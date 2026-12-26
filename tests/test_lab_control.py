import asyncio
import json
import os

os.environ.setdefault("APP_JWT_SECRET", "test-secret-for-isolated-lab-controls-0123456789")

import pytest
from fastapi import HTTPException

from backend import auth
from backend.engine_controller import EngineController
from backend.lab_control import IsolatedLabController, LabControlError
from backend.lab_routes import require_admin


def test_lab_routes_require_a_bearer_token():
    with pytest.raises(HTTPException) as error:
        require_admin(None)
    assert error.value.status_code == 401


def test_lab_authorization_uses_the_email_allowlist_not_the_token_role(monkeypatch):
    monkeypatch.setattr(auth, "verify_app_token", lambda _: {"email": "member@example.com", "role": "admin"})
    monkeypatch.setattr(auth, "role_for_email", lambda _: "user")

    with pytest.raises(HTTPException) as error:
        require_admin("Bearer validly-signed-token")
    assert error.value.status_code == 403


def test_admin_authorization_accepts_an_allowlisted_email(monkeypatch):
    monkeypatch.setattr(auth, "verify_app_token", lambda _: {"email": "admin@example.com", "role": "user"})
    monkeypatch.setattr(auth, "role_for_email", lambda _: "admin")

    assert require_admin("Bearer validly-signed-token") == "admin@example.com"


def test_start_capture_rolls_back_when_live_scoring_fails(monkeypatch, tmp_path):
    helper = tmp_path / "ids-ensemble-labctl"
    helper.touch()
    monkeypatch.setattr("backend.lab_control.HELPER_PATH", helper)

    class Engine:
        mode = "replay"

        async def start_live(self):
            raise RuntimeError("model runtime failed")

        async def restore_default(self):
            self.mode = "replay"

    controller = IsolatedLabController(Engine())
    actions = []

    async def invoke(action, timeout=15):
        actions.append(action)
        if action == "status":
            return json.dumps({"lab_up": True, "capture_running": False})
        return ""

    controller._invoke = invoke
    with pytest.raises(LabControlError, match="Could not start live scoring: model runtime failed"):
        asyncio.run(controller.start_capture())

    assert actions == ["status", "capture-start", "capture-stop"]
    assert controller._capture_started_here is False
    assert controller.engine.mode == "replay"


def test_engine_can_switch_modes_after_a_previous_engine_task_failed():
    async def run():
        controller = EngineController()

        async def failed_engine():
            raise RuntimeError("replay data unavailable")

        task = asyncio.create_task(failed_engine())
        await asyncio.sleep(0)
        controller.task = task
        controller.mode = "replay"

        await controller._stop_current()
        assert controller.task is None

    asyncio.run(run())

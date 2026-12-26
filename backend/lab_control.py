"""Admin-controlled lifecycle for the fixed local isolated-lab capture."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

HELPER_PATH = Path("/usr/local/sbin/ids-ensemble-labctl")


class LabControlError(RuntimeError):
    def __init__(self, detail: str, status_code: int = 503):
        super().__init__(detail)
        self.status_code = status_code


class IsolatedLabController:
    def __init__(self, engine_controller):
        self.engine = engine_controller
        self._operation_lock = asyncio.Lock()
        self._capture_started_here = False

    async def _invoke(self, action: str, timeout: float = 15) -> str:
        if not HELPER_PATH.is_file():
            raise LabControlError(
                "Restricted lab controls are not installed. Prepare the lab, then run "
                "`sudo bash lab/install_dashboard_helper.sh` from the project root."
            )
        try:
            process = await asyncio.create_subprocess_exec(
                "sudo",
                "-n",
                str(HELPER_PATH),
                action,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            output, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            process.kill()
            await process.wait()
            raise LabControlError(f"Lab command {action} timed out.") from exc
        except OSError as exc:
            raise LabControlError(f"Could not run the restricted lab helper: {exc}") from exc

        text = output.decode(errors="replace").strip()
        if process.returncode != 0:
            raise LabControlError(
                text or f"Restricted lab command {action} failed with exit code {process.returncode}.",
                status_code=409 if action in {"lab-up", "capture-start"} else 500,
            )
        return text

    async def status(self) -> dict:
        status = {
            "helper_installed": HELPER_PATH.is_file(),
            "privileges_ready": False,
            "lab_up": False,
            "capture_running": False,
            "engine_mode": self.engine.mode or "stopped",
            "message": None,
        }
        if not status["helper_installed"]:
            status["message"] = (
                "Prepare the isolated lab with `bash lab/lab_setup.sh`, then install the "
                "restricted controls with `sudo bash lab/install_dashboard_helper.sh`."
            )
            return status
        try:
            output = await self._invoke("status")
            helper_state = json.loads(output)
        except (LabControlError, json.JSONDecodeError) as exc:
            status["message"] = str(exc)
            return status
        status.update(
            privileges_ready=True,
            lab_up=bool(helper_state.get("lab_up")),
            capture_running=bool(helper_state.get("capture_running")),
            engine_mode=self.engine.mode or "stopped",
        )
        if status["capture_running"] and status["engine_mode"] != "live":
            status["message"] = "A capture process is active, but the live scoring engine is not attached."
        return status

    async def start_lab(self) -> dict:
        async with self._operation_lock:
            state = await self.status()
            if not state["privileges_ready"]:
                raise LabControlError(state["message"] or "Lab controls are not ready.")
            if state["lab_up"]:
                return state
            await self._invoke("lab-up", timeout=120)
            return await self.status()

    async def stop_lab(self) -> dict:
        async with self._operation_lock:
            await self._invoke("lab-down", timeout=45)
            self._capture_started_here = False
            await self.engine.restore_default()
            return await self.status()

    async def start_capture(self) -> dict:
        async with self._operation_lock:
            state = await self.status()
            if not state["privileges_ready"]:
                raise LabControlError(state["message"] or "Lab controls are not ready.")
            if not state["lab_up"]:
                raise LabControlError("Start the isolated lab before starting packet capture.", 409)
            started_here = not state["capture_running"]
            if started_here:
                await self._invoke("capture-start")
                self._capture_started_here = True
            try:
                await self.engine.start_live()
            except Exception as exc:
                rollback_errors = []
                if started_here:
                    try:
                        await self._invoke("capture-stop")
                    except Exception as rollback_exc:
                        rollback_errors.append(f"capture cleanup failed: {rollback_exc}")
                    else:
                        self._capture_started_here = False
                try:
                    await self.engine.restore_default()
                except Exception as rollback_exc:
                    rollback_errors.append(f"engine restore failed: {rollback_exc}")
                detail = f"Could not start live scoring: {exc}"
                if rollback_errors:
                    detail += f"; {'; '.join(rollback_errors)}"
                raise LabControlError(detail) from exc
            return await self.status()

    async def stop_capture(self) -> dict:
        async with self._operation_lock:
            await self._invoke("capture-stop")
            self._capture_started_here = False
            await self.engine.restore_default()
            return await self.status()

    async def shutdown(self) -> None:
        if self._capture_started_here:
            try:
                await self._invoke("capture-stop")
            except LabControlError as exc:
                print(f"[lab] could not stop capture during shutdown: {exc}")
            self._capture_started_here = False

"""Server-authorized endpoints for the local isolated-lab controls."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, Request

from backend import auth
from backend.lab_control import LabControlError

router = APIRouter(prefix="/api/admin/lab", tags=["isolated lab"])


def require_admin(authorization: str | None = Header(default=None)) -> str:
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(status_code=401, detail="Admin sign-in is required.")
    try:
        claims = auth.verify_app_token(token)
    except Exception:
        raise HTTPException(status_code=401, detail="Your session is invalid or expired.")
    email = claims.get("email")
    if not isinstance(email, str) or auth.role_for_email(email) != "admin":
        raise HTTPException(status_code=403, detail="Isolated-lab controls are admin-only.")
    return email


async def _call(request: Request, method: str) -> dict:
    controller = request.app.state.isolated_lab_controller
    try:
        return await getattr(controller, method)()
    except LabControlError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.get("/status")
async def lab_status(request: Request, _: str = Depends(require_admin)):
    return await _call(request, "status")


@router.post("/up")
async def lab_up(request: Request, _: str = Depends(require_admin)):
    return await _call(request, "start_lab")


@router.post("/down")
async def lab_down(request: Request, _: str = Depends(require_admin)):
    return await _call(request, "stop_lab")


@router.post("/capture/start")
async def capture_start(request: Request, _: str = Depends(require_admin)):
    return await _call(request, "start_capture")


@router.post("/capture/stop")
async def capture_stop(request: Request, _: str = Depends(require_admin)):
    return await _call(request, "stop_capture")

"""
FastAPI entry point.

Run from the project root (the folder containing both backend/ and
shared/):

    uvicorn backend.main:app --reload

Then visit:
    http://127.0.0.1:8000/health   -- plain health check
    http://127.0.0.1:8000/docs     -- FastAPI's auto-generated API docs,
                                       useful for poking at endpoints
                                       without writing a frontend first
    ws://127.0.0.1:8000/ws         -- the live event stream, requiring
                                       ?token=<app JWT> -- see backend/auth.py,
                                       auth_routes.py and websocket_manager.py

What feeds the stream is chosen by the IDS_MODE environment variable:
    IDS_MODE=replay    (default) held-out dataset rows, scored one by one
    IDS_MODE=live      packets captured in the lab, read from the FIFO that
                       lab/live_feed.sh fills (IDS_FIFO, default /tmp/ids-live.fifo)
    IDS_MODE=playback  a recorded lab capture played back (IDS_PCAP=<file>,
                       IDS_PLAYBACK_SPEED=1, IDS_PLAYBACK_LOOP=1)
See docs/RUN_LIVE.md.
"""

from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv

# MUST run before importing anything that reads os.environ at import
# time -- backend.auth (imported indirectly via auth_routes below)
# raises AuthConfigError immediately if APP_JWT_SECRET isn't set yet.
# Resolved relative to this file, not the terminal's cwd, so it doesn't
# matter which directory you happen to launch uvicorn from.
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.engine_controller import EngineController
from backend.lab_control import IsolatedLabController
from backend.lab_routes import router as lab_router
from backend.websocket_manager import router as websocket_router
from backend.auth_routes import router as auth_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    engine_controller = EngineController()
    await engine_controller.start_default()
    app.state.engine_controller = engine_controller
    lab_controller = IsolatedLabController(engine_controller)
    app.state.isolated_lab_controller = lab_controller

    try:
        yield
    finally:
        await lab_controller.shutdown()
        await engine_controller.shutdown()
    print("[shutdown] engine stopped")


app = FastAPI(title="IDS Backend", lifespan=lifespan)

# The React dev server runs on a different port (usually 5173 or 3000)
# than FastAPI (8000). Browsers block requests between different origins
# by default -- this is CORS -- and without this middleware, the
# dashboard would just see a "Network Error" in the browser console.
# allow_origins=["*"] is fine for local development; narrow it to your
# actual deployed frontend URL before this is ever public. NOTE: this
# middleware does NOT cover the WebSocket handshake (browsers don't
# apply CORS to WS the way they do to fetch/XHR) -- /ws's own auth check
# in websocket_manager.py is what actually gates that connection.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# All routers included together, in one place, AFTER app exists --
# this is what the previous version got wrong: app.include_router()
# was called above, before `app = FastAPI(...)` had even run.
app.include_router(websocket_router)
app.include_router(auth_router)
app.include_router(lab_router)


@app.get("/health")
def health_check():
    return {"status": "ok"}
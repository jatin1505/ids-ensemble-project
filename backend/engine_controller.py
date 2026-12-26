"""Switch the dashboard's single event producer between replay and lab capture."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Coroutine
from typing import Any

from backend.replay_engine import run_replay


def _report_engine_failure(task: asyncio.Task) -> None:
    if not task.cancelled() and task.exception() is not None:
        print(f"[engine] stopped with an error: {task.exception()!r}")


class EngineController:
    def __init__(self) -> None:
        self.default_mode = os.environ.get("IDS_MODE", "replay").strip().lower()
        self.mode: str | None = None
        self.task: asyncio.Task | None = None
        self.ready: asyncio.Event | None = None

    def _coroutine(self, mode: str, ready: asyncio.Event) -> Coroutine[Any, Any, None]:
        if mode == "replay":
            return run_replay()
        if mode == "live":
            from backend.live_engine import run_live
            return run_live(ready_event=ready)
        if mode == "playback":
            from backend.live_engine import run_playback
            pcap = os.environ.get("IDS_PCAP")
            if not pcap:
                raise RuntimeError("IDS_MODE=playback needs IDS_PCAP=<path to a lab .pcap file>")
            return run_playback(
                pcap,
                speed=float(os.environ.get("IDS_PLAYBACK_SPEED", "1")),
                loop_forever=os.environ.get("IDS_PLAYBACK_LOOP", "1") != "0",
            )
        raise RuntimeError(f"IDS_MODE must be replay, live or playback, got {mode!r}")

    async def _stop_current(self) -> None:
        if self.task is None:
            return
        task, self.task = self.task, None
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            print(f"[engine] previous {self.mode} engine exited with an error: {exc!r}")

    async def _start(self, mode: str, *, wait_ready: bool = False) -> None:
        await self._stop_current()
        ready = asyncio.Event()
        coroutine = self._coroutine(mode, ready)
        self.task = asyncio.create_task(coroutine)
        self.task.add_done_callback(_report_engine_failure)
        self.mode = mode
        self.ready = ready
        print(f"[startup] {mode} engine started")
        if wait_ready:
            await self._wait_ready()

    async def _wait_ready(self) -> None:
        if self.task is None or self.ready is None:
            raise RuntimeError("No live engine task is running.")
        readiness = asyncio.create_task(self.ready.wait())
        done, _ = await asyncio.wait(
            {readiness, self.task},
            timeout=45,
            return_when=asyncio.FIRST_COMPLETED,
        )
        if readiness in done:
            return
        readiness.cancel()
        try:
            await readiness
        except asyncio.CancelledError:
            pass
        if self.task in done:
            error = self.task.exception()
            raise RuntimeError(f"Live engine exited before startup: {error!r}")
        raise TimeoutError("Live engine did not become ready within 45 seconds.")

    async def start_default(self) -> None:
        await self._start(self.default_mode)

    async def start_live(self) -> None:
        if self.mode == "live" and self.task is not None and not self.task.done():
            await self._wait_ready()
            return
        await self._start("live", wait_ready=True)

    async def restore_default(self) -> None:
        mode = "replay" if self.default_mode == "live" else self.default_mode
        if self.mode == mode and self.task is not None and not self.task.done():
            return
        await self._start(mode)

    async def shutdown(self) -> None:
        await self._stop_current()
        self.mode = None
        self.ready = None

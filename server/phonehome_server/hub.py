"""In-process signalling: wakes long-polling phones and streams live updates to open dashboards.

This is why the server runs as a single worker process (one uvicorn worker is plenty for personal use).
"""

from __future__ import annotations

import asyncio
from typing import Any


class Hub:
    def __init__(self) -> None:
        self._device_events: dict[str, asyncio.Event] = {}
        self._stream_events: dict[str, asyncio.Event] = {}
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    # -- Shared Signals receivers that long-poll (RFC 8936) ----------------------
    def stream_event(self, stream_id: str) -> asyncio.Event:
        event = self._stream_events.get(stream_id)
        if event is None:
            event = self._stream_events[stream_id] = asyncio.Event()
        return event

    def wake_stream(self, stream_id: str) -> None:
        event = self._stream_events.get(stream_id)
        if event is not None:
            event.set()

    # -- phones ---------------------------------------------------------------
    def device_event(self, device_id: str) -> asyncio.Event:
        event = self._device_events.get(device_id)
        if event is None:
            event = self._device_events[device_id] = asyncio.Event()
        return event

    def wake_device(self, device_id: str) -> None:
        event = self._device_events.get(device_id)
        if event is not None:
            event.set()

    # -- dashboards -----------------------------------------------------------
    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(queue)

    def publish(self, message: dict[str, Any]) -> None:
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:  # a stuck browser tab must never slow down the phones
                pass

"""WebSocket Connection Manager for Real-Time SOC Telemetry & Alert Streaming."""

import json
from typing import Any, Dict, Set
from fastapi import WebSocket


class TelemetryConnectionManager:
    def __init__(self):
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.discard(websocket)

    async def broadcast_event(self, event_type: str, payload: Dict[str, Any]) -> None:
        if not self.active_connections:
            return
        message = json.dumps({"type": event_type, "data": payload}, default=str)
        dead: Set[WebSocket] = set()
        for ws in self.active_connections:
            try:
                await ws.send_text(message)
            except Exception:
                dead.add(ws)
        for ws in dead:
            self.active_connections.discard(ws)


ws_manager = TelemetryConnectionManager()

"""Thread-safe internal event bus for ReconFlow execution telemetry."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Callable


@dataclass(frozen=True)
class Event:
    """Structured event dispatched through EventManager."""

    topic: str
    payload: dict[str, Any]
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


EventHandler = Callable[[Event], None]


class EventManager:
    """Synchronous, thread-safe publish/subscribe event dispatcher."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._subscribers: dict[str, list[EventHandler]] = defaultdict(list)

    def subscribe(self, topic: str, handler: EventHandler) -> None:
        """Register a callback handler for a specific event topic."""
        with self._lock:
            self._subscribers[topic].append(handler)

    def publish(self, topic: str, payload: dict[str, Any]) -> Event:
        """Publish an event to all subscribers registered for its topic."""
        event = Event(topic=topic, payload=payload)
        with self._lock:
            handlers = list(self._subscribers.get(topic, [])) + list(
                self._subscribers.get("*", [])
            )
        for handler in handlers:
            handler(event)
        return event


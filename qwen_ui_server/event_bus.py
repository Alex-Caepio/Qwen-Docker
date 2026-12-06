"""Thread-safe SSE EventBus managing subscriber queues, caps, and backpressure."""

from __future__ import annotations

import json
import queue
import threading

from .constants import MAX_SSE_SUBSCRIBERS


class TooManySubscribersError(RuntimeError):
    """Raised when active SSE subscriber count reaches MAX_SSE_SUBSCRIBERS."""


class EventBus:
    """Broadcasts serialized SSE events to bounded subscriber queues under _sub_lock."""

    def __init__(self) -> None:
        self._sub_lock = threading.Lock()
        self._subscribers: set[queue.Queue] = set()

    @property
    def subscribers(self) -> set[queue.Queue]:
        return self._subscribers

    def has_subscribers(self) -> bool:
        with self._sub_lock:
            return bool(self._subscribers)

    def register(self, max_subscribers: int | None = None) -> queue.Queue:
        """Create and register a subscriber queue, enforcing max_subscribers."""
        limit = MAX_SSE_SUBSCRIBERS if max_subscribers is None else max_subscribers
        q: queue.Queue = queue.Queue(maxsize=4096)
        with self._sub_lock:
            if limit is not None and limit >= 0 and len(self._subscribers) >= limit:
                raise TooManySubscribersError("Достигнут лимит подписчиков событий")
            self._subscribers.add(q)
        return q

    def remove(self, q: queue.Queue) -> None:
        with self._sub_lock:
            self._subscribers.discard(q)

    def publish(self, event_name: str, payload_json: str, *, state_seq: int) -> None:
        """Enqueue an event to every subscriber atomically, collapsing overflows to resync."""
        item = (event_name, payload_json)
        resync_payload: str | None = None
        dead: list[queue.Queue] = []
        with self._sub_lock:
            if not self._subscribers:
                return
            for q in list(self._subscribers):
                try:
                    q.put_nowait(item)
                except queue.Full:
                    while True:
                        try:
                            q.get_nowait()
                        except queue.Empty:
                            break
                    if resync_payload is None:
                        resync_payload = json.dumps(
                            {"state_seq": state_seq}, ensure_ascii=False
                        )
                    try:
                        q.put_nowait(("resync", resync_payload))
                    except queue.Full:
                        try:
                            q.put_nowait(None)
                        except queue.Full:
                            pass
                        dead.append(q)
            for q in dead:
                self._subscribers.discard(q)

    def shutdown(self) -> None:
        """Notify all active subscribers with an EOF sentinel."""
        with self._sub_lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(None)
            except queue.Full:
                while True:
                    try:
                        q.get_nowait()
                    except queue.Empty:
                        break
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass

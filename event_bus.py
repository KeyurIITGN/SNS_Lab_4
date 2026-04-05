"""
event_bus.py — Thread-safe publish/subscribe event bus.

All sensors publish Event objects here. The CorrelationEngine subscribes
and receives every event in order. The bus runs its own dispatch thread so
sensors can publish without blocking.
"""

import queue
import threading
from schema import Event


class EventBus:
    def __init__(self):
        self._queue: queue.Queue = queue.Queue()
        self._subscribers: list  = []
        self._lock = threading.Lock()
        self._running = False

    # ── Pub/sub ───────────────────────────────────────────────────────────────

    def publish(self, event: Event):
        """Non-blocking: puts event on the queue."""
        self._queue.put(event)

    def subscribe(self, callback):
        """Register a callback(event: Event). Called in the dispatch thread."""
        with self._lock:
            self._subscribers.append(callback)

    # ── Lifecycle ─────────────────────────────────────────────────────────────

    def start(self) -> threading.Thread:
        """Start the dispatch loop in a daemon thread. Returns the thread."""
        self._running = True
        t = threading.Thread(target=self._dispatch_loop, daemon=True, name="EventBus")
        t.start()
        return t

    def stop(self):
        """Graceful shutdown via poison pill."""
        self._running = False
        self._queue.put(None)   # unblocks get()

    def _dispatch_loop(self):
        while True:
            item = self._queue.get()
            if item is None:
                break
            with self._lock:
                callbacks = list(self._subscribers)
            for cb in callbacks:
                try:
                    cb(item)
                except Exception as exc:
                    print(f"[EventBus] subscriber error: {exc}")

    # ── Utilities ─────────────────────────────────────────────────────────────

    def reset(self):
        """Drain the queue (use between experiments to avoid state bleed)."""
        while not self._queue.empty():
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

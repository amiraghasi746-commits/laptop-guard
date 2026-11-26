"""In-memory token buckets: one general bucket per chat, one sensitive bucket."""

from __future__ import annotations

import threading
import time


class TokenBucket:
    def __init__(self, capacity: int, refill_seconds: float) -> None:
        self.capacity = capacity
        self.refill_rate = capacity / refill_seconds
        self.tokens = float(capacity)
        self.updated = time.monotonic()
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            now = time.monotonic()
            self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.refill_rate)
            self.updated = now
            if self.tokens >= 1:
                self.tokens -= 1
                return True
            return False

    def retry_after(self) -> int:
        with self._lock:
            if self.tokens >= 1:
                return 0
            return max(1, int((1 - self.tokens) / self.refill_rate))


class RateLimiter:
    def __init__(self, general_per_minute: int, sensitive_count: int,
                 sensitive_window: int) -> None:
        self._general = TokenBucket(general_per_minute, 60.0)
        self._sensitive = TokenBucket(sensitive_count, float(sensitive_window))
        self._lock = threading.Lock()

    def check_general(self) -> tuple[bool, int]:
        if self._general.take():
            return True, 0
        return False, self._general.retry_after()

    def check_sensitive(self) -> tuple[bool, int]:
        if self._sensitive.take():
            return True, 0
        return False, self._sensitive.retry_after()

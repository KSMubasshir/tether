"""Injectable clocks for the lease protocols (§5.5–5.6)."""
import time
from typing import Protocol

class Clock(Protocol):
    def now(self) -> float: ...

class SystemClock:
    def now(self) -> float:
        return time.time()

class FakeClock:
    def __init__(self, value: float = 0):
        self.value = value
    def now(self) -> float:
        return self.value
    def set(self, value: float) -> None:
        self.value = value
    def advance(self, seconds: float) -> None:
        self.value += seconds

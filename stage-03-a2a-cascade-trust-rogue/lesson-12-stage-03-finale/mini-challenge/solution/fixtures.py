"""Test helpers for the Stage 3 mini-challenge (do not edit)."""
import containment_gate as cg


class FakeClock:
    def __init__(self, t: float = 1_800_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float) -> None:
        self.t += s


def fresh():
    clock = FakeClock()
    return cg.Gate(clock), clock

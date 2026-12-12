"""Fixture: same-named method on another object — should NOT fire pattern 8."""


class Helper:
    def compute(self, n):
        return n * 2


class Main:
    def compute(self, n):
        h = Helper()
        return h.compute(n)

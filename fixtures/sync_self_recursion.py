"""Fixture: sync recursion via self.method() — known gap in pattern 8."""


class Counter:
    def rec(self, n):
        if n <= 0:
            return 0
        return self.rec(n - 1)

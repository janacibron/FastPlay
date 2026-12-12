"""Fixture: exact boundary for pattern 16.

Method with self + 5 non-self params = 6 total -> fires (>5).
Method with self + 4 non-self params = 5 total -> does not fire.
Function with 6 params -> fires (>5).
Function with 5 params -> does not fire.
"""


class Boundary:
    def fires(self, a, b, c, d, e):
        pass

    def does_not_fire(self, a, b, c, d):
        pass


def func_fires(a, b, c, d, e, f):
    pass


def func_does_not_fire(a, b, c, d, e):
    pass

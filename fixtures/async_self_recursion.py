"""Fixture: async recursion via self.method() — known gap in pattern 8."""


class AsyncCounter:
    async def rec(self, n):
        if n <= 0:
            return 0
        return await self.rec(n - 1)

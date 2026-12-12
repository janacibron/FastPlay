"""Fixture: async def, async for, async with — covers the async visitor fix."""


async def fetch_all(urls):
    async for url in urls:
        async with open(url) as f:
            data = await f.read()
    return data

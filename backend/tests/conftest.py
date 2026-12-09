import os
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./test_aegis.db"

import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from app.main import app, bootstrap_database


@pytest_asyncio.fixture(scope="session", autouse=True)
async def setup_test_db():
    if os.path.exists("./test_aegis.db"):
        os.remove("./test_aegis.db")
    await bootstrap_database()
    yield
    if os.path.exists("./test_aegis.db"):
        os.remove("./test_aegis.db")


@pytest_asyncio.fixture
async def client():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac

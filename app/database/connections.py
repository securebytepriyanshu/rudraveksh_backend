from datetime import datetime, timezone

from pymongo import AsyncMongoClient

from app.config import MONGODB_DB_NAME, MONGODB_URL

_client: AsyncMongoClient | None = None


def utcnow() -> datetime:
    """Current UTC time (naive: MongoDB stores datetimes as UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_client() -> AsyncMongoClient:
    """Return active AsyncMongoClient instance."""
    assert _client is not None, "Database is not connected"
    return _client


def get_db():
    """Return configured MongoDB database instance."""
    return get_client()[MONGODB_DB_NAME]


async def connect_db() -> None:
    """Called once at startup. Also creates the required indexes (safe to run repeatedly)."""
    global _client
    _client = AsyncMongoClient(MONGODB_URL, serverSelectionTimeoutMS=5000)

    db = get_db()
    users = db["users"]
    scans = db["scans"]

    await users.create_index("email", unique=True)
    await users.create_index("username_lower", unique=True)
    await scans.create_index([("user_id", 1), ("created_at", -1)])
    await db["dynamic_runs"].create_index([("scan_id", 1), ("created_at", -1)])


async def close_db() -> None:
    """Close active MongoDB connection cleanly on shutdown."""
    global _client
    if _client is not None:
        await _client.close()
        _client = None
from pymongo.asynchronous.collection import AsyncCollection

from app.database.connections import get_db


def get_users_collection() -> AsyncCollection:
    """Return the `users` collection."""
    return get_db()["users"]


def get_scans_collection() -> AsyncCollection:
    """Return the `scans` collection."""
    return get_db()["scans"]


# FastAPI dependency aliases matching existing route signatures
get_users = get_users_collection
get_scans = get_scans_collection
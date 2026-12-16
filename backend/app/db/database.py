"""
Async SQLAlchemy engine with connection pooling.

Why async: The ingestion API is IO-bound (accept HTTP, write DB, push Redis).
Async lets us handle many concurrent agent connections without threads.

Usage:
    from app.db.database import get_db
    async def my_endpoint(db: AsyncSession = Depends(get_db)):
        result = await db.execute(select(Agent))
"""
from sqlalchemy.ext.asyncio import (
    create_async_engine,
    async_sessionmaker,
    AsyncSession,
)
from sqlalchemy.orm import DeclarativeBase
from app.config import get_settings

settings = get_settings()

engine = create_async_engine(
    settings.database_url,
    pool_size=settings.database_pool_size,
    max_overflow=settings.database_max_overflow,
    echo=settings.debug,  # Logs SQL statements when debug=True
)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,  # Prevents lazy-load errors after commit
)


class Base(DeclarativeBase):
    """Every ORM model inherits from this."""
    pass


async def get_db():
    """
    FastAPI dependency that provides a database session.
    The session is automatically closed when the request ends.

    Usage in endpoints:
        @router.get("/stuff")
        async def get_stuff(db: AsyncSession = Depends(get_db)):
            ...
    """
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()
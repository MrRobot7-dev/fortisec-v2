"""
V1 API router — aggregates all endpoint modules.

All routes are prefixed with /api/v1/ when included in main.py.
"""

from fastapi import APIRouter
from app.api.v1 import (
    auth, agents, events, incidents, stats, iocs, commands, users, chains, export,
    suppressions,
)

api_router = APIRouter(prefix="/api/v1")

api_router.include_router(auth.router)
api_router.include_router(agents.router)
api_router.include_router(events.router)
api_router.include_router(incidents.router)
api_router.include_router(stats.router)
api_router.include_router(iocs.router)
api_router.include_router(commands.router)
api_router.include_router(users.router)
api_router.include_router(chains.router)
api_router.include_router(export.router)
api_router.include_router(suppressions.router)
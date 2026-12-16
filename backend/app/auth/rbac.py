# Role-based access control
#
# Three roles:
#   admin   — full control (user management, agent management, config)
#   analyst — investigation + response (incidents, events, commands)
#   viewer  — read-only (dashboard, view incidents, view events)
#
# Usage in endpoints:
#   @router.patch("/incidents/{id}/status")
#   async def update_status(
#       user: User = Depends(require_role("analyst", "admin"))
#   ):
#       ...

from fastapi import Depends, HTTPException, status
from app.db.models import User
from app.auth.dependencies import get_current_user

# Permission matrix — defines what each role can do
ROLE_PERMISSIONS = {
    "admin":   {"read", "write", "delete", "manage_users", "manage_agents", "resolve_incidents"},
    "analyst": {"read", "write", "resolve_incidents"},
    "viewer":  {"read"},
}

def require_role(*allowed_roles: str):
    """
    Returns a FastAPI dependency that checks the user's role.

    Usage:
        @router.get("/admin-only")
        async def admin_endpoint(user = Depends(require_role("admin"))):
            ...

        @router.patch("/incidents/{id}")
        async def update_incident(user = Depends(require_role("analyst", "admin"))):
            ...
    """
    async def _check_role(
        user: User = Depends(get_current_user),
    ) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' cannot access this resource. "
                       f"Required: {', '.join(allowed_roles)}",
            )
        return user

    return _check_role

def require_permission(permission: str):
    """
    Returns a FastAPI dependency that checks for a specific permission.

    Usage:
        @router.delete("/agents/{id}")
        async def delete_agent(user = Depends(require_permission("manage_agents"))):
            ...
    """
    async def _check_permission(
        user: User = Depends(get_current_user),
    ) -> User:
        user_perms = ROLE_PERMISSIONS.get(user.role, set())
        if permission not in user_perms:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Missing permission: {permission}",
            )
        return user

    return _check_permission


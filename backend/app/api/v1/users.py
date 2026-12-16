"""
User management endpoints — admin only.

CRUD over the users table for the /users admin page.
"""

import uuid
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.db.database import get_db
from app.db.models import User
from app.auth.dependencies import get_current_user
from app.auth.jwt import hash_password, verify_password
from app.auth.rbac import require_role
from app.observability.audit import record_audit
from app.api.schemas.users import PasswordChange, UserCreate, UserUpdate, UserResponse

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("/", response_model=list[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    actor=Depends(require_role("admin")),
):
    result = await db.execute(select(User).order_by(User.created_at.desc()))
    return result.scalars().all()


@router.post("/", response_model=UserResponse, status_code=201)
async def create_user(
    body: UserCreate,
    db: AsyncSession = Depends(get_db),
    actor=Depends(require_role("admin")),
):
    # Reject duplicate email
    existing = await db.execute(select(User).where(User.email == body.email))
    if existing.scalar_one_or_none():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists",
        )

    user = User(
        email=body.email,
        password_hash=hash_password(body.password),
        full_name=body.full_name,
        role=body.role,
    )
    db.add(user)
    await db.flush()

    await record_audit(
        db=db,
        action="user.create",
        resource_type="user",
        resource_id=user.email,
        user_id=actor.email,
        details={"role": user.role},
    )
    await db.commit()
    await db.refresh(user)
    return user


@router.patch("/me/password", status_code=204)
async def change_own_password(
    body: PasswordChange,
    db: AsyncSession = Depends(get_db),
    actor: User = Depends(get_current_user),
):
    if not verify_password(body.current_password, actor.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )
    if verify_password(body.new_password, actor.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must be different from the current password",
        )

    actor.password_hash = hash_password(body.new_password)
    await record_audit(
        db=db,
        action="user.password_change",
        resource_type="user",
        resource_id=actor.email,
        user_id=actor.email,
        details={"self_service": True},
    )
    await db.commit()
    return None


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    db: AsyncSession = Depends(get_db),
    actor=Depends(require_role("admin")),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    changed = {}
    if body.full_name is not None:
        user.full_name = body.full_name
        changed["full_name"] = body.full_name
    if body.role is not None:
        user.role = body.role
        changed["role"] = body.role
    if body.is_active is not None:
        # Don't let an admin lock themselves out
        if user.email == actor.email and body.is_active is False:
            raise HTTPException(
                status_code=400,
                detail="You cannot deactivate your own account",
            )
        user.is_active = body.is_active
        changed["is_active"] = body.is_active
    if body.password is not None:
        user.password_hash = hash_password(body.password)
        changed["password"] = "***"

    if changed:
        await record_audit(
            db=db,
            action="user.update",
            resource_type="user",
            resource_id=user.email,
            user_id=actor.email,
            details=changed,
        )

    await db.commit()
    await db.refresh(user)
    return user


@router.delete("/{user_id}", status_code=204)
async def delete_user(
    user_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    actor=Depends(require_role("admin")),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.email == actor.email:
        raise HTTPException(
            status_code=400,
            detail="You cannot delete your own account",
        )

    target_email = user.email
    await db.delete(user)
    await record_audit(
        db=db,
        action="user.delete",
        resource_type="user",
        resource_id=target_email,
        user_id=actor.email,
    )
    await db.commit()
    return None

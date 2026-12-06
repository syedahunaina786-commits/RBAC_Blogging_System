from typing import Dict, List, Optional
from fastapi import HTTPException, Request, status

ROLE_PERMISSIONS: Dict[str, List[str]] = {
    "admin": ["create_post", "read_post", "update_post", "delete_post", "manage_users"],
    "writer": ["create_post", "read_post"],
    "reader": ["read_post"],
}


VALID_ROLES = tuple(ROLE_PERMISSIONS.keys())


def get_permissions_for_role(role: Optional[str]) -> List[str]:
    if not role:
        return ["read_post"]
    return ROLE_PERMISSIONS.get(role, ["read_post"])


def has_permission(user: Optional[dict], permission: str) -> bool:
    if not user:
        return permission == "read_post"
    return permission in get_permissions_for_role(user.get("role"))


def require_login(request: Request) -> dict:
    user = getattr(request.state, "user", None)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_303_SEE_OTHER,
            headers={"Location": "/login"},
        )
    return user


def require_permission(permission: str):
    def dependency(request: Request) -> dict:
        user = getattr(request.state, "user", None)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_303_SEE_OTHER,
                headers={"Location": "/login"},
            )
        if not has_permission(user, permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.get('role')}' lacks required permission: '{permission}'.",
            )
        return user

    return dependency

# Auth dependencies for the guarded FastAPI fixture (VibeScan golden fixture).
from fastapi import Header, HTTPException


def get_current_user(authorization: str = Header(default="")):
    if not authorization:
        raise HTTPException(status_code=401)
    return authorization


def require_admin(authorization: str = Header(default="")):
    if authorization != "admin":
        raise HTTPException(status_code=403)
    return authorization

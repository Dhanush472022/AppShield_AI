"""
JWT authentication helpers for admin-only actions.
"""
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict
from urllib.parse import urlencode, urlparse
import html
import uuid
import secrets
import re
import os
import threading
import time

import httpx
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Request, UploadFile, File, status
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from app.utils.security import (
    JWTError,
    hash_password,
    jwt_decode,
    jwt_encode,
    read_env_file,
    verify_password as _verify_password_hash,
)
from pydantic import BaseModel

from app.config import settings
from app.db.mongo import mongo_db

import logging

logger = logging.getLogger(__name__)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

router = APIRouter(prefix="/api/auth", tags=["auth"])
users_collection = mongo_db["users"]
_LOCAL_USERS: dict = {}
_USED_RESET_JTIS: set[str] = set()
_AUTH_STATE_LOCK = threading.RLock()
_LOGIN_FAILURES: Dict[str, list[float]] = {}
_OAUTH_EXCHANGE_CODES: Dict[str, dict] = {}
_LOGIN_WINDOW_SECONDS = 300
_LOGIN_ACCT_MAX_ATTEMPTS = 5
_LOGIN_IP_MAX_ATTEMPTS = 20


def _client_ip_from_request(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _prune_and_check_login_rate(ip: str, username_or_email: str) -> Optional[int]:
    now = time.time()
    cutoff = now - _LOGIN_WINDOW_SECONDS
    clean_acct = (username_or_email or "").strip().lower()
    acct_key = f"acct:{ip}:{clean_acct}"
    ip_key = f"ip:{ip}"
    with _AUTH_STATE_LOCK:
        for key, max_attempts in ((acct_key, _LOGIN_ACCT_MAX_ATTEMPTS), (ip_key, _LOGIN_IP_MAX_ATTEMPTS)):
            recent = [ts for ts in _LOGIN_FAILURES.get(key, []) if ts > cutoff]
            _LOGIN_FAILURES[key] = recent
            if len(recent) >= max_attempts:
                retry_after = max(1, int((recent[0] + _LOGIN_WINDOW_SECONDS) - now))
                return retry_after
    return None


def _record_login_failure(ip: str, username_or_email: str) -> None:
    now = time.time()
    cutoff = now - _LOGIN_WINDOW_SECONDS
    clean_acct = (username_or_email or "").strip().lower()
    with _AUTH_STATE_LOCK:
        for key in (f"acct:{ip}:{clean_acct}", f"ip:{ip}"):
            recent = [ts for ts in _LOGIN_FAILURES.get(key, []) if ts > cutoff]
            recent.append(now)
            _LOGIN_FAILURES[key] = recent


def _clear_login_failures(ip: str, username_or_email: str) -> None:
    clean_acct = (username_or_email or "").strip().lower()
    with _AUTH_STATE_LOCK:
        _LOGIN_FAILURES.pop(f"acct:{ip}:{clean_acct}", None)


def _sanitize_next_path(candidate: Optional[str]) -> str:
    if not isinstance(candidate, str):
        return "/dashboard"
    trimmed = candidate.strip()
    if not trimmed.startswith("/") or trimmed.startswith("//") or trimmed.startswith("/\\"):
        return "/dashboard"
    return trimmed


def get_avatar_url(email: str, name: Optional[str] = None) -> Optional[str]:
    """Avatar images are disabled. User identity is strictly initials-based."""
    return None


class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: Optional[str] = None


class SignupRequest(BaseModel):
    email: str
    password: str
    full_name: Optional[str] = None
    username: Optional[str] = None


class ProfileUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    email: Optional[str] = None
    avatar_url: Optional[str] = None


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class SwitchUserRequest(BaseModel):
    email: str
    full_name: Optional[str] = None
    avatar_url: Optional[str] = None


def is_admin_identity(identifier: Optional[str]) -> bool:
    """
    Returns True for the system administrator and optional designated admin (if configured in .env).
    """
    if not identifier:
        return False
    clean = str(identifier).strip().lower()
    valid_admins = {
        settings.ADMIN_USERNAME.lower(),
        f"{settings.ADMIN_USERNAME.lower()}@appshield.ai",
        "admin",
        "admin@appshield.ai",
    }
    if getattr(settings, "DESIGNATED_ADMIN_EMAIL", None):
        desig = settings.DESIGNATED_ADMIN_EMAIL.strip().lower()
        if desig:
            valid_admins.add(desig)
    return clean in valid_admins


def _admin_user() -> dict:
    admin_email = f"{settings.ADMIN_USERNAME}@appshield.ai"
    try:
        db_user = users_collection.find_one({"email": admin_email}) or users_collection.find_one({"username": settings.ADMIN_USERNAME})
        if db_user:
            return {
                "user_id": db_user.get("user_id") or "usr_admin_001",
                "username": db_user.get("username") or settings.ADMIN_USERNAME,
                "email": db_user.get("email") or admin_email,
                "full_name": db_user.get("full_name") or "System Administrator",
                "avatar_url": None,
                "hashed_password": db_user.get("hashed_password") or hash_password(settings.ADMIN_PASSWORD),
                "is_admin": True,
                "role": "admin",
            }
    except Exception:
        pass

    return {
        "user_id": "usr_admin_001",
        "username": settings.ADMIN_USERNAME,
        "email": admin_email,
        "full_name": "System Administrator",
        "avatar_url": None,
        "hashed_password": hash_password(settings.ADMIN_PASSWORD),
        "is_admin": True,
        "role": "admin",
    }


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return _verify_password_hash(plain_password, hashed_password)


def validate_strong_password(password: str) -> tuple[bool, str]:
    """
    Validates that a password satisfies strong password complexity criteria:
    - Minimum 8 characters
    - Maximum 128 characters
    - At least 1 uppercase letter (A-Z)
    - At least 1 lowercase letter (a-z)
    - At least 1 numeric digit (0-9)
    - At least 1 special character (!@#$%^&*()_+-=[]{}|;:,.<>? etc.)
    """
    if not password:
        return False, "Password cannot be empty."
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter (A-Z)."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter (a-z)."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one numeric digit (0-9)."
    if not re.search(r"[!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`'\"\\^]", password):
        return False, "Password must contain at least one special character (!@#$%^&* etc.)."
    return True, ""



def authenticate_user(username: str, password: str) -> Optional[dict]:
    clean_user = (username or "").strip().lower()
    if not clean_user or not password:
        return None
    admin = _admin_user()
    if clean_user == admin["username"].lower() or clean_user == admin["email"].lower():
        if admin.get("hashed_password") and verify_password(password, admin["hashed_password"]):
            return admin
        return None

    # Check MongoDB / local store for registered users
    db_user = None
    try:
        db_user = users_collection.find_one({"$or": [{"username": clean_user}, {"email": clean_user}]})
    except Exception:
        db_user = _LOCAL_USERS.get(clean_user)

    if db_user:
        hashed = db_user.get("hashed_password", "")
        if hashed and verify_password(password, hashed):
            u_email = db_user.get("email") or clean_user
            u_name = db_user.get("full_name") or db_user.get("username") or clean_user.split("@")[0].capitalize()
            is_adm = is_admin_identity(u_email) or is_admin_identity(db_user.get("username"))
            user_role = "admin" if is_adm else "user"
            return {
                "user_id": db_user.get("user_id") or f"usr_{uuid.uuid4().hex[:8]}",
                "username": db_user.get("username") or u_email.split("@")[0],
                "email": u_email,
                "full_name": u_name,
                "avatar_url": db_user.get("avatar_url") or get_avatar_url(u_email, u_name),
                "role": user_role,
                "is_admin": is_adm,
            }

    return None


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt_encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


async def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt_decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if payload.get("purpose") in ("password_reset", "oauth_state"):
            raise credentials_exception
        username = payload.get("sub")
        if not username:
            raise credentials_exception
    except JWTError as exc:
        raise credentials_exception from exc

    try:
        db_user = users_collection.find_one({"$or": [{"username": username}, {"email": username}]})
    except Exception:
        db_user = _LOCAL_USERS.get(username)

    if db_user:
        u_email = db_user.get("email") or username
        u_name = db_user.get("full_name") or db_user.get("username") or username
        is_adm = is_admin_identity(u_email) or is_admin_identity(username)
        user_role = "admin" if is_adm else "user"
        return {
            "user_id": db_user.get("user_id") or ("usr_admin_001" if is_adm else f"usr_{uuid.uuid4().hex[:8]}"),
            "username": db_user.get("username") or username,
            "email": u_email,
            "full_name": u_name,
            "avatar_url": db_user.get("avatar_url") or None,
            "role": user_role,
            "is_admin": is_adm,
        }

    if is_admin_identity(username):
        return _admin_user()

    is_admin = is_admin_identity(payload.get("email")) or is_admin_identity(username)
    user_email = payload.get("email") or (username if "@" in username else f"{username}@appshield.ai")
    user_name = payload.get("full_name") or username.split("@")[0].capitalize()
    return {
        "user_id": f"usr_{uuid.uuid4().hex[:8]}",
        "username": username,
        "email": user_email,
        "full_name": user_name,
        "avatar_url": payload.get("avatar_url") or None,
        "role": "admin" if is_admin else "user",
        "is_admin": is_admin,
    }


def _resolve_user_dict(sub_val: str, role_val: Optional[str] = None) -> dict:
    is_admin = is_admin_identity(sub_val)
    user_role = "admin" if is_admin else "user"
    try:
        db_user = users_collection.find_one({"$or": [{"username": sub_val}, {"email": sub_val}]})
        if db_user:
            email_val = db_user.get("email") or (f"{sub_val}@appshield.ai" if "@" not in sub_val else sub_val)
            name_val = db_user.get("full_name") or ("Administrator" if is_admin else "User")
            return {
                "user_id": db_user.get("user_id") or ("usr_admin_001" if is_admin else f"usr_{uuid.uuid4().hex[:8]}"),
                "username": db_user.get("username") or sub_val,
                "email": email_val,
                "full_name": name_val,
                "avatar_url": db_user.get("avatar_url") or None,
                "role": user_role,
                "is_admin": is_admin,
            }
    except Exception:
        pass

    resolved_email = sub_val if "@" in sub_val else f"{sub_val}@appshield.ai"
    resolved_user = sub_val.split("@")[0] if "@" in sub_val else sub_val
    name_val = "Administrator" if is_admin else resolved_user.capitalize()
    return {
        "user_id": "usr_admin_001" if is_admin else f"usr_{uuid.uuid4().hex[:8]}",
        "username": resolved_user,
        "email": resolved_email,
        "full_name": name_val,
        "avatar_url": None,
        "role": user_role,
        "is_admin": is_admin,
    }


def get_optional_user(authorization: Optional[str] = Header(None)) -> Optional[dict]:
    """
    Extract user from a verified Bearer JWT if provided, without raising 401.
    Never trusts unsigned or expired tokens.
    """
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None

    try:
        payload = jwt_decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if payload.get("purpose") in ("password_reset", "oauth_state"):
            return None
        username = payload.get("sub") or payload.get("email")
        if username:
            return _resolve_user_dict(username, payload.get("role"))
    except JWTError:
        return None
    except Exception:
        return None

    return None


async def get_current_active_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if not current_user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Not authorized to access this endpoint.")
    return current_user


@router.post("/signup", response_model=Token)
def signup(req: SignupRequest) -> Token:
    email = req.email.strip().lower()
    if not email or "@" not in email:
        raise HTTPException(status_code=400, detail="Valid email is required.")
    is_valid, err_msg = validate_strong_password(req.password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=err_msg)

    if is_admin_identity(email) or email == settings.ADMIN_USERNAME.lower():
        raise HTTPException(status_code=400, detail="Username or email is already taken.")

    # Check if email already registered
    existing = users_collection.find_one({"email": email})
    if existing or email in _LOCAL_USERS:
        raise HTTPException(status_code=400, detail="Account with this email already exists.")

    base_username = (req.username or email.split("@")[0]).strip().lower()
    if not base_username:
        base_username = f"user_{uuid.uuid4().hex[:6]}"

    username = base_username
    username_conflict = users_collection.find_one({"username": username}) or (username in _LOCAL_USERS)
    if username_conflict or is_admin_identity(username):
        if req.username and req.username.strip():
            raise HTTPException(status_code=400, detail="Username is already taken.")
        # Auto-disambiguate email local-part collision across different email domains
        username = f"{base_username}_{uuid.uuid4().hex[:6]}"

    full_name = (req.full_name or "").strip() or base_username.capitalize()
    avatar_url = get_avatar_url(email, full_name)

    user_doc = {
        "user_id": str(uuid.uuid4()),
        "email": email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "hashed_password": hash_password(req.password),
        "role": "user",
        "is_admin": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "last_login": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        users_collection.insert_one(user_doc)
        logger.info(f"Created new user {email}.")
    except Exception as exc:
        logger.error(f"Failed to insert user into database: {exc}")
        raise HTTPException(status_code=500, detail="Failed to register account in database.") from exc

    _LOCAL_USERS[email] = user_doc
    _LOCAL_USERS[username] = user_doc

    access_token = create_access_token({
        "sub": email,
        "email": email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": "user",
        "is_admin": False,
    })
    return Token(access_token=access_token, token_type="bearer")


@router.post("/login", response_model=Token)
def login_for_access_token(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
) -> Token:
    client_ip = _client_ip_from_request(request)
    retry_after = _prune_and_check_login_rate(client_ip, form_data.username)
    if retry_after is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed sign-in attempts. Try again in {retry_after} seconds.",
            headers={"Retry-After": str(retry_after)},
        )

    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        _record_login_failure(client_ip, form_data.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    _clear_login_failures(client_ip, form_data.username)

    user_email = user.get("email") or (form_data.username if "@" in form_data.username else f"{form_data.username}@appshield.ai")
    user_email = user_email.strip().lower()
    full_name = user.get("full_name") or user.get("username") or user_email.split("@")[0].capitalize()
    username = user.get("username") or user_email.split("@")[0]
    avatar_url = user.get("avatar_url") or get_avatar_url(user_email, full_name)
    is_admin = is_admin_identity(user_email) or is_admin_identity(username)
    role = "admin" if is_admin else "user"

    # Always persist/update user in MongoDB users collection with exact email, avatar, and last login
    try:
        users_collection.update_one(
            {"email": user_email},
            {
                "$set": {
                    "email": user_email,
                    "username": username,
                    "full_name": full_name,
                    "avatar_url": avatar_url,
                    "role": role,
                    "is_admin": is_admin,
                    "last_login": datetime.now(timezone.utc).isoformat(),
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                },
                "$setOnInsert": {
                    "user_id": user.get("user_id") or ("usr_admin_001" if is_admin else f"usr_{uuid.uuid4().hex[:8]}"),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            },
            upsert=True
        )
        logger.info(f"MongoDB: Recorded login for user email {user_email} with avatar.")
    except Exception as exc:
        logger.warning(f"Failed to update MongoDB user login: {exc}")

    access_token = create_access_token({
        "sub": user_email,
        "email": user_email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": role,
        "is_admin": is_admin,
    })
    return Token(access_token=access_token, token_type="bearer")


@router.get("/me")
async def get_current_user_profile(current_user: dict = Depends(get_current_user)) -> dict:
    email = current_user.get("email") or (f"{current_user.get('username')}@appshield.ai" if "@" not in str(current_user.get("username", "")) else str(current_user.get("username")))
    email = email.strip().lower()
    name = current_user.get("full_name") or current_user.get("username")
    avatar = current_user.get("avatar_url") or get_avatar_url(email, name)
    is_admin = is_admin_identity(email) or is_admin_identity(current_user.get("username"))
    return {
        "user_id": current_user.get("user_id") or "usr_001",
        "email": email,
        "username": current_user.get("username") or email.split("@")[0],
        "full_name": name,
        "avatar_url": avatar,
        "role": "admin" if is_admin else "user",
        "is_admin": is_admin,
    }


@router.post("/switch-user")
def switch_user(
    req: SwitchUserRequest,
    current_user: dict = Depends(get_current_user),
) -> dict:
    """
    Switch active operator context (strictly restricted to authenticated administrators).
    """
    if not current_user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Operator switching is strictly restricted to system administrators.")

    clean_email = (req.email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="A valid Gmail / email address is required.")

    username = clean_email.split("@")[0]
    default_name = "System Administrator" if is_admin_identity(clean_email) else username.capitalize()

    # Look up in MongoDB
    db_user = None
    try:
        db_user = users_collection.find_one({"email": clean_email})
    except Exception:
        pass

    full_name = req.full_name or (db_user.get("full_name") if db_user else None) or default_name
    avatar_url = req.avatar_url or (db_user.get("avatar_url") if db_user else None) or get_avatar_url(clean_email, full_name)
    is_admin = is_admin_identity(clean_email)
    role = "admin" if is_admin else "user"

    user_doc = {
        "email": clean_email,
        "username": (db_user.get("username") if db_user else None) or username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": role,
        "is_admin": is_admin,
        "last_login": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        users_collection.update_one(
            {"email": clean_email},
            {
                "$set": user_doc,
                "$setOnInsert": {
                    "user_id": (db_user.get("user_id") if db_user else None) or f"usr_{uuid.uuid4().hex[:8]}",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "hashed_password": hash_password(secrets.token_urlsafe(24)),
                }
            },
            upsert=True,
        )
    except Exception as exc:
        logger.warning(f"Failed to upsert switched user in database: {exc}")

    access_token = create_access_token({
        "sub": clean_email,
        "email": clean_email,
        "username": user_doc["username"],
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": role,
        "is_admin": is_admin,
    })

    return {
        "status": "ok",
        "access_token": access_token,
        "user": {
            "email": clean_email,
            "username": user_doc["username"],
            "full_name": full_name,
            "avatar_url": avatar_url,
            "role": role,
            "is_admin": is_admin,
        },
    }


@router.post("/profile")
def update_profile(
    req: ProfileUpdateRequest,
    current_user: dict = Depends(get_current_user),
) -> dict:
    username = current_user.get("username")
    current_email = (current_user.get("email") or f"{username}@appshield.ai").strip().lower()
    if req.email and req.email.strip().lower() != current_email:
        raise HTTPException(
            status_code=400,
            detail="Email address cannot be reassigned via profile update.",
        )

    full_name = (req.full_name or "").strip() or current_user.get("full_name") or username
    avatar_url = get_avatar_url(current_email, full_name)
    is_admin = bool(current_user.get("is_admin"))
    role = "admin" if is_admin else "user"

    try:
        users_collection.update_one(
            {"email": current_email},
            {
                "$set": {
                    "full_name": full_name,
                    "avatar_url": avatar_url,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
            },
            upsert=False,
        )
    except Exception as exc:
        logger.warning(f"Failed to update profile in database: {exc}")

    access_token = create_access_token({
        "sub": current_email,
        "email": current_email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": role,
        "is_admin": is_admin,
    })

    return {
        "status": "ok",
        "email": current_email,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "access_token": access_token,
    }


@router.post("/change-password")
def change_password(
    req: ChangePasswordRequest,
    current_user: dict = Depends(get_current_user),
) -> dict:
    """
    Safely update user's password with validation against strong password criteria.
    """
    valid, msg = validate_strong_password(req.new_password)
    if not valid:
        raise HTTPException(status_code=400, detail=msg)

    if req.current_password == req.new_password:
        raise HTTPException(status_code=400, detail="New password cannot be identical to current password.")

    username = current_user.get("username")
    email = (current_user.get("email") or f"{username}@appshield.ai").strip().lower()

    # Fetch user record strictly by email (or admin username for primary admin)
    db_user = None
    try:
        db_user = users_collection.find_one({"email": email})
        if not db_user and is_admin_identity(email):
            db_user = users_collection.find_one({"username": settings.ADMIN_USERNAME})
    except Exception:
        db_user = _LOCAL_USERS.get(email) or _LOCAL_USERS.get(username)

    stored_hash = db_user.get("hashed_password") if db_user else None

    is_admin = is_admin_identity(email) or is_admin_identity(username)
    if not stored_hash and is_admin:
        admin = _admin_user()
        stored_hash = admin.get("hashed_password")

    # Verify current password strictly against stored hash
    if not (stored_hash and verify_password(req.current_password, stored_hash)):
        raise HTTPException(status_code=400, detail="Current password is incorrect.")

    # Hash and persist new password
    new_hashed = hash_password(req.new_password)
    try:
        query_filter = {"email": email}
        users_collection.update_one(
            query_filter,
            {
                "$set": {
                    "hashed_password": new_hashed,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
            },
            upsert=is_admin,
        )
    except Exception as exc:
        logger.error(f"Failed to update password in database: {exc}")
        raise HTTPException(status_code=500, detail="Failed to save new password.") from exc

    if email in _LOCAL_USERS:
        _LOCAL_USERS[email]["hashed_password"] = new_hashed
    if username in _LOCAL_USERS:
        _LOCAL_USERS[username]["hashed_password"] = new_hashed

    return {
        "status": "ok",
        "message": "Password changed successfully.",
    }


@router.post("/profile/upload-avatar")
async def upload_avatar(
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Avatar uploads are completely disabled."""
    raise HTTPException(
        status_code=400,
        detail="Avatar image uploads are disabled. User identity is displayed via email-derived initials badges."
    )


# ---------------------------------------------------------------------------
# Google OAuth 2.0
# ---------------------------------------------------------------------------
_GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
_GOOGLE_USERINFO_ENDPOINT = "https://www.googleapis.com/oauth2/v3/userinfo"


def _allowed_frontend_origins() -> set[str]:
    allowed = set()
    for raw in [settings.FRONTEND_URL, *settings.CORS_ORIGINS.split(",")]:
        cand = (raw or "").strip()
        if not cand:
            continue
        parsed = urlparse(cand)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            allowed.add(f"{parsed.scheme}://{parsed.netloc}".lower())
    return allowed


def _sanitize_frontend_origin(candidate: Optional[str]) -> str:
    default_origin = settings.FRONTEND_URL.rstrip("/")
    if not candidate:
        return default_origin
    parsed = urlparse(candidate.strip())
    if parsed.scheme in ("http", "https") and parsed.netloc:
        normalized = f"{parsed.scheme}://{parsed.netloc}"
        if normalized.lower() in _allowed_frontend_origins():
            return normalized
    return default_origin


class GoogleExchangeRequest(BaseModel):
    code: str


@router.get("/google", summary="Redirect to Google OAuth consent page")
def google_login(
    request: Request,
    origin: Optional[str] = None,
    next: Optional[str] = None,
) -> RedirectResponse:
    """Send the browser to Google's OAuth 2.0 consent screen with signed CSRF state."""
    candidate_origin = origin
    if not candidate_origin:
        referer = request.headers.get("referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.scheme and parsed.netloc:
                candidate_origin = f"{parsed.scheme}://{parsed.netloc}"

    target_origin = _sanitize_frontend_origin(candidate_origin)
    target_next = _sanitize_next_path(next)

    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        err_query = urlencode({"error": "Google sign-in is not configured on this server."})
        return RedirectResponse(f"{target_origin}/login?{err_query}")

    nonce = secrets.token_urlsafe(24)
    state_token = create_access_token(
        data={
            "nonce": nonce,
            "origin": target_origin,
            "next": target_next,
            "purpose": "oauth_state",
        },
        expires_delta=timedelta(minutes=10),
    )

    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
        "prompt": "select_account",
        "state": state_token,
    }
    response = RedirectResponse(f"{_GOOGLE_AUTH_ENDPOINT}?{urlencode(params)}")
    response.set_cookie(
        key="appshield_oauth_nonce",
        value=nonce,
        max_age=600,
        httponly=True,
        samesite="lax",
    )
    return response


@router.get("/google/callback", summary="Handle Google OAuth callback")
async def google_callback(
    request: Request,
    code: Optional[str] = None,
    state: Optional[str] = None,
    error: Optional[str] = None,
) -> RedirectResponse:
    """
    Exchange authorization code for Google access token, validate signed CSRF state,
    persist user, mint a short-lived one-time exchange code, and redirect cleanly.
    """
    if not state:
        raise HTTPException(status_code=400, detail="Missing OAuth state parameter.")
    try:
        state_payload = jwt_decode(state, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        if state_payload.get("purpose") != "oauth_state" or not state_payload.get("nonce"):
            raise HTTPException(status_code=400, detail="Invalid OAuth state.")
    except JWTError as exc:
        raise HTTPException(status_code=400, detail="Invalid or expired OAuth state.") from exc

    cookie_nonce = request.cookies.get("appshield_oauth_nonce")
    if cookie_nonce and not secrets.compare_digest(cookie_nonce, str(state_payload.get("nonce"))):
        raise HTTPException(status_code=400, detail="OAuth CSRF nonce mismatch.")

    frontend_origin = _sanitize_frontend_origin(state_payload.get("origin"))
    next_path = _sanitize_next_path(state_payload.get("next"))

    if error or not code:
        err_msg = (
            "Google sign-in was cancelled."
            if error == "access_denied"
            else "Google authentication did not complete. Please try again."
        )
        err_qs = urlencode({"error": err_msg, "next": next_path})
        resp = RedirectResponse(f"{frontend_origin}/login?{err_qs}")
        resp.delete_cookie("appshield_oauth_nonce")
        return resp

    # 1. Exchange code for Google access token
    async with httpx.AsyncClient(timeout=10) as client:
        token_resp = await client.post(
            _GOOGLE_TOKEN_ENDPOINT,
            data={
                "code": code,
                "client_id": settings.GOOGLE_CLIENT_ID,
                "client_secret": settings.GOOGLE_CLIENT_SECRET,
                "redirect_uri": settings.GOOGLE_REDIRECT_URI,
                "grant_type": "authorization_code",
            },
        )

    if token_resp.status_code != 200:
        err_qs = urlencode({"error": "Google token exchange failed. Please try again.", "next": next_path})
        resp = RedirectResponse(f"{frontend_origin}/login?{err_qs}")
        resp.delete_cookie("appshield_oauth_nonce")
        return resp

    google_token = token_resp.json().get("access_token")

    # 2. Fetch Google user profile
    async with httpx.AsyncClient(timeout=10) as client:
        userinfo_resp = await client.get(
            _GOOGLE_USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {google_token}"},
        )

    if userinfo_resp.status_code != 200:
        err_qs = urlencode({"error": "Failed to fetch profile details from Google.", "next": next_path})
        resp = RedirectResponse(f"{frontend_origin}/login?{err_qs}")
        resp.delete_cookie("appshield_oauth_nonce")
        return resp

    user_info = userinfo_resp.json()
    raw_email = (user_info.get("email") or "").strip().lower()
    if not raw_email or "@" not in raw_email:
        err_qs = urlencode({"error": "Google account did not return a verified email address.", "next": next_path})
        resp = RedirectResponse(f"{frontend_origin}/login?{err_qs}")
        resp.delete_cookie("appshield_oauth_nonce")
        return resp
    email: str = raw_email
    name: str = user_info.get("name") or email.split("@")[0].capitalize()
    username = email.split("@")[0]
    avatar_url = get_avatar_url(email, name)

    # 3. Store / update user profile in users collection
    is_admin = is_admin_identity(email)
    user_role = "admin" if is_admin else "user"
    try:
        users_collection.update_one(
            {"email": email},
            {
                "$set": {
                    "email": email,
                    "username": username,
                    "full_name": name,
                    "avatar_url": avatar_url,
                    "provider": "google",
                    "role": user_role,
                    "is_admin": is_admin,
                    "last_login": datetime.now(timezone.utc).isoformat(),
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                },
                "$setOnInsert": {
                    "user_id": "usr_admin_001" if is_admin else f"usr_{uuid.uuid4().hex[:8]}",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            },
            upsert=True
        )
    except Exception as exc:
        logger.warning(f"Failed to store Google user in database: {exc}")

    # 4. Mint an app JWT behind a one-time short-lived exchange code (keeps JWT out of URLs)
    access_token = create_access_token(
        data={
            "sub": email,
            "email": email,
            "username": username,
            "full_name": name,
            "avatar_url": avatar_url,
            "provider": "google",
            "role": user_role,
            "is_admin": is_admin,
        },
        expires_delta=timedelta(hours=8),
    )

    one_time_code = secrets.token_urlsafe(24)
    now = time.time()
    with _AUTH_STATE_LOCK:
        # Prune expired exchange codes opportunistically
        expired = [k for k, v in _OAUTH_EXCHANGE_CODES.items() if v.get("expires_at", 0) <= now]
        for k in expired:
            _OAUTH_EXCHANGE_CODES.pop(k, None)
        _OAUTH_EXCHANGE_CODES[one_time_code] = {
            "access_token": access_token,
            "expires_at": now + 90.0,
        }

    redirect_qs = urlencode({"oauth_code": one_time_code, "next": next_path})
    redirect_url = f"{frontend_origin}/login?{redirect_qs}"
    response = RedirectResponse(redirect_url)
    response.delete_cookie("appshield_oauth_nonce")
    return response


@router.post("/google/exchange", response_model=Token, summary="Exchange one-time OAuth code for JWT")
def exchange_google_oauth_code(req: GoogleExchangeRequest) -> Token:
    code = (req.code or "").strip()
    if not code:
        raise HTTPException(status_code=400, detail="Missing OAuth exchange code.")

    now = time.time()
    with _AUTH_STATE_LOCK:
        entry = _OAUTH_EXCHANGE_CODES.pop(code, None)

    if not entry or entry.get("expires_at", 0) <= now or not entry.get("access_token"):
        raise HTTPException(status_code=400, detail="Invalid or expired Google sign-in session. Please try again.")

    return Token(access_token=entry["access_token"], token_type="bearer")


# ---------------------------------------------------------------------------
# Password Reset with OTP Flow
# ---------------------------------------------------------------------------
password_resets_collection = mongo_db["password_resets"]
_PASSWORD_RESET_OTPS: Dict[str, dict] = {}


class ForgotPasswordRequest(BaseModel):
    email: str


class VerifyOtpRequest(BaseModel):
    email: str
    otp: str


class ResetPasswordWithOtpRequest(BaseModel):
    email: str
    otp: str
    new_password: str
    reset_token: Optional[str] = None


@router.post("/forgot-password/send-otp")
def send_forgot_password_otp(req: ForgotPasswordRequest) -> dict:
    """
    Generates and dispatches a 6-digit OTP to a registered user's email for password reset.
    """
    clean_email = (req.email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Please provide a valid email address.")

    admin = _admin_user()
    is_admin = clean_email in (
        f"{settings.ADMIN_USERNAME.lower()}@appshield.ai",
        admin["email"].lower(),
    ) or (getattr(settings, "DESIGNATED_ADMIN_EMAIL", "").strip().lower() == clean_email)

    user_exists = is_admin
    if not user_exists:
        try:
            db_user = users_collection.find_one({"email": clean_email})
            if db_user:
                user_exists = True
        except Exception:
            user_exists = clean_email in _LOCAL_USERS

    if not user_exists:
        raise HTTPException(status_code=404, detail="No registered account matches this email address.")

    # Generate 6-digit cryptographically secure numeric OTP
    otp_code = f"{secrets.randbelow(900000) + 100000:06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=10)

    otp_record = {
        "email": clean_email,
        "otp": otp_code,
        "expires_at": expires_at.isoformat(),
        "attempts": 0,
        "verified": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    _PASSWORD_RESET_OTPS[clean_email] = otp_record

    try:
        password_resets_collection.update_one(
            {"email": clean_email},
            {"$set": otp_record},
            upsert=True
        )
    except Exception as exc:
        logger.warning(f"Failed to persist OTP to database: {exc}")

    # Dispatch email via SMTP
    sent, error_msg = send_email_otp(clean_email, otp_code)
    if not sent:
        logger.warning(f"SMTP delivery failed for {clean_email}: {error_msg}")
        raise HTTPException(
            status_code=500,
            detail="Unable to send verification email. Please verify server SMTP settings.",
        )

    logger.info(f"Successfully sent password reset email to {clean_email}")

    return {
        "status": "ok",
        "message": f"A 6-digit verification code has been sent to {clean_email}. Please check your inbox and spam folder.",
        "email": clean_email,
        "expires_in_minutes": 10,
    }


def send_email_otp(recipient_email: str, otp_code: str) -> tuple[bool, str]:
    """
    Sends a 6-digit OTP verification code to the recipient's email address via SMTP.
    Supports both SSL (port 465) and STARTTLS (port 587/25).
    """
    try:
        env_path = Path(__file__).resolve().parent.parent.parent / ".env"
        env_vals = read_env_file(env_path)
    except Exception:
        env_vals = {}

    smtp_host = env_vals.get("SMTP_HOST") or settings.SMTP_HOST or os.getenv("SMTP_HOST") or "smtp.gmail.com"
    smtp_port = int(env_vals.get("SMTP_PORT") or settings.SMTP_PORT or os.getenv("SMTP_PORT", "587"))
    smtp_user = env_vals.get("SMTP_USER") or settings.SMTP_USER or os.getenv("SMTP_USER")
    smtp_pass = env_vals.get("SMTP_PASSWORD") or settings.SMTP_PASSWORD or os.getenv("SMTP_PASSWORD")
    sender_email = env_vals.get("SMTP_FROM_EMAIL") or settings.SMTP_FROM_EMAIL or os.getenv("SMTP_FROM_EMAIL") or smtp_user or "noreply@appshield.ai"

    if not smtp_host or not smtp_user or not smtp_pass:
        return False, "SMTP credentials are not configured in the server environment (backend/.env)"

    import smtplib
    from email.mime.text import MIMEText
    from email.mime.multipart import MIMEMultipart

    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"AppShield AI — Your Password Reset Code: {otp_code}"
    msg["From"] = f"AppShield AI Security <{sender_email}>"
    msg["To"] = recipient_email

    text_content = (
        f"AppShield AI Security Verification\n\n"
        f"Your 6-digit password reset code is: {otp_code}\n\n"
        f"This one-time passcode is valid for 10 minutes.\n"
        f"If you did not request this password reset, please secure your account immediately.\n\n"
        f"— The AppShield AI Threat Team"
    )
    safe_email = html.escape(recipient_email)
    html_content = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>AppShield AI Password Reset</title>
</head>
<body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #f8fafc; margin: 0; padding: 32px 16px;">
  <div style="max-width: 520px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 16px; padding: 36px 32px; box-shadow: 0 4px 20px rgba(0,0,0,0.05);">
    <div style="display: flex; align-items: center; gap: 10px; margin-bottom: 24px;">
      <h2 style="margin: 0; font-size: 20px; font-weight: 800; color: #0f172a; letter-spacing: -0.5px;">AppShield <span style="background: #eff6ff; color: #2563eb; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-family: monospace;">AI</span></h2>
    </div>
    <h1 style="font-size: 18px; font-weight: 700; color: #1e293b; margin: 0 0 12px 0;">Password Reset Verification</h1>
    <p style="font-size: 14px; line-height: 1.6; color: #475569; margin: 0 0 24px 0;">
      We received a request to reset the password for your account associated with <strong>{safe_email}</strong>.
    </p>
    <div style="background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; text-align: center; margin: 24px 0;">
      <span style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1.5px; color: #64748b; display: block; margin-bottom: 8px;">Your 6-Digit Passcode</span>
      <span style="font-family: monospace, Consolas, Courier; font-size: 36px; font-weight: 800; letter-spacing: 8px; color: #2563eb; display: inline-block;">{otp_code}</span>
    </div>
    <p style="font-size: 13px; line-height: 1.5; color: #64748b; margin: 0 0 16px 0;">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#64748b" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display: inline-block; vertical-align: -2px; margin-right: 4px;"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>This code will expire in <strong>10 minutes</strong>. For your security, never share this code with anyone.
    </p>
    <p style="font-size: 12px; line-height: 1.5; color: #94a3b8; margin: 24px 0 0 0; border-top: 1px solid #f1f5f9; padding-top: 16px;">
      If you did not request a password reset, you can safely ignore this email.
    </p>
  </div>
</body>
</html>
"""
    msg.attach(MIMEText(text_content, "plain"))
    msg.attach(MIMEText(html_content, "html"))

    try:
        if smtp_port == 465:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
        logger.info(f"Successfully dispatched OTP email via SMTP ({smtp_host}) to {recipient_email}")
        return True, "Email sent successfully."
    except Exception as exc:
        logger.error(f"Failed to send email via SMTP ({smtp_host}:{smtp_port}): {exc}", exc_info=True)
        return False, str(exc)


@router.post("/forgot-password/verify-otp")
def verify_forgot_password_otp(req: VerifyOtpRequest) -> dict:
    """
    Validates the 6-digit OTP code submitted by the user.
    """
    clean_email = (req.email or "").strip().lower()
    clean_otp = (req.otp or "").strip()

    if not clean_email or not clean_otp:
        raise HTTPException(status_code=400, detail="Email and 6-digit OTP are required.")

    # Retrieve record from memory or MongoDB
    record = _PASSWORD_RESET_OTPS.get(clean_email)
    if not record:
        try:
            doc = password_resets_collection.find_one({"email": clean_email})
            if doc:
                record = doc
        except Exception:
            pass

    if not record:
        raise HTTPException(status_code=400, detail="No active OTP request found for this email. Please request a new code.")

    # Check expiration (fail-closed)
    expires_str = record.get("expires_at")
    if not expires_str:
        raise HTTPException(status_code=400, detail="OTP session is invalid. Please request a new code.")
    try:
        expires_at = datetime.fromisoformat(str(expires_str))
        if datetime.now(timezone.utc) > expires_at:
            raise HTTPException(status_code=400, detail="OTP has expired. Please request a new code.")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=400, detail="OTP session has expired or is invalid.") from exc

    # Check attempts
    attempts = int(record.get("attempts", 0) or 0)
    if attempts >= 5:
        raise HTTPException(status_code=429, detail="Too many invalid attempts. Please request a new OTP.")

    if not secrets.compare_digest(str(record.get("otp", "")), clean_otp):
        record["attempts"] = attempts + 1
        _PASSWORD_RESET_OTPS[clean_email] = record
        try:
            password_resets_collection.update_one({"email": clean_email}, {"$inc": {"attempts": 1}})
        except Exception:
            pass
        raise HTTPException(status_code=400, detail="Invalid OTP code. Please check and try again.")

    reset_jti = uuid.uuid4().hex
    record["verified"] = True
    record["reset_jti"] = reset_jti
    _PASSWORD_RESET_OTPS[clean_email] = record
    try:
        password_resets_collection.update_one(
            {"email": clean_email},
            {"$set": {"verified": True, "reset_jti": reset_jti}},
        )
    except Exception:
        pass

    reset_token = create_access_token(
        data={"sub": clean_email, "purpose": "password_reset", "jti": reset_jti},
        expires_delta=timedelta(minutes=15)
    )

    return {
        "status": "ok",
        "message": "OTP verified successfully.",
        "email": clean_email,
        "reset_token": reset_token,
    }


@router.post("/forgot-password/reset-password")
def reset_password_with_otp(req: ResetPasswordWithOtpRequest) -> dict:
    """
    Verifies the OTP or single-use reset_token and updates the existing user's password.
    """
    clean_email = (req.email or "").strip().lower()
    clean_otp = (req.otp or "").strip()
    new_password = req.new_password

    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Valid email is required.")
    is_valid, err_msg = validate_strong_password(new_password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=err_msg)

    record = _PASSWORD_RESET_OTPS.get(clean_email)
    if not record:
        try:
            record = password_resets_collection.find_one({"email": clean_email})
        except Exception:
            record = None

    # Validate authorization via single-use reset_token or OTP with attempt limits
    authorized = False
    used_jti: Optional[str] = None
    if req.reset_token:
        try:
            payload = jwt_decode(req.reset_token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            jti = payload.get("jti")
            if (
                payload.get("sub") == clean_email
                and payload.get("purpose") == "password_reset"
                and jti
                and jti not in _USED_RESET_JTIS
                and record
                and record.get("reset_jti") == jti
            ):
                authorized = True
                used_jti = jti
        except Exception:
            authorized = False

    if not authorized and clean_otp and record:
        attempts = int(record.get("attempts", 0) or 0)
        if attempts >= 5:
            raise HTTPException(status_code=429, detail="Too many invalid attempts. Please request a new OTP.")

        expires_str = record.get("expires_at")
        if expires_str:
            try:
                expires_at = datetime.fromisoformat(str(expires_str))
                if datetime.now(timezone.utc) <= expires_at:
                    if secrets.compare_digest(str(record.get("otp", "")), clean_otp):
                        authorized = True
                    else:
                        record["attempts"] = attempts + 1
                        _PASSWORD_RESET_OTPS[clean_email] = record
                        try:
                            password_resets_collection.update_one({"email": clean_email}, {"$inc": {"attempts": 1}})
                        except Exception:
                            pass
            except Exception:
                authorized = False

    if not authorized:
        raise HTTPException(status_code=400, detail="Invalid or expired reset session. Please verify your OTP again.")

    # Verify target account actually exists before updating (strictly by email)
    admin = _admin_user()
    is_primary_admin = clean_email in (
        f"{settings.ADMIN_USERNAME.lower()}@appshield.ai",
        admin["email"].lower(),
    )
    existing_user = None
    try:
        existing_user = users_collection.find_one({"email": clean_email})
    except Exception:
        existing_user = _LOCAL_USERS.get(clean_email)

    if not existing_user and not is_primary_admin:
        raise HTTPException(status_code=404, detail="No registered account matches this email address.")

    # Hash new password and update existing user strictly by email
    hashed_password = hash_password(new_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    is_admin = is_admin_identity(clean_email)

    try:
        users_collection.update_one(
            {"email": clean_email},
            {
                "$set": {
                    "hashed_password": hashed_password,
                    "updated_at": now_iso,
                }
            },
            upsert=is_primary_admin,
        )
        if is_primary_admin:
            users_collection.update_one(
                {"username": settings.ADMIN_USERNAME},
                {"$set": {"hashed_password": hashed_password, "updated_at": now_iso}},
                upsert=False,
            )
    except Exception as exc:
        logger.error(f"Failed to update password in database: {exc}")
        raise HTTPException(status_code=500, detail="Failed to save new password.") from exc

    if clean_email in _LOCAL_USERS:
        _LOCAL_USERS[clean_email]["hashed_password"] = hashed_password

    # Clear OTP record & revoke JTI to prevent replay
    if used_jti:
        _USED_RESET_JTIS.add(used_jti)
    _PASSWORD_RESET_OTPS.pop(clean_email, None)
    try:
        password_resets_collection.delete_one({"email": clean_email})
    except Exception:
        pass

    return {
        "status": "ok",
        "message": "Your password has been successfully reset! You can now log in with your new credentials.",
        "email": clean_email,
    }


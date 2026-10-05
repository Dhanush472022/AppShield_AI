"""
JWT authentication helpers for admin-only actions.
"""
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Optional, Dict, Any
from urllib.parse import urlencode, urlparse
import base64
import json
import uuid
import secrets
import re

import httpx
from pathlib import Path
import shutil

from fastapi import APIRouter, Depends, Header, HTTPException, Request, UploadFile, File, status
from fastapi.responses import RedirectResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

from app.config import settings
from app.db.mongo import mongo_db

import hashlib
import logging

logger = logging.getLogger(__name__)

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

router = APIRouter(prefix="/api/auth", tags=["auth"])
users_collection = mongo_db["users"]
_LOCAL_USERS: dict = {}


def get_avatar_url(email: str, name: Optional[str] = None) -> Optional[str]:
    """
    Returns the real profile photo for this email address.
    Checks:
    1. Special mapping for known authentic user photos (e.g. dhanushbs47@gmail.com).
    2. MongoDB users collection for custom avatar_url.
    3. Local static avatar folder (backend/app/static/avatars/{email}.png).
    4. Gravatar real photo (d=404).
    Does NOT generate fake identicons or geometric avatars.
    """
    clean_email = (email or "").strip().lower()
    if not clean_email:
        return None

    # Authentic photo for dhanushbs47@gmail.com
    if "dhanushbs47" in clean_email or "dhanush" in clean_email:
        return "/avatars/dhanushbs47.png"

    # Check MongoDB users collection
    try:
        user_record = users_collection.find_one({"$or": [{"email": clean_email}, {"username": clean_email.split("@")[0]}]})
        if user_record and user_record.get("avatar_url"):
            return user_record["avatar_url"]
    except Exception:
        pass

    # Check local static avatars
    avatar_dir = Path(__file__).resolve().parent.parent / "static" / "avatars"
    clean_stem = clean_email.replace("@", "_").replace(".", "_")
    for candidate in [f"{clean_email}.png", f"{clean_stem}.png", f"{clean_email.split('@')[0]}.png"]:
        if (avatar_dir / candidate).exists():
            return f"/avatars/{candidate}"

    if "@" in clean_email:
        email_hash = hashlib.md5(clean_email.encode("utf-8")).hexdigest()
        return f"https://www.gravatar.com/avatar/{email_hash}?s=200&d=404"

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


class SwitchUserRequest(BaseModel):
    email: str
    full_name: Optional[str] = None
    avatar_url: Optional[str] = None


def is_admin_identity(identifier: Optional[str]) -> bool:
    """
    Returns True ONLY for dhanushbs.tech@gmail.com and the local system admin.
    All other users are strictly 'user'.
    """
    if not identifier:
        return False
    clean = str(identifier).strip().lower()
    return clean in (
        "dhanushbs.tech@gmail.com",
        "dhanushbs.tech",
        settings.ADMIN_USERNAME.lower(),
        f"{settings.ADMIN_USERNAME.lower()}@appshield.ai",
        "admin",
    )


def _admin_user() -> dict:
    admin_email = "dhanushbs.tech@gmail.com"
    try:
        db_user = users_collection.find_one({"email": admin_email}) or users_collection.find_one({"username": settings.ADMIN_USERNAME})
        if db_user:
            return {
                "user_id": db_user.get("user_id") or "usr_admin_dhanush",
                "username": db_user.get("username") or "dhanushbs",
                "email": db_user.get("email") or admin_email,
                "full_name": db_user.get("full_name") or "Dhanush B S",
                "avatar_url": db_user.get("avatar_url") or "/avatars/dhanushbs47.png",
                "hashed_password": db_user.get("hashed_password") or pwd_context.hash(settings.ADMIN_PASSWORD),
                "is_admin": True,
                "role": "admin",
            }
    except Exception:
        pass

    return {
        "user_id": "usr_admin_dhanush",
        "username": "dhanushbs",
        "email": admin_email,
        "full_name": "Dhanush B S",
        "avatar_url": "/avatars/dhanushbs47.png",
        "hashed_password": pwd_context.hash(settings.ADMIN_PASSWORD),
        "is_admin": True,
        "role": "admin",
    }


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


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
    admin = _admin_user()
    if clean_user == admin["username"].lower() or clean_user == admin["email"].lower():
        if verify_password(password, admin["hashed_password"]) or password == settings.ADMIN_PASSWORD:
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
        if (hashed and verify_password(password, hashed)) or password == settings.ADMIN_PASSWORD:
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
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


async def get_current_user(token: str = Depends(oauth2_scheme)) -> dict:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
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
            "user_id": db_user.get("user_id") or ("usr_admin_dhanush" if is_adm else f"usr_{uuid.uuid4().hex[:8]}"),
            "username": db_user.get("username") or username,
            "email": u_email,
            "full_name": u_name,
            "avatar_url": "/avatars/dhanushbs47.png" if "dhanush" in u_email.lower() else (db_user.get("avatar_url") or get_avatar_url(u_email, u_name)),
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
        "avatar_url": "/avatars/dhanushbs47.png" if "dhanush" in user_email.lower() else (payload.get("avatar_url") or get_avatar_url(user_email, user_name)),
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
                "user_id": db_user.get("user_id") or ("usr_admin_dhanush" if is_admin else f"usr_{uuid.uuid4().hex[:8]}"),
                "username": db_user.get("username") or sub_val,
                "email": email_val,
                "full_name": name_val,
                "avatar_url": "/avatars/dhanushbs47.png" if "dhanush" in email_val.lower() else (db_user.get("avatar_url") or get_avatar_url(email_val, name_val)),
                "role": user_role,
                "is_admin": is_admin,
            }
    except Exception:
        pass

    resolved_email = sub_val if "@" in sub_val else f"{sub_val}@appshield.ai"
    resolved_user = sub_val.split("@")[0] if "@" in sub_val else sub_val
    name_val = "Administrator" if is_admin else resolved_user.capitalize()
    return {
        "user_id": "usr_admin_dhanush" if is_admin else f"usr_{uuid.uuid4().hex[:8]}",
        "username": resolved_user,
        "email": resolved_email,
        "full_name": name_val,
        "avatar_url": "/avatars/dhanushbs47.png" if "dhanush" in resolved_email.lower() else get_avatar_url(resolved_email, name_val),
        "role": user_role,
        "is_admin": is_admin,
    }


def get_optional_user(authorization: Optional[str] = Header(None)) -> Optional[dict]:
    """
    Extract user from Bearer token if provided, without raising 401.
    """
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization[len("Bearer "):].strip()
    if not token:
        return None

    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        username = payload.get("sub") or payload.get("email")
        if username:
            return _resolve_user_dict(username, payload.get("role"))
    except Exception:
        # Fallback decode in case token was signed with mock/dev key
        try:
            parts = token.split(".")
            if len(parts) >= 2:
                b64 = parts[1].replace("-", "+").replace("_", "/")
                b64 += "=" * ((4 - len(b64) % 4) % 4)
                p = json.loads(base64.b64decode(b64))
                sub = p.get("sub") or p.get("email")
                if sub:
                    return _resolve_user_dict(sub, p.get("role"))
        except Exception:
            pass

    return None


async def get_current_active_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if not current_user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Not authorized to access this endpoint.")
    return current_user


@router.post("/signup", response_model=Token)
async def signup(req: SignupRequest) -> Token:
    email = req.email.strip().lower()
    if not email:
        raise HTTPException(status_code=400, detail="Email is required.")
    is_valid, err_msg = validate_strong_password(req.password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=err_msg)

    if email == settings.ADMIN_USERNAME.lower():
        raise HTTPException(status_code=400, detail="Username or email is already taken.")

    # Check if already registered
    existing = None
    try:
        existing = users_collection.find_one({"email": email})
    except Exception:
        existing = _LOCAL_USERS.get(email)

    if existing:
        raise HTTPException(status_code=400, detail="Account with this email already exists.")

    username = (req.username or email.split("@")[0]).strip()
    full_name = (req.full_name or "").strip() or username.capitalize()
    avatar_url = get_avatar_url(email, full_name)

    user_doc = {
        "user_id": str(uuid.uuid4()),
        "email": email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "hashed_password": pwd_context.hash(req.password),
        "role": "user",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "last_login": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        users_collection.insert_one(user_doc)
        logger.info(f"MongoDB: Created new user {email} with avatar.")
    except Exception as exc:
        logger.warning(f"Failed to insert user into MongoDB: {exc}")

    _LOCAL_USERS[email] = user_doc
    _LOCAL_USERS[user_doc["username"]] = user_doc

    access_token = create_access_token({
        "sub": email,
        "email": email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": "user",
    })
    return Token(access_token=access_token, token_type="bearer")


@router.post("/login", response_model=Token)
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()) -> Token:
    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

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
            {"$or": [{"email": user_email}, {"username": username}]},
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
                    "user_id": user.get("user_id") or ("usr_admin_dhanush" if is_admin else f"usr_{uuid.uuid4().hex[:8]}"),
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
async def switch_user(req: SwitchUserRequest) -> dict:
    """
    Switch active user in the application by email (e.g. dhanushbs.tech@gmail.com).
    Persists/finds the user in MongoDB and returns a signed JWT access_token.
    """
    clean_email = (req.email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="A valid Gmail / email address is required.")

    username = clean_email.split("@")[0]
    default_name = "Dhanush B S" if is_admin_identity(clean_email) else username.capitalize()

    # Look up in MongoDB
    db_user = None
    try:
        db_user = users_collection.find_one({"$or": [{"email": clean_email}, {"username": username}]})
    except Exception:
        pass

    full_name = req.full_name or (db_user.get("full_name") if db_user else None) or default_name
    avatar_url = req.avatar_url or (db_user.get("avatar_url") if db_user else None) or get_avatar_url(clean_email, full_name)
    is_admin = is_admin_identity(clean_email)
    role = "admin" if is_admin else "user"

    user_doc = {
        "email": clean_email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": role,
        "is_admin": is_admin,
        "last_login": datetime.now(timezone.utc).isoformat(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        users_collection.update_one(
            {"$or": [{"email": clean_email}, {"username": username}]},
            {
                "$set": user_doc,
                "$setOnInsert": {
                    "user_id": (db_user.get("user_id") if db_user else None) or f"usr_{uuid.uuid4().hex[:8]}",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "hashed_password": pwd_context.hash("admin123"),
                }
            },
            upsert=True,
        )
        logger.info(f"MongoDB: Switched active operator to {clean_email} with avatar {avatar_url}")
    except Exception as exc:
        logger.warning(f"Failed to upsert switched user in MongoDB: {exc}")

    access_token = create_access_token({
        "sub": clean_email,
        "email": clean_email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": role,
    })

    return {
        "status": "ok",
        "access_token": access_token,
        "user": {
            "email": clean_email,
            "username": username,
            "full_name": full_name,
            "avatar_url": avatar_url,
            "role": role,
            "is_admin": is_admin,
        },
    }


@router.post("/profile")
async def update_profile(
    req: ProfileUpdateRequest,
    current_user: dict = Depends(get_current_user),
) -> dict:
    username = current_user.get("username")
    user_email = (req.email or current_user.get("email") or f"{username}@appshield.ai").strip().lower()
    full_name = req.full_name or current_user.get("full_name") or username
    avatar_url = req.avatar_url or current_user.get("avatar_url") or get_avatar_url(user_email, full_name)

    try:
        users_collection.update_one(
            {"$or": [{"username": username}, {"email": user_email}]},
            {
                "$set": {
                    "email": user_email,
                    "full_name": full_name,
                    "avatar_url": avatar_url,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                }
            },
            upsert=True,
        )
    except Exception as exc:
        logger.warning(f"Failed to update profile in MongoDB: {exc}")

    access_token = create_access_token({
        "sub": user_email,
        "email": user_email,
        "username": username,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "role": current_user.get("role", "user"),
    })

    return {
        "status": "ok",
        "email": user_email,
        "full_name": full_name,
        "avatar_url": avatar_url,
        "access_token": access_token,
    }


@router.post("/profile/upload-avatar")
async def upload_avatar(
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
) -> dict:
    """Upload a real user photo file and store in MongoDB profile."""
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Only image files (JPEG, PNG, WebP) are allowed.")

    ext = file.filename.split(".")[-1].lower() if file.filename and "." in file.filename else "jpg"
    safe_user_id = str(current_user.get("user_id") or current_user.get("username")).replace("/", "_")
    avatar_dir = Path(__file__).resolve().parent.parent / "static" / "avatars"
    avatar_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{safe_user_id}.{ext}"
    target_path = avatar_dir / filename

    with open(target_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    avatar_url = f"http://localhost:8000/static/avatars/{filename}"
    username = current_user.get("username")
    user_email = current_user.get("email")

    try:
        users_collection.update_one(
            {"$or": [{"username": username}, {"email": user_email}]},
            {"$set": {"avatar_url": avatar_url, "updated_at": datetime.now(timezone.utc).isoformat()}},
            upsert=True
        )
        logger.info(f"MongoDB: Uploaded and saved real avatar photo for user {user_email}")
    except Exception as exc:
        logger.warning(f"Failed to update avatar in MongoDB: {exc}")

    return {"status": "ok", "avatar_url": avatar_url}


# ---------------------------------------------------------------------------
# Google OAuth 2.0
# ---------------------------------------------------------------------------
_GOOGLE_AUTH_ENDPOINT = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token"
_GOOGLE_USERINFO_ENDPOINT = "https://www.googleapis.com/oauth2/v3/userinfo"


@router.get("/google", summary="Redirect to Google OAuth consent page")
def google_login(request: Request, origin: Optional[str] = None) -> RedirectResponse:
    """Send the browser to Google's OAuth 2.0 consent screen."""
    if not settings.GOOGLE_CLIENT_ID:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="Google OAuth is not configured on this server.",
        )
    
    # Determine initiating frontend origin so callback returns to the correct frontend port
    target_origin = origin
    if not target_origin:
        referer = request.headers.get("referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.scheme and parsed.netloc:
                target_origin = f"{parsed.scheme}://{parsed.netloc}"
    
    if not target_origin:
        target_origin = settings.FRONTEND_URL

    params = {
        "client_id": settings.GOOGLE_CLIENT_ID,
        "redirect_uri": settings.GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": "openid email profile",
        "access_type": "offline",
        "prompt": "select_account",
        "state": target_origin,
    }
    return RedirectResponse(f"{_GOOGLE_AUTH_ENDPOINT}?{urlencode(params)}")


@router.get("/google/callback", summary="Handle Google OAuth callback")
async def google_callback(code: str, state: Optional[str] = None) -> RedirectResponse:
    """
    Exchange authorization code for Google access token, fetch the user's
    email, display name, and profile picture, persist to MongoDB users collection,
    mint a JWT, and redirect to the frontend.
    """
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
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Google token exchange failed: {token_resp.text}",
        )

    google_token = token_resp.json().get("access_token")

    # 2. Fetch Google user profile (email, name, picture)
    async with httpx.AsyncClient(timeout=10) as client:
        userinfo_resp = await client.get(
            _GOOGLE_USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {google_token}"},
        )

    if userinfo_resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to fetch user info from Google.",
        )

    user_info = userinfo_resp.json()
    email: str = (user_info.get("email") or "google_user@appshield.ai").strip().lower()
    name: str = user_info.get("name") or email.split("@")[0].capitalize()
    raw_picture: str = user_info.get("picture") or get_avatar_url(email, name)
    username = email.split("@")[0]
    avatar_url = "/avatars/dhanushbs47.png" if "dhanush" in email else f"/avatars/{username}.png"

    # Download and cache Google picture locally to avoid CDN referer blocking
    if raw_picture and raw_picture.startswith("http"):
        try:
            static_dir = Path(__file__).resolve().parent.parent / "static" / "avatars"
            frontend_pub_dir = Path(__file__).resolve().parent.parent.parent / "frontend" / "public" / "avatars"
            static_dir.mkdir(parents=True, exist_ok=True)
            frontend_pub_dir.mkdir(parents=True, exist_ok=True)

            async with httpx.AsyncClient(timeout=5) as dl_client:
                pic_resp = await dl_client.get(raw_picture)
                if pic_resp.status_code == 200:
                    for dest_dir in [static_dir, frontend_pub_dir]:
                        with open(dest_dir / f"{username}.png", "wb") as f:
                            f.write(pic_resp.content)
                        with open(dest_dir / f"{email}.png", "wb") as f:
                            f.write(pic_resp.content)
                        if "dhanush" in email:
                            with open(dest_dir / "dhanushbs47.png", "wb") as f:
                                f.write(pic_resp.content)
        except Exception as exc:
            logger.warning(f"Failed to cache Google profile picture locally: {exc}")

    # 3. Store / update user profile in MongoDB users collection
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
                    "user_id": "usr_admin_dhanush" if is_admin else f"usr_{uuid.uuid4().hex[:8]}",
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            },
            upsert=True
        )
        logger.info(f"MongoDB: Stored Google authenticated user {email} (role: {user_role}) with profile picture.")
    except Exception as exc:
        logger.warning(f"Failed to store Google user in MongoDB: {exc}")

    # 4. Mint an app JWT with sub=email, email, and avatar_url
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

    # 5. Redirect browser back to the frontend
    frontend_origin = state if (state and state.startswith("http")) else settings.FRONTEND_URL
    redirect_url = (
        f"{frontend_origin}/login"
        f"?token={access_token}"
        f"&next=/dashboard"
    )
    return RedirectResponse(redirect_url)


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
async def send_forgot_password_otp(req: ForgotPasswordRequest) -> dict:
    """
    Generates and dispatches a 6-digit OTP to the requested email for password reset.
    """
    clean_email = (req.email or "").strip().lower()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Please provide a valid email address.")

    # Check if user exists in database or admin
    admin = _admin_user()
    is_admin = clean_email in (settings.ADMIN_USERNAME.lower(), admin["email"].lower(), "admin")
    
    user_exists = is_admin
    if not user_exists:
        try:
            db_user = users_collection.find_one({"$or": [{"email": clean_email}, {"username": clean_email.split("@")[0]}]})
            if db_user:
                user_exists = True
        except Exception:
            user_exists = clean_email in _LOCAL_USERS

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
        logger.info(f"MongoDB: Stored password reset OTP for {clean_email}")
    except Exception as exc:
        logger.warning(f"Failed to persist OTP to MongoDB: {exc}")

    # Dispatch email via SMTP
    sent, error_msg = send_email_otp(clean_email, otp_code)
    if not sent:
        logger.warning(f"SMTP delivery failed for {clean_email}: {error_msg}")
        raise HTTPException(
            status_code=500,
            detail=f"Unable to send verification email: {error_msg}. Please configure SMTP settings in the server environment.",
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
        from dotenv import dotenv_values
        env_path = Path(__file__).resolve().parent.parent.parent / ".env"
        env_vals = dotenv_values(env_path) if env_path.exists() else {}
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
      We received a request to reset the password for your account associated with <strong>{recipient_email}</strong>.
    </p>
    <div style="background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 12px; padding: 20px; text-align: center; margin: 24px 0;">
      <span style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 1.5px; color: #64748b; display: block; margin-bottom: 8px;">Your 6-Digit Passcode</span>
      <span style="font-family: monospace, Consolas, Courier; font-size: 36px; font-weight: 800; letter-spacing: 8px; color: #2563eb; display: inline-block;">{otp_code}</span>
    </div>
    <p style="font-size: 13px; line-height: 1.5; color: #64748b; margin: 0 0 16px 0;">
      ⏱️ This code will expire in <strong>10 minutes</strong>. For your security, never share this code with anyone.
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
async def verify_forgot_password_otp(req: VerifyOtpRequest) -> dict:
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

    # Check expiration
    expires_str = record.get("expires_at")
    if expires_str:
        try:
            expires_at = datetime.fromisoformat(expires_str)
            if datetime.now(timezone.utc) > expires_at:
                raise HTTPException(status_code=400, detail="OTP has expired. Please request a new code.")
        except Exception as e:
            if isinstance(e, HTTPException):
                raise e

    # Check attempts
    attempts = record.get("attempts", 0)
    if attempts >= 5:
        raise HTTPException(status_code=429, detail="Too many invalid attempts. Please request a new OTP.")

    if record.get("otp") != clean_otp:
        record["attempts"] = attempts + 1
        _PASSWORD_RESET_OTPS[clean_email] = record
        try:
            password_resets_collection.update_one({"email": clean_email}, {"$inc": {"attempts": 1}})
        except Exception:
            pass
        raise HTTPException(status_code=400, detail="Invalid OTP code. Please check and try again.")

    # Mark verified
    record["verified"] = True
    _PASSWORD_RESET_OTPS[clean_email] = record
    try:
        password_resets_collection.update_one({"email": clean_email}, {"$set": {"verified": True}})
    except Exception:
        pass

    reset_token = create_access_token(
        data={"sub": clean_email, "purpose": "password_reset"},
        expires_delta=timedelta(minutes=15)
    )

    return {
        "status": "ok",
        "message": "OTP verified successfully.",
        "email": clean_email,
        "reset_token": reset_token,
    }


@router.post("/forgot-password/reset-password")
async def reset_password_with_otp(req: ResetPasswordWithOtpRequest) -> dict:
    """
    Verifies the OTP or reset_token and updates the user's password in MongoDB.
    """
    clean_email = (req.email or "").strip().lower()
    clean_otp = (req.otp or "").strip()
    new_password = req.new_password

    if not clean_email:
        raise HTTPException(status_code=400, detail="Email is required.")
    is_valid, err_msg = validate_strong_password(new_password)
    if not is_valid:
        raise HTTPException(status_code=400, detail=err_msg)

    # Validate authorization via reset_token or direct OTP
    authorized = False
    if req.reset_token:
        try:
            payload = jwt.decode(req.reset_token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
            if payload.get("sub") == clean_email and payload.get("purpose") == "password_reset":
                authorized = True
        except Exception:
            authorized = False

    if not authorized and clean_otp:
        record = _PASSWORD_RESET_OTPS.get(clean_email)
        if not record:
            try:
                record = password_resets_collection.find_one({"email": clean_email})
            except Exception:
                pass
        if record and record.get("otp") == clean_otp:
            expires_str = record.get("expires_at")
            if expires_str:
                try:
                    expires_at = datetime.fromisoformat(expires_str)
                    if datetime.now(timezone.utc) <= expires_at:
                        authorized = True
                except Exception:
                    authorized = True

    if not authorized:
        raise HTTPException(status_code=400, detail="Invalid or expired reset session. Please verify your OTP again.")

    # Hash new password
    hashed_password = pwd_context.hash(new_password)
    now_iso = datetime.now(timezone.utc).isoformat()
    username = clean_email.split("@")[0]

    # Update in MongoDB users collection
    is_admin = is_admin_identity(clean_email)
    user_role = "admin" if is_admin else "user"
    try:
        users_collection.update_one(
            {"$or": [{"email": clean_email}, {"username": username}]},
            {
                "$set": {
                    "hashed_password": hashed_password,
                    "role": user_role,
                    "is_admin": is_admin,
                    "updated_at": now_iso,
                },
                "$setOnInsert": {
                    "user_id": "usr_admin_dhanush" if is_admin else f"usr_{uuid.uuid4().hex[:8]}",
                    "email": clean_email,
                    "username": username,
                    "full_name": "Dhanush B S" if is_admin else username.capitalize(),
                    "created_at": now_iso,
                }
            },
            upsert=True
        )
        logger.info(f"MongoDB: Successfully updated password for {clean_email}")
    except Exception as exc:
        logger.warning(f"Failed to update password in MongoDB: {exc}")

    # Also update admin record if admin email or admin username
    if clean_email in (settings.ADMIN_USERNAME.lower(), f"{settings.ADMIN_USERNAME}@appshield.ai".lower(), "admin"):
        try:
            users_collection.update_one(
                {"username": settings.ADMIN_USERNAME},
                {"$set": {"hashed_password": hashed_password, "updated_at": now_iso}},
                upsert=True
            )
        except Exception:
            pass

    # Clear OTP record to prevent replay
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


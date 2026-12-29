"""
Minimal stdlib security helpers replacing passlib, python-jose (HS256), and python-dotenv.
"""
import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, Optional

_PBKDF2_ROUNDS = 29000
_PBKDF2_PREFIX = "pbkdf2-sha256"


class JWTError(Exception):
    """Raised when a JWT cannot be decoded or verified."""


def _ab64_encode(data: bytes) -> str:
    # passlib adapted base64: standard alphabet with '+' -> '.' and stripped '='
    return base64.b64encode(data).decode("ascii").replace("+", ".").rstrip("=")


def _ab64_decode(text: str) -> bytes:
    normalized = text.replace(".", "+")
    pad = (-len(normalized)) % 4
    return base64.b64decode(normalized + ("=" * pad))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    pad = (-len(text)) % 4
    return base64.urlsafe_b64decode(text + ("=" * pad))


def hash_password(plain_password: str, rounds: int = _PBKDF2_ROUNDS) -> str:
    """Hash a password in passlib-compatible $pbkdf2-sha256$ format."""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, rounds, dklen=32)
    return f"${_PBKDF2_PREFIX}${rounds}${_ab64_encode(salt)}${_ab64_encode(digest)}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Constant-time verification for passlib-compatible $pbkdf2-sha256$ hashes."""
    if not plain_password or not hashed_password:
        return False
    parts = hashed_password.split("$")
    if len(parts) != 5 or parts[0] != "" or parts[1] != _PBKDF2_PREFIX:
        return False
    try:
        rounds = int(parts[2])
        salt = _ab64_decode(parts[3])
        expected = _ab64_decode(parts[4])
    except Exception:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", plain_password.encode("utf-8"), salt, rounds, dklen=len(expected))
    return hmac.compare_digest(actual, expected)


def _json_default(obj):
    if isinstance(obj, datetime):
        dt = obj if obj.tzinfo is not None else obj.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")


def jwt_encode(payload: dict, secret: str, algorithm: str = "HS256") -> str:
    if algorithm != "HS256":
        raise JWTError(f"Unsupported JWT algorithm: {algorithm}")
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
    body_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), default=_json_default).encode("utf-8")
    )
    signing_input = f"{header_b64}.{body_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header_b64}.{body_b64}.{_b64url_encode(sig)}"


def jwt_decode(token: str, secret: str, algorithms: Optional[Iterable[str]] = None) -> dict:
    allowed = set(algorithms) if algorithms is not None else {"HS256"}
    if "HS256" not in allowed:
        raise JWTError("Algorithm not allowed.")
    if not token or not isinstance(token, str):
        raise JWTError("Invalid token.")
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("Malformed JWT.")
    header_b64, body_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "HS256":
            raise JWTError("Unexpected JWT algorithm.")
        signing_input = f"{header_b64}.{body_b64}".encode("ascii")
        expected_sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(actual_sig, expected_sig):
            raise JWTError("Invalid JWT signature.")
        payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        if not isinstance(payload, dict):
            raise JWTError("Invalid JWT payload.")
    except JWTError:
        raise
    except Exception as exc:
        raise JWTError("Failed to decode JWT.") from exc

    now = time.time()
    exp = payload.get("exp")
    if exp is not None:
        try:
            if float(exp) < now:
                raise JWTError("Token has expired.")
        except (TypeError, ValueError) as exc:
            raise JWTError("Invalid exp claim.") from exc
    nbf = payload.get("nbf")
    if nbf is not None:
        try:
            if float(nbf) > now:
                raise JWTError("Token not yet valid.")
        except (TypeError, ValueError) as exc:
            raise JWTError("Invalid nbf claim.") from exc
    return payload


def read_env_file(env_path: Path) -> Dict[str, str]:
    """Lightweight .env reader replacing python-dotenv's dotenv_values."""
    values: Dict[str, str] = {}
    if not env_path.exists():
        return values
    try:
        for raw_line in env_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if key:
                values[key] = val
    except Exception:
        return {}
    return values

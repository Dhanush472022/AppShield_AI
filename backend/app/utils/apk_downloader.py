"""
Downloads an APK from a direct URL to a temp path, hands it to the analyzer,
then deletes it — per the spec: "downloads temporarily, analyzes, deletes
file, stores only extracted features."
"""
import hashlib
import ipaddress
import socket
import uuid
from pathlib import Path
from typing import Optional, Callable
from urllib.parse import urlparse, urljoin

import httpx

from app.config import settings


import time
import logging

logger = logging.getLogger(__name__)

MAX_APK_SIZE_BYTES = getattr(settings, "MAX_APK_SIZE_BYTES", 500 * 1024 * 1024)  # 500 MB max
MAX_DOWNLOAD_SECONDS = getattr(settings, "MAX_DOWNLOAD_SECONDS", 300)  # 5 minutes
CHUNK_SIZE = 512 * 1024  # 512 KB chunks for fast streaming


def _stream_to_file(
    response,
    dest: Path,
    deadline: float,
    progress_callback: Optional[Callable[[int, Optional[int]], None]] = None,
):
    max_mb = MAX_APK_SIZE_BYTES // (1024 * 1024)
    content_type = response.headers.get("content-type", "").lower()
    if "text/html" in content_type or "application/xhtml" in content_type:
        raise ValueError(
            "The provided URL returned an HTML webpage rather than an .apk file. "
            "Please provide a direct download link or upload the APK directly."
        )

    content_length = response.headers.get("content-length")
    cl = None
    if content_length:
        try:
            cl = int(content_length)
            if cl > MAX_APK_SIZE_BYTES:
                raise ValueError(
                    f"APK file size ({cl // (1024 * 1024)}MB) exceeds the maximum allowed scan limit of {max_mb}MB."
                )
        except ValueError as val_err:
            if "exceeds" in str(val_err):
                raise
            cl = None

    if progress_callback:
        try:
            progress_callback(0, cl)
        except Exception:
            pass

    total_bytes = 0
    first_chunk = True
    last_callback_time = 0.0

    with open(dest, "wb") as f:
        for chunk in response.iter_bytes(chunk_size=CHUNK_SIZE):
            if time.time() > deadline:
                raise TimeoutError(
                    f"APK download timed out after {MAX_DOWNLOAD_SECONDS}s. The remote server was too slow."
                )
            if chunk:
                if first_chunk:
                    # Strict APK/ZIP magic signature check (PK\x03\x04 or empty ZIP PK\x05\x06)
                    if not chunk.startswith(b"PK\x03\x04") and not chunk.startswith(b"PK\x05\x06"):
                        raise ValueError(
                            "The URL did not return a valid Android APK binary (missing ZIP/APK signature)."
                        )
                    first_chunk = False

                total_bytes += len(chunk)
                if total_bytes > MAX_APK_SIZE_BYTES:
                    raise ValueError(f"APK download exceeded maximum {max_mb}MB limit.")
                f.write(chunk)
                now = time.time()
                if progress_callback and (now - last_callback_time >= 0.15 or total_bytes == len(chunk)):
                    last_callback_time = now
                    try:
                        progress_callback(total_bytes, cl)
                    except Exception:
                        pass

    if progress_callback:
        try:
            progress_callback(total_bytes, cl or total_bytes)
        except Exception:
            pass


def _validate_public_http_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid http:// or https:// APK URLs are supported.")

    host = parsed.hostname.strip().lower()
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Downloading APKs from local or internal hostnames is blocked for security.")

    try:
        addr_infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve remote host '{host}'.") from exc

    for info in addr_infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                raise ValueError("Downloading APKs from private, loopback, or metadata IP addresses is blocked.")
        except ValueError as val_err:
            if "blocked" in str(val_err):
                raise
            continue
    return raw_url


def download_apk(
    url: str,
    progress_callback: Optional[Callable[[int, Optional[int]], None]] = None,
) -> Path:
    clean_url = str(url).strip()
    if not clean_url.startswith("http://") and not clean_url.startswith("https://"):
        clean_url = f"https://{clean_url}"

    _validate_public_http_url(clean_url)
    dest = settings.TEMP_APK_DIR / f"{uuid.uuid4().hex}.apk"

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
    }

    deadline = time.time() + MAX_DOWNLOAD_SECONDS

    if progress_callback:
        try:
            progress_callback(0, None)
        except Exception:
            pass

    timeout = httpx.Timeout(connect=25.0, read=60.0, write=30.0, pool=30.0)
    retryable_statuses = (500, 502, 503, 504)

    try:
        with httpx.Client(timeout=timeout, verify=True, follow_redirects=False, headers=headers) as client:
            current_url = clean_url
            for _hop in range(6):
                _validate_public_http_url(current_url)
                for attempt in range(2):
                    try:
                        with client.stream("GET", current_url) as r:
                            if r.is_redirect or r.status_code in (301, 302, 303, 307, 308):
                                loc = r.headers.get("location")
                                if not loc:
                                    raise ValueError("Remote server returned a redirect without a Location header.")
                                current_url = urljoin(current_url, loc)
                                break
                            if r.status_code in retryable_statuses and attempt == 0:
                                time.sleep(0.2)
                                continue
                            r.raise_for_status()
                            _stream_to_file(r, dest, deadline, progress_callback)
                            return dest
                    except (httpx.ConnectError, httpx.ReadTimeout):
                        if attempt == 0 and time.time() < deadline:
                            time.sleep(0.2)
                            continue
                        raise

            raise ValueError("Too many redirects while downloading APK.")
    except Exception:
        cleanup(dest)
        raise


def sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def cleanup(path: Optional[Path]):
    if not path:
        return
    try:
        p = Path(path)
        if p.exists() and p.is_file():
            p.unlink()
            logger.info(f"Sandbox security: Temporary APK binary {p.name} permanently deleted from disk.")
    except Exception as exc:
        logger.warning(f"Error while cleaning up temporary APK {path}: {exc}")


def purge_old_temp_apks(max_age_seconds: int = 120):
    """Purges any orphan temporary APK files older than max_age_seconds."""
    try:
        temp_dir = settings.TEMP_APK_DIR
        if not temp_dir.exists():
            return
        now = time.time()
        for f in temp_dir.iterdir():
            if f.is_file() and f.suffix == ".apk":
                try:
                    if now - f.stat().st_mtime > max_age_seconds:
                        f.unlink()
                        logger.info(f"Purged orphan temporary APK: {f.name}")
                except Exception:
                    pass
    except Exception as exc:
        logger.warning(f"Failed to run orphan APK purge: {exc}")

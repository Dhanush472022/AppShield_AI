"""
Extracts metadata from a Google Play Store listing URL:
package name, reviews, screenshots, developer, ratings, permissions.

NOTE: Scraping the Play Store directly is fragile and against Google's ToS
for production use at scale. For a real deployment, swap this for:
  - the unofficial `google-play-scraper` PyPI package, or
  - the official Google Play Developer API (requires publisher access), or
  - a licensed third-party app-intelligence API (Sensor Tower, data.ai)
This module defines the stable extraction contract other modules depend on.
"""
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from difflib import SequenceMatcher, get_close_matches
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, parse_qs, quote

import httpx
from google_play_scraper import app, reviews, search
from google_play_scraper.constants.regex import Regex
from google_play_scraper.constants.request import Formats
from google_play_scraper.utils.request import get


def extract_package_name(play_url: str) -> str:
    cleaned = str(play_url).strip()

    # 1. Direct package name passed (e.g. com.gryphline.endfield.gp)
    if re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$", cleaned):
        return cleaned

    # 2. Extract id parameter from query string
    id_match = re.search(r"(?:[?&]|\b)id=([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)+)", cleaned, re.IGNORECASE)
    if id_match:
        return id_match.group(1)

    # 3. Standard URL parse fallback
    url_to_parse = cleaned if "://" in cleaned else f"https://{cleaned}"
    parsed = urlparse(url_to_parse)
    qs = parse_qs(parsed.query)
    if "id" in qs and qs["id"]:
        return qs["id"][0]

    # 4. Details path fallback
    match = re.search(r"/details/([\w.]+)", cleaned)
    if match:
        return match.group(1)

    # 5. Extract first embedded package name pattern
    pkg_match = re.search(r"\b([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+)\b", cleaned)
    if pkg_match:
        return pkg_match.group(1)

    raise ValueError(
        "Enter a Play Store app details URL with an id parameter, such as "
        "https://play.google.com/store/apps/details?id=com.instagram.android, "
        "or use the Package Name tab with com.instagram.android."
    )


def _normalize_datetime(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        timestamp = value / 1000.0 if value > 10_000_000_000 else value
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return str(value)


def _days_since(value: str) -> int:
    if not value:
        return 0
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - dt).days)
    except ValueError:
        return 0


def _download_image(url: Optional[str]) -> Optional[bytes]:
    if not url:
        return None
    parsed = urlparse(str(url).strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        with httpx.stream("GET", url, timeout=4.0, follow_redirects=True) as response:
            response.raise_for_status()
            content_type = response.headers.get("content-type", "")
            if not content_type.startswith("image/"):
                return None
            max_img_bytes = 5 * 1024 * 1024
            buf = bytearray()
            for chunk in response.iter_bytes(chunk_size=65536):
                if not chunk:
                    continue
                buf.extend(chunk)
                if len(buf) > max_img_bytes:
                    return None
            return bytes(buf)
    except httpx.HTTPError:
        return None


from concurrent.futures import ThreadPoolExecutor


def fetch_play_store_metadata(play_url: str) -> Dict:
    """
    Fetch real Play Store metadata concurrently using google-play-scraper!
    Executes app details retrieval and user reviews retrieval in parallel threads.
    """
    package_name = extract_package_name(play_url)
    
    # Fetch app info and reviews concurrently in parallel worker threads
    with ThreadPoolExecutor(max_workers=2) as pre_executor:
        info_future = pre_executor.submit(app, package_name)
        reviews_future = pre_executor.submit(reviews, package_name, count=50, lang="en", country="us")
        
        info = info_future.result(timeout=15)
        try:
            review_list, _ = reviews_future.result(timeout=10)
        except Exception:
            review_list = []
    
    # Normalize reviews to our expected format
    normalized_reviews: List[Dict] = []
    for r in review_list:
        date_str = _normalize_datetime(r.get("at"))
        normalized_reviews.append({
            "text": r.get("content", ""),
            "rating": r.get("score", 3),
            "date": date_str,
            "author": r.get("userName", "")
        })
    
    last_updated = _normalize_datetime(info.get("updated"))
    downloads = info.get("realInstalls") or info.get("minInstalls") or 0
    screenshots = info.get("screenshots", [])
    
    # Format and round rating score cleanly to 1 decimal place
    raw_score = info.get("score")
    rating_val = None
    if raw_score is not None:
        try:
            parsed_score = float(raw_score)
            if parsed_score > 0:
                rating_val = round(parsed_score, 1)
        except (ValueError, TypeError):
            pass

    # Download icon and screenshots concurrently in parallel threads
    icon_bytes = None
    screenshot_bytes_list: List[bytes] = []

    urls_to_fetch = [info.get("icon")] + screenshots[:5]
    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(_download_image, urls_to_fetch))

    if results:
        icon_bytes = results[0]
        screenshot_bytes_list = [img for img in results[1:] if img]

    return {
        "package_name": package_name,
        "app_name": info.get("title"),
        "developer": {
            "name": info.get("developer"),
            "id": info.get("developerId"),
            "email": info.get("developerEmail"),
            "website": info.get("developerWebsite"),
            "average_rating": rating_val,
            "is_verified": bool(info.get("developerEmail") or info.get("developerWebsite")),
        },
        "permissions": info.get("permissions", []),
        "reviews": normalized_reviews,
        "icon_url": info.get("icon"),
        "screenshots": screenshots,
        "icon_bytes": icon_bytes,
        "screenshot_bytes_list": screenshot_bytes_list,
        "metadata": {
            "category": info.get("genre"),
            "downloads": downloads,
            "installs": info.get("installs"),
            "rating": rating_val,
            "score": rating_val,
            "rating_count": info.get("ratings"),
            "ratings": info.get("ratings"),
            "released": info.get("released"),
            "last_updated": last_updated,
            "days_since_last_update": _days_since(last_updated),
            "version_count": None,
            "play_url": play_url,
            "version": info.get("version"),
            "price": info.get("price")
        }
    }


# ---------------------------------------------------------------------------
# Google Play Store Search Engine with In-Memory Caching
# ---------------------------------------------------------------------------
_PLAY_SEARCH_LOCK = threading.RLock()
_PLAY_SEARCH_CACHE: Dict[str, Tuple[float, List[Dict[str, Any]]]] = {}
_PLAY_SEARCH_TTL = 300  # 5 minutes cache TTL


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val) if val is not None else default
    except (TypeError, ValueError):
        return default


# Curated flagship alias/abbreviation map -> official package ID (metadata is ALWAYS fetched live)
_KNOWN_FLAGSHIP_ALIASES: Dict[str, str] = {
    "whatsapp": "com.whatsapp",
    "wa": "com.whatsapp",
    "whatsapp messenger": "com.whatsapp",
    "whatsapp business": "com.whatsapp.w4b",
    "instagram": "com.instagram.android",
    "insta": "com.instagram.android",
    "ig": "com.instagram.android",
    "threads": "com.instagram.barcelona",
    "spotify": "com.spotify.music",
    "youtube": "com.google.android.youtube",
    "yt": "com.google.android.youtube",
    "youtube music": "com.google.android.apps.youtube.music",
    "facebook": "com.facebook.katana",
    "fb": "com.facebook.katana",
    "messenger": "com.facebook.orca",
    "telegram": "org.telegram.messenger",
    "tg": "org.telegram.messenger",
    "snapchat": "com.snapchat.android",
    "snap": "com.snapchat.android",
    "twitter": "com.twitter.android",
    "x": "com.twitter.android",
    "netflix": "com.netflix.mediaclient",
    "prime video": "com.amazon.avod.thirdpartyclient",
    "hotstar": "in.startv.hotstar",
    "jiohotstar": "in.startv.hotstar",
    "discord": "com.discord",
    "reddit": "com.reddit.frontpage",
    "linkedin": "com.linkedin.android",
    "chrome": "com.android.chrome",
    "gmail": "com.google.android.gm",
    "google maps": "com.google.android.apps.maps",
    "maps": "com.google.android.apps.maps",
    "gpay": "com.google.android.apps.nbu.paisa.user",
    "google pay": "com.google.android.apps.nbu.paisa.user",
    "phonepe": "com.phonepe.app",
    "paytm": "net.one97.paytm",
    "paypal": "com.paypal.android.p2pmobile",
    "amazon": "com.amazon.mShop.android.shopping",
    "flipkart": "com.flipkart.android",
    "zomato": "com.application.zomato",
    "swiggy": "in.swiggy.android",
    "blinkit": "com.grofers.customerapp",
    "uber": "com.ubercab",
    "ola": "com.olacabs.customer",
    "rapido": "com.rapido.passenger",
    "truecaller": "com.truecaller",
    "bgmi": "com.pubg.imobile",
    "battlegrounds mobile india": "com.pubg.imobile",
    "pubg": "com.tencent.ig",
    "pubg mobile": "com.tencent.ig",
    "cod": "com.activision.callofduty.shooter",
    "codm": "com.activision.callofduty.shooter",
    "cod mobile": "com.activision.callofduty.shooter",
    "call of duty": "com.activision.callofduty.shooter",
    "call of duty mobile": "com.activision.callofduty.shooter",
    "free fire": "com.dts.freefireth",
    "ff": "com.dts.freefireth",
    "clash of clans": "com.supercell.clashofclans",
    "coc": "com.supercell.clashofclans",
    "candy crush": "com.king.candycrushsaga",
    "subway surfers": "com.kiloo.subwaysurf",
    "roblox": "com.roblox.client",
    "minecraft": "com.mojang.minecraftpe",
    "among us": "com.innersloth.spacemafia",
    "talking tom": "com.outfit7.mytalkingtomfree",
    "my talking tom": "com.outfit7.mytalkingtomfree",
    "my talking tom 2": "com.outfit7.mytalkingtom2",
    "hill climb": "com.fingersoft.hillclimb",
    "hill climb racing": "com.fingersoft.hillclimb",
    "firefox": "org.mozilla.firefox",
    "teams": "com.microsoft.teams",
    "digilocker": "com.digilocker.android",
    "zerodha": "com.zerodha.kite3",
    "kite": "com.zerodha.kite3",
    "groww": "com.nextbillion.groww",
    "metamask": "io.metamask",
    "binance": "com.binance.dev",
    "revolut": "com.revolut.revolut",
    "wise": "com.transferwise.android",
    "zoom": "us.zoom.videomeetings",
    "signal": "org.thoughtcrime.securesms",
    "pinterest": "com.pinterest",
    "tiktok": "com.zhiliaoapp.musically",
    "duolingo": "com.duolingo",
    "chatgpt": "com.openai.chatgpt",
}

_NOISE_TITLE_TERMS = (
    "guide for", "tips for", "tricks for", "skins for", "wallpaper", "wallpapers",
    "status saver", "stickers for", "sticker maker", "clone for", "unofficial",
    "mod apk", "walkthrough", "cheats for", "how to",
)

_SECONDARY_VARIANT_TOKENS = (
    "tv", "kids", "creators", "studio", "business", "lite", "go", "wear", "beta", "canary", "watch",
)


def _norm_text(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").lower()).strip()


def _resolve_alias_packages(norm_query: str) -> List[str]:
    """Return live flagship package IDs matching exact alias, prefix, or close typo."""
    matched: List[str] = []
    if not norm_query:
        return matched

    if norm_query in _KNOWN_FLAGSHIP_ALIASES:
        matched.append(_KNOWN_FLAGSHIP_ALIASES[norm_query])
        return matched

    if len(norm_query) >= 4:
        close = get_close_matches(norm_query, _KNOWN_FLAGSHIP_ALIASES.keys(), n=2, cutoff=0.78)
        for key in close:
            pkg = _KNOWN_FLAGSHIP_ALIASES[key]
            if pkg not in matched:
                matched.append(pkg)

    if len(norm_query) >= 3 and not matched:
        for key, pkg in _KNOWN_FLAGSHIP_ALIASES.items():
            if len(key) >= 4 and key.startswith(norm_query) and pkg not in matched:
                matched.append(pkg)
                if len(matched) >= 2:
                    break

    return matched


def _fetch_live_app_card(pkg_id: str) -> Optional[Dict[str, Any]]:
    """Fetch live Play Store app card metadata (trying US then IN store for region-locked apps like BGMI)."""
    for country in ("us", "in"):
        try:
            info = app(pkg_id, lang="en", country=country)
            if info and info.get("title"):
                return {
                    "package_name": pkg_id,
                    "app_name": info.get("title") or pkg_id,
                    "app_icon": info.get("icon"),
                    "developer": info.get("developer"),
                    "score": round(_safe_float(info.get("score")), 1),
                    "play_url": f"https://play.google.com/store/apps/details?id={pkg_id}",
                }
        except Exception:
            continue
    return None


def _rank_candidate(query_norm: str, item: Dict[str, Any], boosted_pkgs: set) -> float:
    pkg = (item.get("package_name") or "").lower()
    title_raw = item.get("app_name") or ""
    title_norm = _norm_text(title_raw)
    dev_norm = _norm_text(item.get("developer") or "")
    score_val = _safe_float(item.get("score"), 0.0)

    rank = 0.0
    if pkg in boosted_pkgs:
        rank += 150.0

    title_base = title_norm.split(" - ")[0].split(":")[0].strip() if ":" in title_raw else title_norm
    if title_norm == query_norm or title_base == query_norm:
        rank += 110.0
    elif title_norm.startswith(query_norm):
        rank += 65.0
    elif query_norm in title_norm:
        rank += 35.0

    q_compact = query_norm.replace(" ", "")
    pkg_parts = [p for p in pkg.split(".") if p and p not in ("com", "org", "net", "in", "io", "app", "android", "free")]
    if q_compact and q_compact in pkg_parts:
        rank += 45.0
    elif q_compact and any(q_compact in p for p in pkg_parts):
        rank += 20.0

    q_tokens = [t for t in query_norm.split() if t]
    t_tokens = set(title_norm.split())
    if q_tokens:
        overlap = sum(1 for t in q_tokens if t in t_tokens)
        if overlap == len(q_tokens):
            rank += 40.0
        else:
            rank += 28.0 * (overlap / len(q_tokens))

    sim = max(
        SequenceMatcher(None, query_norm, title_norm).ratio(),
        SequenceMatcher(None, query_norm, title_base).ratio() if title_base else 0.0,
    )
    rank += 30.0 * sim

    for variant in _SECONDARY_VARIANT_TOKENS:
        if variant not in q_tokens and (variant in t_tokens or f".{variant}" in pkg):
            rank -= 25.0

    for noise in _NOISE_TITLE_TERMS:
        if noise not in query_norm and noise in title_norm:
            rank -= 45.0

    if query_norm in dev_norm and len(query_norm) >= 4:
        rank += 10.0

    rank += min(max(score_val, 0.0), 5.0) * 1.8
    return rank


def _extract_dom_app_ids(query: str, country: str = "us") -> List[str]:
    try:
        url = Formats.Searchresults.build(query=quote(query), lang="en", country=country)
        dom = get(url)
        found: List[str] = []
        seen = set()
        for m in Regex.SCRIPT.findall(dom):
            for app_id in re.findall(r"/store/apps/details\?id=([a-zA-Z0-9_\.]+)", m):
                if app_id not in seen:
                    seen.add(app_id)
                    found.append(app_id)
                    if len(found) >= 10:
                        return found
        return found
    except Exception:
        return []


def search_play_store_apps(query: str, limit: int = 6) -> List[Dict[str, Any]]:
    """
    Search Google Play Store with flagship alias/typo resolution, DOM hero recovery,
    multi-region fallback (US + IN), and relevance reranking.
    """
    q = (query or "").strip()
    if not q or len(q) < 2:
        return []

    q_norm = _norm_text(q)
    cache_key = f"{q.lower()}:{limit}"
    now = time.time()
    with _PLAY_SEARCH_LOCK:
        if cache_key in _PLAY_SEARCH_CACHE:
            cached_time, cached_res = _PLAY_SEARCH_CACHE[cache_key]
            if now - cached_time < _PLAY_SEARCH_TTL:
                return cached_res

    # 1. Direct package name query (e.g. com.whatsapp or com.instagram.android)
    if re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z0-9_]+)+$", q):
        card = _fetch_live_app_card(q)
        if card:
            with _PLAY_SEARCH_LOCK:
                _PLAY_SEARCH_CACHE[cache_key] = (now, [card])
            return [card]

    candidates: Dict[str, Dict[str, Any]] = {}

    # 2. Resolve known flagship aliases & close typos (fetched live from Play Store)
    alias_pkgs = _resolve_alias_packages(q_norm)
    boosted_pkgs = set(alias_pkgs)

    def _search_store(country: str):
        try:
            return search(q, lang="en", country=country, n_hits=max(limit * 4, 24)) or []
        except Exception:
            return []

    raw_us: List[Dict[str, Any]] = []
    raw_in: List[Dict[str, Any]] = []
    alias_cards: List[Optional[Dict[str, Any]]] = []

    with ThreadPoolExecutor(max_workers=4) as executor:
        alias_futs = [executor.submit(_fetch_live_app_card, pkg) for pkg in alias_pkgs[:2]]
        fut_us = executor.submit(_search_store, "us")
        fut_in = executor.submit(_search_store, "in")
        try:
            raw_us = fut_us.result(timeout=6.0)
        except Exception:
            raw_us = []
        try:
            raw_in = fut_in.result(timeout=6.0)
        except Exception:
            raw_in = []
        for f in alias_futs:
            try:
                alias_cards.append(f.result(timeout=5.0))
            except Exception:
                pass

    for card in alias_cards:
        if card and card.get("package_name"):
            candidates[card["package_name"]] = card

    # Recover hero card appId if Play Store omitted appId on top search hit
    combined_raw = raw_us + raw_in
    if combined_raw and any(not item.get("appId") for item in combined_raw[:2]):
        dom_ids = _extract_dom_app_ids(q, country="us") or _extract_dom_app_ids(q, country="in")
        if dom_ids:
            top_dom_id = dom_ids[0]
            if top_dom_id not in candidates:
                hero = _fetch_live_app_card(top_dom_id)
                if hero:
                    candidates[top_dom_id] = hero

    for item in combined_raw:
        app_id = item.get("appId")
        if not app_id or app_id in candidates:
            continue
        candidates[app_id] = {
            "package_name": app_id,
            "app_name": item.get("title") or app_id,
            "app_icon": item.get("icon"),
            "developer": item.get("developer"),
            "score": round(_safe_float(item.get("score")), 1),
            "play_url": f"https://play.google.com/store/apps/details?id={app_id}",
        }

    ranked = sorted(
        candidates.values(),
        key=lambda c: _rank_candidate(q_norm, c, boosted_pkgs),
        reverse=True,
    )[:limit]

    with _PLAY_SEARCH_LOCK:
        if len(_PLAY_SEARCH_CACHE) > 500:
            _PLAY_SEARCH_CACHE.clear()
        _PLAY_SEARCH_CACHE[cache_key] = (now, ranked)
    return ranked

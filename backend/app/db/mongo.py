"""
MongoDB connection and zero-config local database engine for AppShield AI:
scans, reports, user accounts, and metadata.

Supports:
1. Local MongoDB (mongodb://localhost:27017) out of the box with zero setup.
2. Remote MongoDB Atlas when connection string is provided.
3. Embedded file-backed local database fallback if MongoDB service is not running.
"""
import copy
import json
import logging
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from pymongo import MongoClient
from app.config import settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Filter and Projection Helpers for Local File Collection
# ---------------------------------------------------------------------------

def _doc_matches(doc: dict, query: Optional[dict]) -> bool:
    if not query:
        return True

    if "$or" in query:
        if not any(_doc_matches(doc, subq) for subq in query["$or"]):
            return False

    if "$and" in query:
        if not all(_doc_matches(doc, subq) for subq in query["$and"]):
            return False

    for k, v in query.items():
        if k in ("$or", "$and"):
            continue
        val = doc.get(k)
        if val is None and k in ("scan_id", "id", "_id"):
            val = doc.get("scan_id") or doc.get("id") or doc.get("_id")
        if isinstance(v, dict):
            if "$nin" in v:
                str_nin = {str(x) for x in v["$nin"]}
                if val in v["$nin"] or str(val) in str_nin:
                    return False
            if "$in" in v:
                str_in = {str(x) for x in v["$in"]}
                if val not in v["$in"] and str(val) not in str_in:
                    return False
            if "$ne" in v:
                if val == v["$ne"] or str(val) == str(v["$ne"]):
                    return False
            if "$regex" in v:
                import re
                pattern = v["$regex"]
                flags = re.IGNORECASE if v.get("$options") == "i" else 0
                if not re.search(pattern, str(val or ""), flags):
                    return False
            if "$exists" in v:
                exists = k in doc and doc[k] is not None
                if bool(v["$exists"]) != exists:
                    return False
        else:
            if val != v and str(val) != str(v):
                return False
    return True


def _apply_projection(doc: dict, projection: Optional[dict]) -> dict:
    if not projection:
        return copy.deepcopy(doc)
    res = copy.deepcopy(doc)
    is_exclusion = all(v == 0 for v in projection.values())
    if is_exclusion:
        for k, v in projection.items():
            if v == 0 and k in res:
                del res[k]
        return res

    included = {}
    for k, v in projection.items():
        if v == 1 and k in doc:
            included[k] = copy.deepcopy(doc[k])
    if "_id" not in projection or projection["_id"] == 1:
        if "_id" in doc:
            included["_id"] = copy.deepcopy(doc["_id"])
    return included


class LocalCursor:
    def __init__(self, items: List[dict]):
        self._items = items

    def sort(self, key_or_list, direction=1):
        if isinstance(key_or_list, list) and key_or_list:
            key, direction = key_or_list[0]
        else:
            key = key_or_list
        reverse = (direction == -1)
        self._items.sort(key=lambda x: str(x.get(key, "")), reverse=reverse)
        return self

    def limit(self, n: int):
        self._items = self._items[:n]
        return self

    def __iter__(self):
        return iter(self._items)

    def __len__(self):
        return len(self._items)

    def __getitem__(self, item):
        return self._items[item]


# ---------------------------------------------------------------------------
# Embedded File-Backed Collection (Zero-Setup Fallback)
# ---------------------------------------------------------------------------

class _UpdateResult:
    def __init__(self, matched_count: int = 0, modified_count: int = 0, upserted_id=None):
        self.matched_count = matched_count
        self.modified_count = modified_count
        self.upserted_id = upserted_id
        self.acknowledged = True


class LocalFileCollection:
    """Thread-safe JSON file-backed persistent collection that mirrors PyMongo interface."""
    def __init__(self, name: str, filepath: Path):
        self.name = name
        self.filepath = filepath
        self._lock = threading.RLock()
        self._data: Dict[str, dict] = {}
        self._load()

    def _load(self):
        with self._lock:
            if self.filepath.exists():
                try:
                    content = self.filepath.read_text(encoding="utf-8")
                    raw = json.loads(content) if content.strip() else {}
                    if isinstance(raw, dict):
                        self._data = raw
                    elif isinstance(raw, list):
                        self._data = {
                            str(doc.get("id") or doc.get("scan_id") or doc.get("user_id") or i): doc
                            for i, doc in enumerate(raw)
                        }
                except Exception as exc:
                    logger.debug(f"Could not load local collection {self.name}: {exc}")
                    self._data = {}
            else:
                self._data = {}

    def _save(self):
        with self._lock:
            try:
                self.filepath.parent.mkdir(parents=True, exist_ok=True)
                payload = json.dumps(self._data, indent=2, default=str)
                fd, tmp_path = tempfile.mkstemp(
                    prefix=f".{self.name}_",
                    suffix=".tmp",
                    dir=str(self.filepath.parent),
                )
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
                        tmp_f.write(payload)
                    os.replace(tmp_path, self.filepath)
                except Exception:
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                    raise
            except Exception as exc:
                logger.warning(f"Could not save local collection {self.name}: {exc}")

    @staticmethod
    def _apply_update_ops(doc: dict, update: dict):
        if "$set" in update:
            doc.update(copy.deepcopy(update["$set"]))
        if "$unset" in update:
            for k in update["$unset"]:
                doc.pop(k, None)
        if "$inc" in update:
            for k, delta in update["$inc"].items():
                curr = doc.get(k, 0)
                if isinstance(curr, (int, float)) and not isinstance(curr, bool):
                    doc[k] = curr + delta
                else:
                    doc[k] = delta

    def find_one(self, filter: Optional[dict] = None, projection: Optional[dict] = None) -> Optional[dict]:
        with self._lock:
            for doc in list(self._data.values()):
                if _doc_matches(doc, filter):
                    return _apply_projection(doc, projection)
            return None

    def find(self, filter: Optional[dict] = None, projection: Optional[dict] = None) -> LocalCursor:
        with self._lock:
            matched = []
            for doc in list(self._data.values()):
                if _doc_matches(doc, filter):
                    matched.append(_apply_projection(doc, projection))
            return LocalCursor(matched)

    def insert_one(self, doc: dict):
        with self._lock:
            d = copy.deepcopy(doc)
            doc_id = str(d.get("_id") or d.get("scan_id") or d.get("user_id") or uuid.uuid4())
            d["_id"] = doc_id
            self._data[doc_id] = d
            self._save()

            class _InsertRes:
                inserted_id = doc_id

            return _InsertRes()

    def update_one(self, filter: dict, update: dict, upsert: bool = False):
        with self._lock:
            for doc in list(self._data.values()):
                if _doc_matches(doc, filter):
                    self._apply_update_ops(doc, update)
                    self._save()
                    return _UpdateResult(matched_count=1, modified_count=1)
            if upsert:
                new_doc = {}
                for k, v in filter.items():
                    if not k.startswith("$") and not isinstance(v, dict):
                        new_doc[k] = copy.deepcopy(v)
                if "$setOnInsert" in update:
                    new_doc.update(copy.deepcopy(update["$setOnInsert"]))
                self._apply_update_ops(new_doc, update)
                res = self.insert_one(new_doc)
                return _UpdateResult(matched_count=0, modified_count=0, upserted_id=res.inserted_id)
            return _UpdateResult(matched_count=0, modified_count=0)

    def update_many(self, filter: dict, update: dict):
        with self._lock:
            matched = 0
            for doc in list(self._data.values()):
                if _doc_matches(doc, filter):
                    self._apply_update_ops(doc, update)
                    matched += 1
            if matched > 0:
                self._save()
            return _UpdateResult(matched_count=matched, modified_count=matched)

    def replace_one(self, filter: dict, replacement: dict, upsert: bool = False):
        with self._lock:
            d = copy.deepcopy(replacement)
            for doc_id, doc in list(self._data.items()):
                if _doc_matches(doc, filter):
                    d["_id"] = doc.get("_id") or doc_id
                    self._data[doc_id] = d
                    self._save()
                    return _UpdateResult(matched_count=1, modified_count=1)
            if upsert:
                res = self.insert_one(d)
                return _UpdateResult(matched_count=0, modified_count=0, upserted_id=res.inserted_id)
            return _UpdateResult(matched_count=0, modified_count=0)

    def delete_one(self, filter: dict):
        with self._lock:
            count = 0
            for doc_id, doc in list(self._data.items()):
                if _doc_matches(doc, filter):
                    del self._data[doc_id]
                    count = 1
                    self._save()
                    break

            class _DeleteResult:
                deleted_count = count
                acknowledged = True

            return _DeleteResult()

    def delete_many(self, filter: Optional[dict] = None):
        with self._lock:
            if not filter:
                count = len(self._data)
                self._data.clear()
            else:
                to_del = [doc_id for doc_id, doc in list(self._data.items()) if _doc_matches(doc, filter)]
                for doc_id in to_del:
                    del self._data[doc_id]
                count = len(to_del)
            self._save()

            class _DeleteResult:
                deleted_count = count
                acknowledged = True

            return _DeleteResult()

    def count_documents(self, filter: Optional[dict] = None) -> int:
        with self._lock:
            if not filter:
                return len(self._data)
            return sum(1 for doc in list(self._data.values()) if _doc_matches(doc, filter))

    def create_index(self, *args, **kwargs):
        return None


class LocalFileDB:
    def __init__(self, data_dir: Path):
        self.data_dir = data_dir
        self._lock = threading.RLock()
        self._collections: Dict[str, LocalFileCollection] = {}

    def __getitem__(self, name: str) -> LocalFileCollection:
        with self._lock:
            if name not in self._collections:
                filepath = self.data_dir / f"local_{name}.json"
                if name == "scans":
                    filepath = self.data_dir / "local_scans.json"
                    # Migrate legacy recent_scans.json on first run if local_scans.json does not exist
                    legacy = self.data_dir / "recent_scans.json"
                    if not filepath.exists() and legacy.exists():
                        try:
                            filepath.write_text(legacy.read_text(encoding="utf-8"), encoding="utf-8")
                        except Exception:
                            pass
                elif name == "users":
                    filepath = self.data_dir / "local_users.json"
                elif name == "reports":
                    filepath = self.data_dir / "local_reports.json"
                self._collections[name] = LocalFileCollection(name, filepath)
            return self._collections[name]

    def list_collection_names(self) -> List[str]:
        return list(self._collections.keys()) or ["scans", "users", "reports"]

    def create_collection(self, name: str) -> LocalFileCollection:
        return self[name]


# ---------------------------------------------------------------------------
# MongoDB Connection Management & Smart Collection Routing
# ---------------------------------------------------------------------------

def _is_placeholder_url(url: str) -> bool:
    if not url:
        return True
    url_stripped = url.strip().lower()
    if url_stripped in ("local", "none", "false", "disabled", "embedded", "sqlite"):
        return True
    return "<username>" in url or "<password>" in url or "<cluster-address>" in url or "<" in url


_local_db_instance = LocalFileDB(settings.DATASET_ROOT)
_client: Optional[MongoClient] = None
_client_lock = threading.RLock()
_last_ping_time: float = 0.0
_last_ping_status: bool = False


def _try_connect_mongo(url: str, timeout_ms: int = 500) -> Optional[MongoClient]:
    if _is_placeholder_url(url):
        return None
    kwargs = {"serverSelectionTimeoutMS": timeout_ms}
    url_lower = url.lower()
    if "mongodb+srv://" in url_lower or "ssl=true" in url_lower or "tls=true" in url_lower:
        try:
            import certifi
            kwargs["tlsCAFile"] = certifi.where()
        except ImportError:
            pass
    client: Optional[MongoClient] = None
    try:
        client = MongoClient(url, **kwargs)
        client.admin.command("ping")
        return client
    except Exception as exc:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        logger.debug(f"MongoDB ping check failed on {url}: {exc}")
        return None


def get_active_mongo_client(force: bool = False) -> Optional[MongoClient]:
    global _client, _last_ping_time, _last_ping_status
    with _client_lock:
        now = time.time()
        if not force and (now - _last_ping_time < 30.0):
            if _last_ping_status and _client is not None:
                return _client
            elif not _last_ping_status:
                return None

        tested = _try_connect_mongo(settings.MONGO_URL, timeout_ms=400)
        _last_ping_time = now
        if tested:
            if _client is not None and _client is not tested:
                try:
                    _client.close()
                except Exception:
                    pass
            _client = tested
            _last_ping_status = True
            return _client
        else:
            if _client is not None:
                try:
                    _client.close()
                except Exception:
                    pass
            _client = None
            _last_ping_status = False
            return None


def is_local_db_active() -> bool:
    return _is_placeholder_url(settings.MONGO_URL)


def is_mongo_connected() -> bool:
    return get_active_mongo_client() is not None


def ping_mongo(force: bool = False) -> bool:
    """Test connection to MongoDB server. Cached for 15s unless force=True."""
    global _last_ping_time, _last_ping_status
    now = time.time()
    if not force and (now - _last_ping_time < 15.0):
        return _last_ping_status

    cli = get_active_mongo_client(force=force)
    _last_ping_time = now
    _last_ping_status = cli is not None
    return _last_ping_status


class SmartCollection:
    """
    Transparent proxy that delegates to real MongoDB if reachable,
    or seamlessly falls back to embedded local file DB if offline.
    """
    def __init__(self, name: str):
        self.name = name

    @property
    def _target(self):
        cli = get_active_mongo_client()
        if cli:
            return cli[settings.MONGO_DB][self.name]
        return _local_db_instance[self.name]

    def find_one(self, *args, **kwargs):
        return self._target.find_one(*args, **kwargs)

    def find(self, *args, **kwargs):
        return self._target.find(*args, **kwargs)

    def insert_one(self, *args, **kwargs):
        return self._target.insert_one(*args, **kwargs)

    def update_one(self, *args, **kwargs):
        return self._target.update_one(*args, **kwargs)

    def update_many(self, *args, **kwargs):
        return self._target.update_many(*args, **kwargs)

    def replace_one(self, *args, **kwargs):
        return self._target.replace_one(*args, **kwargs)

    def delete_one(self, *args, **kwargs):
        return self._target.delete_one(*args, **kwargs)

    def delete_many(self, *args, **kwargs):
        return self._target.delete_many(*args, **kwargs)

    def create_index(self, *args, **kwargs):
        return self._target.create_index(*args, **kwargs)

    def count_documents(self, *args, **kwargs):
        return self._target.count_documents(*args, **kwargs)


class SmartDB:
    def __getitem__(self, item: str):
        if item == "scans":
            return scans_collection
        if item == "users":
            return users_collection
        if item == "reports":
            return reports_collection
        return SmartCollection(str(item))

    def list_collection_names(self) -> List[str]:
        cli = get_active_mongo_client()
        if cli:
            try:
                return cli[settings.MONGO_DB].list_collection_names()
            except Exception:
                pass
        return _local_db_instance.list_collection_names()

    def create_collection(self, name: str):
        cli = get_active_mongo_client()
        if cli:
            try:
                return cli[settings.MONGO_DB].create_collection(name)
            except Exception:
                pass
        return _local_db_instance.create_collection(name)


# Exported DB and Collection Singletons used across the backend
mongo_db = SmartDB()
scans_collection = SmartCollection("scans")
reports_collection = SmartCollection("reports")
users_collection = SmartCollection("users")


# ---------------------------------------------------------------------------
# Initializers and Seeders (Run automatically on boot)
# ---------------------------------------------------------------------------

def seed_default_scans() -> bool:
    """Ensure sample baseline scans are available upon first clone/boot."""
    try:
        count = scans_collection.count_documents({})
        if count == 0:
            recent_file = settings.DATASET_ROOT / "recent_scans.json"
            if recent_file.exists():
                raw = recent_file.read_text(encoding="utf-8")
                if raw.strip():
                    data = json.loads(raw)
                    items = list(data.values()) if isinstance(data, dict) else (data if isinstance(data, list) else [])
                    for sc in items:
                        if isinstance(sc, dict) and "scan_id" in sc:
                            clean = {k: v for k, v in sc.items() if k != "_id"}
                            scans_collection.replace_one({"scan_id": clean["scan_id"]}, clean, upsert=True)
                    logger.info(f"Seeded {len(items)} baseline sample scans into database.")
        return True
    except Exception as exc:
        logger.warning(f"Could not seed sample scans into database: {exc}")
        return False


def seed_default_users() -> bool:
    """Ensure system administrator (and optional designated admin if specified) are populated with admin role."""
    try:
        from app.utils.security import hash_password
        from datetime import datetime, timezone

        admin_email = f"{settings.ADMIN_USERNAME}@appshield.ai"
        now_iso = datetime.now(timezone.utc).isoformat()
        admin_emails = [admin_email]

        # 1. Primary System Administrator ('admin' / 'admin123')
        users_collection.update_one(
            {"$or": [{"username": settings.ADMIN_USERNAME}, {"email": admin_email}]},
            {
                "$set": {
                    "user_id": "usr_admin_001",
                    "username": settings.ADMIN_USERNAME,
                    "email": admin_email,
                    "full_name": "System Administrator",
                    "avatar_url": None,
                    "role": "admin",
                    "is_admin": True,
                    "updated_at": now_iso,
                },
                "$setOnInsert": {
                    "hashed_password": hash_password(settings.ADMIN_PASSWORD),
                    "created_at": now_iso,
                },
            },
            upsert=True,
        )

        # 2. Optional Designated Administrator (loaded dynamically from private .env if configured)
        desig_email = (settings.DESIGNATED_ADMIN_EMAIL or "").strip().lower()
        if desig_email and desig_email != admin_email:
            admin_emails.append(desig_email)
            desig_username = desig_email.split("@")[0] if "@" in desig_email else desig_email
            users_collection.update_one(
                {"$or": [{"email": desig_email}, {"username": desig_username}]},
                {
                    "$set": {
                        "user_id": f"usr_admin_{desig_username}",
                        "username": desig_username,
                        "email": desig_email,
                        "full_name": desig_username.replace(".", " ").replace("_", " ").title(),
                        "avatar_url": None,
                        "role": "admin",
                        "is_admin": True,
                        "updated_at": now_iso,
                    },
                    "$setOnInsert": {
                        "hashed_password": hash_password(settings.ADMIN_PASSWORD),
                        "created_at": now_iso,
                    },
                },
                upsert=True,
            )

        # 3. Sanitize any non-admin accounts to strictly 'user' role
        users_collection.delete_many({"$or": [{"email": "analyst@appshield.ai"}, {"username": "analyst"}]})
        users_collection.update_many(
            {"email": {"$nin": admin_emails}},
            {"$set": {"role": "user", "is_admin": False}}
        )

        logger.info(f"Default admin user accounts seeded: {', '.join(admin_emails)}.")
        return True
    except Exception as exc:
        logger.warning(f"Could not seed default users into database: {exc}")
        return False


def init_db() -> bool:
    """Ensure database collections, indexes, users, and baseline scans exist."""
    try:
        # Create performance & constraint indexes
        scans_collection.create_index("scan_id", unique=True)
        scans_collection.create_index("package_name")
        scans_collection.create_index("apk_sha256", sparse=True)
        scans_collection.create_index([("scanned_at", -1)])
        scans_collection.create_index("user_email")
        scans_collection.create_index([("user_email", 1), ("scanned_at", -1)])
        scans_collection.create_index([("user_id", 1), ("scanned_at", -1)])

        users_collection.create_index("username", unique=True, sparse=True)
        users_collection.create_index("email", unique=True, sparse=True)
        users_collection.create_index("user_id", unique=True, sparse=True)

        reports_collection.create_index("scan_id")

        seed_default_users()
        seed_default_scans()
        logger.info("Database collections, users, scans, and indexes initialized successfully.")
        return True
    except Exception as exc:
        logger.warning(f"Database initialization: {exc}")
        return False

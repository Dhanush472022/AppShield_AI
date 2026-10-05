"""
MongoDB connection for all persistent application data:
scans, reports, user accounts, and metadata.
"""
import logging
from pymongo import MongoClient
from app.config import settings

logger = logging.getLogger(__name__)


class _DummyCollection:
    def __init__(self, name: str):
        self.name = name

    def find_one(self, *args, **kwargs):
        return None

    def find(self, *args, **kwargs):
        class _Cursor:
            def sort(self, *args, **kwargs):
                return self
            def limit(self, *args, **kwargs):
                return self
            def __iter__(self):
                return iter([])
        return _Cursor()

    def replace_one(self, *args, **kwargs):
        return None

    def update_one(self, *args, **kwargs):
        return None

    def insert_one(self, *args, **kwargs):
        return None

    def delete_one(self, *args, **kwargs):
        return None

    def delete_many(self, *args, **kwargs):
        return None

    def create_index(self, *args, **kwargs):
        return None

    def count_documents(self, *args, **kwargs):
        return 0


class _DummyDB:
    def __getitem__(self, item):
        return _DummyCollection(str(item))

    def list_collection_names(self):
        return []

    def create_collection(self, name):
        return _DummyCollection(name)


def _is_placeholder_url(url: str) -> bool:
    if not url:
        return True
    return "<username>" in url or "<password>" in url or "<cluster-address>" in url or "<" in url


def _get_mongo_client():
    if _is_placeholder_url(settings.MONGO_URL):
        logger.info(
            "MongoDB Atlas: MONGO_URL in backend/.env contains placeholder '<username>:<password>'. "
            "Please paste your real Atlas connection string to connect."
        )
        return None

    kwargs = {"serverSelectionTimeoutMS": 5000}
    url_lower = settings.MONGO_URL.lower()
    if "mongodb+srv://" in url_lower or "ssl=true" in url_lower or "tls=true" in url_lower:
        try:
            import certifi
            kwargs["tlsCAFile"] = certifi.where()
        except ImportError:
            pass
    try:
        client = MongoClient(settings.MONGO_URL, **kwargs)
        return client
    except Exception as exc:
        logger.warning(f"Could not initialize MongoDB client ({settings.MONGO_URL}): {exc}")
        return None


_client = _get_mongo_client()

if _client:
    mongo_db = _client[settings.MONGO_DB]
    scans_collection = mongo_db["scans"]
    reports_collection = mongo_db["reports"]
    users_collection = mongo_db["users"]
else:
    mongo_db = _DummyDB()
    scans_collection = _DummyCollection("scans")
    reports_collection = _DummyCollection("reports")
    users_collection = _DummyCollection("users")


def ping_mongo() -> bool:
    """Test connection to MongoDB server."""
    if not _client:
        return False
    try:
        _client.admin.command("ping")
        return True
    except Exception as exc:
        logger.debug(f"MongoDB ping failed: {exc}")
        return False


def init_db() -> bool:
    """Ensure database collections and indexes exist in MongoDB."""
    if not ping_mongo():
        return False
    try:
        existing = mongo_db.list_collection_names()
        for col_name in ["scans", "users", "reports"]:
            if col_name not in existing:
                mongo_db.create_collection(col_name)
                logger.info(f"Created MongoDB collection: {col_name}")

        # Ensure performance & constraint indexes
        scans_collection.create_index("scan_id", unique=True)
        scans_collection.create_index("package_name")
        scans_collection.create_index("apk_sha256", sparse=True)
        scans_collection.create_index([("scanned_at", -1)])
        scans_collection.create_index("user_email")

        users_collection.create_index("username", unique=True, sparse=True)
        users_collection.create_index("email", unique=True, sparse=True)
        users_collection.create_index("user_id", unique=True, sparse=True)

        reports_collection.create_index("scan_id")
        seed_default_users()
        logger.info("MongoDB collections, users, and indexes initialized successfully.")
        return True
    except Exception as exc:
        logger.warning(f"MongoDB collection/index initialization: {exc}")
        return False


def seed_default_users() -> bool:
    """Ensure default administrator and analyst user accounts are populated in MongoDB."""
    try:
        from passlib.context import CryptContext
        from datetime import datetime, timezone

        pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
        admin_email = f"{settings.ADMIN_USERNAME}@appshield.ai"

        analyst_email = "analyst@appshield.ai"
        admin_avatar = None
        analyst_avatar = None

        # 1. Super Admin User
        users_collection.update_one(
            {"$or": [{"username": settings.ADMIN_USERNAME}, {"email": admin_email}]},
            {
                "$set": {
                    "user_id": "usr_admin_001",
                    "username": settings.ADMIN_USERNAME,
                    "email": admin_email,
                    "full_name": "Security Administrator",
                    "avatar_url": admin_avatar,
                    "role": "super_admin",
                    "is_admin": True,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                },
                "$setOnInsert": {
                    "hashed_password": pwd_context.hash(settings.ADMIN_PASSWORD),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
            },
            upsert=True,
        )

        # 2. Threat Analyst User
        analyst_email = "analyst@appshield.ai"
        users_collection.update_one(
            {"$or": [{"username": "analyst"}, {"email": analyst_email}]},
            {
                "$set": {
                    "user_id": "usr_analyst_002",
                    "username": "analyst",
                    "email": analyst_email,
                    "full_name": "Threat Intelligence Analyst",
                    "avatar_url": analyst_avatar,
                    "role": "analyst",
                    "is_admin": False,
                    "updated_at": datetime.now(timezone.utc).isoformat(),
                },
                "$setOnInsert": {
                    "hashed_password": pwd_context.hash("analyst123!"),
                    "created_at": datetime.now(timezone.utc).isoformat(),
                },
            },
            upsert=True,
        )
        logger.info(f"Default user accounts ({admin_email}, {analyst_email}) seeded with avatars into MongoDB.")
        return True
    except Exception as exc:
        logger.warning(f"Could not seed default users into MongoDB: {exc}")
        return False



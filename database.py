import os
from datetime import datetime, timezone
import bcrypt
from dotenv import load_dotenv
from pymongo import MongoClient, DESCENDING
from pymongo.errors import PyMongoError

load_dotenv()

MONGODB_URL = os.getenv("MONGODB_URL", "mongodb://localhost:27017")
DATABASE_NAME = os.getenv("DATABASE_NAME", "rbac_blog_db")

client = MongoClient(MONGODB_URL, serverSelectionTimeoutMS=5000)
db = client[DATABASE_NAME]

users_collection = db["users"]
posts_collection = db["posts"]
audit_logs_collection = db["audit_logs"]


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            hashed_password.encode("utf-8"),
        )
    except ValueError:
        return False


def init_db() -> None:
    try:
        users_collection.create_index("username", unique=True)
        users_collection.create_index("email", unique=True)
        posts_collection.create_index([("created_at", DESCENDING)])
        audit_logs_collection.create_index([("timestamp", DESCENDING)])
    except PyMongoError as exc:
        print(f"[MongoDB Warning] Could not ensure indexes: {exc}")
        return

    default_users = [
        {
            "username": "admin",
            "email": "admin@blogrbac.local",
            "password_hash": hash_password("admin123"),
            "role": "admin",
            "created_at": datetime.now(timezone.utc),
        },
        {
            "username": "moderator",
            "email": "moderator@blogrbac.local",
            "password_hash": hash_password("mod123"),
            "role": "moderator",
            "created_at": datetime.now(timezone.utc),
        },
        {
            "username": "writer",
            "email": "writer@blogrbac.local",
            "password_hash": hash_password("writer123"),
            "role": "writer",
            "created_at": datetime.now(timezone.utc),
        },
    ]

    for user_doc in default_users:
        if not users_collection.find_one({"username": user_doc["username"]}):
            users_collection.insert_one(user_doc)

    if posts_collection.count_documents({}) == 0:
        sample_posts = [
            {
                "title": "Architecting Role-Based Access Control with FastAPI & MongoDB",
                "summary": "How permission matrices, middleware guards, and MongoDB document models secure multi-role web apps.",
                "content": (
                    "Role-Based Access Control (RBAC) separates authentication from authorization. "
                    "Instead of hardcoding usernames, permissions such as create_post, update_post, delete_post, "
                    "and manage_users are mapped to roles (Admin, Moderator, Writer) and verified on every request.\n\n"
                    "With MongoDB as our primary datastore, user documents, blog posts, and RBAC audit logs are stored "
                    "cleanly with ObjectId references and indexed queries for fast feed rendering."
                ),
                "category": "Architecture",
                "author_username": "admin",
                "author_role": "admin",
                "created_at": datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            },
            {
                "title": "Editorial Guidelines for Technical Writers",
                "summary": "Best practices for drafting clear, structured developer articles before moderator review.",
                "content": (
                    "Writers can draft and publish new articles directly from the dashboard. "
                    "Once submitted, Moderators and Admins can review, refine, or remove posts to keep the publication accurate "
                    "and well-formatted for readers."
                ),
                "category": "Editorial",
                "author_username": "writer",
                "author_role": "writer",
                "created_at": datetime.now(timezone.utc),
                "updated_at": datetime.now(timezone.utc),
            },
        ]
        posts_collection.insert_many(sample_posts)

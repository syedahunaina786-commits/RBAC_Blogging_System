import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Form, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pymongo import DESCENDING
from pymongo.errors import DuplicateKeyError, PyMongoError
from starlette.middleware.sessions import SessionMiddleware

from database import (
    DATABASE_NAME,
    audit_logs_collection,
    client,
    hash_password,
    init_db,
    posts_collection,
    users_collection,
    verify_password,
)
from rbac import (
    VALID_ROLES,
    get_permissions_for_role,
    has_permission,
    require_login,
    require_permission,
)

load_dotenv()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="RBAC Blog Platform (MongoDB Edition)", lifespan=lifespan)

SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key-change-in-production-987654321")

app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")
templates.env.globals["has_permission"] = has_permission
templates.env.globals["get_permissions_for_role"] = get_permissions_for_role


def serialize_user(doc: Optional[dict]) -> Optional[dict]:
    if not doc:
        return None
    return {
        "id": str(doc["_id"]),
        "username": doc["username"],
        "email": doc.get("email", ""),
        "role": doc.get("role", "writer"),
        "created_at": doc.get("created_at"),
    }


def serialize_post(doc: dict) -> dict:
    return {
        "id": str(doc["_id"]),
        "title": doc["title"],
        "summary": doc.get("summary", ""),
        "content": doc["content"],
        "category": doc.get("category", "General"),
        "author_username": doc.get("author_username", "unknown"),
        "author_role": doc.get("author_role", "writer"),
        "created_at": doc.get("created_at"),
        "updated_at": doc.get("updated_at"),
    }


def log_audit(actor: str, action: str, target: str) -> None:
    try:
        audit_logs_collection.insert_one(
            {
                "actor": actor,
                "action": action,
                "target": target,
                "timestamp": datetime.now(timezone.utc),
            }
        )
    except PyMongoError:
        pass


def parse_object_id(id_str: str) -> ObjectId:
    try:
        return ObjectId(id_str)
    except InvalidId:
        raise HTTPException(status_code=404, detail="Resource not found.")


@app.middleware("http")
async def rbac_context_middleware(request: Request, call_next):
    request.state.user = None
    user_id = request.session.get("user_id")
    if user_id:
        try:
            doc = users_collection.find_one({"_id": ObjectId(user_id)})
            if doc:
                request.state.user = serialize_user(doc)
            else:
                request.session.clear()
        except (InvalidId, PyMongoError):
            request.session.clear()

    # Defense-in-depth route guard middleware for protected prefixes
    path = request.url.path
    user = request.state.user
    if path.startswith("/admin") and not has_permission(user, "manage_users"):
        if not user:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        return templates.TemplateResponse(
            request=request,
            name="403.html",
            context={"user": user, "detail": "Admin privileges are required to access User Management."},
            status_code=status.HTTP_403_FORBIDDEN,
        )

    response = await call_next(request)
    return response


# Register SessionMiddleware outermost so request.session is populated before rbac_context_middleware
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, session_cookie="rbac_blog_session")


@app.exception_handler(HTTPException)
async def custom_http_exception_handler(request: Request, exc: HTTPException):
    if exc.status_code == status.HTTP_303_SEE_OTHER and exc.headers:
        return RedirectResponse(url=exc.headers["Location"], status_code=status.HTTP_303_SEE_OTHER)
    if exc.status_code == status.HTTP_403_FORBIDDEN:
        return templates.TemplateResponse(
            request=request,
            name="403.html",
            context={"user": getattr(request.state, "user", None), "detail": exc.detail},
            status_code=status.HTTP_403_FORBIDDEN,
        )
    return templates.TemplateResponse(
        request=request,
        name="403.html",
        context={"user": getattr(request.state, "user", None), "detail": exc.detail or "An error occurred."},
        status_code=exc.status_code,
    )


@app.get("/health", response_class=JSONResponse)
async def health_check():
    try:
        client.admin.command("ping")
        return {"status": "ok", "database": DATABASE_NAME, "mongodb": "connected"}
    except PyMongoError as exc:
        return JSONResponse(
            status_code=503,
            content={"status": "error", "database": DATABASE_NAME, "detail": str(exc)},
        )


@app.get("/", response_class=HTMLResponse)
async def home(request: Request, q: str = "", category: str = ""):
    query_filter: dict = {}
    if q.strip():
        query_filter["$or"] = [
            {"title": {"$regex": q.strip(), "$options": "i"}},
            {"summary": {"$regex": q.strip(), "$options": "i"}},
            {"content": {"$regex": q.strip(), "$options": "i"}},
        ]
    if category.strip():
        query_filter["category"] = category.strip()

    posts = [serialize_post(doc) for doc in posts_collection.find(query_filter).sort("created_at", DESCENDING)]
    categories = sorted(posts_collection.distinct("category"))
    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "user": request.state.user,
            "posts": posts,
            "categories": categories,
            "q": q,
            "selected_category": category,
        },
    )


@app.get("/posts/{post_id}", response_class=HTMLResponse)
async def view_post(request: Request, post_id: str):
    oid = parse_object_id(post_id)
    doc = posts_collection.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Blog post not found.")
    return templates.TemplateResponse(
        request=request,
        name="post_detail.html",
        context={"user": request.state.user, "post": serialize_post(doc)},
    )


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    if request.state.user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request=request, name="login.html", context={"user": None, "error": None})


@app.post("/login", response_class=HTMLResponse)
async def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    doc = users_collection.find_one({"username": username.strip()})
    if not doc or not verify_password(password, doc["password_hash"]):
        return templates.TemplateResponse(
            request=request,
            name="login.html",
            context={"user": None, "error": "Invalid username or password."},
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    request.session["user_id"] = str(doc["_id"])
    log_audit(doc["username"], "LOGIN", "Session started")
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request):
    if request.state.user:
        return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return templates.TemplateResponse(request=request, name="register.html", context={"user": None, "error": None})

@app.post("/register", response_class=HTMLResponse)
async def register_submit(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
):
    clean_user = username.strip()
    clean_email = email.strip().lower()
    if len(clean_user) < 3 or len(password) < 6:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"user": None, "error": "Username must be at least 3 characters and password at least 6."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    try:
        result = users_collection.insert_one(
            {
                "username": clean_user,
                "email": clean_email,
                "password_hash": hash_password(password),
                "role": "writer",
                "created_at": datetime.now(timezone.utc),
            }
        )
    except DuplicateKeyError:
        return templates.TemplateResponse(
            request=request,
            name="register.html",
            context={"user": None, "error": "Username or email is already registered."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    request.session["user_id"] = str(result.inserted_id)
    log_audit(clean_user, "REGISTER", "Created account with role 'writer'")
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/logout")
async def logout(request: Request):
    user = request.state.user
    if user:
        log_audit(user["username"], "LOGOUT", "Session ended")
    request.session.clear()
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, user: dict = Depends(require_login)):
    posts = [serialize_post(doc) for doc in posts_collection.find({}).sort("created_at", DESCENDING)]
    total_posts = len(posts)
    my_posts_count = sum(1 for p in posts if p["author_username"] == user["username"])
    total_users = users_collection.count_documents({}) if has_permission(user, "manage_users") else None
    recent_logs = (
        list(audit_logs_collection.find({}).sort("timestamp", DESCENDING).limit(8))
        if has_permission(user, "manage_users")
        else []
    )
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "user": user,
            "posts": posts,
            "total_posts": total_posts,
            "my_posts_count": my_posts_count,
            "total_users": total_users,
            "recent_logs": recent_logs,
            "permissions": get_permissions_for_role(user["role"]),
        },
    )


@app.get("/posts/new/create", response_class=HTMLResponse)
async def create_post_page(request: Request, user: dict = Depends(require_permission("create_post"))):
    return templates.TemplateResponse(
        request=request,
        name="post_form.html",
        context={"user": user, "mode": "create", "post": None, "error": None},
    )


@app.post("/posts/new/create", response_class=HTMLResponse)
async def create_post_submit(
    request: Request,
    title: str = Form(...),
    summary: str = Form(""),
    category: str = Form("General"),
    content: str = Form(...),
    user: dict = Depends(require_permission("create_post")),
):
    if not title.strip() or not content.strip():
        return templates.TemplateResponse(
            request=request,
            name="post_form.html",
            context={"user": user, "mode": "create", "post": None, "error": "Title and content are required."},
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    now = datetime.now(timezone.utc)
    posts_collection.insert_one(
        {
            "title": title.strip(),
            "summary": summary.strip() or content.strip()[:140] + "...",
            "category": category.strip() or "General",
            "content": content.strip(),
            "author_username": user["username"],
            "author_role": user["role"],
            "created_at": now,
            "updated_at": now,
        }
    )
    log_audit(user["username"], "CREATE_POST", title.strip())
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/posts/{post_id}/edit", response_class=HTMLResponse)
async def edit_post_page(
    request: Request,
    post_id: str,
    user: dict = Depends(require_permission("update_post")),
):
    oid = parse_object_id(post_id)
    doc = posts_collection.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Blog post not found.")
    return templates.TemplateResponse(
        request=request,
        name="post_form.html",
        context={"user": user, "mode": "edit", "post": serialize_post(doc), "error": None},
    )


@app.post("/posts/{post_id}/edit", response_class=HTMLResponse)
async def edit_post_submit(
    request: Request,
    post_id: str,
    title: str = Form(...),
    summary: str = Form(""),
    category: str = Form("General"),
    content: str = Form(...),
    user: dict = Depends(require_permission("update_post")),
):
    oid = parse_object_id(post_id)
    doc = posts_collection.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Blog post not found.")

    posts_collection.update_one(
        {"_id": oid},
        {
            "$set": {
                "title": title.strip(),
                "summary": summary.strip() or content.strip()[:140] + "...",
                "category": category.strip() or "General",
                "content": content.strip(),
                "updated_at": datetime.now(timezone.utc),
            }
        },
    )
    log_audit(user["username"], "UPDATE_POST", title.strip())
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/posts/{post_id}/delete")
async def delete_post(
    post_id: str,
    user: dict = Depends(require_permission("delete_post")),
):
    oid = parse_object_id(post_id)
    doc = posts_collection.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Blog post not found.")
    posts_collection.delete_one({"_id": oid})
    log_audit(user["username"], "DELETE_POST", doc["title"])
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/admin/users", response_class=HTMLResponse)
async def admin_users_page(
    request: Request,
    msg: str = "",
    err: str = "",
    user: dict = Depends(require_permission("manage_users")),
):
    all_users = [serialize_user(u) for u in users_collection.find({}).sort("created_at", DESCENDING)]
    return templates.TemplateResponse(
        request=request,
        name="users.html",
        context={
            "user": user,
            "users": all_users,
            "roles": VALID_ROLES,
            "message": msg,
            "error": err,
        },
    )


@app.post("/admin/users/create")
async def admin_create_user(
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form(...),
    user: dict = Depends(require_permission("manage_users")),
):
    if role not in VALID_ROLES:
        return RedirectResponse(url="/admin/users?err=Invalid+role+selected", status_code=status.HTTP_303_SEE_OTHER)
    try:
        users_collection.insert_one(
            {
                "username": username.strip(),
                "email": email.strip().lower(),
                "password_hash": hash_password(password),
                "role": role,
                "created_at": datetime.now(timezone.utc),
            }
        )
        log_audit(user["username"], "CREATE_USER", f"{username.strip()} ({role})")
        return RedirectResponse(url="/admin/users?msg=User+created+successfully", status_code=status.HTTP_303_SEE_OTHER)
    except DuplicateKeyError:
        return RedirectResponse(
            url="/admin/users?err=Username+or+email+already+exists",
            status_code=status.HTTP_303_SEE_OTHER,
        )


@app.post("/admin/users/{target_id}/role")
async def admin_change_role(
    target_id: str,
    role: str = Form(...),
    user: dict = Depends(require_permission("manage_users")),
):
    if role not in VALID_ROLES:
        return RedirectResponse(url="/admin/users?err=Invalid+role", status_code=status.HTTP_303_SEE_OTHER)
    if target_id == user["id"]:
        return RedirectResponse(
            url="/admin/users?err=You+cannot+change+your+own+admin+role",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    oid = parse_object_id(target_id)
    target = users_collection.find_one({"_id": oid})
    if target:
        users_collection.update_one({"_id": oid}, {"$set": {"role": role}})
        log_audit(user["username"], "CHANGE_ROLE", f"{target['username']} -> {role}")
    return RedirectResponse(url="/admin/users?msg=Role+updated", status_code=status.HTTP_303_SEE_OTHER)


@app.post("/admin/users/{target_id}/delete")
async def admin_delete_user(
    target_id: str,
    user: dict = Depends(require_permission("manage_users")),
):
    if target_id == user["id"]:
        return RedirectResponse(
            url="/admin/users?err=You+cannot+delete+your+own+account",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    oid = parse_object_id(target_id)
    target = users_collection.find_one({"_id": oid})
    if target:
        users_collection.delete_one({"_id": oid})
        log_audit(user["username"], "DELETE_USER", target["username"])
    return RedirectResponse(url="/admin/users?msg=User+deleted", status_code=status.HTTP_303_SEE_OTHER)

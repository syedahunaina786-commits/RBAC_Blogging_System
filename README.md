# RBAC Blog Website (FastAPI + Jinja2 + MongoDB)

A full-stack Role-Based Access Control (RBAC) Blog Website built with **FastAPI**, **Jinja2**, and **MongoDB** (`pymongo`).

## 1. Role & Permission Matrix
| Role | Create Post | Read Posts | Edit Post | Delete Post | Manage Users & Roles |
|---|---|---|---|---|---|
| **Admin** (`admin` / `admin123`) | Yes | Yes | Yes | Yes | Yes |
| **Moderator** (`moderator` / `mod123`) | No | Yes | Yes | Yes | No |
| **Writer** (`writer` / `writer123`) | Yes | Yes | No | No | No |

## 2. MongoDB Collections
- `users`: Stores `username`, `email`, `password_hash` (`bcrypt`), `role`, and `created_at` with unique indexes.
- `posts`: Stores `title`, `summary`, `category`, `content`, `author_username`, `author_role`, and timestamps.
- `audit_logs`: Records login, registration, post CRUD, and admin role management actions for Admin visibility.

## 3. Local Setup Instructions
1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Configure MongoDB:**
   - Copy `.env.example` to `.env`:
     ```bash
     cp .env.example .env
     ```
   - Set `MONGODB_URL` to your local MongoDB URI (`mongodb://localhost:27017`) or your **MongoDB Atlas** connection string (`mongodb+srv://...`).
3. **Run the server:**
   ```bash
   uvicorn main:app --reload
   ```
4. **Verify database health & open the site:**
   - Website: `http://127.0.0.1:8000`
   - MongoDB Health Check: `http://127.0.0.1:8000/health`

## 4. GitHub & Live Hosting (Render / Railway)
1. Push this folder to a new GitHub repository (ensure `.env` is ignored and never committed).
2. Create a Web Service on **Render** or **Railway** connected to your GitHub repo.
3. Set Build Command: `pip install -r requirements.txt`
4. Set Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
5. Add environment variables in your host dashboard: `MONGODB_URL`, `DATABASE_NAME`, and `SECRET_KEY`.

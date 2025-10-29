import os
import csv
import uuid
import shutil
import hashlib
from pathlib import Path
from datetime import datetime, timedelta

from fastapi import FastAPI, Request, Form, File, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from PIL import Image

# Создаём нужные папки заранее
for d in ("static", "sources", "templates", "logs"):
    os.makedirs(d, exist_ok=True)

# базовые константы
USERS = "users.csv"
SESSION_TTL = timedelta(days=3)
sessions = {}
white_urls = ["/", "/login", "/logout", "/register", "/register/"]

# админ (хэш соответствует "1234")
ADMIN_LOGIN = "admin"
ADMIN_PASSWORD = "1234"
ADMIN_PASSWORD_HASHED = "03ac674216f3e15c761ee1a5e255f067953623c8b388b4459e13f978d7c846f4"

# файл users.csv (если нет — создаём)
if not Path(USERS).exists():
    with open(USERS, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["username", "password_hash", "avatar_path"])
        writer.writerow([ADMIN_LOGIN, ADMIN_PASSWORD_HASHED, "sources/avatar.png"])

# хэширование
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()

def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed

def save_user(username: str, password: str, avatar_path: str = "sources/avatar.png"):
    """Сохраняем пользователя в CSV"""
    password_hash = hash_password(password)
    with open(USERS, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([username, password_hash, avatar_path])

def load_users():
    """Загружаем всех пользователей из CSV"""
    users = {}
    if not Path(USERS).exists():
        return users
    with open(USERS, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            users[row["username"]] = {
                "username": row["username"],
                "password_hash": row["password_hash"],
                "avatar": row.get("avatar_path", "sources/avatar.png")
            }
    return users

app = FastAPI()
app.mount("/static", StaticFiles(directory="static"), name="static")
app.mount("/sources", StaticFiles(directory="sources"), name="sources")
templates = Jinja2Templates(directory="templates")

@app.middleware("http")
async def check_session(request: Request, call_next):
    try:
        path = request.url.path

        if path.startswith("/static") or path.startswith("/sources") or path in white_urls:
            return await call_next(request)

        session_id = request.cookies.get("session_id")
        # проверка сессии
        if not session_id or session_id not in sessions:
            return RedirectResponse(url="/")

        created_session = sessions.get(session_id)
        if not created_session or (datetime.now() - created_session > SESSION_TTL):
            # удаляем просроченную сессию если есть
            if session_id in sessions:
                del sessions[session_id]
            return templates.TemplateResponse("login.html", {"request": request,
                                                            "message": "Сессия завершена по истечении времени"})
        # обновляем время последней активности
        sessions[session_id] = datetime.now()
        return await call_next(request)
    except Exception:
        return RedirectResponse(url="/")

def refresh_session(request: Request):
    session_id = request.cookies.get("session_id")
    if not session_id:
        return
    created_session = sessions.get(session_id)
    if created_session and datetime.now() - created_session <= SESSION_TTL:
        sessions[session_id] = datetime.now()

@app.get("/", response_class=HTMLResponse)
@app.get("/login", response_class=HTMLResponse)
def get_login_page(request: Request):
    try:
        session_id = request.cookies.get("session_id")
        if session_id and session_id in sessions:
            # удаляем сессию по желанию пользователя
            del sessions[session_id]
            return templates.TemplateResponse("login.html", {"request": request,
                                                             "message": "Сессия завершена из-за действия пользователя"})
        return templates.TemplateResponse("login.html", {"request": request})
    except Exception:   
        return templates.TemplateResponse("login.html", {"request": request, "error": "Ошибка сервера"})

@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    try:
        users = load_users()
        # проверяем наличие пользователя
        if username in users:
            stored_hash = users[username]["password_hash"]
            if verify_password(password, stored_hash):
                session_id = str(uuid.uuid4())
                sessions[session_id] = datetime.now()
                response = RedirectResponse(url=f"/home/{username}", status_code=302)
                response.set_cookie(key="session_id", value=session_id)
                return response
            return templates.TemplateResponse("login.html",
                                              {"request": request, "error": "Неверный пароль"})
        return templates.TemplateResponse("login.html",
                                          {"request": request, "error": "Неверный логин"})
    except Exception:
        return templates.TemplateResponse("login.html", {"request": request, "error": "Ошибка сервера"})

@app.get("/logout", response_class=HTMLResponse)
def logout(request: Request):
    try:
        session_id = request.cookies.get("session_id")
        if session_id and session_id in sessions:
            del sessions[session_id]
            return templates.TemplateResponse("login.html", {"request": request,
                                                             "message": "Сессия завершена из-за действия пользователя",
                                                             "url": "/login"})
        return RedirectResponse(url="/")
    except Exception:
        return RedirectResponse(url="/")

@app.get("/home/{username}", response_class=HTMLResponse)
def get_start_page(request: Request, username: str):
    try:
        refresh_session(request)
        users = load_users()
        user = users.get(username)
        if not user:
            return RedirectResponse("/")
        return templates.TemplateResponse("main.html", {"request": request, "user": user})
    except Exception:
        return RedirectResponse("/")

@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})

@app.post("/register")
async def register_user(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    admin_login: str = Form(...),
    admin_password: str = Form(...),
    avatar: UploadFile = File(None)
):
    try:
        if not username or not password or not admin_login or not admin_password:
            return templates.TemplateResponse(
                "register.html",
                {"request": request, "error": " Все поля, кроме аватара, обязательны!"}
            )

        if admin_login != ADMIN_LOGIN or admin_password != ADMIN_PASSWORD:
            return templates.TemplateResponse(
                "register.html",
                {"request": request, "error": "Неверные данные администратора!"}
            )

        users = load_users()
        if username in users:
            return templates.TemplateResponse(
                "register.html",
                {"request": request, "error": "Пользователь с таким логином уже существует!"}
            )

        # Сохраняем аватар
        avatar_path = "sources/avatar.png"
        if avatar and getattr(avatar, "filename", ""):
            ext = Path(avatar.filename).suffix or ".png"
            safe_name = f"{uuid.uuid4().hex}{ext}"
            file_location = Path("sources") / safe_name
            with open(file_location, "wb") as buffer:
                shutil.copyfileobj(avatar.file, buffer)

            try:
                img = Image.open(file_location)
                width, height = img.size
                if height > 300:
                    new_height = 300
                    new_width = int(width * (new_height / height))
                    img = img.resize((new_width, new_height), Image.LANCZOS)
                    img.save(file_location)
            except Exception:
                try:
                    file_location.unlink()
                except Exception:
                    pass
            avatar_path = str(file_location)

        save_user(username, password, avatar_path)

        return templates.TemplateResponse(
            "register.html",
            {"request": request, "message": "Пользователь успешно создан!"}
        )
    except Exception:
        return templates.TemplateResponse("register.html", {"request": request, "error": "Ошибка сервера"})

@app.get("/404", response_class=HTMLResponse)
def get_404_page(request: Request):
    return templates.TemplateResponse("404.html", {"request": request})

@app.exception_handler(404)
def not_found_page(request: Request, exc):
    session_id = request.cookies.get("session_id")
    if session_id in sessions:
        return RedirectResponse(url="/404")
    else:
        return RedirectResponse(url="/")

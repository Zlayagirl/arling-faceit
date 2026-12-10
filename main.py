import os
import json
import time
import hmac
import hashlib
import secrets
import sqlite3
import asyncio

from pathlib import Path
from contextlib import asynccontextmanager, contextmanager
from urllib.parse import parse_qsl
from typing import Optional

from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from aiogram import Bot, Dispatcher
from aiogram.types import (
    Message,
    WebAppInfo,
    MenuButtonWebApp,
    InlineKeyboardMarkup,
    InlineKeyboardButton,
)

BASE = Path(__file__).resolve().parent
DB_PATH = os.getenv("DATABASE_PATH", str(BASE / "arling.db"))
BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
WEBAPP_URL = os.getenv("WEBAPP_URL", "").strip().rstrip("/")
APP_SECRET = os.getenv("APP_SECRET", "").strip()
TOKEN_TTL = 30 * 24 * 60 * 60

bot = Bot(BOT_TOKEN) if BOT_TOKEN else None
dp = Dispatcher()


# ---------------- DATABASE ----------------

@contextmanager
def db():
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            public_id TEXT UNIQUE NOT NULL,
            nickname TEXT NOT NULL COLLATE NOCASE UNIQUE,
            password_hash TEXT NOT NULL DEFAULT '',
            telegram_id TEXT UNIQUE,
            elo INTEGER NOT NULL DEFAULT 1000,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS matches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            status TEXT NOT NULL DEFAULT 'waiting',
            mode TEXT NOT NULL DEFAULT '5v5',
            map_name TEXT,
            created_at INTEGER NOT NULL,
            ready_deadline INTEGER
        );

        CREATE TABLE IF NOT EXISTS match_players (
            match_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            ready INTEGER NOT NULL DEFAULT 0,
            team INTEGER,
            PRIMARY KEY (match_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS map_votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            match_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            map_name TEXT NOT NULL,
            action TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        """)

        user_columns = {
            row["name"] for row in con.execute("PRAGMA table_info(users)")
        }
        if "public_id" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN public_id TEXT")
        if "password_hash" not in user_columns:
            con.execute(
                "ALTER TABLE users ADD COLUMN password_hash TEXT NOT NULL DEFAULT ''"
            )
        if "telegram_id" not in user_columns:
            con.execute("ALTER TABLE users ADD COLUMN telegram_id TEXT")
        if "elo" not in user_columns:
            con.execute(
                "ALTER TABLE users ADD COLUMN elo INTEGER NOT NULL DEFAULT 1000"
            )
        if "created_at" not in user_columns:
            con.execute(
                "ALTER TABLE users ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0"
            )

        match_columns = {
            row["name"] for row in con.execute("PRAGMA table_info(matches)")
        }
        if "mode" not in match_columns:
            con.execute(
                "ALTER TABLE matches ADD COLUMN mode TEXT NOT NULL DEFAULT '5v5'"
            )
        if "ready_deadline" not in match_columns:
            con.execute("ALTER TABLE matches ADD COLUMN ready_deadline INTEGER")

        old_users = con.execute(
            "SELECT id FROM users WHERE public_id IS NULL OR public_id=''"
        ).fetchall()
        for row in old_users:
            con.execute(
                "UPDATE users SET public_id=? WHERE id=?",
                (secrets.token_hex(8), row["id"])
            )


# ---------------- AUTHENTICATION ----------------

def require_secret():
    if len(APP_SECRET) < 32:
        raise HTTPException(
            503,
            "APP_SECRET must be a random string of at least 32 characters"
        )


def make_password_hash(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        180000
    ).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, expected = stored.split("$", 1)
        actual = make_password_hash(password, salt).split("$", 1)[1]
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def create_token(user_id: int) -> str:
    require_secret()
    payload = f"{user_id}:{int(time.time()) + TOKEN_TTL}"
    signature = hmac.new(
        APP_SECRET.encode(),
        payload.encode(),
        hashlib.sha256
    ).hexdigest()
    return f"{payload}.{signature}"


def get_current_user(
    authorization: Optional[str] = Header(default=None)
):
    require_secret()

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authorization required")

    try:
        token = authorization[7:]
        payload, signature = token.rsplit(".", 1)
        expected = hmac.new(
            APP_SECRET.encode(),
            payload.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid signature")

        user_id, expires = payload.split(":", 1)
        if int(expires) < int(time.time()):
            raise ValueError("Expired token")

        with db() as con:
            user = con.execute(
                "SELECT * FROM users WHERE id=?",
                (int(user_id),)
            ).fetchone()

        if user is None:
            raise ValueError("User not found")

        return user

    except Exception:
        raise HTTPException(401, "Invalid or expired token")


def verify_telegram_init_data(init_data: str) -> dict:
    if not BOT_TOKEN:
        raise HTTPException(503, "BOT_TOKEN is not configured")

    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", None)

        if not received_hash:
            raise ValueError("Missing hash")

        auth_date = int(pairs.get("auth_date", "0"))
        now = int(time.time())

        if auth_date > now + 60 or now - auth_date > 86400:
            raise ValueError("Expired initData")

        data_check_string = "\n".join(
            f"{key}={value}" for key, value in sorted(pairs.items())
        )

        secret_key = hmac.new(
            b"WebAppData",
            BOT_TOKEN.encode(),
            hashlib.sha256
        ).digest()

        calculated_hash = hmac.new(
            secret_key,
            data_check_string.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(calculated_hash, received_hash):
            raise ValueError("Invalid signature")

        user_data = json.loads(pairs["user"])
        if not user_data.get("id"):
            raise ValueError("Missing Telegram user ID")

        return user_data

    except Exception:
        raise HTTPException(401, "Telegram initData verification failed")


# ---------------- TELEGRAM BOT ----------------

@dp.message()
async def handle_start(message: Message):
    if not message.text or not message.text.startswith("/start"):
        return

    if not WEBAPP_URL:
        await message.answer("ARLING FACEIT Mini App is not configured yet.")
        return

    keyboard = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(
            text="Open ARLING FACEIT",
            web_app=WebAppInfo(url=WEBAPP_URL)
        )
    ]])

    await message.answer(
        "Welcome to ARLING FACEIT!",
        reply_markup=keyboard
    )


# ---------------- REQUEST MODELS ----------------

class RegisterIn(BaseModel):
    nickname: str = Field(min_length=3, max_length=24)
    password: str = Field(min_length=6, max_length=100)


class LoginIn(BaseModel):
    nickname: str
    password: str


class TelegramAuthIn(BaseModel):
    init_data: str


class MatchCreateIn(BaseModel):
    mode: str = "5v5"


class VoteIn(BaseModel):
    map_name: str = Field(min_length=1, max_length=60)
    action: str


# ---------------- RESPONSE HELPERS ----------------

def user_public(user):
    return {
        "id": user["id"],
        "public_id": user["public_id"],
        "nickname": user["nickname"],
        "elo": user["elo"],
        "telegram_id": user["telegram_id"],
    }


def match_public(con, match):
    players = con.execute("""
        SELECT u.id, u.nickname, u.elo, mp.ready, mp.team
        FROM match_players mp
        JOIN users u ON u.id=mp.user_id
        WHERE mp.match_id=?
        ORDER BY u.nickname
    """, (match["id"],)).fetchall()

    return {
        "id": match["id"],
        "match_id": match["id"],
        "status": match["status"],
        "mode": match["mode"],
        "map_name": match["map_name"],
        "created_at": match["created_at"],
        "ready_deadline": match["ready_deadline"],
        "players": [dict(player) for player in players],
    }


# ---------------- APP LIFECYCLE ----------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    polling_task = None

    if bot and WEBAPP_URL:
        await bot.set_chat_menu_button(
            menu_button=MenuButtonWebApp(
                text="ARLING FACEIT",
                web_app=WebAppInfo(url=WEBAPP_URL)
            )
        )
        await bot.delete_webhook(drop_pending_updates=True)
        polling_task = asyncio.create_task(dp.start_polling(bot))

    yield

    if polling_task:
        polling_task.cancel()
        try:
            await polling_task
        except asyncio.CancelledError:
            pass

    if bot:
        await bot.session.close()


app = FastAPI(
    title="ARLING FACEIT API",
    version="1.0.0",
    lifespan=lifespan
)


# ---------------- GENERAL ----------------

@app.get("/")
def home():
    index_file = BASE / "index.html"
    if not index_file.exists():
        raise HTTPException(404, "index.html not found")
    return FileResponse(index_file)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/docs-info")
def docs_info():
    return {
        "name": "ARLING FACEIT",
        "api_docs": "/docs",
        "telegram_mini_app": bool(WEBAPP_URL),
    }


# ---------------- ACCOUNT ----------------

@app.post("/api/register")
def register(data: RegisterIn):
    require_secret()
    nickname = data.nickname.strip()

    if not nickname:
        raise HTTPException(400, "Nickname is required")

    with db() as con:
        try:
            cursor = con.execute("""
                INSERT INTO users
                (public_id, nickname, password_hash, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                secrets.token_hex(8),
                nickname,
                make_password_hash(data.password),
                int(time.time())
            ))
            user = con.execute(
                "SELECT * FROM users WHERE id=?",
                (cursor.lastrowid,)
            ).fetchone()
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Nickname is already taken")

    return {
        "token": create_token(user["id"]),
        "user": user_public(user)
    }


@app.post("/api/login")
def login(data: LoginIn):
    require_secret()

    with db() as con:
        user = con.execute(
            "SELECT * FROM users WHERE nickname=? COLLATE NOCASE",
            (data.nickname.strip(),)
        ).fetchone()

    if not user or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(401, "Incorrect nickname or password")

    return {
        "token": create_token(user["id"]),
        "user": user_public(user)
    }


@app.post("/api/telegram/auth")
def telegram_auth(data: TelegramAuthIn):
    require_secret()
    telegram_user = verify_telegram_init_data(data.init_data)
    telegram_id = str(telegram_user["id"])

    first = str(telegram_user.get("first_name", "")).strip()
    last = str(telegram_user.get("last_name", "")).strip()
    suggested = (first + " " + last).strip() or f"player_{telegram_id[-5:]}"
    suggested = suggested[:24]

    with db() as con:
        user = con.execute(
            "SELECT * FROM users WHERE telegram_id=?",
            (telegram_id,)
        ).fetchone()

        if user is None:
            nickname = suggested
            suffix = 1

            while con.execute(
                "SELECT id FROM users WHERE nickname=? COLLATE NOCASE",
                (nickname,)
            ).fetchone():
                tail = f"_{suffix}"
                nickname = suggested[:24 - len(tail)] + tail
                suffix += 1

            cursor = con.execute("""
                INSERT INTO users
                (public_id, nickname, password_hash, telegram_id, elo, created_at)
                VALUES (?, ?, '', ?, 1000, ?)
            """, (
                secrets.token_hex(8),
                nickname,
                telegram_id,
                int(time.time())
            ))

            user = con.execute(
                "SELECT * FROM users WHERE id=?",
                (cursor.lastrowid,)
            ).fetchone()

    return {
        "token": create_token(user["id"]),
        "user": user_public(user)
    }


@app.get("/api/me")
def me(user=Depends(get_current_user)):
    return {"user": user_public(user)}


@app.get("/api/leaderboard")
def leaderboard():
    with db() as con:
        users = con.execute("""
            SELECT id, public_id, nickname, elo
            FROM users
            ORDER BY elo DESC, id ASC
            LIMIT 100
        """).fetchall()

    return {"players": [dict(user) for user in users]}


# ---------------- MATCHMAKING ----------------

@app.post("/api/matches")
def create_match(
    data: MatchCreateIn = MatchCreateIn(),
    user=Depends(get_current_user)
):
    mode = data.mode.lower().strip()

    if mode not in ("1v1", "5v5"):
        raise HTTPException(400, "Mode must be 1v1 or 5v5")

    now = int(time.time())
    deadline = now + 60

    with db() as con:
        cursor = con.execute("""
            INSERT INTO matches
            (status, mode, created_at, ready_deadline)
            VALUES ('ready_check', ?, ?, ?)
        """, (mode, now, deadline))

        match_id = cursor.lastrowid

        con.execute("""
            INSERT INTO match_players (match_id, user_id, ready)
            VALUES (?, ?, 0)
        """, (match_id, user["id"]))

        match = con.execute(
            "SELECT * FROM matches WHERE id=?",
            (match_id,)
        ).fetchone()

        result = match_public(con, match)

    result["ready_seconds"] = 60
    return result


@app.get("/api/matches")
def list_matches():
    with db() as con:
        matches = con.execute("""
            SELECT * FROM matches
            WHERE status IN ('waiting', 'ready_check', 'searching', 'active')
            ORDER BY created_at DESC
            LIMIT 50
        """).fetchall()

        result = [match_public(con, match) for match in matches]

    return {"matches": result}


@app.get("/api/matches/{match_id}")
def get_match(match_id: int):
    with db() as con:
        match = con.execute(
            "SELECT * FROM matches WHERE id=?",
            (match_id,)
        ).fetchone()

        if not match:
            raise HTTPException(404, "Match not found")

        return match_public(con, match)


@app.post("/api/matches/{match_id}/ready")
def set_ready(
    match_id: int,
    user=Depends(get_current_user)
):
    now = int(time.time())

    with db() as con:
        match = con.execute(
            "SELECT * FROM matches WHERE id=?",
            (match_id,)
        ).fetchone()

        if not match:
            raise HTTPException(404, "Match not found")

        if match["status"] != "ready_check":
            raise HTTPException(400, "Ready check is not active")

        if match["ready_deadline"] and now > match["ready_deadline"]:
            con.execute(
                "UPDATE matches SET status='cancelled' WHERE id=?",
                (match_id,)
            )
            raise HTTPException(400, "Ready check has expired")

        player = con.execute("""
            SELECT 1 FROM match_players
            WHERE match_id=? AND user_id=?
        """, (match_id, user["id"])).fetchone()

        if not player:
            raise HTTPException(403, "You are not in this match")

        con.execute("""
            UPDATE match_players SET ready=1
            WHERE match_id=? AND user_id=?
        """, (match_id, user["id"]))

        total = con.execute(
            "SELECT COUNT(*) AS n FROM match_players WHERE match_id=?",
            (match_id,)
        ).fetchone()["n"]

        ready_count = con.execute(
            "SELECT COUNT(*) AS n FROM match_players WHERE match_id=? AND ready=1",
            (match_id,)
        ).fetchone()["n"]

        if total > 0 and total == ready_count:
            con.execute(
                "UPDATE matches SET status='searching' WHERE id=?",
                (match_id,)
            )

        updated = con.execute(
            "SELECT * FROM matches WHERE id=?",
            (match_id,)
        ).fetchone()

        return match_public(con, updated)


@app.post("/api/matches/{match_id}/vote")
def vote_map(
    match_id: int,
    data: VoteIn,
    user=Depends(get_current_user)
):
    action = data.action.lower().strip()

    if action not in ("ban", "pick"):
        raise HTTPException(400, "Action must be ban or pick")

    with db() as con:
        match = con.execute(
            "SELECT * FROM matches WHERE id=?",
            (match_id,)
        ).fetchone()

        if not match:
            raise HTTPException(404, "Match not found")

        player = con.execute("""
            SELECT 1 FROM match_players
            WHERE match_id=? AND user_id=?
        """, (match_id, user["id"])).fetchone()

        if not player:
            raise HTTPException(403, "You are not in this match")

        con.execute("""
            INSERT INTO map_votes
            (match_id, user_id, map_name, action, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (
            match_id,
            user["id"],
            data.map_name.strip(),
            action,
            int(time.time())
        ))

        votes = con.execute("""
            SELECT user_id, map_name, action, created_at
            FROM map_votes
            WHERE match_id=?
            ORDER BY id ASC
        """, (match_id,)).fetchall()

    return {"ok": True, "votes": [dict(vote) for vote in votes]}


@app.get("/api/matches/{match_id}/votes")
def get_votes(match_id: int):
    with db() as con:
        match = con.execute(
            "SELECT id FROM matches WHERE id=?",
            (match_id,)
        ).fetchone()

        if not match:
            raise HTTPException(404, "Match not found")

        votes = con.execute("""
            SELECT user_id, map_name, action, created_at
            FROM map_votes
            WHERE match_id=?
            ORDER BY id ASC
        """, (match_id,)).fetchall()

    return {"votes": [dict(vote) for vote in votes]}

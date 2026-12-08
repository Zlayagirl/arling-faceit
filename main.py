import os, sqlite3, time, hashlib, hmac, secrets, json, asyncio
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from aiogram import Bot, Dispatcher
from aiogram.filters import CommandStart
from aiogram.types import Message, InlineKeyboardMarkup, InlineKeyboardButton, WebAppInfo

BASE = Path(__file__).resolve().parent
DB_PATH = os.getenv("DATABASE_PATH", str(BASE / "arling.db"))
BOT_TOKEN = os.getenv("BOT_TOKEN", "")
WEBAPP_URL = os.getenv("WEBAPP_URL", "")
APP_SECRET = os.getenv("APP_SECRET", "")
TOKEN_TTL = 60 * 60 * 24 * 7

def db():
    c=sqlite3.connect(DB_PATH); c.row_factory=sqlite3.Row; return c

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          telegram_id TEXT UNIQUE NOT NULL,
          public_id TEXT UNIQUE NOT NULL,
          nickname TEXT NOT NULL,
          elo INTEGER NOT NULL DEFAULT 1000,
          created_at INTEGER NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS users_nickname_nocase ON users(nickname COLLATE NOCASE);
        CREATE TABLE IF NOT EXISTS matches(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          status TEXT NOT NULL DEFAULT 'ready_check',
          mode TEXT NOT NULL DEFAULT '5v5',
          map_name TEXT,
          created_at INTEGER NOT NULL
        );
        PRAGMA table_info(matches);
        CREATE TABLE IF NOT EXISTS match_players(
          match_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
          ready INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY(match_id,user_id)
        );
        CREATE TABLE IF NOT EXISTS map_votes(
          id INTEGER PRIMARY KEY AUTOINCREMENT, match_id INTEGER NOT NULL,
          user_id INTEGER NOT NULL, map_name TEXT NOT NULL,
          action TEXT NOT NULL, created_at INTEGER NOT NULL
        );
        """)
        cols = [row["name"] for row in c.execute("PRAGMA table_info(matches)").fetchall()]
        if "mode" not in cols:
            c.execute("ALTER TABLE matches ADD COLUMN mode TEXT NOT NULL DEFAULT '5v5'")

def token_for(uid):
    payload=f"{uid}:{int(time.time())+TOKEN_TTL}"
    sig=hmac.new(APP_SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
    return payload+"."+sig

def current_user(authorization: Optional[str]=Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401,"Сначала открой Mini App через Telegram")
    try:
        payload,sig=authorization[7:].rsplit(".",1)
        uid,exp=payload.split(":",1)
        good=hmac.new(APP_SECRET.encode(),payload.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,good) or int(exp)<int(time.time()): raise ValueError()
        with db() as c: u=c.execute("SELECT * FROM users WHERE id=?",(int(uid),)).fetchone()
        if not u: raise ValueError()
        return u
    except Exception: raise HTTPException(401,"Сессия недействительна")

def verify_init_data(init_data: str):
    if not BOT_TOKEN: raise HTTPException(500,"На сервере не задан BOT_TOKEN")
    pairs=dict(parse_qsl(init_data,keep_blank_values=True))
    received=pairs.pop("hash",None)
    if not received: raise HTTPException(401,"Telegram initData без hash")
    data_check="\n".join(f"{k}={v}" for k,v in sorted(pairs.items()))
    secret_key=hmac.new(b"WebAppData",BOT_TOKEN.encode(),hashlib.sha256).digest()
    calculated=hmac.new(secret_key,data_check.encode(),hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calculated,received): raise HTTPException(401,"Проверка Telegram initData не пройдена")
    auth_date=int(pairs.get("auth_date","0"))
    if time.time()-auth_date>86400 or auth_date>time.time()+60: raise HTTPException(401,"Данные Telegram устарели")
    try: return json.loads(pairs["user"])
    except Exception: raise HTTPException(401,"Не удалось прочитать Telegram user")

class TelegramAuth(BaseModel):
    initData: str

class NicknameIn(BaseModel):
    nickname: str=Field(min_length=3,max_length=20)

class MatchCreateIn(BaseModel):
    mode: str = "5v5"

class ReadyIn(BaseModel):
    ready: bool=True

class VoteIn(BaseModel):
    map_name: str
    action: str="ban"

bot=None
dp=None
polling_task=None

async def start_bot():
    global bot,dp,polling_task
    if not BOT_TOKEN: return
    bot=Bot(BOT_TOKEN); dp=Dispatcher()
    @dp.message(CommandStart())
    async def start(message: Message):
        if not WEBAPP_URL.startswith("https://"):
            await message.answer("Mini App ещё не настроен: WEBAPP_URL должен быть HTTPS.")
            return
        kb=InlineKeyboardMarkup(inline_keyboard=[[
            InlineKeyboardButton(text="Открыть ARLING FACEIT",web_app=WebAppInfo(url=WEBAPP_URL))
        ]])
        await message.answer("Добро пожаловать в ARLING FACEIT! Нажми кнопку, чтобы открыть платформу.",reply_markup=kb)
    polling_task=asyncio.create_task(dp.start_polling(bot))

async def stop_bot():
    global bot,polling_task
    if polling_task:
        polling_task.cancel()
        try: await polling_task
        except asyncio.CancelledError: pass
    if bot: await bot.session.close()

@asynccontextmanager
async def lifespan(app):
    init_db()
    if not APP_SECRET or APP_SECRET=="CHANGE_ME":
        print("WARNING: set a strong APP_SECRET environment variable")
    await start_bot()
    yield
    await stop_bot()

app=FastAPI(title="ARLING FACEIT Telegram Mini App",lifespan=lifespan)
app.mount("/static",StaticFiles(directory=BASE/"static"),name="static")

@app.get("/")
def index(): return FileResponse(BASE/"static"/"index.html")

@app.get("/health")
def health(): return {"ok":True,"bot_configured":bool(BOT_TOKEN),"webapp_url_configured":bool(WEBAPP_URL)}

@app.post("/api/telegram/auth")
def telegram_auth(data:TelegramAuth):
    tg=verify_init_data(data.initData)
    tid=str(tg["id"])
    suggested=(tg.get("username") or tg.get("first_name") or "Player").strip()[:20]
    with db() as c:
        u=c.execute("SELECT * FROM users WHERE telegram_id=?",(tid,)).fetchone()
        if not u:
            nickname=suggested or "Player"
            # avoid collisions in unique nickname index
            base=nickname
            n=1
            while c.execute("SELECT 1 FROM users WHERE nickname=? COLLATE NOCASE",(nickname,)).fetchone():
                n+=1; nickname=f"{base[:15]}_{n}"
            public_id="AR-"+secrets.token_hex(4).upper()
            cur=c.execute("INSERT INTO users(telegram_id,public_id,nickname,created_at) VALUES(?,?,?,?)",
                          (tid,public_id,nickname,int(time.time())))
            u=c.execute("SELECT * FROM users WHERE id=?",(cur.lastrowid,)).fetchone()
    return {"token":token_for(u["id"]),"user":{"id":u["public_id"],"nickname":u["nickname"],"elo":u["elo"],"telegram_id":tid}}

@app.get("/api/me")
def me(u=Depends(current_user)):
    return {"id":u["public_id"],"nickname":u["nickname"],"elo":u["elo"]}

@app.patch("/api/me")
def update_me(data:NicknameIn,u=Depends(current_user)):
    with db() as c:
        try: c.execute("UPDATE users SET nickname=? WHERE id=?",(data.nickname.strip(),u["id"]))
        except sqlite3.IntegrityError: raise HTTPException(409,"Такой ник уже занят")
    return {"ok":True,"nickname":data.nickname.strip()}

@app.get("/api/leaderboard")
def leaderboard():
    with db() as c: rows=c.execute("SELECT public_id,nickname,elo FROM users ORDER BY elo DESC LIMIT 100").fetchall()
    return [dict(x) for x in rows]

@app.post("/api/matches")
def create_match(data: MatchCreateIn, u=Depends(current_user)):
    if data.mode not in {"1v1", "5v5"}:
        raise HTTPException(400, "Режим должен быть 1v1 или 5v5")
    with db() as c:
        cur=c.execute("INSERT INTO matches(status,mode,created_at) VALUES('ready_check',?,?)",(data.mode,int(time.time())))
        mid=cur.lastrowid
        c.execute("INSERT INTO match_players(match_id,user_id) VALUES(?,?)",(mid,u["id"]))
    return {"match_id":mid,"mode":data.mode,"status":"ready_check","ready_seconds":60,
            "required_players": 2 if data.mode == "1v1" else 10}

@app.post("/api/matches/{mid}/ready")
def ready(mid:int,data:ReadyIn,u=Depends(current_user)):
    with db() as c:
        m=c.execute("SELECT status FROM matches WHERE id=?",(mid,)).fetchone()
        if not m: raise HTTPException(404,"Матч не найден")
        if m["status"]!="ready_check": raise HTTPException(409,"Ready Check закрыт")
        p=c.execute("SELECT 1 FROM match_players WHERE match_id=? AND user_id=?",(mid,u["id"])).fetchone()
        if not p: raise HTTPException(403,"Ты не участник матча")
        c.execute("UPDATE match_players SET ready=? WHERE match_id=? AND user_id=?",(int(data.ready),mid,u["id"]))
    return {"ok":True,"ready":data.ready}

@app.get("/api/matches/{mid}")
def get_match(mid:int,u=Depends(current_user)):
    with db() as c:
        m=c.execute("SELECT * FROM matches WHERE id=?",(mid,)).fetchone()
        if not m: raise HTTPException(404,"Матч не найден")
        ps=c.execute("SELECT users.public_id,users.nickname,match_players.ready FROM match_players JOIN users ON users.id=match_players.user_id WHERE match_players.match_id=?",(mid,)).fetchall()
        vs=c.execute("SELECT map_name,action FROM map_votes WHERE match_id=?",(mid,)).fetchall()
    return {"id":mid,"mode":m["mode"],"status":m["status"],"map":m["map_name"],"players":[dict(x) for x in ps],"map_actions":[dict(x) for x in vs]}

@app.post("/api/matches/{mid}/vote")
def vote(mid:int,data:VoteIn,u=Depends(current_user)):
    maps={"Breeze","Province","Rust","Sakura","Sandstone","Zone 9"}
    if data.map_name not in maps or data.action not in {"ban","pick"}: raise HTTPException(400,"Карта или действие недопустимы")
    with db() as c:
        if not c.execute("SELECT 1 FROM match_players WHERE match_id=? AND user_id=?",(mid,u["id"])).fetchone():
            raise HTTPException(403,"Ты не участник матча")
        c.execute("INSERT INTO map_votes(match_id,user_id,map_name,action,created_at) VALUES(?,?,?,?,?)",(mid,u["id"],data.map_name,data.action,int(time.time())))
    return {"ok":True}

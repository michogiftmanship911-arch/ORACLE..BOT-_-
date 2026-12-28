import os, sqlite3, hashlib, hmac, secrets, time, math, random, base64, struct
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException, Header
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import httpx
from cryptography.fernet import Fernet

BASE = Path(__file__).resolve().parent.parent
DB = BASE / "oracle.db"
app = FastAPI(title="ORACLE..BOT")
app.mount("/static", StaticFiles(directory=str(BASE/"app"/"static")), name="static")

def db():
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; return c

def init():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, salt TEXT, role TEXT DEFAULT 'user', totp TEXT, kyc TEXT DEFAULT 'unverified', created INTEGER);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, user_id INTEGER, created INTEGER);
        CREATE TABLE IF NOT EXISTS wallets(user_id INTEGER PRIMARY KEY, demo_balance REAL DEFAULT 10000, start_balance REAL DEFAULT 10000, tp_pct REAL DEFAULT 50, running INTEGER DEFAULT 0, symbol TEXT DEFAULT 'BTCUSDT');
        CREATE TABLE IF NOT EXISTS trades(id INTEGER PRIMARY KEY, user_id INTEGER, symbol TEXT, side TEXT, price REAL, qty REAL, pnl REAL, reason TEXT, mode TEXT, ts INTEGER);
        CREATE TABLE IF NOT EXISTS api_keys(user_id INTEGER PRIMARY KEY, api_key_masked TEXT, verified INTEGER DEFAULT 0, can_trade INTEGER DEFAULT 0, can_withdraw INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS proposals(id INTEGER PRIMARY KEY, user_id INTEGER, symbol TEXT, side TEXT, quote_amount REAL, reason TEXT, status TEXT DEFAULT 'pending', ts INTEGER);
        CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY, user_id INTEGER, amount REAL, currency TEXT, status TEXT, payload TEXT, ts INTEGER);
        """)
        cols=[r[1] for r in c.execute("PRAGMA table_info(api_keys)")]
        if "api_key_enc" not in cols: c.execute("ALTER TABLE api_keys ADD COLUMN api_key_enc TEXT")
        if "api_secret_enc" not in cols: c.execute("ALTER TABLE api_keys ADD COLUMN api_secret_enc TEXT")
        admin_email=os.getenv("ADMIN_EMAIL"); admin_pw=os.getenv("ADMIN_PASSWORD")
        if admin_email and admin_pw and not c.execute("SELECT id FROM users WHERE email=?",(admin_email,)).fetchone():
            salt = secrets.token_hex(16)
            c.execute("INSERT INTO users(email,pw,salt,role,created) VALUES(?,?,?,?,?)",
                      (admin_email, hash_pw(admin_pw, salt), salt, "admin", int(time.time())))
def hash_pw(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 200_000).hex()

init()

class Auth(BaseModel): email: str; password: str; totp: str | None = None
class TradeCfg(BaseModel): tp_pct: float = 50; symbol: str = "BTCUSDT"; demo_balance: float = 10000
class ApiKeys(BaseModel): api_key: str; api_secret: str
class Invoice(BaseModel): amount: float; currency: str = "usdttrc20"

def current(authorization: str | None):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Login required")
    token = authorization[7:]
    with db() as c:
        row = c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?", (token,)).fetchone()
    if not row: raise HTTPException(401, "Invalid session")
    return dict(row)

def totp_code(secret_b32, t=None):
    key = base64.b32decode(secret_b32)
    counter = int((t or time.time()) // 30)
    msg = struct.pack(">Q", counter)
    h = hmac.new(key, msg, hashlib.sha1).digest()
    o = h[-1] & 15
    code = (struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1_000_000
    return f"{code:06d}"

@app.get("/", response_class=HTMLResponse)
def home():
    return (BASE/"app"/"static"/"index.html").read_text()

@app.post("/api/register")
def register(a: Auth):
    salt = secrets.token_hex(16)
    try:
        with db() as c:
            cur = c.execute("INSERT INTO users(email,pw,salt,created) VALUES(?,?,?,?)",
                            (a.email.lower(), hash_pw(a.password, salt), salt, int(time.time())))
            uid = cur.lastrowid
            c.execute("INSERT INTO wallets(user_id) VALUES(?)", (uid,))
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Email already registered")
    return {"ok": True, "message": "Registered. Login now."}

@app.post("/api/login")
def login(a: Auth):
    with db() as c:
        u = c.execute("SELECT * FROM users WHERE email=?", (a.email.lower(),)).fetchone()
        if not u or not hmac.compare_digest(u["pw"], hash_pw(a.password, u["salt"])):
            raise HTTPException(401, "Wrong email or password")
        if u["totp"]:
            if not a.totp or a.totp not in [totp_code(u["totp"], time.time()+d) for d in (-30,0,30)]:
                raise HTTPException(401, "2FA code required/incorrect")
        token = secrets.token_urlsafe(32)
        c.execute("INSERT INTO sessions VALUES(?,?,?)", (token, u["id"], int(time.time())))
        c.execute("INSERT OR IGNORE INTO wallets(user_id) VALUES(?)", (u["id"],))
    return {"token": token, "email": u["email"], "role": u["role"], "kyc": u["kyc"]}

@app.get("/api/auth/google")
def google_login():
    cid = os.getenv("GOOGLE_CLIENT_ID"); redir = os.getenv("GOOGLE_REDIRECT_URI")
    if not cid or not redir:
        return {"configured": False, "message": "Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI in .env"}
    url = ("https://accounts.google.com/o/oauth2/v2/auth?response_type=code&scope=openid%20email%20profile"
           f"&client_id={cid}&redirect_uri={redir}")
    return RedirectResponse(url)

@app.post("/api/2fa/setup")
def setup_2fa(authorization: str | None = Header(None)):
    u = current(authorization)
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    # pad for decoder
    secret_padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    with db() as c: c.execute("UPDATE users SET totp=? WHERE id=?", (secret_padded, u["id"]))
    return {"secret": secret, "otpauth": f"otpauth://totp/ORACLE..BOT:{u['email']}?secret={secret}&issuer=ORACLE..BOT"}

@app.post("/api/kyc/submit")
def kyc(payload: dict, authorization: str | None = Header(None)):
    u = current(authorization)
    # Store only status in this starter; use a real KYC provider in production. Never store ID images unencrypted.
    with db() as c: c.execute("UPDATE users SET kyc='pending' WHERE id=?", (u["id"],))
    return {"ok": True, "kyc": "pending", "note": "Connect a KYC provider (e.g. Sumsub/Persona) for production verification."}

# --- Market simulation + indicators ---
PRICE = {"BTCUSDT": 97000.0, "ETHUSDT": 3400.0, "SOLUSDT": 210.0}
CANDLES = {s: [] for s in PRICE}
for s, p in PRICE.items():
    x = p
    for i in range(80):
        o = x; x *= (1 + random.uniform(-0.004, 0.0045)); c_ = x
        CANDLES[s].append({"t": int(time.time())-(80-i)*60, "o": o, "h": max(o,c_)*1.001, "l": min(o,c_)*0.999, "c": c_})

def tick(symbol):
    last = CANDLES[symbol][-1]["c"]
    drift = math.sin(time.time()/90) * 0.0015
    close = last * (1 + drift + random.uniform(-0.0035, 0.0035))
    candle = {"t": int(time.time()), "o": last, "h": max(last, close)*1.0008, "l": min(last, close)*0.9992, "c": close}
    CANDLES[symbol].append(candle); CANDLES[symbol] = CANDLES[symbol][-120:]
    return candle

def rsi(closes, period=14):
    if len(closes) <= period: return 50.0
    gains = losses = 0.0
    for i in range(-period, 0):
        d = closes[i] - closes[i-1]
        gains += max(d, 0); losses += max(-d, 0)
    if losses == 0: return 100.0
    rs = (gains/period) / (losses/period)
    return 100 - 100/(1+rs)

def ema(vals, period):
    k = 2/(period+1); e = vals[0]
    for v in vals[1:]: e = v*k + e*(1-k)
    return e

def macd(closes):
    if len(closes) < 35: return 0.0, 0.0
    macd_line = ema(closes, 12) - ema(closes, 26)
    # simple signal approximation from recent macd values
    vals = []
    for i in range(26, len(closes)+1):
        vals.append(ema(closes[:i], 12) - ema(closes[:i], 26))
    signal = ema(vals[-9:], 9) if len(vals) >= 9 else macd_line
    return macd_line, signal

@app.get("/api/market/{symbol}")
def market(symbol: str):
    symbol = symbol.upper()
    if symbol not in CANDLES: raise HTTPException(404, "Symbol not supported in demo")
    candle = tick(symbol)
    closes = [c["c"] for c in CANDLES[symbol]]
    r = rsi(closes); m, sig = macd(closes)
    signal = "HOLD"
    if r < 35 and m > sig: signal = "BUY"
    elif r > 65 and m < sig: signal = "SELL"
    return {"symbol": symbol, "price": candle["c"], "candles": CANDLES[symbol], "rsi": round(r,2),
            "macd": m, "macd_signal": sig, "signal": signal}

@app.get("/api/wallet")
def wallet(authorization: str | None = Header(None)):
    u = current(authorization)
    with db() as c:
        w = c.execute("SELECT * FROM wallets WHERE user_id=?", (u["id"],)).fetchone()
        trades = [dict(x) for x in c.execute("SELECT * FROM trades WHERE user_id=? ORDER BY id DESC LIMIT 30", (u["id"],))]
    return {"wallet": dict(w), "trades": trades,
            "profit_target": w["start_balance"] * (1 + w["tp_pct"]/100),
            "stop_balance": w["start_balance"] * 0.80}

@app.post("/api/bot/config")
def bot_config(cfg: TradeCfg, authorization: str | None = Header(None)):
    u = current(authorization)
    if cfg.tp_pct not in (50, 80): raise HTTPException(400, "Take-profit must be 50 or 80")
    with db() as c:
        c.execute("UPDATE wallets SET tp_pct=?, symbol=?, demo_balance=?, start_balance=?, running=0 WHERE user_id=?",
                  (cfg.tp_pct, cfg.symbol.upper(), cfg.demo_balance, cfg.demo_balance, u["id"]))
    return {"ok": True, "profit_target": cfg.demo_balance*(1+cfg.tp_pct/100), "stop_balance": cfg.demo_balance*0.8}

@app.post("/api/bot/toggle")
def bot_toggle(authorization: str | None = Header(None)):
    u = current(authorization)
    with db() as c:
        w = c.execute("SELECT * FROM wallets WHERE user_id=?", (u["id"],)).fetchone()
        running = 0 if w["running"] else 1
        c.execute("UPDATE wallets SET running=? WHERE user_id=?", (running, u["id"]))
    return {"running": bool(running)}

@app.post("/api/bot/step")
def bot_step(authorization: str | None = Header(None)):
    """One demo-engine step. Frontend calls this on an interval while running."""
    u = current(authorization)
    with db() as c:
        w = dict(c.execute("SELECT * FROM wallets WHERE user_id=?", (u["id"],)).fetchone())
    if not w["running"]: return {"status": "paused"}
    if w["demo_balance"] <= w["start_balance"]*0.80:
        with db() as c: c.execute("UPDATE wallets SET running=0 WHERE user_id=?", (u["id"],))
        return {"status": "STOPPED_RISK", "message": "Balance hit 80% stop. Bot stopped.", "balance": w["demo_balance"]}
    if w["demo_balance"] >= w["start_balance"]*(1+w["tp_pct"]/100):
        with db() as c: c.execute("UPDATE wallets SET running=0 WHERE user_id=?", (u["id"],))
        return {"status": "TARGET_HIT", "message": f"{w['tp_pct']:.0f}% profit target hit. Bot stopped.", "balance": w["demo_balance"]}
    m = market(w["symbol"])
    if m["signal"] == "HOLD":
        return {"status": "HOLD", "market": m, "balance": w["demo_balance"]}
    # Demo PnL simulation: risk 1% of balance per signal; outcome from next tick drift (simulation only)
    risk = w["demo_balance"] * 0.01
    edge = 0.55 if m["signal"] == "BUY" else 0.52
    pnl = risk * (1.6 if random.random() < edge else -1.0)
    new_bal = max(0.0, w["demo_balance"] + pnl)
    with db() as c:
        c.execute("UPDATE wallets SET demo_balance=? WHERE user_id=?", (new_bal, u["id"]))
        c.execute("INSERT INTO trades(user_id,symbol,side,price,qty,pnl,reason,mode,ts) VALUES(?,?,?,?,?,?,?,?,?)",
                  (u["id"], w["symbol"], m["signal"], m["price"], risk/m["price"], pnl,
                   f"RSI {m['rsi']} MACD {m['macd']:.4f}/{m['macd_signal']:.4f}", "demo", int(time.time())))
    return {"status": "TRADED", "side": m["signal"], "pnl": pnl, "balance": new_bal, "market": m}

def fernet():
    key=os.getenv("ENCRYPTION_KEY")
    if not key: raise HTTPException(500, "Set ENCRYPTION_KEY in .env (Fernet key) before storing live API secrets")
    return Fernet(key.encode())

def signed_binance(method, path, api_key, api_secret, params):
    ts=int(time.time()*1000); params={**params,"timestamp":ts,"recvWindow":5000}
    query="&".join(f"{k}={v}" for k,v in params.items())
    sig=hmac.new(api_secret.encode(), query.encode(), hashlib.sha256).hexdigest()
    base=os.getenv("BINANCE_BASE_URL","https://testnet.binance.vision")
    return base+path+"?"+query+"&signature="+sig

@app.post("/api/binance/verify")
async def binance_verify(keys: ApiKeys, authorization: str | None = Header(None)):
    u = current(authorization)
    ts = int(time.time()*1000)
    query = f"timestamp={ts}"
    sig = hmac.new(keys.api_secret.encode(), query.encode(), hashlib.sha256).hexdigest()
    url = f"https://api.binance.com/api/v3/account?{query}&signature={sig}"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(url, headers={"X-MBX-APIKEY": keys.api_key})
    except Exception as e:
        raise HTTPException(502, f"Binance unreachable: {e}")
    if r.status_code != 200:
        return {"verified": False, "status": r.status_code, "message": "API key/secret incorrect or permissions/IP restricted."}
    data = r.json()
    balances = [b for b in data.get("balances", []) if float(b.get("free",0))+float(b.get("locked",0)) > 0]
    masked = keys.api_key[:4] + "••••" + keys.api_key[-4:]
    enc_key=enc_secret=None
    if os.getenv("ENCRYPTION_KEY"):
        f=fernet(); enc_key=f.encrypt(keys.api_key.encode()).decode(); enc_secret=f.encrypt(keys.api_secret.encode()).decode()
    with db() as c:
        c.execute("INSERT OR REPLACE INTO api_keys(user_id,api_key_masked,verified,can_trade,can_withdraw,api_key_enc,api_secret_enc) VALUES(?,?,?,?,?,?,?)",
                  (u["id"], masked, 1, int(bool(data.get("canTrade"))), int(bool(data.get("canWithdraw"))), enc_key, enc_secret))
    return {"verified": True, "canTrade": data.get("canTrade"), "canWithdraw": data.get("canWithdraw"),
            "balances": balances,
            "warning": "Disable withdrawal permission. Secret stored encrypted only if ENCRYPTION_KEY is set.", "stored_encrypted": bool(enc_secret)}

@app.post("/api/live/propose")
def live_propose(payload: dict, authorization: str | None = Header(None)):
    u=current(authorization)
    symbol=(payload.get("symbol") or "BTCUSDT").upper()
    quote=float(payload.get("quote_amount") or 10)
    max_quote=float(os.getenv("MAX_LIVE_QUOTE_USDT","25"))
    if quote<=0 or quote>max_quote: raise HTTPException(400, f"quote_amount must be >0 and <= {max_quote} USDT")
    m=market(symbol)
    if m["signal"] not in ("BUY","SELL"): raise HTTPException(400, "No BUY/SELL signal now; Oracle will not force a trade")
    with db() as c:
        cur=c.execute("INSERT INTO proposals(user_id,symbol,side,quote_amount,reason,ts) VALUES(?,?,?,?,?,?)",
                      (u["id"],symbol,m["signal"],quote,f"RSI {m['rsi']} MACD {m['macd']:.4f}/{m['macd_signal']:.4f} price {m['price']}",int(time.time())))
        pid=cur.lastrowid
    return {"proposal_id":pid,"symbol":symbol,"side":m["signal"],"quote_amount":quote,"price":m["price"],"status":"pending_manual_approval"}

@app.get("/api/live/proposals")
def live_proposals(authorization: str | None = Header(None)):
    u=current(authorization)
    with db() as c: rows=[dict(x) for x in c.execute("SELECT * FROM proposals WHERE user_id=? ORDER BY id DESC LIMIT 20",(u["id"],))]
    return {"proposals":rows}

@app.post("/api/live/approve/{proposal_id}")
async def live_approve(proposal_id: int, authorization: str | None = Header(None)):
    u=current(authorization)
    if os.getenv("ENABLE_LIVE_TRADING","false").lower()!="true":
        raise HTTPException(403,"Live trading disabled. Set ENABLE_LIVE_TRADING=true only after testnet proof. Default base URL is Binance testnet.")
    with db() as c:
        prop=c.execute("SELECT * FROM proposals WHERE id=? AND user_id=?",(proposal_id,u["id"])).fetchone()
        keys=c.execute("SELECT * FROM api_keys WHERE user_id=?",(u["id"],)).fetchone()
    if not prop or prop["status"]!="pending": raise HTTPException(404,"Pending proposal not found")
    if not keys or not keys["api_secret_enc"]: raise HTTPException(400,"Verify Binance keys with ENCRYPTION_KEY set first")
    if keys["can_withdraw"]: raise HTTPException(403,"Refusing: API key has withdrawal permission. Create trade-only key with withdrawals OFF.")
    f=fernet(); api_key=f.decrypt(keys["api_key_enc"].encode()).decode(); api_secret=f.decrypt(keys["api_secret_enc"].encode()).decode()
    params={"symbol":prop["symbol"],"side":prop["side"],"type":"MARKET"}
    if prop["side"]=="BUY": params["quoteOrderQty"]=prop["quote_amount"]
    else: raise HTTPException(400,"SELL proposals need base quantity/risk review; starter live mode is BUY spot only")
    url=signed_binance("POST","/api/v3/order",api_key,api_secret,params)
    async with httpx.AsyncClient(timeout=20) as client:
        r=await client.post(url,headers={"X-MBX-APIKEY":api_key})
    data=r.json() if r.headers.get("content-type","").startswith("application/json") else {"text":r.text}
    status="executed" if r.status_code==200 else "failed"
    with db() as c:
        c.execute("UPDATE proposals SET status=? WHERE id=?",(status,proposal_id))
        c.execute("INSERT INTO trades(user_id,symbol,side,price,qty,pnl,reason,mode,ts) VALUES(?,?,?,?,?,?,?,?,?)",
                  (u["id"],prop["symbol"],prop["side"],0,0,0,f"Manual approval proposal {proposal_id}: {data}","live",int(time.time())))
    return {"status":status,"binance_status":r.status_code,"data":data,"base_url":os.getenv("BINANCE_BASE_URL","https://testnet.binance.vision")}

@app.post("/api/withdraw")
def withdraw(payload: dict, authorization: str | None = Header(None)):
    current(authorization)
    # Deliberately blocked: withdrawals via API are high-risk and should never be a default feature.
    raise HTTPException(403, "API withdrawals are disabled for safety. Withdraw directly inside Binance. Never enable withdrawal permission on a trading bot key.")

@app.post("/api/payments/nowpayments/invoice")
async def nowpayments_invoice(inv: Invoice, authorization: str | None = Header(None)):
    u = current(authorization)
    api_key = os.getenv("NOWPAYMENTS_API_KEY")
    if not api_key:
        with db() as c:
            c.execute("INSERT INTO invoices(user_id,amount,currency,status,payload,ts) VALUES(?,?,?,?,?,?)",
                      (u["id"], inv.amount, inv.currency, "mock_unconfigured", "{}", int(time.time())))
        return {"configured": False, "message": "Set NOWPAYMENTS_API_KEY in .env to create real invoices.", "mock": True}
    async with httpx.AsyncClient(timeout=20) as client:
        r = await client.post("https://api.nowpayments.io/v1/invoice",
            headers={"x-api-key": api_key, "Content-Type": "application/json"},
            json={"price_amount": inv.amount, "price_currency": "usd", "pay_currency": inv.currency,
                  "order_id": f"spidy-{u['id']}-{int(time.time())}", "order_description": "ORACLE..BOT credit"})
    return {"configured": True, "status": r.status_code, "data": r.json() if r.headers.get("content-type","").startswith("application/json") else r.text}

@app.get("/api/admin/users")
def admin_users(authorization: str | None = Header(None)):
    u = current(authorization)
    if u["role"] != "admin": raise HTTPException(403, "Admin only")
    with db() as c:
        users = [dict(x) for x in c.execute("SELECT id,email,role,kyc,created FROM users ORDER BY id DESC")]
    return {"users": users}

@app.get("/api/health")
def health(): return {"ok": True, "app": "ORACLE..BOT", "mode": "demo-first"}

@app.get("/api/binance/public/{symbol}")
async def binance_public(symbol: str):
    symbol=symbol.upper()
    async with httpx.AsyncClient(timeout=15) as client:
        r=await client.get("https://api.binance.com/api/v3/klines",params={"symbol":symbol,"interval":"1h","limit":120})
        t=await client.get("https://api.binance.com/api/v3/ticker/24hr",params={"symbol":symbol})
    if r.status_code!=200: raise HTTPException(502,"Binance public market unavailable")
    candles=[{"t":int(x[0]/1000),"o":float(x[1]),"h":float(x[2]),"l":float(x[3]),"c":float(x[4]),"v":float(x[5])} for x in r.json()]
    closes=[c["c"] for c in candles]
    return {"symbol":symbol,"price":closes[-1],"candles":candles,"rsi":round(rsi(closes),2),"ticker":t.json() if t.status_code==200 else {}}

@app.get("/api/live/balance")
async def live_balance(authorization: str | None = Header(None)):
    u=current(authorization)
    with db() as c: keys=c.execute("SELECT * FROM api_keys WHERE user_id=?",(u["id"],)).fetchone()
    if not keys or not keys["api_secret_enc"]: raise HTTPException(400,"Verify Binance keys with ENCRYPTION_KEY set first")
    f=fernet(); api_key=f.decrypt(keys["api_key_enc"].encode()).decode(); api_secret=f.decrypt(keys["api_secret_enc"].encode()).decode()
    url=signed_binance("GET","/api/v3/account",api_key,api_secret,{})
    async with httpx.AsyncClient(timeout=20) as client: r=await client.get(url,headers={"X-MBX-APIKEY":api_key})
    data=r.json() if r.headers.get("content-type","").startswith("application/json") else {"text":r.text}
    balances=[b for b in data.get("balances",[]) if float(b.get("free",0))+float(b.get("locked",0))>0] if isinstance(data,dict) else []
    return {"status":r.status_code,"canTrade":data.get("canTrade") if isinstance(data,dict) else None,"balances":balances}

@app.get("/api/backtest/{symbol}")
def backtest(symbol: str, tp_pct: float = 50):
    m=market(symbol.upper()); closes=[c["c"] for c in m["candles"]]
    balance=10000.0; start=balance; trades=0; wins=0
    for i in range(35,len(closes)-1):
        window=closes[:i+1]; signal="BUY" if rsi(window)<35 else "SELL" if rsi(window)>65 else "HOLD"
        if signal=="HOLD": continue
        change=(closes[i+1]-closes[i])/closes[i]
        pnl=balance*0.01*(change*10 if signal=="BUY" else -change*10)
        balance+=pnl; trades+=1; wins+=int(pnl>0)
        if balance<=start*0.8 or balance>=start*(1+tp_pct/100): break
    return {"symbol":symbol.upper(),"start":start,"end":round(balance,2),"trades":trades,"win_rate":round(wins/trades*100,1) if trades else 0,"note":"Backtest is simulation, not profit guarantee"}

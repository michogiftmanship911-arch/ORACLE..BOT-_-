# ORACLE..BOT

Full-stack crypto trading bot web app starter: FastAPI + SQLite + HTML/CSS/JS, dark neon dashboard, animated ORACLE..BOT spider mascot, live demo candlestick chart, RSI/MACD demo engine.

## Run locally
```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env
uvicorn app.main:app --reload
```
Open http://localhost:8000

Demo admin: `admin@oracle.local` / `admin12345` — change immediately. Register a normal user for demo trading.

## Docker
```bash
cp .env.example .env
docker compose up --build
```

## Features included
- Register/login, session tokens, TOTP 2FA setup, KYC status submission, admin users endpoint
- Google login configuration hook (set env vars)
- Demo wallet starting at $10,000, configurable balance/symbol
- RSI + MACD signals, demo bot step engine, trade journal
- Take-profit targets at 50% / 80%; stop if balance drops to 80% of start (e.g. $100 → stop $80, targets $150/$180)
- Binance API credential verification via signed account endpoint; balances/canTrade/canWithdraw shown; secrets are not stored
- NOWPayments invoice creation when `NOWPAYMENTS_API_KEY` is set; mock response otherwise
- Animated ORACLE..BOT mascot crawling across screen, reacting to clicks/bot start, shooting webs
- Live demo candlestick chart

## Real money / withdrawals — safety design
This starter is demo-first. Live spot uses manual-approval proposals. Default `BINANCE_BASE_URL` is Binance testnet. Real money requires `ENABLE_LIVE_TRADING=true`, `BINANCE_BASE_URL=https://api.binance.com`, `ENCRYPTION_KEY` set, trade-only API key with withdrawals OFF, and explicit approval per proposal. Generate ENCRYPTION_KEY with: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

API withdrawals are deliberately disabled. Withdraw directly inside Binance. Never enable withdrawal permission on a trading bot API key; use trade-only keys with IP whitelist where possible.

Trading can lose money. No strategy guarantees profit. Paper/testnet first, tiny live capital only, strict daily loss limits.

## Free link deployment
Deploy free on Render using `render.yaml` (Blueprint) or Railway/Fly Docker. After deploy, your free link will look like `https://oracle-bot.onrender.com` (exact name depends on availability). Add the live link here after deployment.

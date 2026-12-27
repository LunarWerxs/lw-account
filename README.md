# lw-account

Shared 30-day free-account gate for the That One desktop series (ThatOneFile, ThatOneProcess, ThatOneCopy, ThatOneDisc, and SageThumbs).

- **Zero backend changes**: Uses live Connections OAuth 2.0 Authorization Code + PKCE (S256) against `https://accounts.connectionsapi.com`.
- **One free account unlocks all apps**: Shared per-user SQLite DB (`%LOCALAPPDATA%\LunarWerx\account.db` on Windows, XDG/Application Support on Unix) with WAL + `busy_timeout = 5000`.
- **Offline forever after sign-in**: RS256 `id_token` verification + Windows DPAPI sealing (`CryptProtectData`). Zero network calls during days 0–29 or after sign-in.
- **Clock-rollback resistant**: Tracks `last_seen_unix = MAX(last_seen_unix, now)` per app.
- **Forward-only QA hook**: `LW_ACCOUNT_SIMULATE_DAYS=<u32>` can advance effective elapsed days for testing Day 30+ UI, and can never reduce elapsed days or bypass blocking.
- **Drop-in Shadow DOM UI**: Embedded via `lw_account::ui::GATE_JS`.

## Local HTTP Routes

- `GET /api/account/status`
- `POST /api/account/start`
- `GET /api/account/poll`
- `POST /api/account/cancel`
- `POST /api/account/signout`
- `GET /api/account/gate.js`

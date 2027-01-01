//! Shared 30-day free-account gate for the That One desktop series.
//!
//! - Uses Connections OAuth 2.0 Authorization Code + PKCE (S256) against
//!   `https://accounts.connectionsapi.com`.
//! - Stores state in a shared per-user SQLite DB (`%LOCALAPPDATA%\LunarWerx\account.db`) so
//!   signing in once unlocks all That One apps offline forever.
//! - Zero network calls during days 0–29 or after sign-in.

pub mod db;
pub mod dpapi;
pub mod http;
pub mod jwks;
pub mod oauth;

pub mod ui {
    /// Self-contained Shadow DOM modal + Settings row script served at `/api/account/gate.js`.
    pub const GATE_JS: &str = include_str!("../ui/account-gate.js");
}

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Shared first-party public PKCE client ID for the That One desktop series.
/// Updated once the Connections client registration is ready.
pub const DEFAULT_CLIENT_ID: &str = "aa9282fe471711db83dd65d629f109ef";

pub const ISSUER: &str = "https://accounts.connectionsapi.com";
pub const AUTHORIZE_URL: &str = "https://accounts.connectionsapi.com/oauth/authorize";
pub const TOKEN_URL: &str = "https://accounts.connectionsapi.com/oauth/token";
pub const REVOKE_URL: &str = "https://accounts.connectionsapi.com/oauth/revoke";
pub const JWKS_URL: &str = "https://accounts.connectionsapi.com/oauth/jwks";

pub const DEFAULT_GRACE_DAYS: u32 = 30;
pub const SECS_PER_DAY: i64 = 86_400;

/// Canonical LunarWerx branding & legal URLs shared across desktop apps.
pub const COMPANY_NAME: &str = "LunarWerx LLC";
pub const COMPANY_URL: &str = "https://lunarwerx.com";
pub const GITHUB_ORG_URL: &str = "https://github.com/LunarWerxs";
pub const DISCORD_URL: &str = "https://lunarwerx.com/discord";
pub const DEFAULT_PRIVACY_URL: &str = "https://lunarwerx.com/privacy";
pub const DEFAULT_TERMS_URL: &str = "https://lunarwerx.com/terms";
pub const DELETE_ACCOUNT_URL: &str =
    "https://myaccount.connections.icu/data-privacy#delete-account";

/// Standardized About metadata exposed to desktop UIs via `/api/account/status`
/// and rendered by `LwAccountGate.renderAboutSection(el)`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AboutMeta {
    pub app_name: String,
    pub version: String,
    pub company_name: String,
    pub company_url: String,
    pub github_url: String,
    pub privacy_url: String,
    pub terms_url: String,
    pub discord_url: String,
    pub delete_account_url: String,
}

impl AboutMeta {
    /// Build About metadata with canonical LunarWerx LLC defaults.
    /// Pass a public GitHub repo URL via [`AboutMeta::with_github_url`];
    /// private repos keep the default LunarWerx GitHub org URL.
    pub fn new(app_name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            version: version.into(),
            company_name: COMPANY_NAME.to_string(),
            company_url: COMPANY_URL.to_string(),
            github_url: GITHUB_ORG_URL.to_string(),
            privacy_url: DEFAULT_PRIVACY_URL.to_string(),
            terms_url: DEFAULT_TERMS_URL.to_string(),
            discord_url: DISCORD_URL.to_string(),
            delete_account_url: DELETE_ACCOUNT_URL.to_string(),
        }
    }

    pub fn with_github_url(mut self, url: impl Into<String>) -> Self {
        self.github_url = url.into();
        self
    }

    pub fn with_privacy_url(mut self, url: impl Into<String>) -> Self {
        self.privacy_url = url.into();
        self
    }

    pub fn with_terms_url(mut self, url: impl Into<String>) -> Self {
        self.terms_url = url.into();
        self
    }
}

/// Forward-only QA simulation environment variable (`u32`). Can advance effective elapsed
/// days for testing Day 30+ UI, and can never reduce elapsed days or bypass blocking.
pub const SIMULATE_DAYS_ENV: &str = "LW_ACCOUNT_SIMULATE_DAYS";

/// Where the account SQLite database lives.
#[derive(Debug, Clone)]
pub enum DbLocation {
    /// Shared per-user location (`%LOCALAPPDATA%\LunarWerx\account.db` on Windows).
    Shared,
    /// Explicit path (used for portable mode and isolated tests).
    Path(PathBuf),
}

/// Per-app configuration passed to [`AccountGate::new`].
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub app_id: String,
    pub display_name: String,
    pub accent_hex: String,
    pub accent_dark_hex: String,
    pub db_location: DbLocation,
    pub grace_days: u32,
    /// When `true` (default), requires a free account after `grace_days`.
    /// Set to `false` for free-forever tools that offer optional guest-first sign-in.
    pub enforce_gate: bool,
    pub client_id: String,
    pub supports_license_key: bool,
    /// Optional About metadata returned in `AccountStatus::about`.
    pub about: Option<AboutMeta>,
}

impl AppConfig {
    pub fn new(app_id: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            app_id: app_id.into(),
            display_name: display_name.into(),
            accent_hex: "#2563eb".to_string(),
            accent_dark_hex: "#3b82f6".to_string(),
            db_location: DbLocation::Shared,
            grace_days: DEFAULT_GRACE_DAYS,
            enforce_gate: true,
            client_id: DEFAULT_CLIENT_ID.to_string(),
            supports_license_key: false,
            about: None,
        }
    }
}

/// Safe public view of the signed-in account (never contains tokens).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountInfo {
    pub sub: String,
    pub email: String,
    pub display_name: String,
    pub picture_url: String,
    pub signed_in_at: i64,
}

/// JSON payload returned by `GET /api/account/status` and `GET /api/account/poll`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountStatus {
    /// `"paid_bypass"` | `"signed_in"` | `"trial"` | `"account_required"` | `"signed_out"`
    pub state: String,
    pub blocked: bool,
    pub enforce_gate: bool,
    pub days_used: u32,
    pub days_remaining: u32,
    pub grace_days: u32,
    pub first_run_unix: i64,
    pub account: Option<AccountInfo>,
    pub login_pending: bool,
    pub login_error: Option<String>,
    pub supports_license_key: bool,
    pub display_name: String,
    pub accent_hex: String,
    pub accent_dark_hex: String,
    pub delete_account_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub about: Option<AboutMeta>,
}

/// JSON payload returned by `POST /api/account/start`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginStart {
    pub ok: bool,
    pub auth_url: String,
    pub session_id: String,
    pub browser_opened: bool,
}

/// Error returned by [`AccountGate`] operations.
#[derive(Debug, Clone)]
pub struct AccountError(pub String);

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for AccountError {}

struct PendingLogin {
    session_id: String,
    auth_url: String,
    cancel: Arc<AtomicBool>,
}

struct GateInner {
    pending: Option<PendingLogin>,
    last_error: Option<String>,
}

/// Thread-safe handle to the 30-day free-account gate.
pub struct AccountGate {
    cfg: AppConfig,
    db_path: PathBuf,
    conn: Mutex<rusqlite::Connection>,
    inner: Arc<Mutex<GateInner>>,
}

/// Current Unix timestamp in seconds.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Read the forward-only `LW_ACCOUNT_SIMULATE_DAYS` override, if set and valid.
pub fn read_simulated_days() -> Option<u32> {
    std::env::var(SIMULATE_DAYS_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

/// Compute `(effective_days_used, effective_now)` with clock-rollback resistance and
/// forward-only simulation (`max(real_elapsed_days, simulated_days)`).
pub fn compute_elapsed_days(
    first_run_unix: i64,
    last_seen_unix: i64,
    current_unix: i64,
    simulated_days: Option<u32>,
) -> (u32, i64) {
    let effective_now = current_unix.max(last_seen_unix);
    let safe_first = if first_run_unix <= 0 {
        effective_now
    } else {
        first_run_unix
    };
    let elapsed_secs = effective_now.saturating_sub(safe_first).max(0);
    let real_days = u32::try_from(elapsed_secs / SECS_PER_DAY).unwrap_or(u32::MAX);
    let effective_days = match simulated_days {
        Some(sim) => real_days.max(sim),
        None => real_days,
    };
    (effective_days, effective_now)
}

impl AccountGate {
    /// Open/migrate the SQLite database and stamp `app_first_run` for this app. Zero network calls.
    pub fn new(cfg: AppConfig) -> Result<Self, AccountError> {
        let db_path = db::resolve_db_path(&cfg.db_location);
        let conn = db::open_and_migrate(&db_path).map_err(AccountError)?;
        let now = now_unix();
        let _ = db::touch_app_clock(&conn, &cfg.app_id, now).map_err(AccountError)?;
        Ok(Self {
            cfg,
            db_path,
            conn: Mutex::new(conn),
            inner: Arc::new(Mutex::new(GateInner {
                pending: None,
                last_error: None,
            })),
        })
    }

    pub fn config(&self) -> &AppConfig {
        &self.cfg
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Evaluate the current gate status completely offline (zero network calls).
    pub fn status(&self, has_paid_license: bool) -> AccountStatus {
        self.status_at(has_paid_license, now_unix(), read_simulated_days())
    }

    /// Evaluate status at a specific timestamp + optional forward-only simulated day count.
    pub fn status_at(
        &self,
        has_paid_license: bool,
        current_unix: i64,
        simulated_days: Option<u32>,
    ) -> AccountStatus {
        let (pending, last_error) = {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            (g.pending.is_some(), g.last_error.clone())
        };

        let (clock, account) = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let clock = db::touch_app_clock(&conn, &self.cfg.app_id, current_unix).unwrap_or(
                db::AppClock {
                    first_run_unix: current_unix,
                    last_seen_unix: current_unix,
                },
            );
            let account = db::load_account(&conn)
                .ok()
                .flatten()
                .filter(|row| self.verify_stored_account(row, current_unix))
                .map(|row| AccountInfo {
                    sub: row.sub,
                    email: row.email,
                    display_name: row.display_name,
                    picture_url: row.picture_url,
                    signed_in_at: row.signed_in_at,
                });
            (clock, account)
        };

        let (days_used, _) = compute_elapsed_days(
            clock.first_run_unix,
            clock.last_seen_unix,
            current_unix,
            simulated_days,
        );
        let grace_days = self.cfg.grace_days;
        let days_remaining = grace_days.saturating_sub(days_used);

        let (state, blocked) = if has_paid_license {
            ("paid_bypass".to_string(), false)
        } else if account.is_some() {
            ("signed_in".to_string(), false)
        } else if !self.cfg.enforce_gate {
            ("signed_out".to_string(), false)
        } else if days_used >= grace_days {
            ("account_required".to_string(), true)
        } else {
            ("trial".to_string(), false)
        };

        AccountStatus {
            state,
            blocked,
            enforce_gate: self.cfg.enforce_gate,
            days_used,
            days_remaining,
            grace_days,
            first_run_unix: clock.first_run_unix,
            account,
            login_pending: pending,
            login_error: last_error,
            supports_license_key: self.cfg.supports_license_key,
            display_name: self.cfg.display_name.clone(),
            accent_hex: self.cfg.accent_hex.clone(),
            accent_dark_hex: self.cfg.accent_dark_hex.clone(),
            delete_account_url: DELETE_ACCOUNT_URL.to_string(),
            about: self.cfg.about.clone(),
        }
    }

    fn verify_stored_account(&self, row: &db::AccountRow, current_unix: i64) -> bool {
        if row.sub.is_empty() || row.client_id != self.cfg.client_id {
            return false;
        }
        #[cfg(windows)]
        {
            // Require DPAPI unseal bound to this Windows user/machine.
            if !db::verify_dpapi_proof(row, &self.cfg.client_id) {
                return false;
            }
            // Also verify RS256 signature against baked-in JWK; if the signing key rotated
            // before this binary was rebuilt, allow the DPAPI-sealed proof that was verified
            // over TLS via live JWKS at login time. Use `current_unix.max(row.signed_in_at)`
            // so later PC clock drift cannot lock out an already-signed-in user.
            let verify_now = current_unix.max(row.signed_in_at);
            match jwks::verify_id_token(&row.id_token, &self.cfg.client_id, verify_now, &[]) {
                Ok(claims) => claims.sub == row.sub,
                Err(jwks::VerifyError::UnknownKid(_)) => true,
                Err(jwks::VerifyError::Invalid(_)) => false,
            }
        }
        #[cfg(not(windows))]
        {
            let verify_now = current_unix.max(row.signed_in_at);
            matches!(
                jwks::verify_id_token(&row.id_token, &self.cfg.client_id, verify_now, &[]),
                Ok(claims) if claims.sub == row.sub
            )
        }
    }

    /// Start the single-flight loopback PKCE sign-in flow on a background thread.
    pub fn start_login(&self, open_browser: bool) -> Result<LoginStart, AccountError> {
        if self.cfg.client_id.trim().is_empty() {
            return Err(AccountError(
                "OAuth client_id is not configured yet".to_string(),
            ));
        }

        // If a login is already in flight, return its active URL (re-opening browser if asked).
        {
            let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(p) = &g.pending {
                let opened = open_browser && http::open_browser(&p.auth_url).is_ok();
                return Ok(LoginStart {
                    ok: true,
                    auth_url: p.auth_url.clone(),
                    session_id: p.session_id.clone(),
                    browser_opened: opened,
                });
            }
        }

        let (verifier, challenge) = oauth::pkce()
            .ok_or_else(|| AccountError("couldn't initialize sign-in crypto".to_string()))?;
        let state = oauth::b64url(
            &oauth::random_bytes(16)
                .ok_or_else(|| AccountError("couldn't initialize sign-in state".to_string()))?,
        );
        let session_id = oauth::b64url(
            &oauth::random_bytes(12)
                .ok_or_else(|| AccountError("couldn't initialize sign-in session".to_string()))?,
        );

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| AccountError(format!("couldn't open sign-in listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| AccountError(format!("couldn't read sign-in listener port: {e}")))?
            .port();
        let redirect = format!("http://127.0.0.1:{port}{}", oauth::CALLBACK_PATH);
        let auth_url = oauth::authorize_url(&self.cfg.client_id, &redirect, &challenge, &state);

        let cancel = Arc::new(AtomicBool::new(false));
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.pending = Some(PendingLogin {
                session_id: session_id.clone(),
                auth_url: auth_url.clone(),
                cancel: Arc::clone(&cancel),
            });
            g.last_error = None;
        }

        if open_browser && let Err(err) = http::open_browser(&auth_url) {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.pending = None;
            g.last_error = Some(err.clone());
            return Err(AccountError(err));
        }

        let inner = Arc::clone(&self.inner);
        let client_id = self.cfg.client_id.clone();
        let display_name = self.cfg.display_name.clone();
        let db_path = self.db_path.clone();
        let session_id_thread = session_id.clone();

        std::thread::spawn(move || {
            let result = (|| -> Result<(), String> {
                let code = oauth::catch_code(
                    &listener,
                    Duration::from_secs(oauth::LOGIN_TIMEOUT_SECS),
                    &state,
                    &display_name,
                    &cancel,
                )?;
                let tokens = oauth::exchange_code(&client_id, &code, &redirect, &verifier)?;
                let id_token = tokens
                    .id_token
                    .ok_or_else(|| "sign-in response missing id_token".to_string())?;
                let now = now_unix();
                let claims = match jwks::verify_id_token(&id_token, &client_id, now, &[]) {
                    Ok(c) => c,
                    Err(jwks::VerifyError::UnknownKid(_)) => {
                        let live = jwks::fetch_live_jwks()?;
                        jwks::verify_id_token(&id_token, &client_id, now, &live)
                            .map_err(|e| e.to_string())?
                    }
                    Err(jwks::VerifyError::Invalid(m)) => return Err(m),
                };

                let conn = db::open_and_migrate(&db_path)?;
                let row = db::AccountRow {
                    sub: claims.sub,
                    email: claims.email,
                    display_name: claims.name,
                    picture_url: claims.picture,
                    client_id,
                    id_token,
                    refresh_token_dpapi: None,
                    proof_sealed_dpapi: None,
                    signed_in_at: now,
                    verified_at: now,
                };
                db::save_account(&conn, &row, tokens.refresh_token.as_deref(), now)?;
                Ok(())
            })();

            let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.pending
                .as_ref()
                .is_some_and(|p| p.session_id == session_id_thread)
            {
                g.pending = None;
                g.last_error = result.err();
            }
        });

        Ok(LoginStart {
            ok: true,
            auth_url,
            session_id,
            browser_opened: open_browser,
        })
    }

    /// Return live status (identical shape to [`AccountGate::status`]).
    pub fn poll_login(&self, has_paid_license: bool) -> AccountStatus {
        self.status(has_paid_license)
    }

    /// Cancel an in-flight sign-in attempt, if any.
    pub fn cancel_login(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = g.pending.take() {
            p.cancel.store(true, Ordering::Relaxed);
        }
        g.last_error = None;
    }

    /// Best-effort RFC 7009 revoke + clear `account_state` in SQLite.
    pub fn sign_out(&self, has_paid_license: bool) -> Result<AccountStatus, AccountError> {
        self.cancel_login();
        let refresh_plain = {
            let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
            let row = db::load_account(&conn).map_err(AccountError)?;
            let plain = row
                .and_then(|r| r.refresh_token_dpapi)
                .and_then(|b| dpapi::unprotect(&b))
                .and_then(|p| String::from_utf8(p).ok());
            db::clear_account(&conn).map_err(AccountError)?;
            plain
        };
        if let Some(rt) = refresh_plain {
            let _ = oauth::revoke(&self.cfg.client_id, &rt, "refresh_token");
        }
        Ok(self.status(has_paid_license))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_db_path(label: &str) -> PathBuf {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "lw_account_test_{}_{}_{}",
            std::process::id(),
            label,
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("account.db")
    }

    fn test_cfg(app_id: &str, db_path: PathBuf) -> AppConfig {
        let mut cfg = AppConfig::new(app_id, format!("Test {app_id}"));
        cfg.db_location = DbLocation::Path(db_path);
        cfg.client_id = "test-client-id".to_string();
        cfg
    }

    #[test]
    fn clock_math_day_0_29_30() {
        let t0 = 1_700_000_000i64;
        assert_eq!(compute_elapsed_days(t0, t0, t0, None).0, 0);
        assert_eq!(
            compute_elapsed_days(t0, t0, t0 + 29 * SECS_PER_DAY + SECS_PER_DAY - 1, None).0,
            29
        );
        assert_eq!(
            compute_elapsed_days(t0, t0, t0 + 30 * SECS_PER_DAY, None).0,
            30
        );
    }

    #[test]
    fn clock_rollback_resistance() {
        let t0 = 1_700_000_000i64;
        let seen_day_31 = t0 + 31 * SECS_PER_DAY;
        // User turns system clock back to day 2.
        let rolled_back_now = t0 + 2 * SECS_PER_DAY;
        let (days, eff_now) = compute_elapsed_days(t0, seen_day_31, rolled_back_now, None);
        assert_eq!(days, 31);
        assert_eq!(eff_now, seen_day_31);
    }

    #[test]
    fn simulate_days_is_forward_only_and_never_bypasses() {
        let t0 = 1_700_000_000i64;
        // Day 5 real + sim 30 -> effective 30 (QA can trigger blocking modal).
        assert_eq!(
            compute_elapsed_days(t0, t0, t0 + 5 * SECS_PER_DAY, Some(30)).0,
            30
        );
        // Day 35 real + sim 0 -> effective 35 (cannot bypass!).
        assert_eq!(
            compute_elapsed_days(t0, t0, t0 + 35 * SECS_PER_DAY, Some(0)).0,
            35
        );
        // Day 35 real + sim 10 -> effective 35 (cannot reduce!).
        assert_eq!(
            compute_elapsed_days(t0, t0, t0 + 35 * SECS_PER_DAY, Some(10)).0,
            35
        );
    }

    #[test]
    fn paid_bypass_overrides_day_30_plus() {
        let db_path = temp_db_path("paid_bypass");
        let gate = AccountGate::new(test_cfg("t1f", db_path.clone())).unwrap();
        let start = gate.status(false).first_run_unix;

        let blocked = gate.status_at(false, start + 30 * SECS_PER_DAY, None);
        assert!(blocked.blocked);
        assert_eq!(blocked.state, "account_required");
        assert_eq!(blocked.days_remaining, 0);

        let paid = gate.status_at(true, start + 30 * SECS_PER_DAY, None);
        assert!(!paid.blocked);
        assert_eq!(paid.state, "paid_bypass");

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    #[test]
    #[cfg(windows)]
    fn shared_db_multi_app_unlock_and_sign_out() {
        let db_path = temp_db_path("multi_app");
        let t1f = AccountGate::new(test_cfg("t1f", db_path.clone())).unwrap();
        let t1p = AccountGate::new(test_cfg("t1p", db_path.clone())).unwrap();
        let t1c = AccountGate::new(test_cfg("t1c", db_path.clone())).unwrap();

        let now = now_unix();
        let start_t1f = t1f.status_at(false, now, None).first_run_unix;
        // All apps start blocked at day 30+.
        assert!(
            t1f.status_at(false, start_t1f + 35 * SECS_PER_DAY, None)
                .blocked
        );
        assert!(
            t1p.status_at(false, start_t1f + 35 * SECS_PER_DAY, None)
                .blocked
        );
        assert!(
            t1c.status_at(false, start_t1f + 35 * SECS_PER_DAY, None)
                .blocked
        );

        // Save a DPAPI-sealed account row under t1f (with rotated kid so offline DPAPI path verifies).
        let header = oauth::b64url(br#"{"alg":"RS256","typ":"JWT","kid":"rotated-test-kid"}"#);
        let payload = oauth::b64url(
            serde_json::to_vec(&serde_json::json!({
                "iss": ISSUER,
                "aud": "test-client-id",
                "sub": "usr_shared_1",
                "email": "ada@example.com",
                "name": "Ada"
            }))
            .unwrap()
            .as_slice(),
        );
        let fake_token = format!("{header}.{payload}.sig");
        {
            let conn = t1f.conn.lock().unwrap();
            let row = db::AccountRow {
                sub: "usr_shared_1".to_string(),
                email: "ada@example.com".to_string(),
                display_name: "Ada".to_string(),
                picture_url: String::new(),
                client_id: "test-client-id".to_string(),
                id_token: fake_token,
                refresh_token_dpapi: None,
                proof_sealed_dpapi: None,
                signed_in_at: now,
                verified_at: now,
            };
            db::save_account(&conn, &row, None, now).unwrap();
        }

        // t1p and t1c immediately unlock with zero re-login!
        for gate in [&t1f, &t1p, &t1c] {
            let s = gate.status_at(false, start_t1f + 40 * SECS_PER_DAY, None);
            assert!(!s.blocked, "{} should be unlocked", gate.cfg.app_id);
            assert_eq!(s.state, "signed_in");
            assert_eq!(
                s.account.as_ref().map(|a| a.email.as_str()),
                Some("ada@example.com")
            );
        }

        // Sign out via t1p -> all apps return to account_required after day 30.
        let after = t1p.sign_out(false).unwrap();
        assert_eq!(after.state, "account_required");
        assert!(after.blocked);
        assert!(
            t1f.status_at(false, start_t1f + 40 * SECS_PER_DAY, None)
                .blocked
        );
        assert!(
            t1c.status_at(false, start_t1f + 40 * SECS_PER_DAY, None)
                .blocked
        );

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    #[test]
    fn start_login_single_flight_and_cancel() {
        let db_path = temp_db_path("start_cancel");
        let gate = AccountGate::new(test_cfg("t1f", db_path.clone())).unwrap();

        let first = gate.start_login(false).unwrap();
        assert!(first.ok);
        assert!(!first.browser_opened);
        assert!(first.auth_url.starts_with(AUTHORIZE_URL));
        assert!(gate.status(false).login_pending);

        let second = gate.start_login(false).unwrap();
        assert_eq!(second.session_id, first.session_id);
        assert_eq!(second.auth_url, first.auth_url);
        assert!(!second.browser_opened);

        gate.cancel_login();
        assert!(!gate.status(false).login_pending);

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    #[test]
    fn optional_mode_never_blocks_and_about_meta_has_defaults() {
        let db_path = temp_db_path("optional_mode");
        let mut cfg = test_cfg("free_tool", db_path.clone());
        cfg.enforce_gate = false;
        cfg.about = Some(AboutMeta::new("Free Tool", "1.2.3"));
        let gate = AccountGate::new(cfg).unwrap();
        let start = gate.status(false).first_run_unix;

        let s = gate.status_at(false, start + 365 * SECS_PER_DAY, None);
        assert!(!s.blocked);
        assert!(!s.enforce_gate);
        assert_eq!(s.state, "signed_out");
        assert_eq!(s.delete_account_url, DELETE_ACCOUNT_URL);
        let about = s.about.expect("about metadata present");
        assert_eq!(about.company_name, "LunarWerx LLC");
        assert_eq!(about.company_url, "https://lunarwerx.com");
        assert_eq!(about.github_url, "https://github.com/LunarWerxs");
        assert_eq!(about.discord_url, "https://lunarwerx.com/discord");

        let _ = std::fs::remove_dir_all(db_path.parent().unwrap());
    }

    #[test]
    fn ui_gate_js_is_embedded() {
        assert!(ui::GATE_JS.contains("LwAccountGate"));
        assert!(ui::GATE_JS.contains("attachShadow"));
        assert!(ui::GATE_JS.contains("Get Free Account / Sign In"));
        assert!(ui::GATE_JS.contains("renderAboutSection"));
        assert!(ui::GATE_JS.contains("https://lunarwerx.com"));
    }
}

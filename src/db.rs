//! Shared per-user SQLite storage (`%LOCALAPPDATA%\LunarWerx\account.db` on Windows).
//!
//! All state lives in SQLite tables with real columns (no `.json`/`.toml`/`.txt` state or
//! logs). WAL mode + `busy_timeout = 5000` allows concurrent reads/writes from multiple
//! That One apps safely.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::{DbLocation, dpapi};

/// Resolve the SQLite file path for `location`.
pub fn resolve_db_path(location: &DbLocation) -> PathBuf {
    match location {
        DbLocation::Path(p) => p.clone(),
        DbLocation::Shared => default_shared_db_path(),
    }
}

fn default_shared_db_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local_app_data)
                .join("LunarWerx")
                .join("account.db");
        }
        if let Some(user_profile) = std::env::var_os("USERPROFILE") {
            return PathBuf::from(user_profile)
                .join("AppData")
                .join("Local")
                .join("LunarWerx")
                .join("account.db");
        }
        PathBuf::from("account.db")
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("LunarWerx")
                .join("account.db");
        }
        PathBuf::from("account.db")
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg);
            if !p.as_os_str().is_empty() {
                return p.join("LunarWerx").join("account.db");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("LunarWerx")
                .join("account.db");
        }
        PathBuf::from("account.db")
    }
}

/// Open (creating parent directories if needed) and migrate the SQLite database.
pub fn open_and_migrate(path: &Path) -> Result<Connection, String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("couldn't create account data directory: {e}"))?;
        }
    }
    let conn = Connection::open(path)
        .map_err(|e| format!("couldn't open account database: {e}"))?;
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS account_state (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             sub TEXT NOT NULL,
             email TEXT NOT NULL,
             display_name TEXT NOT NULL,
             picture_url TEXT NOT NULL,
             client_id TEXT NOT NULL,
             id_token TEXT NOT NULL,
             refresh_token_dpapi BLOB,
             proof_sealed_dpapi BLOB,
             signed_in_at INTEGER NOT NULL,
             verified_at INTEGER NOT NULL,
             updated_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS app_first_run (
             app_id TEXT PRIMARY KEY,
             first_run_unix INTEGER NOT NULL,
             last_seen_unix INTEGER NOT NULL,
             updated_at INTEGER NOT NULL
         );",
    )
    .map_err(|e| format!("couldn't migrate account database: {e}"))?;
    Ok(conn)
}

/// Stored per-app 30-day clock record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppClock {
    pub first_run_unix: i64,
    pub last_seen_unix: i64,
}

/// Ensure `app_first_run` has a valid row for `app_id`, update `last_seen_unix = MAX(last_seen_unix, now)`,
/// and repair corrupted `first_run_unix <= 0`.
pub fn touch_app_clock(conn: &Connection, app_id: &str, now_unix: i64) -> Result<AppClock, String> {
    let existing: Option<(i64, i64)> = conn
        .query_row(
            "SELECT first_run_unix, last_seen_unix FROM app_first_run WHERE app_id = ?1",
            params![app_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("failed to read app_first_run: {e}"))?;

    let (first_run, last_seen) = match existing {
        Some((first, last)) => {
            let safe_first = if first <= 0 { now_unix } else { first };
            let safe_last = last.max(now_unix);
            if safe_first != first || safe_last != last {
                conn.execute(
                    "UPDATE app_first_run SET first_run_unix = ?1, last_seen_unix = ?2, updated_at = ?3 WHERE app_id = ?4",
                    params![safe_first, safe_last, now_unix, app_id],
                )
                .map_err(|e| format!("failed to update app_first_run: {e}"))?;
            }
            (safe_first, safe_last)
        }
        None => {
            conn.execute(
                "INSERT INTO app_first_run (app_id, first_run_unix, last_seen_unix, updated_at) VALUES (?1, ?2, ?3, ?4)",
                params![app_id, now_unix, now_unix, now_unix],
            )
            .map_err(|e| format!("failed to insert app_first_run: {e}"))?;
            (now_unix, now_unix)
        }
    };

    Ok(AppClock {
        first_run_unix: first_run,
        last_seen_unix: last_seen,
    })
}

/// Stored row from `account_state`.
#[derive(Debug, Clone)]
pub struct AccountRow {
    pub sub: String,
    pub email: String,
    pub display_name: String,
    pub picture_url: String,
    pub client_id: String,
    pub id_token: String,
    pub refresh_token_dpapi: Option<Vec<u8>>,
    pub proof_sealed_dpapi: Option<Vec<u8>>,
    pub signed_in_at: i64,
    pub verified_at: i64,
}

/// Sealed identity proof stored inside `proof_sealed_dpapi` (Windows DPAPI).
/// Prevents copying `account.db` across PCs/users and preserves offline verification
/// after key rotation for TLS-verified logins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedProof {
    pub sub: String,
    pub email: String,
    pub display_name: String,
    pub picture_url: String,
    pub client_id: String,
    pub id_token: String,
    pub verified_at: i64,
}

pub fn load_account(conn: &Connection) -> Result<Option<AccountRow>, String> {
    conn.query_row(
        "SELECT sub, email, display_name, picture_url, client_id, id_token,
                refresh_token_dpapi, proof_sealed_dpapi, signed_in_at, verified_at
         FROM account_state WHERE id = 1",
        [],
        |row| {
            Ok(AccountRow {
                sub: row.get(0)?,
                email: row.get(1)?,
                display_name: row.get(2)?,
                picture_url: row.get(3)?,
                client_id: row.get(4)?,
                id_token: row.get(5)?,
                refresh_token_dpapi: row.get(6)?,
                proof_sealed_dpapi: row.get(7)?,
                signed_in_at: row.get(8)?,
                verified_at: row.get(9)?,
            })
        },
    )
    .optional()
    .map_err(|e| format!("failed to read account_state: {e}"))
}

pub fn save_account(
    conn: &Connection,
    row: &AccountRow,
    refresh_token_plain: Option<&str>,
    now_unix: i64,
) -> Result<(), String> {
    let refresh_blob = refresh_token_plain.and_then(|rt| dpapi::protect(rt.as_bytes()));
    let proof = SealedProof {
        sub: row.sub.clone(),
        email: row.email.clone(),
        display_name: row.display_name.clone(),
        picture_url: row.picture_url.clone(),
        client_id: row.client_id.clone(),
        id_token: row.id_token.clone(),
        verified_at: row.verified_at,
    };
    let proof_blob = serde_json::to_vec(&proof)
        .ok()
        .and_then(|bytes| dpapi::protect(&bytes));
    #[cfg(windows)]
    if proof_blob.is_none() {
        return Err("failed to seal account proof with DPAPI".to_string());
    }

    conn.execute(
        "INSERT INTO account_state (
             id, sub, email, display_name, picture_url, client_id, id_token,
             refresh_token_dpapi, proof_sealed_dpapi, signed_in_at, verified_at, updated_at
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(id) DO UPDATE SET
             sub = excluded.sub,
             email = excluded.email,
             display_name = excluded.display_name,
             picture_url = excluded.picture_url,
             client_id = excluded.client_id,
             id_token = excluded.id_token,
             refresh_token_dpapi = excluded.refresh_token_dpapi,
             proof_sealed_dpapi = excluded.proof_sealed_dpapi,
             signed_in_at = excluded.signed_in_at,
             verified_at = excluded.verified_at,
             updated_at = excluded.updated_at",
        params![
            row.sub,
            row.email,
            row.display_name,
            row.picture_url,
            row.client_id,
            row.id_token,
            refresh_blob,
            proof_blob,
            row.signed_in_at,
            row.verified_at,
            now_unix,
        ],
    )
    .map_err(|e| format!("failed to save account_state: {e}"))?;
    Ok(())
}

pub fn clear_account(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM account_state WHERE id = 1", [])
        .map_err(|e| format!("failed to clear account_state: {e}"))?;
    Ok(())
}

/// Unseal and verify the DPAPI proof blob matches the database row and expected `client_id`.
pub fn verify_dpapi_proof(row: &AccountRow, expected_client_id: &str) -> bool {
    let Some(blob) = row.proof_sealed_dpapi.as_deref() else {
        return false;
    };
    let Some(plain) = dpapi::unprotect(blob) else {
        return false;
    };
    let Ok(proof) = serde_json::from_slice::<SealedProof>(&plain) else {
        return false;
    };
    proof.sub == row.sub
        && !proof.sub.is_empty()
        && proof.client_id == expected_client_id
        && proof.id_token == row.id_token
}

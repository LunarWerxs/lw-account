//! RS256 `id_token` verification and JWKS handling for `accounts.connectionsapi.com`.
//!
//! Ships with the baked-in production RSA-2048 public key (`kid: "ae73b427597ed637"`) so
//! offline verification requires zero network calls. During online login, if a token carries
//! an unknown `kid` (key rotation), callers fetch live TLS JWKS via [`fetch_live_jwks`].

use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ISSUER, JWKS_URL, http};

/// Baked-in production signing key from `https://accounts.connectionsapi.com/.well-known/jwks.json`.
pub const BAKED_KID: &str = "ae73b427597ed637";
const BAKED_N: &str = "q8wCaceclAm1DflKxKA8IauxdRr75ebW8MBr_IR5bs5phGnDa4mHoV-s6KkmGs4xnmSbrGj87SYHzvh30wlfw53z8n-v7cq-DTa_1lfKXqhBNGp5OQhuYbtA0a2Y-jOj90zRfQQVQQLHel0tnpE9Zq7RzgWw1wVOX7j5b4VMq6pYl4FER0vHG7wQEbDUR3hB4pLPiPfmjGMxOUkXON6mTg5OZPl8tqPh-k1c7a5FjAe06s0PchuK6LQeW0BwCkEntfuqzsjcJrAkDhP7fW0gv_O9MgUHSCvuNGzgkT3T6r96BPRMQ8l0xpGkNwfIITWfIEv8veqs7xGJG04AJ7zH8Q";
const BAKED_E: &str = "AQAB";

/// Maximum accepted forward clock skew on `iat` (5 minutes).
const IAT_SKEW_SECS: i64 = 300;

/// Minimal RSA JWK representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub alg: Option<String>,
    pub n: String,
    pub e: String,
}

impl Jwk {
    pub fn baked_in() -> Self {
        Self {
            kid: BAKED_KID.to_string(),
            kty: "RSA".to_string(),
            alg: Some("RS256".to_string()),
            n: BAKED_N.to_string(),
            e: BAKED_E.to_string(),
        }
    }
}

/// Verified claims extracted from an RS256 `id_token`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    pub kid: Option<String>,
    pub sub: String,
    pub email: String,
    pub name: String,
    pub picture: String,
    pub iss: String,
    pub iat: Option<i64>,
}

/// Error classifying whether an `id_token` failed because its `kid` was unknown (key
/// rotation candidate) or because it was genuinely invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    UnknownKid(Option<String>),
    Invalid(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyError::UnknownKid(Some(k)) => write!(f, "unknown signing key id: {k}"),
            VerifyError::UnknownKid(None) => write!(f, "missing signing key id"),
            VerifyError::Invalid(m) => write!(f, "{m}"),
        }
    }
}

/// Decode unpadded or padded URL-safe base64.
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| "invalid base64url encoding".to_string())
}

/// Fetch live JWKS from `https://accounts.connectionsapi.com/oauth/jwks`.
pub fn fetch_live_jwks() -> Result<Vec<Jwk>, String> {
    let resp = http::request("GET", JWKS_URL, None, &[], 15, 128 * 1024)
        .ok_or_else(|| "couldn't reach signing keys endpoint".to_string())?;
    if resp.status != 200 {
        return Err(format!("signing keys request failed (HTTP {})", resp.status));
    }
    let json: serde_json::Value = serde_json::from_slice(&resp.body)
        .map_err(|_| "unreadable signing keys reply".to_string())?;
    let keys = json
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "signing keys reply missing keys array".to_string())?;
    let mut out = Vec::new();
    for item in keys {
        if let Ok(jwk) = serde_json::from_value::<Jwk>(item.clone()) {
            if jwk.kty == "RSA" {
                out.push(jwk);
            }
        }
    }
    Ok(out)
}

/// Verify an `id_token` using the baked-in production JWK plus any `extra_jwks` (e.g.
/// freshly fetched during online login). Intentionally ignores `exp` so signed-in users
/// stay unlocked offline forever (matching Connections' `verifyOwnIdToken`).
pub fn verify_id_token(
    token: &str,
    expected_client_id: &str,
    now_unix: i64,
    extra_jwks: &[Jwk],
) -> Result<VerifiedClaims, VerifyError> {
    let baked = Jwk::baked_in();
    let mut all = Vec::with_capacity(1 + extra_jwks.len());
    all.push(baked);
    all.extend(extra_jwks.iter().cloned());
    verify_id_token_with_keys(token, expected_client_id, ISSUER, now_unix, &all)
}

/// Core RS256 JWT verification parameterized by `expected_issuer` and `jwks` (also used by tests).
pub fn verify_id_token_with_keys(
    token: &str,
    expected_client_id: &str,
    expected_issuer: &str,
    now_unix: i64,
    jwks: &[Jwk],
) -> Result<VerifiedClaims, VerifyError> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(VerifyError::Invalid("malformed JWT structure".to_string()));
    };

    let header_bytes = b64url_decode(header_b64).map_err(VerifyError::Invalid)?;
    let header: serde_json::Value = serde_json::from_slice(&header_bytes)
        .map_err(|_| VerifyError::Invalid("invalid JWT header JSON".to_string()))?;

    let alg = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if alg != "RS256" {
        return Err(VerifyError::Invalid(format!("unsupported JWT alg: {alg}")));
    }

    let kid = header
        .get("kid")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);

    let key = find_matching_key(jwks, kid.as_deref())
        .ok_or_else(|| VerifyError::UnknownKid(kid.clone()))?;

    let sig_bytes = b64url_decode(sig_b64).map_err(VerifyError::Invalid)?;
    let signing_input = format!("{header_b64}.{payload_b64}");
    let digest = Sha256::digest(signing_input.as_bytes());

    if !verify_rs256_digest(key, &digest, &sig_bytes) {
        return Err(VerifyError::Invalid(
            "JWT RS256 signature verification failed".to_string(),
        ));
    }

    let payload_bytes = b64url_decode(payload_b64).map_err(VerifyError::Invalid)?;
    let payload: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| VerifyError::Invalid("invalid JWT payload JSON".to_string()))?;

    let iss = payload
        .get("iss")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    if iss != expected_issuer {
        return Err(VerifyError::Invalid(format!("unexpected iss: {iss}")));
    }

    let aud_ok = match payload.get("aud") {
        Some(serde_json::Value::String(s)) => s == expected_client_id,
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some(expected_client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(VerifyError::Invalid("JWT aud does not match client_id".to_string()));
    }

    let sub = payload
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    if sub.is_empty() {
        return Err(VerifyError::Invalid("JWT sub claim is missing".to_string()));
    }

    let iat = payload.get("iat").and_then(serde_json::Value::as_i64);
    if let Some(iat_val) = iat {
        if iat_val <= 0 || iat_val > now_unix.saturating_add(IAT_SKEW_SECS) {
            return Err(VerifyError::Invalid("JWT iat claim is out of range".to_string()));
        }
    }

    let email = payload
        .get("email")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let name = payload
        .get("name")
        .and_then(serde_json::Value::as_str)
        .or_else(|| payload.get("given_name").and_then(serde_json::Value::as_str))
        .unwrap_or_default()
        .to_string();
    let picture = payload
        .get("picture")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();

    Ok(VerifiedClaims {
        kid,
        sub,
        email,
        name,
        picture,
        iss,
        iat,
    })
}

fn find_matching_key<'a>(jwks: &'a [Jwk], kid: Option<&str>) -> Option<&'a Jwk> {
    if let Some(target_kid) = kid {
        jwks.iter().find(|k| k.kid == target_kid && k.kty == "RSA")
    } else if jwks.len() == 1 && jwks[0].kty == "RSA" {
        Some(&jwks[0])
    } else {
        None
    }
}

#[cfg(windows)]
fn verify_rs256_digest(jwk: &Jwk, sha256_digest: &[u8], signature: &[u8]) -> bool {
    use windows::Win32::Security::Cryptography::{
        BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
        BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_RSAKEY_BLOB,
        BCRYPT_RSAPUBLIC_BLOB, BCRYPT_RSAPUBLIC_MAGIC, BCRYPT_SHA256_ALGORITHM,
        BCryptCloseAlgorithmProvider, BCryptDestroyKey, BCryptImportKeyPair,
        BCryptOpenAlgorithmProvider, BCryptVerifySignature,
    };

    let Ok(modulus) = b64url_decode(&jwk.n) else {
        return false;
    };
    let Ok(exponent) = b64url_decode(&jwk.e) else {
        return false;
    };
    if modulus.is_empty() || exponent.is_empty() || signature.is_empty() {
        return false;
    }

    let header = BCRYPT_RSAKEY_BLOB {
        Magic: BCRYPT_RSAPUBLIC_MAGIC,
        BitLength: (modulus.len() as u32).saturating_mul(8),
        cbPublicExp: exponent.len() as u32,
        cbModulus: modulus.len() as u32,
        cbPrime1: 0,
        cbPrime2: 0,
    };

    let hdr_size = std::mem::size_of::<BCRYPT_RSAKEY_BLOB>();
    let mut blob = Vec::with_capacity(hdr_size + exponent.len() + modulus.len());
    // SAFETY: `BCRYPT_RSAKEY_BLOB` is a plain-old-data C struct with no padding invariants.
    let hdr_bytes =
        unsafe { std::slice::from_raw_parts(&header as *const _ as *const u8, hdr_size) };
    blob.extend_from_slice(hdr_bytes);
    blob.extend_from_slice(&exponent);
    blob.extend_from_slice(&modulus);

    let mut alg_handle = BCRYPT_ALG_HANDLE::default();
    // SAFETY: valid algorithm identifier and output handle pointer.
    let opened = unsafe {
        BCryptOpenAlgorithmProvider(
            &mut alg_handle,
            BCRYPT_RSA_ALGORITHM,
            None,
            BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
        )
    };
    if opened.is_err() {
        return false;
    }

    let mut key_handle = BCRYPT_KEY_HANDLE::default();
    // SAFETY: `alg_handle` is open; `blob` is a properly formatted BCRYPT_RSAPUBLIC_BLOB.
    let imported = unsafe {
        BCryptImportKeyPair(
            alg_handle,
            None,
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key_handle,
            &blob,
            0,
        )
    };
    if imported.is_err() {
        unsafe {
            let _ = BCryptCloseAlgorithmProvider(alg_handle, 0);
        }
        return false;
    }

    let pad_info = BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
    };
    // SAFETY: `key_handle` is valid; `pad_info`, `sha256_digest`, and `signature` stay alive for the call.
    let verified = unsafe {
        BCryptVerifySignature(
            key_handle,
            Some(&pad_info as *const _ as *const std::ffi::c_void),
            sha256_digest,
            signature,
            BCRYPT_PAD_PKCS1,
        )
        .is_ok()
    };

    unsafe {
        let _ = BCryptDestroyKey(key_handle);
        let _ = BCryptCloseAlgorithmProvider(alg_handle, 0);
    }
    verified
}

#[cfg(not(windows))]
fn verify_rs256_digest(jwk: &Jwk, sha256_digest: &[u8], signature: &[u8]) -> bool {
    use rsa::BigUint;
    use rsa::pkcs1v15::Pkcs1v15Sign;
    use rsa::RsaPublicKey;

    let Ok(modulus) = b64url_decode(&jwk.n) else {
        return false;
    };
    let Ok(exponent) = b64url_decode(&jwk.e) else {
        return false;
    };
    let n = BigUint::from_bytes_be(&modulus);
    let e = BigUint::from_bytes_be(&exponent);
    let Ok(pub_key) = RsaPublicKey::new(n, e) else {
        return false;
    };
    pub_key
        .verify(
            Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
            sha256_digest,
            signature,
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[cfg(windows)]
    struct TestRsaKey {
        jwk: Jwk,
        key_handle: windows::Win32::Security::Cryptography::BCRYPT_KEY_HANDLE,
        alg_handle: windows::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE,
    }

    #[cfg(windows)]
    impl TestRsaKey {
        fn generate(kid: &str) -> Self {
            use windows::Win32::Security::Cryptography::{
                BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS,
                BCRYPT_RSA_ALGORITHM, BCRYPT_RSAKEY_BLOB, BCRYPT_RSAPUBLIC_BLOB, BCryptExportKey,
                BCryptFinalizeKeyPair, BCryptGenerateKeyPair, BCryptOpenAlgorithmProvider,
            };

            let mut alg_handle = BCRYPT_ALG_HANDLE::default();
            unsafe {
                BCryptOpenAlgorithmProvider(
                    &mut alg_handle,
                    BCRYPT_RSA_ALGORITHM,
                    None,
                    BCRYPT_OPEN_ALGORITHM_PROVIDER_FLAGS(0),
                )
                .unwrap();
            }
            let mut key_handle = BCRYPT_KEY_HANDLE::default();
            unsafe {
                BCryptGenerateKeyPair(alg_handle, &mut key_handle, 2048, 0).unwrap();
                BCryptFinalizeKeyPair(key_handle, 0).unwrap();
            }
            let mut needed = 0u32;
            unsafe {
                BCryptExportKey(
                    key_handle,
                    None,
                    BCRYPT_RSAPUBLIC_BLOB,
                    None,
                    &mut needed,
                    0,
                )
                .unwrap();
            }
            let mut buf = vec![0u8; needed as usize];
            unsafe {
                BCryptExportKey(
                    key_handle,
                    None,
                    BCRYPT_RSAPUBLIC_BLOB,
                    Some(&mut buf),
                    &mut needed,
                    0,
                )
                .unwrap();
            }
            let hdr_size = std::mem::size_of::<BCRYPT_RSAKEY_BLOB>();
            let hdr: BCRYPT_RSAKEY_BLOB =
                unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const BCRYPT_RSAKEY_BLOB) };
            let exp_end = hdr_size + hdr.cbPublicExp as usize;
            let mod_end = exp_end + hdr.cbModulus as usize;
            let e = URL_SAFE_NO_PAD.encode(&buf[hdr_size..exp_end]);
            let n = URL_SAFE_NO_PAD.encode(&buf[exp_end..mod_end]);
            Self {
                jwk: Jwk {
                    kid: kid.to_string(),
                    kty: "RSA".to_string(),
                    alg: Some("RS256".to_string()),
                    n,
                    e,
                },
                key_handle,
                alg_handle,
            }
        }

        fn sign_jwt(&self, header: &serde_json::Value, payload: &serde_json::Value) -> String {
            use windows::Win32::Security::Cryptography::{
                BCRYPT_PAD_PKCS1, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_SHA256_ALGORITHM,
                BCryptSignHash,
            };

            let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
            let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
            let input = format!("{h}.{p}");
            let digest = Sha256::digest(input.as_bytes());
            let pad = BCRYPT_PKCS1_PADDING_INFO {
                pszAlgId: BCRYPT_SHA256_ALGORITHM,
            };
            let mut needed = 0u32;
            unsafe {
                BCryptSignHash(
                    self.key_handle,
                    Some(&pad as *const _ as *const std::ffi::c_void),
                    &digest,
                    None,
                    &mut needed,
                    BCRYPT_PAD_PKCS1,
                )
                .unwrap();
            }
            let mut sig = vec![0u8; needed as usize];
            unsafe {
                BCryptSignHash(
                    self.key_handle,
                    Some(&pad as *const _ as *const std::ffi::c_void),
                    &digest,
                    Some(&mut sig),
                    &mut needed,
                    BCRYPT_PAD_PKCS1,
                )
                .unwrap();
            }
            let s = URL_SAFE_NO_PAD.encode(&sig);
            format!("{h}.{p}.{s}")
        }
    }

    #[cfg(windows)]
    impl Drop for TestRsaKey {
        fn drop(&mut self) {
            use windows::Win32::Security::Cryptography::{
                BCryptCloseAlgorithmProvider, BCryptDestroyKey,
            };
            unsafe {
                let _ = BCryptDestroyKey(self.key_handle);
                let _ = BCryptCloseAlgorithmProvider(self.alg_handle, 0);
            }
        }
    }

    #[test]
    fn baked_jwk_parses_cleanly() {
        let jwk = Jwk::baked_in();
        assert_eq!(jwk.kid, BAKED_KID);
        assert_eq!(jwk.kty, "RSA");
        let n = b64url_decode(&jwk.n).expect("valid modulus");
        let e = b64url_decode(&jwk.e).expect("valid exponent");
        assert_eq!(n.len(), 256, "RSA-2048 modulus is 256 bytes");
        assert_eq!(e, vec![0x01, 0x00, 0x01]);
    }

    #[test]
    #[cfg(windows)]
    fn rs256_id_token_verification_matrix() {
        let key = TestRsaKey::generate("test-kid-1");
        let header = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "test-kid-1"});
        let now = 1_800_000_000i64;
        let client_id = "that-one-apps-client";

        // 1. Valid token (including expired `exp`, which MUST be ignored for offline unlock).
        let valid_payload = serde_json::json!({
            "iss": ISSUER,
            "aud": client_id,
            "sub": "usr_123",
            "email": "user@example.com",
            "name": "Ada",
            "iat": now - 60,
            "exp": now - 10_000
        });
        let jwt = key.sign_jwt(&header, &valid_payload);
        let claims = verify_id_token_with_keys(&jwt, client_id, ISSUER, now, &[key.jwk.clone()])
            .expect("valid signed JWT with past exp should verify offline");
        assert_eq!(claims.sub, "usr_123");
        assert_eq!(claims.email, "user@example.com");
        assert_eq!(claims.name, "Ada");

        // 2. Tampered payload rejected.
        let mut parts: Vec<String> = jwt.split('.').map(str::to_string).collect();
        let tampered_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": ISSUER,
                "aud": client_id,
                "sub": "usr_ADMIN",
                "iat": now - 60
            }))
            .unwrap(),
        );
        parts[1] = tampered_payload;
        let tampered = parts.join(".");
        assert!(matches!(
            verify_id_token_with_keys(&tampered, client_id, ISSUER, now, &[key.jwk.clone()]),
            Err(VerifyError::Invalid(_))
        ));

        // 3. Wrong `iss` rejected.
        let bad_iss = serde_json::json!({
            "iss": "https://evil.example.com",
            "aud": client_id,
            "sub": "usr_123",
            "iat": now - 60
        });
        let bad_iss_jwt = key.sign_jwt(&header, &bad_iss);
        assert!(matches!(
            verify_id_token_with_keys(&bad_iss_jwt, client_id, ISSUER, now, &[key.jwk.clone()]),
            Err(VerifyError::Invalid(_))
        ));

        // 4. Wrong `aud` rejected.
        let bad_aud = serde_json::json!({
            "iss": ISSUER,
            "aud": "other-client",
            "sub": "usr_123",
            "iat": now - 60
        });
        let bad_aud_jwt = key.sign_jwt(&header, &bad_aud);
        assert!(matches!(
            verify_id_token_with_keys(&bad_aud_jwt, client_id, ISSUER, now, &[key.jwk.clone()]),
            Err(VerifyError::Invalid(_))
        ));

        // 5. Missing `sub` rejected.
        let no_sub = serde_json::json!({
            "iss": ISSUER,
            "aud": client_id,
            "email": "user@example.com",
            "iat": now - 60
        });
        let no_sub_jwt = key.sign_jwt(&header, &no_sub);
        assert!(matches!(
            verify_id_token_with_keys(&no_sub_jwt, client_id, ISSUER, now, &[key.jwk.clone()]),
            Err(VerifyError::Invalid(_))
        ));

        // 6. Unknown `kid` returns UnknownKid (signals key rotation fallback).
        let other_hdr = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "rotated-kid"});
        let rotated_jwt = key.sign_jwt(&other_hdr, &valid_payload);
        assert!(matches!(
            verify_id_token_with_keys(&rotated_jwt, client_id, ISSUER, now, &[key.jwk.clone()]),
            Err(VerifyError::UnknownKid(Some(_)))
        ));

        // 7. Non-RS256 alg rejected.
        let none_hdr = serde_json::json!({"alg": "none", "kid": "test-kid-1"});
        let none_jwt = key.sign_jwt(&none_hdr, &valid_payload);
        assert!(matches!(
            verify_id_token_with_keys(&none_jwt, client_id, ISSUER, now, &[key.jwk.clone()]),
            Err(VerifyError::Invalid(_))
        ));
    }
}

//! RS256 `id_token` verification and JWKS handling for `accounts.connectionsapi.com`.
//!
//! Ships with the baked-in production RSA-2048 public key (`kid: "ae73b427597ed637"`) so
//! offline verification requires zero network calls. During online login, if a token carries
//! an unknown `kid` (key rotation), callers fetch live TLS JWKS via [`fetch_live_jwks`].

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

/// Decode strict RFC 4648 URL-safe base64 (unpadded or canonically padded).
pub fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    const INVALID: u8 = 0xff;
    const DECODE_TABLE: [u8; 256] = {
        let mut t = [INVALID; 256];
        let mut i = 0u8;
        while i < 26 {
            t[(b'A' + i) as usize] = i;
            t[(b'a' + i) as usize] = 26 + i;
            i += 1;
        }
        let mut d = 0u8;
        while d < 10 {
            t[(b'0' + d) as usize] = 52 + d;
            d += 1;
        }
        t[b'-' as usize] = 62;
        t[b'_' as usize] = 63;
        t
    };

    let err = || "invalid base64url encoding".to_string();
    let bytes = s.as_bytes();
    let data = if let Some(rest) = bytes.strip_suffix(b"==") {
        if rest.len() % 4 != 2 {
            return Err(err());
        }
        rest
    } else if let Some(rest) = bytes.strip_suffix(b"=") {
        if rest.len() % 4 != 3 {
            return Err(err());
        }
        rest
    } else {
        if bytes.len() % 4 == 1 {
            return Err(err());
        }
        bytes
    };

    let out_len = (data.len() / 4) * 3
        + match data.len() % 4 {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => return Err(err()),
        };
    let mut out = Vec::with_capacity(out_len);
    let (chunks, rest) = data.as_chunks::<4>();
    for c in chunks {
        let v0 = DECODE_TABLE[c[0] as usize];
        let v1 = DECODE_TABLE[c[1] as usize];
        let v2 = DECODE_TABLE[c[2] as usize];
        let v3 = DECODE_TABLE[c[3] as usize];
        if (v0 | v1 | v2 | v3) & 0xc0 != 0 {
            return Err(err());
        }
        let n =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    match rest {
        [a, b] => {
            let v0 = DECODE_TABLE[*a as usize];
            let v1 = DECODE_TABLE[*b as usize];
            if (v0 | v1) & 0xc0 != 0 || (v1 & 0x0f) != 0 {
                return Err(err());
            }
            out.push((v0 << 2) | (v1 >> 4));
        }
        [a, b, c] => {
            let v0 = DECODE_TABLE[*a as usize];
            let v1 = DECODE_TABLE[*b as usize];
            let v2 = DECODE_TABLE[*c as usize];
            if (v0 | v1 | v2) & 0xc0 != 0 || (v2 & 0x03) != 0 {
                return Err(err());
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        }
        [] => {}
        _ => return Err(err()),
    }
    Ok(out)
}

/// Fetch live JWKS from `https://accounts.connectionsapi.com/oauth/jwks`.
pub fn fetch_live_jwks() -> Result<Vec<Jwk>, String> {
    let resp = http::request("GET", JWKS_URL, None, &[], 15, 128 * 1024)
        .ok_or_else(|| "couldn't reach signing keys endpoint".to_string())?;
    if resp.status != 200 {
        return Err(format!(
            "signing keys request failed (HTTP {})",
            resp.status
        ));
    }
    let json: serde_json::Value = serde_json::from_slice(&resp.body)
        .map_err(|_| "unreadable signing keys reply".to_string())?;
    let keys = json
        .get("keys")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "signing keys reply missing keys array".to_string())?;
    let mut out = Vec::new();
    for item in keys {
        if let Ok(jwk) = serde_json::from_value::<Jwk>(item.clone())
            && jwk.kty == "RSA"
        {
            out.push(jwk);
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
        Some(serde_json::Value::Array(arr)) => {
            arr.iter().any(|v| v.as_str() == Some(expected_client_id))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(VerifyError::Invalid(
            "JWT aud does not match client_id".to_string(),
        ));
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
    if let Some(iat_val) = iat
        && (iat_val <= 0 || iat_val > now_unix.saturating_add(IAT_SKEW_SECS))
    {
        return Err(VerifyError::Invalid(
            "JWT iat claim is out of range".to_string(),
        ));
    }

    let email = payload
        .get("email")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    let name = payload
        .get("name")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            payload
                .get("given_name")
                .and_then(serde_json::Value::as_str)
        })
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

fn decode_rsa_params(jwk: &Jwk) -> Option<(Vec<u8>, Vec<u8>)> {
    let mod_raw = b64url_decode(&jwk.n).ok()?;
    let exp_raw = b64url_decode(&jwk.e).ok()?;
    let mod_start = mod_raw.iter().position(|&b| b != 0)?;
    let exp_start = exp_raw.iter().position(|&b| b != 0)?;
    let modulus = mod_raw[mod_start..].to_vec();
    let exponent = exp_raw[exp_start..].to_vec();
    if modulus.is_empty() || modulus.len() > 1024 || exponent.is_empty() || exponent.len() > 16 {
        return None;
    }
    Some((modulus, exponent))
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

    let Some((modulus, exponent)) = decode_rsa_params(jwk) else {
        return false;
    };
    if signature.is_empty() || signature.len() > modulus.len() {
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
        // SAFETY: `alg_handle` was opened by `BCryptOpenAlgorithmProvider` and is closed once on this error path.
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

    // SAFETY: `key_handle` and `alg_handle` are valid open CNG handles owned by this function and closed once here.
    unsafe {
        let _ = BCryptDestroyKey(key_handle);
        let _ = BCryptCloseAlgorithmProvider(alg_handle, 0);
    }
    verified
}

#[cfg(not(windows))]
fn verify_rs256_digest(jwk: &Jwk, sha256_digest: &[u8], signature: &[u8]) -> bool {
    verify_rs256_pure_rust(jwk, sha256_digest, signature)
}

/// Zero-dependency pure-Rust RS256 public-key verifier (PKCS#1 v1.5 + SHA-256 DigestInfo).
/// Used on non-Windows targets (eliminating `rsa` 0.9 / `RUSTSEC-2023-0071`) and cross-tested
/// against Windows CNG RSA-2048 signatures in `tests`.
#[cfg(any(not(windows), test))]
fn verify_rs256_pure_rust(jwk: &Jwk, sha256_digest: &[u8], signature: &[u8]) -> bool {
    const SHA256_DER_PREFIX: &[u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let Some((modulus, exponent)) = decode_rsa_params(jwk) else {
        return false;
    };
    let k = modulus.len();
    if sha256_digest.len() != 32 || signature.len() != k || k < 11 + SHA256_DER_PREFIX.len() + 32 {
        return false;
    }
    let m = BigNat::from_be_bytes(&modulus);
    let s = BigNat::from_be_bytes(signature);
    if s.cmp(&m) != std::cmp::Ordering::Less {
        return false;
    }
    let em_nat = BigNat::mod_pow(&s, &exponent, &m);
    let em = em_nat.to_be_bytes_padded(k);

    let sep = k - 32 - SHA256_DER_PREFIX.len() - 1;
    if em[0] != 0x00 || em[1] != 0x01 || sep < 10 || em[sep] != 0x00 {
        return false;
    }
    if !em[2..sep].iter().all(|&b| b == 0xFF) {
        return false;
    }
    let prefix_start = sep + 1;
    let digest_start = prefix_start + SHA256_DER_PREFIX.len();
    em[prefix_start..digest_start] == *SHA256_DER_PREFIX && em[digest_start..] == *sha256_digest
}

/// Minimal little-endian `u32` limb big-integer for public-key RSA `sig^e mod n` only.
#[cfg(any(not(windows), test))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigNat(Vec<u32>);

#[cfg(any(not(windows), test))]
impl BigNat {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(4));
        let mut i = bytes.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut word = 0u32;
            for &b in &bytes[start..i] {
                word = (word << 8) | u32::from(b);
            }
            limbs.push(word);
            i = start;
        }
        let mut n = Self(limbs);
        n.trim();
        n
    }

    fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut pos = len;
        for &word in &self.0 {
            for shift in [0, 8, 16, 24] {
                if pos == 0 {
                    return out;
                }
                pos -= 1;
                out[pos] = ((word >> shift) & 0xFF) as u8;
            }
        }
        out
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        if self.0.len() != other.0.len() {
            return self.0.len().cmp(&other.0.len());
        }
        for i in (0..self.0.len()).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn sub_in_place(&mut self, rhs: &Self) {
        let mut borrow = 0u64;
        for (i, limb) in self.0.iter_mut().enumerate() {
            let a = u64::from(*limb);
            let b = u64::from(rhs.0.get(i).copied().unwrap_or(0));
            let diff = a.wrapping_sub(b).wrapping_sub(borrow);
            *limb = diff as u32;
            borrow = (diff >> 63) & 1;
        }
        self.trim();
    }

    fn add_in_place(&mut self, rhs: &Self) {
        let n = self.0.len().max(rhs.0.len());
        self.0.resize(n, 0);
        let mut carry = 0u64;
        for (i, limb) in self.0.iter_mut().enumerate() {
            let sum = u64::from(*limb) + u64::from(rhs.0.get(i).copied().unwrap_or(0)) + carry;
            *limb = sum as u32;
            carry = sum >> 32;
        }
        if carry != 0 {
            self.0.push(carry as u32);
        }
    }

    fn mul_rem(a: &Self, b: &Self, modulus: &Self) -> Self {
        let mut prod = vec![0u32; a.0.len() + b.0.len()];
        for i in 0..a.0.len() {
            let ai = u64::from(a.0[i]);
            let mut carry = 0u64;
            for j in 0..b.0.len() {
                let cur = u64::from(prod[i + j]) + ai * u64::from(b.0[j]) + carry;
                prod[i + j] = cur as u32;
                carry = cur >> 32;
            }
            prod[i + b.0.len()] = carry as u32;
        }
        let mut p = Self(prod);
        p.trim();
        p.rem(modulus)
    }

    fn rem(&self, modulus: &Self) -> Self {
        if self.cmp(modulus) == std::cmp::Ordering::Less {
            return self.clone();
        }
        let mod_bits = modulus.bit_len();
        let mut r = self.clone();
        while r.cmp(modulus) != std::cmp::Ordering::Less {
            let r_bits = r.bit_len();
            let shift = r_bits.saturating_sub(mod_bits);
            let mut sub = modulus.shl_bits(shift);
            if r.cmp(&sub) == std::cmp::Ordering::Less {
                sub = modulus.shl_bits(shift.saturating_sub(1));
            }
            r.sub_in_place(&sub);
        }
        r
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.0.last() else {
            return 0;
        };
        (self.0.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    fn shl_bits(&self, bits: usize) -> Self {
        if self.0.is_empty() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        let mut out = vec![0u32; self.0.len() + word_shift + 1];
        let mut carry = 0u32;
        for (i, &w) in self.0.iter().enumerate() {
            out[i + word_shift] = (w << bit_shift) | carry;
            carry = if bit_shift == 0 {
                0
            } else {
                w >> (32 - bit_shift)
            };
        }
        if carry != 0 {
            out[self.0.len() + word_shift] = carry;
        }
        let mut n = Self(out);
        n.trim();
        n
    }

    fn mod_pow(base: &Self, exp_be: &[u8], modulus: &Self) -> Self {
        let mut result = Self(vec![1]);
        let mut b = base.rem(modulus);
        for &byte in exp_be.iter().rev() {
            for bit in 0..8 {
                if (byte >> bit) & 1 == 1 {
                    result = Self::mul_rem(&result, &b, modulus);
                }
                b = Self::mul_rem(&b, &b, modulus);
            }
        }
        let _ = Self::add_in_place;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let e = crate::oauth::b64url(&buf[hdr_size..exp_end]);
            let n = crate::oauth::b64url(&buf[exp_end..mod_end]);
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

            let h = crate::oauth::b64url(&serde_json::to_vec(header).unwrap());
            let p = crate::oauth::b64url(&serde_json::to_vec(payload).unwrap());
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
            let s = crate::oauth::b64url(&sig);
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
    fn b64url_decode_strict_padding_and_invalid_chars() {
        // Empty and RFC 4648 vectors (unpadded and canonically padded).
        assert_eq!(b64url_decode("").unwrap(), b"");
        assert_eq!(b64url_decode("Zg").unwrap(), b"f");
        assert_eq!(b64url_decode("Zg==").unwrap(), b"f");
        assert_eq!(b64url_decode("Zm8").unwrap(), b"fo");
        assert_eq!(b64url_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(b64url_decode("Zm9v").unwrap(), b"foo");
        assert_eq!(b64url_decode("Zm9vYg").unwrap(), b"foob");
        assert_eq!(b64url_decode("Zm9vYg==").unwrap(), b"foob");
        assert_eq!(b64url_decode("Zm9vYmE").unwrap(), b"fooba");
        assert_eq!(b64url_decode("Zm9vYmE=").unwrap(), b"fooba");
        assert_eq!(b64url_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(b64url_decode("-__-").unwrap(), &[0xfb, 0xff, 0xfe]);

        // Round-trip every length 0..=35.
        for len in 0..=35usize {
            let input: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let enc = crate::oauth::b64url(&input);
            assert_eq!(b64url_decode(&enc).unwrap(), input);
        }

        // Reject standard alphabet, whitespace, bad lengths, malformed padding, non-zero tail bits.
        for bad in [
            "+__/",  // standard base64 chars rejected
            "Zg =",  // whitespace
            "Zg\n",  // newline
            "Z",     // len % 4 == 1
            "=",     // lone padding
            "Z=",    // invalid padding
            "Z===",  // invalid padding
            "Zg=",   // missing second '='
            "Zg===", // extra '='
            "Zm8==", // extra '='
            "Zm9v=", // unnecessary '='
            "Zm=v",  // interior '='
            "Zh",    // non-canonical leftover bits (0x0f != 0)
            "Zm9",   // non-canonical leftover bits (0x03 != 0)
            "éééé",  // non-ASCII
        ] {
            assert!(b64url_decode(bad).is_err(), "expected error for {bad:?}");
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
        let claims =
            verify_id_token_with_keys(&jwt, client_id, ISSUER, now, std::slice::from_ref(&key.jwk))
                .expect("valid signed JWT with past exp should verify offline");
        assert_eq!(claims.sub, "usr_123");
        assert_eq!(claims.email, "user@example.com");
        assert_eq!(claims.name, "Ada");

        // 2. Tampered payload rejected.
        let mut parts: Vec<String> = jwt.split('.').map(str::to_string).collect();
        let tampered_payload = crate::oauth::b64url(
            serde_json::to_vec(&serde_json::json!({
                "iss": ISSUER,
                "aud": client_id,
                "sub": "usr_ADMIN",
                "iat": now - 60
            }))
            .unwrap()
            .as_slice(),
        );
        parts[1] = tampered_payload;
        let tampered = parts.join(".");
        assert!(matches!(
            verify_id_token_with_keys(
                &tampered,
                client_id,
                ISSUER,
                now,
                std::slice::from_ref(&key.jwk)
            ),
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
            verify_id_token_with_keys(
                &bad_iss_jwt,
                client_id,
                ISSUER,
                now,
                std::slice::from_ref(&key.jwk)
            ),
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
            verify_id_token_with_keys(
                &bad_aud_jwt,
                client_id,
                ISSUER,
                now,
                std::slice::from_ref(&key.jwk)
            ),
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
            verify_id_token_with_keys(
                &no_sub_jwt,
                client_id,
                ISSUER,
                now,
                std::slice::from_ref(&key.jwk)
            ),
            Err(VerifyError::Invalid(_))
        ));

        // 6. Unknown `kid` returns UnknownKid (signals key rotation fallback).
        let other_hdr = serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": "rotated-kid"});
        let rotated_jwt = key.sign_jwt(&other_hdr, &valid_payload);
        assert!(matches!(
            verify_id_token_with_keys(
                &rotated_jwt,
                client_id,
                ISSUER,
                now,
                std::slice::from_ref(&key.jwk)
            ),
            Err(VerifyError::UnknownKid(Some(_)))
        ));

        // 7. Non-RS256 alg rejected.
        let none_hdr = serde_json::json!({"alg": "none", "kid": "test-kid-1"});
        let none_jwt = key.sign_jwt(&none_hdr, &valid_payload);
        assert!(matches!(
            verify_id_token_with_keys(
                &none_jwt,
                client_id,
                ISSUER,
                now,
                std::slice::from_ref(&key.jwk)
            ),
            Err(VerifyError::Invalid(_))
        ));

        // 8. Cross-test pure-Rust RS256 verifier against the CNG-signed RSA-2048 JWT.
        let segs: Vec<&str> = jwt.split('.').collect();
        let signing_input = format!("{}.{}", segs[0], segs[1]);
        let digest = Sha256::digest(signing_input.as_bytes());
        let sig = b64url_decode(segs[2]).unwrap();
        assert!(
            verify_rs256_pure_rust(&key.jwk, &digest, &sig),
            "pure-Rust RS256 verifier must accept CNG-signed RSA-2048 JWT"
        );
        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(
            !verify_rs256_pure_rust(&key.jwk, &digest, &bad_sig),
            "pure-Rust RS256 verifier must reject tampered signature"
        );
    }
}

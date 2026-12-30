//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) helpers.
//!
//! Seals the Connections refresh token and verified identity proof to the current Windows
//! user on this machine with `CRYPTPROTECT_UI_FORBIDDEN`. On non-Windows targets, returns
//! `None` so callers fall back to RS256 signature verification only.

/// Encrypt `input` at current-user scope with UI suppressed.
#[cfg(windows)]
pub fn protect(input: &[u8]) -> Option<Vec<u8>> {
    // SAFETY: valid input slice bounds passed to Windows DPAPI; returned buffer freed via LocalFree.
    unsafe { dpapi_call(input, true) }
}

/// Decrypt a DPAPI blob produced by [`protect`] under the same Windows user and machine.
#[cfg(windows)]
pub fn unprotect(input: &[u8]) -> Option<Vec<u8>> {
    // SAFETY: valid input slice bounds passed to Windows DPAPI; returned buffer freed via LocalFree.
    unsafe { dpapi_call(input, false) }
}

#[cfg(not(windows))]
pub fn protect(_input: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(not(windows))]
pub fn unprotect(_input: &[u8]) -> Option<Vec<u8>> {
    None
}

#[cfg(windows)]
unsafe fn dpapi_call(input: &[u8], protect: bool) -> Option<Vec<u8>> {
    use std::ffi::c_void;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
    };
    use windows::core::PCWSTR;

    let cb_data = u32::try_from(input.len()).ok()?;
    if input.is_empty() {
        return None;
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: input.as_ptr() as *mut u8,
    };
    let mut out = CRYPT_INTEGER_BLOB::default();
    let ok = if protect {
        // SAFETY: `in_blob` points to valid memory for the duration of this synchronous call.
        unsafe {
            CryptProtectData(
                &in_blob,
                PCWSTR::null(),
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .is_ok()
        }
    } else {
        // SAFETY: `in_blob` points to valid memory for the duration of this synchronous call.
        unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .is_ok()
        }
    };
    if !ok || out.pbData.is_null() {
        return None;
    }
    // SAFETY: DPAPI guarantees `out.pbData` is valid for `out.cbData` bytes and allocated with LocalAlloc.
    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    // SAFETY: `out.pbData` was returned non-null by DPAPI via `LocalAlloc` and is not accessed after this free.
    unsafe {
        let _ = LocalFree(Some(HLOCAL(out.pbData as *mut c_void)));
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(windows)]
    fn dpapi_round_trip_and_tamper_rejection() {
        let secret = b"lw-account-dpapi-test-secret-payload";
        let sealed = protect(secret).expect("DPAPI protect should succeed on Windows");
        assert_ne!(sealed.as_slice(), secret);
        let unsealed = unprotect(&sealed).expect("DPAPI unprotect should succeed");
        assert_eq!(unsealed.as_slice(), secret);

        let mut tampered = sealed;
        if let Some(last) = tampered.last_mut() {
            *last ^= 0xFF;
        }
        assert!(
            unprotect(&tampered).is_none(),
            "tampered DPAPI blob must fail unprotect"
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn dpapi_unavailable_on_non_windows() {
        assert!(protect(b"test").is_none());
        assert!(unprotect(b"test").is_none());
    }
}

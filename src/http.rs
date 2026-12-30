//! Minimal synchronous HTTPS helper (via OS `curl.exe` / `curl` with stdin body piping)
//! and safe browser launch (`ShellExecuteW` on Windows).
//!
//! - On Windows, spawns `curl.exe` with `CREATE_NO_WINDOW` (`0x0800_0000`) so no console
//!   window ever flashes.
//! - Request bodies are piped over stdin (`--data-binary @-`) so OAuth codes, PKCE
//!   verifiers, and refresh tokens never appear in process command lines.
//! - Only `https://` URLs are permitted for both HTTP requests and browser launches.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Status + body from a completed HTTPS request.
pub struct Resp {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Validate that `url` is a clean `https://` URL with no control chars or whitespace.
pub fn is_valid_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    !rest.is_empty() && !rest.bytes().any(|b| b <= 0x20 || b == 0x7f) && !rest.contains(['\\', '"'])
}

/// Percent-encode a query or `application/x-www-form-urlencoded` value, preserving RFC 3986
/// unreserved characters (`A-Z a-z 0-9 - . _ ~`).
pub fn form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'A' + (n - 10)) as char,
        _ => unreachable!(),
    }
}

/// Percent-decode a query parameter (treating `+` as space per `application/x-www-form-urlencoded`).
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Perform one synchronous HTTPS request via OS `curl.exe` / `curl`.
///
/// Body bytes (when non-empty) are written to `curl`'s stdin (`--data-binary @-`).
/// Response body is capped at `max_resp` bytes. Returns `None` on invalid URL, spawn
/// failure, timeout, or transport error.
pub fn request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: &[u8],
    timeout_secs: u64,
    max_resp: usize,
) -> Option<Resp> {
    if !is_valid_https_url(url) {
        return None;
    }

    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl_bin);
    cmd.arg("-sS")
        .arg("--proto")
        .arg("=https")
        .arg("--tlsv1.2")
        .arg("--connect-timeout")
        .arg(timeout_secs.min(15).max(1).to_string())
        .arg("--max-time")
        .arg(timeout_secs.max(1).to_string())
        .arg("-X")
        .arg(method)
        .arg("-w")
        .arg("\n%{http_code}");

    if let Some(ct) = content_type {
        cmd.arg("-H").arg(format!("Content-Type: {ct}"));
    }
    if !body.is_empty() {
        cmd.arg("--data-binary").arg("@-");
    }
    cmd.arg("--").arg(url);

    cmd.stdin(if body.is_empty() {
        Stdio::null()
    } else {
        Stdio::piped()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().ok()?;
    if !body.is_empty() {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(body);
        }
    }

    let mut raw = Vec::with_capacity(max_resp.min(64 * 1024).saturating_add(16));
    let cap = max_resp.saturating_add(16);
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.by_ref().take(cap as u64).read_to_end(&mut raw);
    }
    let exit = child.wait().ok()?;
    if !exit.success() {
        return None;
    }

    let sep = raw.iter().rposition(|&b| b == b'\n')?;
    let code_str = std::str::from_utf8(&raw[sep + 1..]).ok()?.trim();
    let status: u16 = code_str.parse().ok()?;
    if sep > max_resp {
        return None;
    }
    let body_bytes = raw[..sep].to_vec();

    Some(Resp {
        status,
        body: body_bytes,
    })
}

/// Open an `https://` URL in the user's default system browser.
pub fn open_browser(url: &str) -> Result<(), String> {
    if !is_valid_https_url(url) {
        return Err("refusing to open non-HTTPS URL".to_string());
    }

    #[cfg(windows)]
    {
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        use windows::core::{PCWSTR, w};

        let mut wide_url: Vec<u16> = url.encode_utf16().collect();
        wide_url.push(0);
        // SAFETY: null-terminated UTF-16 verb and URL strings live for the duration of this call.
        let res = unsafe {
            ShellExecuteW(
                None,
                w!("open"),
                PCWSTR(wide_url.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (res.0 as isize) <= 32 {
            return Err("couldn't open your web browser".to_string());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("couldn't open your web browser: {e}"))
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("couldn't open your web browser: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_validation() {
        assert!(is_valid_https_url(
            "https://accounts.connectionsapi.com/oauth/authorize?a=1"
        ));
        assert!(!is_valid_https_url("http://accounts.connectionsapi.com"));
        assert!(!is_valid_https_url("javascript:alert(1)"));
        assert!(!is_valid_https_url("https://example.com/\r\nInjected"));
        assert!(!is_valid_https_url("https://"));
    }

    #[test]
    fn form_encode_and_percent_decode_round_trip() {
        let s = "http://127.0.0.1:52100/oauth/callback?a=1&b=hello world+ok";
        let enc = form_encode(s);
        assert!(enc.contains("127.0.0.1"));
        assert!(!enc.contains("://"));
        assert!(!enc.contains(' '));
        assert_eq!(percent_decode(&enc), s);
        assert_eq!(percent_decode("xy+z"), "xy z");
    }
}

//! OAuth 2.0 Authorization Code + PKCE (S256) via RFC 8252 §7.3 loopback redirect
//! against `https://accounts.connectionsapi.com`.
//!
//! Inherits SageThumbs 2K F19 hardening:
//! - Exact callback path match (`/oauth/callback`)
//! - `state` checked FIRST for every outcome (uncorrelated requests get 404 and keep waiting)
//! - Nonblocking accept loop with cancel flag (`AtomicBool`) + blocking per-connection read loop

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::{AUTHORIZE_URL, REVOKE_URL, TOKEN_URL, http};

pub const SCOPE: &str = "openid profile email photo";
pub const CALLBACK_PATH: &str = "/oauth/callback";
pub const LOGIN_TIMEOUT_SECS: u64 = 180;
const MAX_CALLBACK_REQUEST_BYTES: usize = 64 * 1024;

/// Tokens returned by `POST /oauth/token`.
#[derive(Debug, Clone)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub expires_in: u64,
}

/// Cryptographically-random bytes via Windows CNG (`BCryptGenRandom`) or `/dev/urandom`.
pub fn random_bytes(n: usize) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        use windows::Win32::Security::Cryptography::{
            BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
        };
        let mut buf = vec![0u8; n];
        // SAFETY: valid mutable buffer slice passed to CNG system RNG.
        let status = unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        status.is_ok().then_some(buf)
    }

    #[cfg(not(windows))]
    {
        let mut f = std::fs::File::open("/dev/urandom").ok()?;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf).ok()?;
        Some(buf)
    }
}

/// URL-safe base64 without padding (RFC 4648 §5).
pub fn b64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let out_len = (bytes.len() / 3) * 4
        + match bytes.len() % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        };
    let mut out = Vec::with_capacity(out_len);
    let mut chunks = bytes.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 0x3f) as usize]);
        out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        out.push(TABLE[((n >> 6) & 0x3f) as usize]);
        out.push(TABLE[(n & 0x3f) as usize]);
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(TABLE[((n >> 12) & 0x3f) as usize]);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3f) as usize]);
            out.push(TABLE[((n >> 12) & 0x3f) as usize]);
            out.push(TABLE[((n >> 6) & 0x3f) as usize]);
        }
        _ => {}
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Mint a PKCE `(code_verifier, code_challenge)` pair (S256).
pub fn pkce() -> Option<(String, String)> {
    let verifier = b64url(&random_bytes(32)?);
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    Some((verifier, challenge))
}

/// Build the full `accounts.connectionsapi.com/oauth/authorize` URL.
pub fn authorize_url(client_id: &str, redirect: &str, challenge: &str, state: &str) -> String {
    format!(
        "{AUTHORIZE_URL}?response_type=code&client_id={}&redirect_uri={}\
         &scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        http::form_encode(client_id),
        http::form_encode(redirect),
        http::form_encode(SCOPE),
        http::form_encode(challenge),
        http::form_encode(state)
    )
}

/// Classification of one loopback HTTP request target.
#[derive(Debug, PartialEq, Eq)]
pub enum Callback {
    /// Not this sign-in's callback: reply 404 and keep waiting.
    NotOurs,
    /// Correlated authorization code.
    Code(String),
    /// Correlated `?error=` redirect.
    Canceled(String),
    /// Correlated redirect carrying neither `code` nor `error`.
    NoCode,
}

/// Strict F19 callback routing: exact path `/oauth/callback`, `state` checked FIRST for
/// every outcome.
pub fn route_callback(target: &str, expected_state: &str) -> Callback {
    let path = target.split(['?', '#']).next().unwrap_or_default();
    if path != CALLBACK_PATH {
        return Callback::NotOurs;
    }
    let params = parse_query(target);
    if params.get("state").map(String::as_str) != Some(expected_state) {
        return Callback::NotOurs;
    }
    if let Some(err) = params.get("error") {
        return Callback::Canceled(err.clone());
    }
    match params.get("code") {
        Some(code) => Callback::Code(code.clone()),
        None => Callback::NoCode,
    }
}

pub fn parse_query(target: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Some((_, query)) = target.split_once('?') {
        let query = query.split('#').next().unwrap_or(query);
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(http::percent_decode(k), http::percent_decode(v));
            }
        }
    }
    map
}

/// Wait on `listener` for the correlated `/oauth/callback` redirect, respecting `timeout`
/// and `cancel`.
pub fn catch_code(
    listener: &TcpListener,
    timeout: Duration,
    expected_state: &str,
    app_display_name: &str,
    cancel: &Arc<AtomicBool>,
) -> Result<String, String> {
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("loopback setup failed: {e}"))?;
    let deadline = Instant::now() + timeout;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("sign-in canceled".to_string());
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for sign-in".to_string());
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Some(result) =
                    handle_conn(&mut stream, expected_state, app_display_name, deadline)
                {
                    return result;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(120));
            }
            Err(e) => return Err(format!("loopback accept failed: {e}")),
        }
    }
}

fn handle_conn(
    stream: &mut TcpStream,
    expected_state: &str,
    app_display_name: &str,
    deadline: Instant,
) -> Option<Result<String, String>> {
    let _ = stream.set_nonblocking(false);
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let avail = MAX_CALLBACK_REQUEST_BYTES.saturating_sub(buf.len());
        if avail == 0 {
            break;
        }
        let _ = stream.set_read_timeout(Some(remaining.min(Duration::from_secs(5))));
        let to_read = chunk.len().min(avail);
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => {
                let prev_len = buf.len();
                let saw_nl = chunk[..n].contains(&b'\n');
                buf.extend_from_slice(&chunk[..n]);
                if saw_nl
                    && buf[prev_len.saturating_sub(3)..]
                        .windows(4)
                        .any(|w| w == b"\r\n\r\n")
                {
                    break;
                }
                if buf.len() >= MAX_CALLBACK_REQUEST_BYTES {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let req = String::from_utf8_lossy(&buf);
    let target = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("");

    match route_callback(target, expected_state) {
        Callback::NotOurs => {
            respond_404(stream);
            None
        }
        Callback::Canceled(err) => {
            respond_html(
                stream,
                app_display_name,
                "Sign-in canceled",
                "You can close this tab and return to the app.",
            );
            Some(Err(format!("sign-in was canceled ({err})")))
        }
        Callback::Code(code) => {
            respond_html(
                stream,
                app_display_name,
                "Signed in!",
                "You can close this tab and return to the app.",
            );
            Some(Ok(code))
        }
        Callback::NoCode => {
            respond_html(
                stream,
                app_display_name,
                "Sign-in failed",
                "No authorization code was received. Please try again.",
            );
            Some(Err(
                "the sign-in response carried no authorization code".to_string()
            ))
        }
    }
}

/// Exchange an authorization code + PKCE verifier at `POST /oauth/token`.
pub fn exchange_code(
    client_id: &str,
    code: &str,
    redirect: &str,
    verifier: &str,
) -> Result<Tokens, String> {
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        http::form_encode(code),
        http::form_encode(redirect),
        http::form_encode(client_id),
        http::form_encode(verifier),
    );
    let resp = http::request(
        "POST",
        TOKEN_URL,
        Some("application/x-www-form-urlencoded"),
        body.as_bytes(),
        20,
        128 * 1024,
    )
    .ok_or_else(|| "couldn't reach the sign-in server".to_string())?;
    if resp.status != 200 {
        return Err(token_error(resp.status, &resp.body));
    }
    parse_tokens(&resp.body)
}

/// Best-effort RFC 7009 token revocation (public client, no secret).
pub fn revoke(client_id: &str, token: &str, token_type_hint: &str) -> bool {
    let body = format!(
        "token={}&token_type_hint={}&client_id={}",
        http::form_encode(token),
        http::form_encode(token_type_hint),
        http::form_encode(client_id),
    );
    http::request(
        "POST",
        REVOKE_URL,
        Some("application/x-www-form-urlencoded"),
        body.as_bytes(),
        10,
        64 * 1024,
    )
    .is_some_and(|r| r.status == 200)
}

pub fn parse_tokens(body: &[u8]) -> Result<Tokens, String> {
    let json: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| "the sign-in server sent an unreadable reply".to_string())?;
    let access_token = json
        .get("access_token")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "no access token in the sign-in reply".to_string())?
        .to_string();
    Ok(Tokens {
        access_token,
        refresh_token: json
            .get("refresh_token")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        id_token: json
            .get("id_token")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string),
        expires_in: json
            .get("expires_in")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(3600),
    })
}

fn token_error(status: u16, body: &[u8]) -> String {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(d) = json
            .get("error_description")
            .and_then(serde_json::Value::as_str)
        {
            return d.to_string();
        }
        if let Some(e) = json.get("error").and_then(serde_json::Value::as_str) {
            return e.to_string();
        }
    }
    format!("sign-in failed (HTTP {status})")
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn respond_html(stream: &mut TcpStream, app_name: &str, title: &str, message: &str) {
    const CONNECTIONS_MARK: &str = "<svg viewBox=\"0 0 48 48\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Connections\">\
<rect x=\"11\" y=\"9.5\" width=\"26\" height=\"7\" rx=\"3.5\" fill=\"#4285F4\"/>\
<circle cx=\"11\" cy=\"13\" r=\"7\" fill=\"#4285F4\"/>\
<circle cx=\"37\" cy=\"13\" r=\"7\" fill=\"#EA4335\"/>\
<circle cx=\"10\" cy=\"24\" r=\"4.5\" fill=\"#9AA0A6\"/>\
<rect x=\"23\" y=\"20.5\" width=\"15\" height=\"7\" rx=\"3.5\" fill=\"#FBBC05\"/>\
<circle cx=\"23\" cy=\"24\" r=\"7\" fill=\"#FBBC05\"/>\
<circle cx=\"38\" cy=\"24\" r=\"5.5\" fill=\"#F9AB00\"/>\
<rect x=\"14\" y=\"31.5\" width=\"26\" height=\"7\" rx=\"3.5\" fill=\"#34A853\"/>\
<circle cx=\"14\" cy=\"35\" r=\"7\" fill=\"#34A853\"/>\
<circle cx=\"40\" cy=\"35\" r=\"7\" fill=\"#34A853\"/></svg>";

    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{}</title>\
         <style>body{{font-family:Segoe UI,system-ui,sans-serif;background:#1e1e1e;color:#eee;\
         display:flex;min-height:100vh;align-items:center;justify-content:center;text-align:center;margin:0}}\
         .card{{max-width:28rem;padding:2rem}}\
         .hd{{display:flex;align-items:center;justify-content:center;gap:.6rem;margin:0 0 .5rem}}\
         .hd svg{{width:1.9rem;height:1.9rem;flex:none}}\
         h1{{font-size:1.4rem;margin:0}}\
         p{{opacity:.8;margin:.5rem 0 0}}</style></head><body>\
         <div class=\"card\"><div class=\"hd\">{CONNECTIONS_MARK}<h1>{}</h1></div><p>{}</p></div></body></html>",
        escape_html(app_name),
        escape_html(title),
        escape_html(message)
    );
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn respond_404(stream: &mut TcpStream) {
    let _ = stream
        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64url_matches_rfc4648_vectors() {
        assert_eq!(b64url(b""), "");
        assert_eq!(b64url(b"f"), "Zg");
        assert_eq!(b64url(b"fo"), "Zm8");
        assert_eq!(b64url(b"foo"), "Zm9v");
        assert_eq!(b64url(b"foob"), "Zm9vYg");
        assert_eq!(b64url(b"fooba"), "Zm9vYmE");
        assert_eq!(b64url(b"foobar"), "Zm9vYmFy");
        // Verify URL-safe alphabet ('-' and '_' instead of '+' and '/').
        assert_eq!(b64url(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn pkce_challenge_is_s256_of_verifier() {
        let (verifier, challenge) = pkce().expect("RNG available");
        assert_eq!(verifier.len(), 43);
        assert_eq!(challenge.len(), 43);
        assert!(!verifier.contains(['+', '/', '=']));
        let expected = b64url(&Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, expected);
    }

    #[test]
    fn authorize_url_contains_required_params() {
        let u = authorize_url(
            "client-abc",
            "http://127.0.0.1:52100/oauth/callback",
            "CHAL",
            "STATE",
        );
        assert!(u.starts_with("https://accounts.connectionsapi.com/oauth/authorize?"));
        assert!(u.contains("response_type=code"));
        assert!(u.contains("client_id=client-abc"));
        assert!(u.contains("code_challenge=CHAL"));
        assert!(u.contains("code_challenge_method=S256"));
        assert!(u.contains("state=STATE"));
        assert!(u.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A52100%2Foauth%2Fcallback"));
        assert!(u.contains("scope=openid%20profile%20email%20photo"));
    }

    #[test]
    fn f19_strict_callback_path_and_state() {
        let state = "STATE-xyz";
        let cases: &[(&str, Callback)] = &[
            (
                "/oauth/callback?code=abc&state=STATE-xyz",
                Callback::Code("abc".into()),
            ),
            (
                "/oauth/callback?error=access_denied&state=STATE-xyz",
                Callback::Canceled("access_denied".into()),
            ),
            ("/oauth/callback?state=STATE-xyz", Callback::NoCode),
            (
                "/oauth/callback-anything?error=x&state=STATE-xyz",
                Callback::NotOurs,
            ),
            (
                "/oauth/callback/extra?code=abc&state=STATE-xyz",
                Callback::NotOurs,
            ),
            ("/oauth/callback?error=x", Callback::NotOurs),
            ("/oauth/callback?code=abc", Callback::NotOurs),
            ("/oauth/callback?code=abc&state=WRONG", Callback::NotOurs),
            ("/favicon.ico", Callback::NotOurs),
            ("/", Callback::NotOurs),
        ];
        for (target, want) in cases {
            assert_eq!(&route_callback(target, state), want, "target {target:?}");
        }
    }

    #[test]
    fn prefix_route_returns_404_and_keeps_waiting() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = std::thread::spawn(move || {
            let mut client = TcpStream::connect(addr).unwrap();
            client
                .write_all(
                    b"GET /oauth/callback-spoof?error=x&state=xyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                )
                .unwrap();
            let mut reply = String::new();
            let _ = client.read_to_string(&mut reply);
            reply
        });
        let (mut stream, _) = listener.accept().unwrap();
        let routed = handle_conn(
            &mut stream,
            "xyz",
            "TestApp",
            Instant::now() + Duration::from_secs(5),
        );
        drop(stream);
        let reply = writer.join().unwrap();
        assert_eq!(routed, None);
        assert!(reply.starts_with("HTTP/1.1 404"));
    }

    #[test]
    fn parse_tokens_validates_access_token() {
        let ok =
            br#"{"access_token":"AT","refresh_token":"RT","id_token":"h.p.s","expires_in":3600}"#;
        let t = parse_tokens(ok).unwrap();
        assert_eq!(t.access_token, "AT");
        assert_eq!(t.refresh_token.as_deref(), Some("RT"));
        assert_eq!(t.id_token.as_deref(), Some("h.p.s"));
        assert_eq!(t.expires_in, 3600);
        assert!(parse_tokens(br#"{"refresh_token":"RT"}"#).is_err());
    }
}

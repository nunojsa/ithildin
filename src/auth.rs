//! Google sign-in: OAuth 2.0 authorization code flow with PKCE and a loopback
//! redirect, as recommended by Google for desktop apps.
//!
//! The refresh token is persisted in the Secret Service (KWallet on KDE).
//! Access tokens only ever live in memory.

use crate::config::GoogleConfig;
use crate::hint::{Hint, Offline, is_offline};
use anyhow::{Context, Result, anyhow, bail};
use oauth2::basic::{BasicClient, BasicErrorResponseType, BasicTokenResponse};
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointNotSet, EndpointSet,
    PkceCodeChallenge, RedirectUrl, RefreshToken, RequestTokenError, Scope, TokenResponse,
    TokenUrl, reqwest,
};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";

/// Full Drive access: needed to read/write a file that was not created by this app.
pub const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive";

const KEYRING_SERVICE: &str = "ithildin";
const KEYRING_USER: &str = "google-refresh-token";

const AUDIENCE_URL: &str = "https://console.cloud.google.com/auth/audience";

const SIGN_IN_TIMEOUT: Duration = Duration::from_secs(300);
/// Refresh the access token if it expires within this margin.
const EXPIRY_MARGIN: Duration = Duration::from_secs(60);

type GoogleClient = BasicClient<EndpointSet, EndpointNotSet, EndpointNotSet, EndpointNotSet, EndpointSet>;

struct AccessToken {
    secret: String,
    expires_at: Instant,
}

impl AccessToken {
    fn from_response(resp: &BasicTokenResponse) -> Self {
        // Google always sends expires_in; assume a conservative value otherwise.
        let lifetime = resp.expires_in().unwrap_or(Duration::from_secs(300));
        Self {
            secret: resp.access_token().secret().clone(),
            expires_at: Instant::now() + lifetime,
        }
    }

    fn is_fresh(&self) -> bool {
        self.expires_at.saturating_duration_since(Instant::now()) > EXPIRY_MARGIN
    }
}

/// An authenticated Google session. Cheap to share between worker threads via `Arc`.
pub struct Session {
    cfg: GoogleConfig,
    http: reqwest::blocking::Client,
    access: Mutex<AccessToken>,
}

impl Session {
    pub fn http(&self) -> &reqwest::blocking::Client {
        &self.http
    }

    /// A valid access token, refreshed transparently when about to expire.
    pub fn access_token(&self) -> Result<String> {
        let mut access = self.access.lock().map_err(|_| anyhow!("token lock poisoned"))?;
        if !access.is_fresh() {
            let refresh = load_refresh_token()?
                .ok_or_else(|| anyhow!("signed out: no refresh token stored"))?;
            *access = refresh_access_token(&self.cfg, &self.http, refresh)?;
        }
        Ok(access.secret.clone())
    }
}

/// HTTP client shared by the OAuth and Drive code.
pub fn http_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        // The oauth2 crate recommends disabling redirects to avoid SSRF.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(60))
        .build()
        .context("cannot build HTTP client")
}

fn oauth_client(cfg: &GoogleConfig) -> Result<GoogleClient> {
    Ok(BasicClient::new(ClientId::new(cfg.client_id.clone()))
        .set_client_secret(ClientSecret::new(cfg.client_secret.clone()))
        .set_auth_uri(AuthUrl::new(AUTH_URL.into())?)
        .set_token_uri(TokenUrl::new(TOKEN_URL.into())?))
}

/// Restore a session from the refresh token stored in the keyring.
///
/// Returns `Ok(None)` if there is nothing stored or Google no longer accepts
/// the stored token (revoked, expired, password changed, ...).
pub fn restore(cfg: &GoogleConfig) -> Result<Option<Session>> {
    let Some(refresh) = load_refresh_token()? else {
        return Ok(None);
    };
    let http = http_client()?;
    match refresh_access_token(cfg, &http, refresh) {
        Ok(access) => Ok(Some(Session {
            cfg: cfg.clone(),
            http,
            access: Mutex::new(access),
        })),
        Err(e) if is_invalid_grant(&e) => {
            delete_refresh_token()?;
            Ok(None)
        }
        // Offline: start anyway, the token is refreshed on first use.
        Err(e) if is_offline(&e) => Ok(Some(Session {
            cfg: cfg.clone(),
            http,
            access: Mutex::new(AccessToken { secret: String::new(), expires_at: Instant::now() }),
        })),
        Err(e) => Err(e),
    }
}

/// Interactive sign-in through the system browser.
///
/// `on_url` receives the consent URL so the UI can offer it as a fallback
/// link in case the browser did not open. Set `cancel` to abort waiting.
pub fn sign_in(
    cfg: &GoogleConfig,
    cancel: &AtomicBool,
    on_url: impl FnOnce(String),
) -> Result<Session> {
    // Google accepts any port on the loopback interface for desktop clients.
    let listener = TcpListener::bind("127.0.0.1:0").context("cannot open loopback listener")?;
    let port = listener.local_addr()?.port();
    let client = oauth_client(cfg)?
        .set_redirect_uri(RedirectUrl::new(format!("http://127.0.0.1:{port}"))?);

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, csrf) = client
        .authorize_url(CsrfToken::new_random)
        .add_scope(Scope::new(DRIVE_SCOPE.into()))
        // Ask for a refresh token, and make Google send a new one on every sign-in.
        .add_extra_param("access_type", "offline")
        .add_extra_param("prompt", "consent")
        .set_pkce_challenge(pkce_challenge)
        .url();

    // Not fatal: the UI shows the link as well.
    let _ = open::that_detached(url.as_str());
    on_url(url.to_string());

    let code = wait_for_redirect(&listener, csrf.secret(), cancel)?;

    let http = http_client()?;
    let resp = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(pkce_verifier)
        .request(&http)
        .map_err(token_error)?;

    // Google's consent page lets users untick individual permissions.
    if let Some(scopes) = resp.scopes()
        && !scopes.iter().any(|s| s.as_str() == DRIVE_SCOPE)
    {
        bail!(Hint::new(
            "You signed in, but did not allow access to Google Drive. Please sign in again \
             and tick the Google Drive checkbox on Google's consent page."
        ));
    }

    let refresh = resp
        .refresh_token()
        .ok_or_else(|| anyhow!("Google did not return a refresh token"))?;
    store_refresh_token(refresh.secret())?;

    Ok(Session {
        cfg: cfg.clone(),
        http,
        access: Mutex::new(AccessToken::from_response(&resp)),
    })
}

/// Revoke the grant at Google (best effort) and forget the stored token.
pub fn sign_out() -> Result<()> {
    if let Some(refresh) = load_refresh_token()? {
        // Revoking the refresh token also invalidates its access tokens.
        let _ = http_client()?
            .post(REVOKE_URL)
            .form(&[("token", refresh.secret().as_str())])
            .send();
    }
    delete_refresh_token()
}

fn refresh_access_token(
    cfg: &GoogleConfig,
    http: &reqwest::blocking::Client,
    refresh: RefreshToken,
) -> Result<AccessToken> {
    let resp = oauth_client(cfg)?
        .exchange_refresh_token(&refresh)
        .request(http)
        .map_err(token_error)?;
    // Google normally keeps the refresh token, but rotate if it sends a new one.
    if let Some(new) = resp.refresh_token() {
        store_refresh_token(new.secret())?;
    }
    Ok(AccessToken::from_response(&resp))
}

/// Marker for "the stored grant is dead, sign in again".
#[derive(Debug)]
struct InvalidGrant;

impl std::fmt::Display for InvalidGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Google rejected the stored sign-in (invalid_grant)")
    }
}

impl std::error::Error for InvalidGrant {}

fn is_invalid_grant(e: &anyhow::Error) -> bool {
    e.downcast_ref::<InvalidGrant>().is_some()
}

fn token_error<RE: std::error::Error + 'static>(
    e: RequestTokenError<RE, oauth2::StandardErrorResponse<BasicErrorResponseType>>,
) -> anyhow::Error {
    match e {
        RequestTokenError::ServerResponse(r)
            if *r.error() == BasicErrorResponseType::InvalidGrant =>
        {
            anyhow::Error::new(InvalidGrant)
        }
        RequestTokenError::ServerResponse(r)
            if matches!(
                r.error(),
                BasicErrorResponseType::InvalidClient | BasicErrorResponseType::UnauthorizedClient
            ) =>
        {
            Hint::new(
                "Google does not accept the client ID / secret. Use \"Change Google client\" \
                 and import the JSON file of a \"Desktop app\" client again.",
            )
            .into()
        }
        RequestTokenError::ServerResponse(r) => anyhow!(
            "Google sign-in failed: {}{}",
            r.error(),
            r.error_description().map(|d| format!(": {d}")).unwrap_or_default()
        ),
        RequestTokenError::Request(e) => Offline(e.to_string()).into(),
        other => anyhow!("Google sign-in failed: {other}"),
    }
}

/// Accept connections on the loopback listener until Google redirects back
/// with `?code=...&state=...` (or an error), the timeout hits or `cancel` is set.
fn wait_for_redirect(listener: &TcpListener, expected_state: &str, cancel: &AtomicBool) -> Result<String> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + SIGN_IN_TIMEOUT;

    loop {
        if cancel.load(Ordering::Relaxed) {
            bail!("sign-in cancelled");
        }
        if Instant::now() > deadline {
            bail!("sign-in timed out");
        }
        let stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => return Err(e).context("loopback accept failed"),
        };
        // Ignore broken connections, browsers sometimes open speculative ones.
        if let Some(result) = handle_redirect(stream, expected_state).transpose() {
            return result;
        }
    }
}

/// `Ok(None)` means "not the redirect we are waiting for" (e.g. /favicon.ico).
fn handle_redirect(mut stream: TcpStream, expected_state: &str) -> Result<Option<String>> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let mut reader = BufReader::new(&stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return Ok(None);
    }
    // Drain the headers so the browser doesn't see a reset connection.
    let mut line = String::new();
    while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
        line.clear();
    }

    let Some(target) = request_line.split_whitespace().nth(1) else {
        return Ok(None);
    };
    let url = url::Url::parse(&format!("http://127.0.0.1{target}"))?;
    let param = |name: &str| {
        url.query_pairs()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };

    if url.path() != "/" {
        respond(&mut stream, "404 Not Found", "Not found");
        return Ok(None);
    }
    if let Some(err) = param("error") {
        respond(&mut stream, "200 OK", "Sign-in was not completed. You can close this tab.");
        if err == "access_denied" {
            bail!(
                Hint::new(
                    "Google did not grant access (access_denied). Either you pressed Cancel, \
                     or your Google app is still in \"Testing\" mode: publish it and try again.",
                )
                .with_link("Open the app's Audience page", AUDIENCE_URL)
            );
        }
        bail!("Google sign-in failed: {err}");
    }
    let Some(code) = param("code") else {
        respond(&mut stream, "400 Bad Request", "Missing authorization code");
        return Ok(None);
    };
    if param("state").as_deref() != Some(expected_state) {
        respond(&mut stream, "400 Bad Request", "State mismatch");
        bail!("OAuth state mismatch, possible CSRF; sign-in aborted");
    }

    respond(&mut stream, "200 OK", "Signed in to Ithildin. You can close this tab.");
    Ok(Some(code))
}

fn respond(stream: &mut TcpStream, status: &str, message: &str) {
    let body = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>Ithildin</title></head>\
         <body style=\"font-family:sans-serif;margin:3em\"><h2>{message}</h2></body></html>"
    );
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

// --- keyring ---------------------------------------------------------------

fn keyring_entry() -> Result<keyring::Entry> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .context("Secret Service (KWallet) not available")
}

fn load_refresh_token() -> Result<Option<RefreshToken>> {
    match keyring_entry()?.get_password() {
        Ok(token) => Ok(Some(RefreshToken::new(token))),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(e).context("cannot read refresh token from keyring"),
    }
}

fn store_refresh_token(token: &str) -> Result<()> {
    keyring_entry()?
        .set_password(token)
        .context("cannot store refresh token in keyring")
}

fn delete_refresh_token() -> Result<()> {
    match keyring_entry()?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(e).context("cannot delete refresh token from keyring"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn get(port: u16, target: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    }

    fn run(targets: &'static [&'static str]) -> (Result<String>, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let client = std::thread::spawn(move || targets.iter().map(|t| get(port, t)).collect());
        let result = wait_for_redirect(&listener, "xyz", &AtomicBool::new(false));
        (result, client.join().unwrap())
    }

    #[test]
    fn accepts_code_after_unrelated_requests() {
        let (res, resps) = run(&["/favicon.ico", "/?state=xyz&code=4%2Fabc&scope=x"]);
        assert_eq!(res.unwrap(), "4/abc");
        assert!(resps[0].starts_with("HTTP/1.1 404"));
        assert!(resps[1].starts_with("HTTP/1.1 200"));
    }

    #[test]
    fn rejects_state_mismatch() {
        let (res, _) = run(&["/?state=evil&code=abc"]);
        assert!(res.unwrap_err().to_string().contains("state mismatch"));
    }

    #[test]
    fn reports_consent_denied() {
        let (res, _) = run(&["/?error=access_denied&state=xyz"]);
        assert!(res.unwrap_err().to_string().contains("access_denied"));
    }

    #[test]
    fn cancel_stops_waiting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let res = wait_for_redirect(&listener, "xyz", &AtomicBool::new(true));
        assert!(res.unwrap_err().to_string().contains("cancelled"));
    }
}

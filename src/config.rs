//! User configuration in `~/.config/ithildin/config.toml`.
//!
//! Written by the app itself (setup wizard, database selection); users never
//! need to edit it by hand.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    /// Google Drive access; absent until the user connects Google Drive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google: Option<GoogleConfig>,
    /// Recently opened databases, most recent first.
    #[serde(default)]
    pub recent: Vec<Recent>,
    #[serde(default)]
    pub settings: Settings,
}

/// How many databases "Recent" remembers.
const MAX_RECENT: usize = 8;

/// A database opened before. Drive files are known by their ID, which
/// survives renames and moves.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Recent {
    Drive {
        id: String,
        name: String,
        /// Folder path for display, e.g. "My Drive › Work".
        #[serde(default)]
        location: String,
    },
    Local {
        path: PathBuf,
    },
}

impl Recent {
    fn same_database(&self, other: &Recent) -> bool {
        match (self, other) {
            (Recent::Drive { id: a, .. }, Recent::Drive { id: b, .. }) => a == b,
            (Recent::Local { path: a }, Recent::Local { path: b }) => a == b,
            _ => false,
        }
    }
}

impl Config {
    /// Put `db` first in the recent list (replacing an older record of it).
    pub fn remember(&mut self, db: Recent) {
        self.recent.retain(|r| !r.same_database(&db));
        self.recent.insert(0, db);
        self.recent.truncate(MAX_RECENT);
    }

    pub fn forget(&mut self, db: &Recent) {
        self.recent.retain(|r| !r.same_database(db));
    }
}

/// Preferences of this computer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Upload every saved change to Drive right away.
    #[serde(default = "yes")]
    pub auto_save: bool,
    /// Last used password generator options.
    #[serde(default)]
    pub generator: crate::passgen::Settings,
    /// Lock after this many minutes without using the app (0 = never).
    #[serde(default = "default_lock_minutes")]
    pub lock_after_minutes: u32,
    /// Lock when the screen is locked or the computer goes to sleep.
    #[serde(default = "yes")]
    pub lock_with_screen: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_save: true,
            generator: Default::default(),
            lock_after_minutes: default_lock_minutes(),
            lock_with_screen: true,
        }
    }
}

fn default_lock_minutes() -> u32 {
    10
}

fn yes() -> bool {
    true
}

/// OAuth client of type "Desktop app" from the user's own Google Cloud project.
///
/// For installed apps Google does not treat the client secret as confidential,
/// but the file is still written with 0600 permissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoogleConfig {
    pub client_id: String,
    pub client_secret: String,
}

/// Folder name under ~/.config and ~/.local/share.
pub const APP_DIR: &str = "ithildin";
/// Wayland app id / desktop file name (freedesktop reverse-DNS convention).
pub const APP_ID: &str = "io.github.nunojsa.Ithildin";
pub fn path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join(APP_DIR)
        .join("config.toml")
}

/// The defaults if the app has not been used yet.
pub fn load() -> Result<Config> {
    let path = path();
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    parse(&raw).with_context(|| format!("{} is damaged", path.display()))
}

fn parse(raw: &str) -> Result<Config> {
    Ok(toml::from_str(raw)?)
}

pub fn save(cfg: &Config) -> Result<()> {
    let path = path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let raw = toml::to_string_pretty(cfg)?;
    // Write to a temp file and rename, so a crash never leaves a half-written config.
    let tmp = path.with_extension("toml.tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    f.write_all(raw.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, &path).with_context(|| format!("cannot write {}", path.display()))
}

/// Parse the `client_secret_*.json` file offered by Google Cloud Console
/// ("Download JSON" after creating an OAuth client).
pub fn parse_client_json(raw: &str) -> Result<GoogleConfig> {
    #[derive(Deserialize)]
    struct File {
        installed: Option<GoogleConfig>,
        web: Option<serde_json::Value>,
    }
    let file: File = serde_json::from_str(raw.trim())
        .context("this doesn't look like a Google OAuth client JSON file")?;
    match (file.installed, file.web) {
        (Some(cfg), _) => validate(cfg),
        (None, Some(_)) => bail!(
            "this is a \"Web application\" client; please create a \"Desktop app\" client instead"
        ),
        (None, None) => bail!("this doesn't look like a Google OAuth client JSON file"),
    }
}

pub fn validate(cfg: GoogleConfig) -> Result<GoogleConfig> {
    let cfg = GoogleConfig {
        client_id: cfg.client_id.trim().to_string(),
        client_secret: cfg.client_secret.trim().to_string(),
    };
    if !cfg.client_id.ends_with(".apps.googleusercontent.com") {
        bail!("the client ID should end with \".apps.googleusercontent.com\"");
    }
    if cfg.client_secret.is_empty() {
        bail!("the client secret is missing");
    }
    Ok(cfg)
}

/// A client JSON file found in the Downloads folder.
#[derive(Debug, Clone)]
pub struct DownloadedClient {
    pub path: PathBuf,
    pub modified: SystemTime,
    pub parsed: std::result::Result<GoogleConfig, String>,
}

/// Newest `client_secret_*.json` in the Downloads folder, if any.
pub fn find_downloaded_client() -> Option<DownloadedClient> {
    let dir = dirs::download_dir()?;
    let newest = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter(|e| is_client_json_name(&e.path()))
        .filter_map(|e| Some((e.path(), e.metadata().ok()?.modified().ok()?)))
        .max_by_key(|(_, modified)| *modified)?;
    let (path, modified) = newest;
    Some(DownloadedClient {
        parsed: read_client_file(&path).map_err(|e| format!("{e:#}")),
        path,
        modified,
    })
}

pub fn read_client_file(path: &Path) -> Result<GoogleConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read {}", path.display()))?;
    parse_client_json(&raw)
}

fn is_client_json_name(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("client_secret") && n.ends_with(".json"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_client_json() {
        let raw = r#"{"installed":{"client_id":"123-abc.apps.googleusercontent.com",
            "project_id":"passmgmt-rs","auth_uri":"https://accounts.google.com/o/oauth2/auth",
            "client_secret":"GOCSPX-secret","redirect_uris":["http://localhost"]}}"#;
        let cfg = parse_client_json(raw).unwrap();
        assert_eq!(cfg.client_id, "123-abc.apps.googleusercontent.com");
        assert_eq!(cfg.client_secret, "GOCSPX-secret");
    }

    #[test]
    fn rejects_web_client_json() {
        let raw = r#"{"web":{"client_id":"x.apps.googleusercontent.com","client_secret":"s"}}"#;
        assert!(format!("{:#}", parse_client_json(raw).unwrap_err()).contains("Desktop app"));
    }

    #[test]
    fn recent_list_has_no_duplicates_and_newest_first() {
        let mut cfg = Config::default();
        let a = Recent::Local { path: "/a.kdbx".into() };
        let b = Recent::Drive { id: "b".into(), name: "B".into(), location: String::new() };
        cfg.remember(a.clone());
        cfg.remember(b.clone());
        cfg.remember(Recent::Local { path: "/a.kdbx".into() });
        assert_eq!(cfg.recent, vec![a.clone(), b.clone()]);
        cfg.forget(&b);
        assert_eq!(cfg.recent, vec![a]);
        assert!(parse("").unwrap().google.is_none(), "empty config: no Google");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_client_json("hello").is_err());
        assert!(parse_client_json("{}").is_err());
    }
}

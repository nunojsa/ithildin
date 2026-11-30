//! Minimal Google Drive v3 REST client: list, search and download files,
//! in "My Drive" as well as shared drives.

use crate::auth::Session;
use crate::hint::{Hint, Offline};
use anyhow::{Context, Result, bail};
use oauth2::reqwest::blocking::RequestBuilder;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::collections::HashMap;

const API: &str = "https://www.googleapis.com/drive/v3";
const UPLOAD_API: &str = "https://www.googleapis.com/upload/drive/v3";
pub const FOLDER_MIME: &str = "application/vnd.google-apps.folder";
const FILE_FIELDS: &str =
    "id,name,mimeType,modifiedTime,headRevisionId,md5Checksum,parents,trashed";
const ENABLE_DRIVE_API_URL: &str =
    "https://console.cloud.google.com/apis/library/drive.googleapis.com";
/// Upper bound on how far up the folder tree we walk to build a path.
const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub display_name: String,
    pub email_address: String,
}

/// Metadata of a Drive file. `head_revision_id` / `md5_checksum` are what the
/// sync logic will use to detect remote changes.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileMeta {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub mime_type: String,
    pub modified_time: String,
    pub head_revision_id: Option<String>,
    pub md5_checksum: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub trashed: bool,
}

impl FileMeta {
    pub fn is_folder(&self) -> bool {
        self.mime_type == FOLDER_MIME
    }

    pub fn is_kdbx(&self) -> bool {
        !self.is_folder() && self.name.to_lowercase().ends_with(".kdbx")
    }
}

/// A file together with the folders leading to it, e.g. `["My Drive", "Work"]`.
#[derive(Debug, Clone)]
pub struct Found {
    pub meta: FileMeta,
    pub path: Vec<String>,
}

impl Found {
    pub fn location(&self) -> String {
        self.path.join(" › ")
    }

    /// Text used for fuzzy matching: folders and file name.
    pub fn haystack(&self) -> String {
        let mut s = self.path.join("/");
        s.push('/');
        s.push_str(&self.meta.name);
        s
    }
}

/// A place to start browsing: "My Drive" or a shared drive.
#[derive(Debug, Clone)]
pub struct Root {
    pub id: String,
    pub name: String,
}

#[derive(Deserialize)]
struct AboutResponse {
    user: User,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FileList {
    files: Vec<FileMeta>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct DriveList {
    drives: Vec<SharedDrive>,
}

#[derive(Deserialize)]
struct SharedDrive {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct FolderInfo {
    name: String,
    #[serde(default)]
    parents: Vec<String>,
}

/// The signed-in Google account.
pub fn about(session: &Session) -> Result<User> {
    let req = session
        .http()
        .get(format!("{API}/about"))
        .query(&[("fields", "user(displayName,emailAddress)")]);
    Ok(send::<AboutResponse>(session, req)?.user)
}

/// "My Drive" plus every shared drive the user can see.
pub fn roots(session: &Session) -> Result<Vec<Root>> {
    let mut roots = vec![Root { id: "root".into(), name: "My Drive".into() }];
    let req = session
        .http()
        .get(format!("{API}/drives"))
        .query(&[("pageSize", "100"), ("fields", "drives(id,name)")]);
    let drives: DriveList = send(session, req)?;
    roots.extend(drives.drives.into_iter().map(|d| Root { id: d.id, name: d.name }));
    Ok(roots)
}

/// Contents of one folder: folders first, then files, each sorted by name.
pub fn list_folder(session: &Session, folder_id: &str) -> Result<Vec<FileMeta>> {
    let q = format!("'{}' in parents and trashed = false", escape(folder_id));
    let mut files = list(session, &q, 5)?;
    files.sort_by_cached_key(|f| (!f.is_folder(), f.name.to_lowercase()));
    Ok(files)
}

/// Metadata and path of one file (used for the remembered database).
pub fn get(session: &Session, file_id: &str) -> Result<Found> {
    let req = session
        .http()
        .get(format!("{API}/files/{}", escape_path(file_id)))
        .query(&[("fields", FILE_FIELDS), ("supportsAllDrives", "true")]);
    let meta: FileMeta = send(session, req)?;
    if meta.trashed {
        bail!(Hint::new(format!("'{}' is in the Google Drive trash.", meta.name)));
    }
    Ok(PathResolver::default().resolve(session, meta))
}

/// Every `.kdbx` file the user can see, newest first.
pub fn find_databases(session: &Session) -> Result<Vec<Found>> {
    // Fast path: Drive's name search (prefix match on name terms).
    let mut files = list(session, "name contains 'kdbx' and trashed = false", 2)?;
    files.retain(FileMeta::is_kdbx);
    if files.is_empty() {
        // Slow path: list all binary (non Google Docs) files and filter locally.
        files = list(
            session,
            "not mimeType contains 'application/vnd.google-apps' and trashed = false",
            10,
        )?;
        files.retain(FileMeta::is_kdbx);
    }
    Ok(resolve_all(session, files))
}

/// Files (any type) whose name contains `term` (Drive matches word prefixes).
pub fn search_names(session: &Session, term: &str) -> Result<Vec<Found>> {
    let q = format!(
        "name contains '{}' and mimeType != '{FOLDER_MIME}' and trashed = false",
        escape(term)
    );
    let mut files = list(session, &q, 1)?;
    files.truncate(100);
    Ok(resolve_all(session, files))
}

impl FileMeta {
    /// Identifies the current content: the head revision, falling back to the checksum.
    pub fn version(&self) -> Option<String> {
        self.head_revision_id.clone().or_else(|| self.md5_checksum.clone())
    }
}

/// Current metadata of a file (cheap; used to notice remote changes).
pub fn meta(session: &Session, file_id: &str) -> Result<FileMeta> {
    let req = session
        .http()
        .get(format!("{API}/files/{}", escape_path(file_id)))
        .query(&[("fields", FILE_FIELDS), ("supportsAllDrives", "true")]);
    send(session, req)
}

/// Replace a file's content. Returns the new metadata (new head revision).
pub fn upload(session: &Session, file_id: &str, bytes: Vec<u8>) -> Result<FileMeta> {
    let req = session
        .http()
        .patch(format!("{UPLOAD_API}/files/{}", escape_path(file_id)))
        .query(&[("uploadType", "media"), ("supportsAllDrives", "true"), ("fields", FILE_FIELDS)])
        .header("Content-Type", "application/octet-stream")
        .body(bytes);
    send(session, req)
}

/// Create a new file in `parent` (a folder ID) with the given content.
pub fn create(session: &Session, name: &str, parent: &str, bytes: Vec<u8>) -> Result<FileMeta> {
    const BOUNDARY: &str = "ithildin-boundary-7f3a9c";
    let metadata = serde_json::json!({ "name": name, "parents": [parent] });
    let mut body = Vec::with_capacity(bytes.len() + 512);
    body.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n").as_bytes(),
    );
    body.extend_from_slice(format!("--{BOUNDARY}\r\nContent-Type: application/octet-stream\r\n\r\n").as_bytes());
    body.extend_from_slice(&bytes);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    let req = session
        .http()
        .post(format!("{UPLOAD_API}/files"))
        .query(&[("uploadType", "multipart"), ("supportsAllDrives", "true"), ("fields", FILE_FIELDS)])
        .header("Content-Type", format!("multipart/related; boundary={BOUNDARY}"))
        .body(body);
    send(session, req)
}

/// Download a file's content into memory.
pub fn download(session: &Session, file_id: &str) -> Result<Vec<u8>> {
    let req = session
        .http()
        .get(format!("{API}/files/{}", escape_path(file_id)))
        .query(&[("alt", "media"), ("supportsAllDrives", "true")]);
    fetch(session, req)
}

/// Download one revision of a file (its content never changes).
pub fn download_revision(session: &Session, file_id: &str, revision: &str) -> Result<Vec<u8>> {
    let req = session
        .http()
        .get(format!("{API}/files/{}/revisions/{}", escape_path(file_id), escape_path(revision)))
        .query(&[("alt", "media")]);
    fetch(session, req)
}

/// Send a request for file content.
fn fetch(session: &Session, req: RequestBuilder) -> Result<Vec<u8>> {
    let resp = req
        .bearer_auth(session.access_token()?)
        .send()
        .map_err(|e| Offline(e.to_string()))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().unwrap_or_default();
        return Err(api_error(status.as_u16(), &body).into());
    }
    Ok(resp.bytes().context("download interrupted")?.to_vec())
}

fn resolve_all(session: &Session, files: Vec<FileMeta>) -> Vec<Found> {
    let mut resolver = PathResolver::default();
    let mut found: Vec<Found> = files.into_iter().map(|f| resolver.resolve(session, f)).collect();
    // RFC 3339 timestamps sort chronologically as strings.
    found.sort_by(|a, b| b.meta.modified_time.cmp(&a.meta.modified_time));
    found
}

/// Builds folder paths, caching every folder it has looked up.
#[derive(Default)]
struct PathResolver {
    folders: HashMap<String, Option<FolderInfo>>,
}

impl PathResolver {
    fn resolve(&mut self, session: &Session, meta: FileMeta) -> Found {
        let mut path = Vec::new();
        let mut next = meta.parents.first().cloned();
        while let Some(id) = next.take() {
            if path.len() >= MAX_DEPTH {
                break;
            }
            match self.folder(session, &id) {
                Some(info) => {
                    path.push(info.name.clone());
                    next = info.parents.first().cloned();
                }
                // Folder we can't see: the file was shared with us.
                None => {
                    path.push("Shared with me".into());
                    break;
                }
            }
        }
        if path.is_empty() {
            path.push("Shared with me".into());
        }
        path.reverse();
        Found { meta, path }
    }

    fn folder(&mut self, session: &Session, id: &str) -> Option<&FolderInfo> {
        if !self.folders.contains_key(id) {
            let req = session
                .http()
                .get(format!("{API}/files/{}", escape_path(id)))
                .query(&[("fields", "name,parents"), ("supportsAllDrives", "true")]);
            let info = send::<FolderInfo>(session, req).ok();
            self.folders.insert(id.to_string(), info);
        }
        self.folders.get(id)?.as_ref()
    }
}

fn list(session: &Session, q: &str, max_pages: usize) -> Result<Vec<FileMeta>> {
    let fields = format!("nextPageToken,files({FILE_FIELDS})");
    let mut files = Vec::new();
    let mut page_token: Option<String> = None;
    for _ in 0..max_pages {
        let mut query = vec![
            ("q", q),
            ("fields", fields.as_str()),
            ("corpora", "allDrives"),
            ("supportsAllDrives", "true"),
            ("includeItemsFromAllDrives", "true"),
            ("pageSize", "1000"),
        ];
        if let Some(token) = &page_token {
            query.push(("pageToken", token.as_str()));
        }
        let req = session.http().get(format!("{API}/files")).query(&query);
        let page: FileList = send(session, req)?;
        files.extend(page.files);
        page_token = page.next_page_token;
        if page_token.is_none() {
            break;
        }
    }
    Ok(files)
}

fn send<T: DeserializeOwned>(session: &Session, req: RequestBuilder) -> Result<T> {
    let resp = req
        .bearer_auth(session.access_token()?)
        .send()
        .map_err(|e| Offline(e.to_string()))?;
    let status = resp.status();
    let body = resp.text().context("cannot read Drive response")?;
    if !status.is_success() {
        return Err(api_error(status.as_u16(), &body).into());
    }
    serde_json::from_str(&body).context("unexpected Drive response")
}

/// Translate Drive API errors into something actionable.
fn api_error(status: u16, body: &str) -> Hint {
    #[derive(Deserialize)]
    struct Envelope {
        error: Body,
    }
    #[derive(Deserialize)]
    struct Body {
        message: String,
        #[serde(default)]
        details: Vec<serde_json::Value>,
    }
    let parsed = serde_json::from_str::<Envelope>(body).ok();
    let message = parsed
        .as_ref()
        .map(|e| e.error.message.clone())
        .unwrap_or_else(|| body.trim().to_string());

    if body.contains("SERVICE_DISABLED") || body.contains("accessNotConfigured") {
        let url = parsed
            .iter()
            .flat_map(|e| &e.error.details)
            .find_map(|d| d.pointer("/metadata/activationUrl")?.as_str().map(String::from))
            .unwrap_or_else(|| ENABLE_DRIVE_API_URL.to_string());
        return Hint::new(
            "The Google Drive API is not enabled in your Google Cloud project yet. \
             Enable it, wait a minute, then try again.",
        )
        .with_link("Enable the Google Drive API", url);
    }
    if body.contains("ACCESS_TOKEN_SCOPE_INSUFFICIENT") || body.contains("insufficientPermissions") {
        return Hint::new(
            "Ithildin was not given access to Google Drive. Sign out, sign in again \
             and make sure the Google Drive checkbox is ticked on Google's consent page.",
        );
    }
    match status {
        401 => Hint::new("Your Google sign-in is no longer valid. Please sign out and sign in again."),
        404 => Hint::new("The file no longer exists on Google Drive (deleted or not shared with you)."),
        _ => Hint::new(format!("Google Drive error ({status}): {message}")),
    }
}

/// Escape a literal for a Drive query string.
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\'', "\\'")
}

/// Drive IDs are URL-safe already; this guards against anything odd.
fn escape_path(id: &str) -> String {
    id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_api_links_to_activation_url() {
        let body = r#"{"error":{"code":403,"message":"Google Drive API has not been used in project 42 before or it is disabled.",
          "status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"SERVICE_DISABLED",
          "metadata":{"activationUrl":"https://console.developers.google.com/apis/api/drive.googleapis.com/overview?project=42"}}]}}"#;
        let hint = api_error(403, body);
        assert_eq!(
            hint.link.unwrap().1,
            "https://console.developers.google.com/apis/api/drive.googleapis.com/overview?project=42"
        );
    }

    #[test]
    fn unknown_error_keeps_google_message() {
        let hint = api_error(500, r#"{"error":{"code":500,"message":"Backend Error"}}"#);
        assert!(hint.message.contains("Backend Error"));
    }

    #[test]
    fn haystack_and_location() {
        let f = Found {
            meta: FileMeta {
                id: "1".into(),
                name: "passwords.kdbx".into(),
                mime_type: String::new(),
                modified_time: String::new(),
                head_revision_id: None,
                md5_checksum: None,
                parents: vec![],
                trashed: false,
            },
            path: vec!["My Drive".into(), "Work".into()],
        };
        assert_eq!(f.haystack(), "My Drive/Work/passwords.kdbx");
        assert_eq!(f.location(), "My Drive › Work");
        assert!(f.meta.is_kdbx());
    }
}

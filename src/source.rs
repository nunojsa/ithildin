//! Where a database lives: a file on Google Drive, or a local file.
//!
//! Both go through the same open / sync logic (`sync.rs`): a local file is a
//! [`Remote`] too, so changes made to it by other programs (a sync tool,
//! another KeePass app) are noticed and merged like changes on Drive.

use crate::config::Recent;
use crate::drive::{FileMeta, Found};
use crate::hint::{Hint, Offline};
use crate::store::LocalCopy;
use crate::sync::{FileInfo, Remote};
use anyhow::{Context, Result, bail};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

#[derive(Clone)]
pub enum Source {
    Drive(Found),
    Local(PathBuf),
}

impl Source {
    /// A Drive database known only from the recent list / offline copy (before
    /// Drive could be asked for the details).
    pub fn drive_remembered(id: &str, name: &str, location: &str) -> Self {
        let state = LocalCopy::for_file(id).state();
        let path = match &state {
            Some(s) if !s.path.is_empty() => s.path.clone(),
            _ if location.is_empty() => vec![],
            _ => location.split(" › ").map(str::to_string).collect(),
        };
        let meta = FileMeta {
            id: id.to_string(),
            name: state.as_ref().map(|s| s.name.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| name.to_string()),
            mime_type: String::new(),
            modified_time: state.as_ref().map(|s| s.modified_time.clone()).unwrap_or_default(),
            head_revision_id: None,
            md5_checksum: None,
            parents: state.and_then(|s| s.parent).into_iter().collect(),
            trashed: false,
        };
        Source::Drive(Found { meta, path })
    }

    pub fn from_recent(recent: &Recent) -> Self {
        match recent {
            Recent::Drive { id, name, location } => Self::drive_remembered(id, name, location),
            Recent::Local { path } => Source::Local(path.clone()),
        }
    }

    pub fn recent(&self) -> Recent {
        match self {
            Source::Drive(f) => Recent::Drive { id: f.meta.id.clone(), name: f.meta.name.clone(), location: f.location() },
            Source::Local(p) => Recent::Local { path: p.clone() },
        }
    }

    pub fn is_drive(&self) -> bool {
        matches!(self, Source::Drive(_))
    }

    pub fn name(&self) -> String {
        match self {
            Source::Drive(f) => f.meta.name.clone(),
            Source::Local(p) => p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        }
    }

    /// For display: the file name without ".kdbx".
    pub fn display_name(&self) -> String {
        let name = self.name();
        match name.len().checked_sub(5) {
            Some(i) if name.is_char_boundary(i) && name[i..].eq_ignore_ascii_case(".kdbx") && i > 0 => name[..i].to_string(),
            _ => name,
        }
    }

    /// Folder, for display.
    pub fn location(&self) -> String {
        match self {
            Source::Drive(f) => f.location(),
            Source::Local(p) => p.parent().map(tilde).unwrap_or_default(),
        }
    }

    /// Last modification, RFC 3339 (empty if unknown).
    pub fn modified_time(&self) -> String {
        match self {
            Source::Drive(f) => f.meta.modified_time.clone(),
            Source::Local(p) => std::fs::metadata(p)
                .and_then(|m| m.modified())
                .map(|t| chrono::DateTime::<chrono::Local>::from(t).to_rfc3339())
                .unwrap_or_default(),
        }
    }

    /// Where the other copy lives, for messages: "the cloud" / "the file".
    pub fn place(&self) -> &'static str {
        match self {
            Source::Drive(_) => "the cloud",
            Source::Local(_) => "the file",
        }
    }

    /// The encrypted copy kept by the app (merge base, offline use).
    pub fn local_copy(&self) -> LocalCopy {
        match self {
            Source::Drive(f) => LocalCopy::for_file(&f.meta.id),
            Source::Local(p) => LocalCopy::for_file(&format!("local-{:016x}", fnv1a(p.as_os_str().as_encoded_bytes()))),
        }
    }

    pub fn info(&self) -> FileInfo {
        match self {
            Source::Drive(f) => FileInfo {
                name: f.meta.name.clone(),
                path: f.path.clone(),
                modified_time: f.meta.modified_time.clone(),
                parent: f.meta.parents.first().cloned(),
            },
            Source::Local(_) => FileInfo {
                name: self.name(),
                path: vec![self.location()],
                modified_time: self.modified_time(),
                parent: None,
            },
        }
    }
}

/// `/home/me/x` → `~/x`.
fn tilde(dir: &Path) -> String {
    match dirs::home_dir().and_then(|h| dir.strip_prefix(h).ok().map(Path::to_path_buf)) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~/{}", rest.display()),
        None => dir.display().to_string(),
    }
}

/// Small stable hash (FNV-1a), for naming the offline-copy folder of a local
/// file; unlike `DefaultHasher` it never changes between Rust versions.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3))
}

// --- local files as a "remote" -----------------------------------------------------

pub struct LocalRemote {
    pub path: PathBuf,
}

impl LocalRemote {
    fn missing(&self) -> anyhow::Error {
        Hint::new(format!("{} can't be found any more (moved or deleted?).", self.path.display())).into()
    }
}

impl Remote for LocalRemote {
    /// Modification time and size: changes whenever another program saves it.
    fn version(&self) -> Result<Option<String>> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(self.missing()),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", self.path.display())),
        };
        version_of(&meta).map(Some)
    }

    fn download(&self) -> Result<Vec<u8>> {
        std::fs::read(&self.path).with_context(|| format!("cannot read {}", self.path.display()))
    }

    /// The version of what we wrote (not read back afterwards: another
    /// program saving right then would be taken for ours).
    fn upload(&self, bytes: Vec<u8>) -> Result<Option<String>> {
        let written = write_replacing(&self.path, &bytes)?;
        version_of(&written).map(Some)
    }

    fn create_sibling(&self, name: &str, bytes: Vec<u8>) -> Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        write_new(&dir.join(name), &bytes)
    }
}

/// For a Drive database while not signed in: behaves like being offline, so
/// the offline copy is used and changes are kept for later.
pub struct NoSession;

impl Remote for NoSession {
    fn version(&self) -> Result<Option<String>> {
        bail!(Offline("not signed in".into()))
    }
    fn download(&self) -> Result<Vec<u8>> {
        bail!(Offline("not signed in".into()))
    }
    fn upload(&self, _: Vec<u8>) -> Result<Option<String>> {
        bail!(Offline("not signed in".into()))
    }
    fn create_sibling(&self, _: &str, _: Vec<u8>) -> Result<()> {
        bail!(Offline("not signed in".into()))
    }
}

/// Replace `path` atomically (temp file + rename), keeping its permissions.
/// "Modification time-size" of a file.
fn version_of(meta: &std::fs::Metadata) -> Result<String> {
    let nanos = meta.modified()?.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    Ok(format!("{nanos}-{}", meta.len()))
}

/// Replace `path` atomically (a temporary file renamed over it), keeping its
/// permissions. Returns the metadata of what was written (a rename keeps the
/// modification time and size).
pub fn write_replacing(path: &Path, data: &[u8]) -> Result<std::fs::Metadata> {
    let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!(".{name}.ithildin-tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    let written = f.metadata()?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(written)
}

/// Write a file that must not exist yet (0600).
fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.write_all(data)?;
    f.sync_all().map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_upload_records_the_version_it_wrote() {
        let dir = std::env::temp_dir().join(format!("ithildin-source-own-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.kdbx");
        std::fs::write(&path, b"one").unwrap();
        let remote = LocalRemote { path: path.clone() };
        let ours = remote.upload(b"ours".to_vec()).unwrap();
        assert_eq!(ours, remote.version().unwrap(), "the file as we wrote it");
        // A sync tool writes right after us: that's not taken for ours.
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(&path, b"another program").unwrap();
        assert_ne!(ours, remote.version().unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_file_versions_change_on_save() {
        let dir = std::env::temp_dir().join(format!("ithildin-source-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.kdbx");
        let remote = LocalRemote { path: path.clone() };
        assert!(remote.version().is_err(), "missing file");
        std::fs::write(&path, b"one").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let v1 = remote.version().unwrap();
        let v2 = remote.upload(b"second".to_vec()).unwrap();
        assert_ne!(v1, v2);
        assert_eq!(remote.download().unwrap(), b"second");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640, "permissions kept");
        remote.create_sibling("copy.kdbx", b"x".to_vec()).unwrap();
        assert!(remote.create_sibling("copy.kdbx", b"y".to_vec()).is_err(), "never overwrites");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_sources_get_their_own_stable_copy() {
        let a = Source::Local("/home/x/a.kdbx".into());
        let b = Source::Local("/home/x/b.kdbx".into());
        assert_eq!(fnv1a(b"abc"), 0xe71f_a219_0541_574b, "stable hash");
        assert_ne!(a.local_copy().dir_name(), b.local_copy().dir_name());
        assert_eq!(a.name(), "a.kdbx");
        assert_eq!(a.display_name(), "a");
        assert_eq!(Source::Local("/x/Notes.KDBX".into()).display_name(), "Notes");
        assert_eq!(Source::Local("/x/.kdbx".into()).display_name(), ".kdbx", "nothing left: keep it");
        assert!(matches!(a.recent(), Recent::Local { .. }));
    }
}

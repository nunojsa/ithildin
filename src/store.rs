//! The offline copy: the *encrypted* database file plus a little state,
//! kept in `~/.local/share/ithildin/databases/<id>/`.
//!
//! It lets the user unlock without network, keeps edits made offline, and
//! records which Drive revision it was last synced with (the merge base).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// Drive revision the local copy was last synced with.
    pub base_version: Option<String>,
    /// The local copy has changes that are not on Drive yet.
    pub dirty: bool,
    /// When it was last synced with Drive (RFC 3339, local time).
    pub synced_at: Option<String>,
    /// Shown while offline, when Drive can't be asked.
    pub name: String,
    pub path: Vec<String>,
    pub modified_time: String,
    pub parent: Option<String>,
}

pub struct LocalCopy {
    dir: PathBuf,
}

impl LocalCopy {
    pub fn for_file(file_id: &str) -> Self {
        let safe: String = file_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
        let dir = dirs::data_dir()
            .unwrap_or_else(|| PathBuf::from(".local/share"))
            .join(crate::config::APP_DIR)
            .join("databases")
            .join(safe);
        Self { dir }
    }

    #[cfg(test)]
    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    #[cfg(test)]
    pub fn dir_name(&self) -> String {
        self.dir.file_name().unwrap_or_default().to_string_lossy().into_owned()
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join("database.kdbx")
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn state(&self) -> Option<State> {
        let raw = std::fs::read_to_string(self.state_path()).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.db_path()).ok()
    }

    /// Store the encrypted database and its state. The database is written
    /// first, so a crash never leaves a state that claims more than the file has.
    pub fn save(&self, encrypted: &[u8], state: &State) -> Result<()> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.dir)
            .with_context(|| format!("cannot create {}", self.dir.display()))?;
        write_atomic(&self.db_path(), encrypted)?;
        write_atomic(&self.state_path(), serde_json::to_string_pretty(state)?.as_bytes())
    }

    /// Delete the copy (nothing to do if there is none).
    pub fn forget(&self) -> Result<()> {
        match std::fs::remove_dir_all(&self.dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("cannot remove {}", self.dir.display())),
            _ => Ok(()),
        }
    }

    /// Update only the state (e.g. after a push of bytes we already stored).
    pub fn save_state(&self, state: &State) -> Result<()> {
        write_atomic(&self.state_path(), serde_json::to_string_pretty(state)?.as_bytes())
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path).with_context(|| format!("cannot write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("ithildin-store-{}", std::process::id()));
        let copy = LocalCopy::at(dir.clone());
        assert!(copy.state().is_none() && copy.bytes().is_none());
        let state = State { base_version: Some("rev1".into()), dirty: true, ..Default::default() };
        copy.save(b"encrypted", &state).unwrap();
        assert_eq!(copy.bytes().unwrap(), b"encrypted");
        let loaded = copy.state().unwrap();
        assert_eq!(loaded.base_version.as_deref(), Some("rev1"));
        assert!(loaded.dirty);
        let mode = std::fs::metadata(dir.join("database.kdbx")).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(mode.mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

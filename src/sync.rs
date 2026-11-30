//! Opening, saving and synchronising a database between Google Drive and
//! the encrypted offline copy.
//!
//! There is a single `sync` operation: pull, merge if both sides changed,
//! push only if there is something to push.
//!
//! | Drive changed | local changes | result                          |
//! |---------------|---------------|---------------------------------|
//! | no            | no            | nothing                         |
//! | no            | yes           | push                            |
//! | yes           | no            | pull (adopt Drive's version)    |
//! | yes           | yes           | merge, push the merged database |
//!
//! If merging fails, nothing is overwritten: our version is uploaded next to
//! the original as a "conflict" copy and the app continues with Drive's.

use crate::auth::Session;
use crate::drive;
use crate::hint::{Hint, is_offline};
use crate::store::{LocalCopy, State};
use anyhow::{Context, Result, bail};
use keepass::DatabaseKey;
use keepass::config::DatabaseVersion;
use keepass::db::Database;
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use std::path::Path;

/// The only version keepass-rs can write.
const WRITABLE: DatabaseVersion = DatabaseVersion::KDB4(1);

// --- keys and file format --------------------------------------------------------

pub fn make_key(password: &str, key_file: Option<&Path>) -> Result<DatabaseKey> {
    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(path) = key_file {
        let mut f = std::fs::File::open(path).with_context(|| format!("cannot open key file {}", path.display()))?;
        key = key.with_keyfile(&mut f).context("cannot read key file")?;
    }
    Ok(key)
}

pub fn decrypt(bytes: &[u8], key: &DatabaseKey) -> Result<Database> {
    Database::parse(bytes, key.clone()).map_err(open_error)
}

pub fn encrypt(db: &Database, key: &DatabaseKey) -> Result<Vec<u8>> {
    if db.config.version != WRITABLE {
        bail!("internal error: database must be upgraded to KDBX 4.1 before saving");
    }
    let mut out = Vec::new();
    db.save(&mut out, key.clone()).context("cannot encrypt the database")?;
    Ok(out)
}

/// Saving is only possible in KDBX 4.1. Going from KDBX 3 (or older) to 4 is a
/// real format change: the user is told once, when opening such a file.
/// 4.0 → 4.1 only adds optional fields.
pub fn needs_upgrade(db: &Database) -> bool {
    !matches!(db.config.version, DatabaseVersion::KDB4(_))
}

pub fn version_name(db: &Database) -> String {
    match db.config.version {
        DatabaseVersion::KDB(_) => "KeePass 1 (KDB)".into(),
        DatabaseVersion::KDB2(_) => "KDBX 2".into(),
        DatabaseVersion::KDB3(minor) => format!("KDBX 3.{minor}"),
        DatabaseVersion::KDB4(minor) => format!("KDBX 4.{minor}"),
    }
}

/// Switch to the writable format, keeping ciphers and key derivation as they are.
pub fn upgrade(db: &mut Database) {
    db.config.version = WRITABLE;
}

fn open_error(e: DatabaseOpenError) -> anyhow::Error {
    let msg = match &e {
        // KDBX 4 detects a wrong key via the header HMAC; KDBX 3 only notices
        // when decryption yields garbage (a padding error).
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) | DatabaseOpenError::Cryptography(_) => {
            "Wrong master password or key file."
        }
        DatabaseOpenError::Key(DatabaseKeyError::EmptyKey) => "Enter your master password (or choose a key file).",
        DatabaseOpenError::Key(DatabaseKeyError::InvalidKeyFile) => "That key file is not a valid KeePass key file.",
        DatabaseOpenError::UnsupportedVersion => "This KeePass format version is not supported.",
        DatabaseOpenError::VersionParse(_) | DatabaseOpenError::UnexpectedEof => {
            "This file doesn't look like a KeePass database."
        }
        _ => return anyhow::Error::new(e).context("cannot open the database"),
    };
    Hint::new(msg).into()
}

// --- the remote side ---------------------------------------------------------------

/// What sync needs from Google Drive; faked in tests.
pub trait Remote {
    /// Current version (head revision) of the file.
    fn version(&self) -> Result<Option<String>>;
    fn download(&self) -> Result<Vec<u8>>;
    /// Replace the content; returns the new version.
    fn upload(&self, bytes: Vec<u8>) -> Result<Option<String>>;
    /// Store `bytes` as a new file next to the original.
    fn create_sibling(&self, name: &str, bytes: Vec<u8>) -> Result<()>;
    /// The content of exactly `version` (as returned by `version()`), so
    /// what is downloaded and the version recorded for it always match.
    /// Without versions: the current content.
    fn download_at(&self, version: &Option<String>) -> Result<Vec<u8>> {
        let _ = version;
        self.download()
    }
}

pub struct DriveRemote<'a> {
    pub session: &'a Session,
    pub file_id: String,
    pub parent: Option<String>,
}

impl Remote for DriveRemote<'_> {
    fn version(&self) -> Result<Option<String>> {
        Ok(drive::meta(self.session, &self.file_id)?.version())
    }
    fn download(&self) -> Result<Vec<u8>> {
        drive::download(self.session, &self.file_id)
    }
    fn upload(&self, bytes: Vec<u8>) -> Result<Option<String>> {
        Ok(drive::upload(self.session, &self.file_id, bytes)?.version())
    }
    fn create_sibling(&self, name: &str, bytes: Vec<u8>) -> Result<()> {
        let parent = self.parent.as_deref().unwrap_or("root");
        drive::create(self.session, name, parent, bytes).map(|_| ())
    }
    /// Right after another device uploaded, "the file" may still be served
    /// with its previous content; a revision never changes.
    fn download_at(&self, version: &Option<String>) -> Result<Vec<u8>> {
        match version {
            Some(revision) => drive::download_revision(self.session, &self.file_id, revision),
            None => self.download(),
        }
    }
}

// --- opening -----------------------------------------------------------------------

/// What the offline copy needs to remember about the file.
#[derive(Debug, Clone, Default)]
pub struct FileInfo {
    pub name: String,
    pub path: Vec<String>,
    pub modified_time: String,
    pub parent: Option<String>,
}

pub struct Opened {
    pub db: Database,
    pub key: DatabaseKey,
    /// Drive version the database corresponds to (the merge base).
    pub base_version: Option<String>,
    /// Has changes (made offline) that are not on Drive yet.
    pub dirty: bool,
    /// Opened from the offline copy because Drive was unreachable.
    pub offline: bool,
    /// Drive has a newer version than the one opened (the offline copy).
    pub remote_changed: bool,
    pub synced_at: Option<String>,
}

/// Unlock: use the offline copy whenever there is one that opens. A newer
/// version in the cloud is only noted (`remote_changed`): taking it in goes
/// through the same merge as during a session (the user is asked), so
/// nothing of ours is dropped by just opening. Without a usable offline copy
/// (first time; the master password changed elsewhere) Drive's version is
/// downloaded.
pub fn open_database(remote: &dyn Remote, local: &LocalCopy, key: DatabaseKey, info: &FileInfo) -> Result<Opened> {
    let state = local.state();
    let cached = local.bytes();

    let version = match remote.version() {
        Ok(v) => v,
        Err(e) if is_offline(&e) => {
            let (Some(state), Some(bytes)) = (state, cached) else {
                bail!(Hint::new(
                    "You're offline, and this computer doesn't have a copy of the database yet. \
                     Connect to the internet once to download it."
                ));
            };
            let db = decrypt(&bytes, &key)?;
            return Ok(Opened {
                db,
                key,
                base_version: state.base_version,
                dirty: state.dirty,
                offline: true,
                remote_changed: false,
                synced_at: state.synced_at,
            });
        }
        Err(e) => return Err(e),
    };

    if let (Some(state), Some(bytes)) = (&state, &cached) {
        let current = state.base_version.is_some() && state.base_version == version;
        match decrypt(bytes, &key) {
            Ok(db) => {
                return Ok(Opened {
                    db,
                    key,
                    base_version: state.base_version.clone(),
                    dirty: state.dirty,
                    offline: false,
                    remote_changed: !current,
                    synced_at: state.synced_at.clone(),
                });
            }
            // Edits that only exist here: never fall back to Drive silently.
            Err(e) if state.dirty => return Err(e),
            // E.g. the master password was changed on another device.
            Err(_) => {}
        }
    }

    let bytes = remote.download_at(&version)?;
    let db = decrypt(&bytes, &key)?;
    let synced_at = now();
    local.save(&bytes, &clean_state(info, version.clone(), &synced_at))?;
    Ok(Opened {
        db,
        key,
        base_version: version,
        dirty: false,
        offline: false,
        remote_changed: false,
        synced_at: Some(synced_at),
    })
}

// --- syncing -----------------------------------------------------------------------

pub struct SyncInput {
    pub db: Database,
    pub key: DatabaseKey,
    /// The key before a master password change that isn't on Drive yet:
    /// Drive's version may still need it.
    pub previous_key: Option<DatabaseKey>,
    /// `db` has changes that are not on Drive yet.
    pub dirty: bool,
    pub base_version: Option<String>,
    /// The user agreed to merge with a newer version in the cloud. Without
    /// it a sync that finds one stops (`CloudChanged`).
    pub merge_ok: bool,
    pub info: FileInfo,
}

pub enum SyncOutcome {
    /// Nothing changed anywhere.
    UpToDate,
    /// Our changes are on Drive now.
    Pushed,
    /// Drive has a newer version and `merge_ok` wasn't set: nothing was
    /// merged or uploaded; our changes (if any) are in the offline copy.
    CloudChanged,
    /// Drive's newer version, as it is (nothing of ours was missing in it).
    Updated { db: Box<Database> },
    /// Drive's newer version merged with ours, and uploaded.
    Merged { db: Box<Database> },
    /// Couldn't merge: our version was saved as `copy_name` next to the
    /// original, and Drive's version is in `db`.
    Conflict { db: Box<Database>, copy_name: String, reason: String },
}

pub struct Synced {
    pub outcome: SyncOutcome,
    pub version: Option<String>,
    pub synced_at: String,
}

/// Upload our changes; or, if the cloud has a newer version, merge with it
/// (only with `merge_ok`).
///
/// Merging is done with exactly the revision whose ID is recorded (see
/// `Remote::download_at`), and only uploads if the result differs from it.
/// Without local changes the cloud's version is the base: if our version
/// adds nothing (the normal case) it's taken as it is; if it does, another
/// device's upload replaced ours, and the merge restores it. With local
/// changes ours is the base (keeping database settings changed here).
pub fn sync(remote: &dyn Remote, local: &LocalCopy, input: SyncInput) -> Result<Synced> {
    // Keep local edits safe on disk first, whatever happens with Drive.
    let ours = if input.dirty {
        let bytes = encrypt(&input.db, &input.key)?;
        local.save(&bytes, &dirty_state(&input.info, input.base_version.clone(), local))?;
        Some(bytes)
    } else {
        None
    };
    let done = |outcome, version, synced_at| Ok(Synced { outcome, version, synced_at });

    let version = remote.version()?;
    if input.base_version.is_some() && version == input.base_version {
        let Some(bytes) = ours else {
            return done(SyncOutcome::UpToDate, version, now());
        };
        let new_version = remote.upload(bytes)?;
        let synced_at = now();
        local.save_state(&clean_state(&input.info, new_version.clone(), &synced_at))?;
        return done(SyncOutcome::Pushed, new_version, synced_at);
    }

    // The cloud has something new.
    if !input.merge_ok {
        return done(SyncOutcome::CloudChanged, input.base_version, now());
    }
    let theirs_bytes = remote.download_at(&version)?;
    let mut theirs = decrypt_theirs(&theirs_bytes, &input)?;
    // Other apps save in older formats (Keepass2Android: KDBX 4.0, or 3.1
    // with AES-KDF); a merge built on theirs is saved as 4.1.
    upgrade(&mut theirs);
    // A merge can bring both sides' history versions together: trimmed to the
    // database's limits afterwards, as KeePass does.
    let merged = if input.dirty {
        let mut merged = input.db.clone();
        merged.merge(&theirs).map(|_| {
            crate::ops::trim_history(&mut merged);
            Some(merged)
        })
    } else {
        let mut merged = theirs.clone();
        merged.merge(&input.db).map(|log| {
            (!log.events.is_empty()).then(|| {
                crate::ops::trim_history(&mut merged);
                merged
            })
        })
    };
    match merged {
        Ok(None) => {
            let synced_at = now();
            local.save(&theirs_bytes, &clean_state(&input.info, version.clone(), &synced_at))?;
            done(SyncOutcome::Updated { db: Box::new(theirs) }, version, synced_at)
        }
        Ok(Some(merged)) => {
            let merged_bytes = encrypt(&merged, &input.key)?;
            // Drive changed again while we were merging: ask again.
            if remote.version()? != version {
                return done(SyncOutcome::CloudChanged, input.base_version, now());
            }
            let new_version = remote.upload(merged_bytes.clone())?;
            let synced_at = now();
            local.save(&merged_bytes, &clean_state(&input.info, new_version.clone(), &synced_at))?;
            done(SyncOutcome::Merged { db: Box::new(merged) }, new_version, synced_at)
        }
        Err(e) => {
            let copy_name = conflict_name(&input.info.name);
            let bytes = match ours {
                Some(bytes) => bytes,
                None => encrypt(&input.db, &input.key)?,
            };
            remote.create_sibling(&copy_name, bytes)?;
            let synced_at = now();
            local.save(&theirs_bytes, &clean_state(&input.info, version.clone(), &synced_at))?;
            done(SyncOutcome::Conflict { db: Box::new(theirs), copy_name, reason: e.to_string() }, version, synced_at)
        }
    }
}

/// Decrypt the other side's version (still under the previous master
/// password if ours changed and isn't uploaded yet).
fn decrypt_theirs(bytes: &[u8], input: &SyncInput) -> Result<Database> {
    let theirs = decrypt(bytes, &input.key).or_else(|e| match &input.previous_key {
        Some(previous) => decrypt(bytes, previous),
        None => Err(e),
    });
    theirs.map_err(|e| {
        if crate::hint::Hint::from_error(&e).message.starts_with("Wrong master password") {
            Hint::new(
                "The database on Google Drive now has a different master password (changed on \
                 another device?). Lock and unlock it with the new password.",
            )
            .into()
        } else {
            e
        }
    })
}

/// After uploading `bytes` as a new file: make them the offline copy, synced.
pub fn store_synced(local: &LocalCopy, bytes: &[u8], info: &FileInfo, version: Option<String>) -> Result<String> {
    let synced_at = now();
    local.save(bytes, &clean_state(info, version, &synced_at))?;
    Ok(synced_at)
}

/// Keep the offline copy current while auto-save is off (no Drive upload).
pub fn persist(local: &LocalCopy, db: &Database, key: &DatabaseKey, base_version: Option<String>, info: &FileInfo) -> Result<()> {
    let bytes = encrypt(db, key)?;
    local.save(&bytes, &dirty_state(info, base_version, local))
}

fn clean_state(info: &FileInfo, version: Option<String>, synced_at: &str) -> State {
    State {
        base_version: version,
        dirty: false,
        synced_at: Some(synced_at.to_string()),
        name: info.name.clone(),
        path: info.path.clone(),
        modified_time: info.modified_time.clone(),
        parent: info.parent.clone(),
    }
}

fn dirty_state(info: &FileInfo, base: Option<String>, local: &LocalCopy) -> State {
    State {
        base_version: base,
        dirty: true,
        synced_at: local.state().and_then(|s| s.synced_at),
        name: info.name.clone(),
        path: info.path.clone(),
        modified_time: info.modified_time.clone(),
        parent: info.parent.clone(),
    }
}

fn conflict_name(name: &str) -> String {
    let stem = name.strip_suffix(".kdbx").unwrap_or(name);
    format!("{stem} (conflict {}).kdbx", chrono::Local::now().format("%Y-%m-%d %H%M"))
}

fn now() -> String {
    chrono::Local::now().to_rfc3339()
}

// --- round-trip check --------------------------------------------------------------

/// Save `db` in the writable format and read it back; report anything that
/// didn't survive. Used by `ithildin --check FILE` before trusting saves.
pub fn roundtrip_differences(db: &Database, key: &DatabaseKey) -> Result<Vec<String>> {
    let mut before = db.clone();
    upgrade(&mut before);
    let after = decrypt(&encrypt(&before, key)?, key)?;
    let mut diffs = Vec::new();

    if before.meta != after.meta {
        diffs.push("database settings (meta) differ".into());
    }
    if before.config != after.config {
        diffs.push("encryption settings differ".into());
    }
    if before.deleted_objects != after.deleted_objects {
        diffs.push("list of deleted objects differs".into());
    }
    if before.num_groups() != after.num_groups() {
        diffs.push(format!("groups: {} before, {} after", before.num_groups(), after.num_groups()));
    }
    for g in before.iter_all_groups() {
        match after.group(g.id()) {
            None => diffs.push(format!("group {} is missing", g.id().uuid())),
            Some(a) if *a != *g => diffs.push(format!("group {} differs", g.id().uuid())),
            _ => {}
        }
    }
    if before.num_entries() != after.num_entries() {
        diffs.push(format!("entries: {} before, {} after", before.num_entries(), after.num_entries()));
    }
    for e in before.iter_all_entries() {
        let Some(a) = after.entry(e.id()) else {
            diffs.push(format!("entry {} is missing", e.id().uuid()));
            continue;
        };
        if *a == *e {
            continue;
        }
        // Name the parts that differ, never the values.
        let mut parts = Vec::new();
        let mut keys: Vec<&String> = e.fields.keys().chain(a.fields.keys()).collect();
        keys.sort();
        keys.dedup();
        for k in keys {
            if e.fields.get(k) != a.fields.get(k) {
                parts.push(format!("field '{k}'"));
            }
        }
        if e.times != a.times {
            parts.push("times".into());
        }
        if e.history != a.history {
            parts.push("history".into());
        }
        if e.custom_data != a.custom_data {
            parts.push("custom data".into());
        }
        if e.tags != a.tags {
            parts.push("tags".into());
        }
        if e.autotype != a.autotype {
            parts.push("auto-type".into());
        }
        if e.attachments().count() != a.attachments().count() {
            parts.push("attachments".into());
        }
        if parts.is_empty() {
            parts.push("other properties".into());
        }
        diffs.push(format!("entry {}: {}", e.id().uuid(), parts.join(", ")));
    }
    let attachments = |d: &Database| {
        let mut v: Vec<Vec<u8>> = d.iter_all_attachments().map(|a| a.data.get().clone()).collect();
        v.sort();
        v
    };
    if attachments(&before) != attachments(&after) {
        diffs.push("attachment contents differ".into());
    }
    Ok(diffs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::{Times, fields};
    use std::cell::{Cell, RefCell};

    const FIXTURES: &[&str] = &[
        "test_db_with_password.kdbx",
        "test_db_kdbx3_with_attachments.kdbx",
    ];

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
    }

    fn key() -> DatabaseKey {
        make_key("demopass", None).unwrap()
    }

    /// In-memory Google Drive.
    struct FakeDrive {
        content: RefCell<Vec<u8>>,
        version: Cell<u32>,
        offline: Cell<bool>,
        downloads: Cell<u32>,
        siblings: RefCell<Vec<String>>,
        /// Every version, oldest first (like Drive's revisions).
        history: RefCell<Vec<(String, Vec<u8>)>>,
    }

    impl FakeDrive {
        fn new(bytes: Vec<u8>) -> Self {
            Self {
                history: RefCell::new(vec![("v1".into(), bytes.clone())]),
                content: RefCell::new(bytes),
                version: Cell::new(1),
                offline: Cell::new(false),
                downloads: Cell::new(0),
                siblings: RefCell::default(),
            }
        }
        fn check(&self) -> Result<()> {
            if self.offline.get() {
                bail!(crate::hint::Offline("test".into()));
            }
            Ok(())
        }
        /// Another device saves a new version.
        fn replace(&self, bytes: Vec<u8>) {
            *self.content.borrow_mut() = bytes.clone();
            self.version.set(self.version.get() + 1);
            self.history.borrow_mut().push((format!("v{}", self.version.get()), bytes));
        }
        fn db(&self) -> Database {
            decrypt(&self.content.borrow(), &key()).unwrap()
        }
    }

    impl Remote for FakeDrive {
        fn version(&self) -> Result<Option<String>> {
            self.check()?;
            Ok(Some(format!("v{}", self.version.get())))
        }
        fn download(&self) -> Result<Vec<u8>> {
            self.check()?;
            self.downloads.set(self.downloads.get() + 1);
            Ok(self.content.borrow().clone())
        }
        fn upload(&self, bytes: Vec<u8>) -> Result<Option<String>> {
            self.check()?;
            self.replace(bytes);
            self.version()
        }
        fn create_sibling(&self, name: &str, _bytes: Vec<u8>) -> Result<()> {
            self.siblings.borrow_mut().push(name.into());
            Ok(())
        }
        fn download_at(&self, version: &Option<String>) -> Result<Vec<u8>> {
            self.check()?;
            self.downloads.set(self.downloads.get() + 1);
            let history = self.history.borrow();
            match version {
                Some(v) => Ok(history.iter().find(|(h, _)| h == v).map(|(_, b)| b.clone()).unwrap()),
                None => Ok(self.content.borrow().clone()),
            }
        }
    }

    fn temp_local(tag: &str) -> (LocalCopy, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ithildin-sync-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (LocalCopy::at(dir.clone()), dir)
    }

    fn info() -> FileInfo {
        FileInfo { name: "passwords.kdbx".into(), ..Default::default() }
    }

    /// Edit an entry the way the editor does, with an explicit timestamp.
    fn set_user(db: &mut Database, index: usize, user: &str, seconds_later: i64) -> keepass::db::EntryId {
        let id = db.iter_all_entries().nth(index).unwrap().id();
        db.entry_mut(id).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, user);
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(seconds_later));
        });
        id
    }

    fn user_of(db: &Database, id: keepass::db::EntryId) -> String {
        db.entry(id).unwrap().get_username().unwrap_or("").to_string()
    }

    fn sync_input(opened: &Opened, db: Database, dirty: bool) -> SyncInput {
        SyncInput {
            db,
            key: opened.key.clone(),
            previous_key: None,
            dirty,
            base_version: opened.base_version.clone(),
            merge_ok: true,
            info: info(),
        }
    }

    #[test]
    fn every_fixture_survives_a_save() {
        for name in FIXTURES {
            let db = decrypt(&fixture(name), &key()).unwrap();
            let diffs = roundtrip_differences(&db, &key()).unwrap();
            assert!(diffs.is_empty(), "{name}: {diffs:?}");
        }
    }

    #[test]
    fn opens_from_drive_then_from_the_local_copy() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("open");
        let first = open_database(&drive, &local, key(), &info()).unwrap();
        assert_eq!(drive.downloads.get(), 1);
        assert!(!first.offline && !first.dirty);
        let second = open_database(&drive, &local, key(), &info()).unwrap();
        assert_eq!(drive.downloads.get(), 1, "unchanged on Drive: no second download");
        assert_eq!(second.db.num_entries(), first.db.num_entries());
        assert!(!second.remote_changed);

        // The phone saves; opening again still opens this computer's copy and
        // only notes the newer version (merging it is asked, as in a session).
        let mut phone = drive.db();
        upgrade(&mut phone);
        let id = set_user(&mut phone, 0, "phone", 1);
        drive.replace(encrypt(&phone, &key()).unwrap());
        let third = open_database(&drive, &local, key(), &info()).unwrap();
        assert_eq!(drive.downloads.get(), 1, "nothing downloaded");
        assert!(third.remote_changed && !third.dirty);
        assert_ne!(user_of(&third.db, id), "phone", "the local copy, not the cloud's");
        assert_eq!(third.base_version, first.base_version);

        // A copy that no longer opens (master password changed elsewhere): the cloud's.
        let new_key = make_key("changed on the phone", None).unwrap();
        drive.replace(encrypt(&phone, &new_key).unwrap());
        let fourth = open_database(&drive, &local, new_key, &info()).unwrap();
        assert_eq!(drive.downloads.get(), 2);
        assert!(!fourth.remote_changed);
        assert_eq!(user_of(&fourth.db, id), "phone");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offline_uses_the_local_copy() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("offline");
        drive.offline.set(true);
        let e = open_database(&drive, &local, key(), &info()).err().unwrap();
        assert!(Hint::from_error(&e).message.contains("doesn't have a copy"));
        drive.offline.set(false);
        open_database(&drive, &local, key(), &info()).unwrap();
        drive.offline.set(true);
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        assert!(opened.offline);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn push_when_only_we_changed() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("push");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        let mut db = opened.db.clone();
        upgrade(&mut db);
        let id = set_user(&mut db, 0, "alice", 1);

        let input = sync_input(&opened, db, true);
        let synced = sync(&drive, &local, input).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::Pushed));
        assert_eq!(user_of(&drive.db(), id), "alice");
        assert_eq!(drive.db().config.version, WRITABLE, "Drive now has KDBX 4.1");
        assert!(!local.state().unwrap().dirty);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nothing_to_do() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("noop");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        let synced = sync(&drive, &local, sync_input(&opened, opened.db.clone(), false)).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::UpToDate));
        assert_eq!(drive.version.get(), 1, "nothing uploaded");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_newer_cloud_version_is_taken_as_it_is_once_agreed() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("pull");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();

        // The phone edits entry 0.
        let mut phone = drive.db();
        upgrade(&mut phone);
        let id = set_user(&mut phone, 0, "from-phone", 1);
        drive.replace(encrypt(&phone, &key()).unwrap());
        let downloads = drive.downloads.get();

        // Without the user's go: stop, touch nothing.
        let mut ask = sync_input(&opened, opened.db.clone(), false);
        ask.merge_ok = false;
        let synced = sync(&drive, &local, ask).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::CloudChanged));
        assert_eq!(synced.version, opened.base_version, "base unchanged");
        assert_eq!(drive.downloads.get(), downloads, "nothing downloaded");

        let synced = sync(&drive, &local, sync_input(&opened, opened.db.clone(), false)).unwrap();
        let SyncOutcome::Updated { db } = synced.outcome else { panic!("expected the cloud's version") };
        assert_eq!(user_of(&db, id), "from-phone");
        assert_eq!(drive.version.get(), 2, "nothing uploaded");
        assert_eq!(local.bytes().unwrap(), *drive.content.borrow(), "the offline copy is exactly the cloud's");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn our_upload_overwritten_by_another_device_is_restored() {
        let original = fixture("test_db_with_password.kdbx"); // KDBX 3.1
        let drive = FakeDrive::new(original.clone());
        let (local, dir) = temp_local("buried");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        // We upload an edit (v2)…
        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        let a = set_user(&mut ours, 0, "desktop", 1);
        let synced = sync(&drive, &local, sync_input(&opened, ours.clone(), true)).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::Pushed));
        // …and another app, which never saw it, saves over it (v3), in an
        // older format (Keepass2Android writes KDBX 3.1 with AES-KDF, 4.0 otherwise).
        drive.replace(original);

        // We have nothing new, but our edit is missing in the cloud: merged back in.
        let mut input = sync_input(&opened, ours, false);
        input.base_version = synced.version;
        let synced = sync(&drive, &local, input).unwrap();
        let SyncOutcome::Merged { db } = synced.outcome else { panic!("expected our edit restored") };
        for result in [&*db, &drive.db()] {
            assert_eq!(user_of(result, a), "desktop", "our edit is back");
        }
        assert_eq!(drive.db().config.version, WRITABLE, "saved as KDBX 4.1");
        assert_eq!(drive.version.get(), 4, "uploaded");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_update_gets_the_version_it_records() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("stale");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        // The phone deletes an entry; for a moment "the file" is still served
        // with its old content (only the version moved on).
        let mut phone = drive.db();
        upgrade(&mut phone);
        let gone = phone.iter_all_entries().next().unwrap().id();
        phone.entry_mut(gone).unwrap().track_changes().remove();
        let old = drive.content.borrow().clone();
        drive.replace(encrypt(&phone, &key()).unwrap());
        *drive.content.borrow_mut() = old;

        let synced = sync(&drive, &local, sync_input(&opened, opened.db.clone(), false)).unwrap();
        let SyncOutcome::Updated { db } = synced.outcome else { panic!("expected an update") };
        assert!(db.entry(gone).is_none(), "the phone's version, not the stale file content");
        assert_eq!(synced.version, Some("v2".into()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn deletions_made_elsewhere_survive_a_merge() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("deletions");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        assert!(opened.db.num_entries() >= 3, "fixture needs three entries");
        let ids: Vec<_> = opened.db.iter_all_entries().map(|e| e.id()).take(3).collect();
        let (gone, binned) = (ids[0], ids[1]);
        // The phone (a minute later) deletes one entry for good and moves another to the Recycle Bin.
        let mut phone = drive.db();
        upgrade(&mut phone);
        let later = Times::now() + chrono::Duration::seconds(60);
        phone.entry_mut(gone).unwrap().track_changes().remove();
        phone.deleted_objects.insert(gone.uuid(), Some(later));
        crate::ops::delete_entry(&mut phone, binned).unwrap();
        phone.entry_mut(binned).unwrap().times.location_changed = Some(later);
        let bin = crate::ops::bin_id(&phone).unwrap();
        drive.replace(encrypt(&phone, &key()).unwrap());
        // Meanwhile we edited a third entry.
        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        ours.entry_mut(ids[2]).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "desktop");
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(1));
        });

        let synced = sync(&drive, &local, sync_input(&opened, ours, true)).unwrap();
        let SyncOutcome::Merged { db, .. } = synced.outcome else { panic!("expected a merge") };
        for result in [&*db, &drive.db()] {
            assert!(result.entry(gone).is_none(), "deleted for good stays deleted");
            assert_eq!(result.entry(binned).unwrap().parent().id(), bin, "stays in the Recycle Bin");
            assert_eq!(user_of(result, ids[2]), "desktop");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn merge_when_both_changed_different_entries() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("merge");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        assert!(opened.db.num_entries() >= 2, "fixture needs two entries");
        let a = opened.db.iter_all_entries().next().unwrap().id();
        let b = opened.db.iter_all_entries().nth(1).unwrap().id();

        // Phone edits A, we edit B.
        let mut phone = drive.db();
        upgrade(&mut phone);
        phone.entry_mut(a).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "phone-a");
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(1));
        });
        drive.replace(encrypt(&phone, &key()).unwrap());

        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        ours.entry_mut(b).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "desktop-b");
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(2));
        });

        // First without permission: nothing is uploaded, our edit is kept locally.
        let mut ask = sync_input(&opened, ours.clone(), true);
        ask.merge_ok = false;
        let synced = sync(&drive, &local, ask).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::CloudChanged), "stops: the user is asked first");
        assert_eq!(synced.version, opened.base_version, "base unchanged");
        assert_eq!(drive.version.get(), 2, "nothing uploaded");
        assert!(local.state().unwrap().dirty, "our change waits in the offline copy");

        let synced = sync(&drive, &local, sync_input(&opened, ours, true)).unwrap();
        let SyncOutcome::Merged { db, .. } = synced.outcome else { panic!("expected a merge") };
        for result in [&*db, &drive.db()] {
            assert_eq!(user_of(result, a), "phone-a");
            assert_eq!(user_of(result, b), "desktop-b");
        }
        assert!(drive.siblings.borrow().is_empty(), "no conflict copy");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn new_master_password_merges_with_a_drive_version_under_the_old_one() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("rekey");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        // The phone changes something, still under the old password.
        let mut phone = drive.db();
        upgrade(&mut phone);
        let a = set_user(&mut phone, 0, "phone", 1);
        drive.replace(encrypt(&phone, &key()).unwrap());
        // We changed the master password.
        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        let new_key = make_key("new password", None).unwrap();
        let mut input = sync_input(&opened, ours, true);
        input.key = new_key.clone();
        input.previous_key = Some(key());
        let synced = sync(&drive, &local, input).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::Merged { .. }));
        let on_drive = decrypt(&drive.content.borrow(), &new_key).expect("Drive has the new password");
        assert_eq!(user_of(&on_drive, a), "phone");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn same_entry_on_both_sides_newest_wins_and_nothing_is_lost() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("same");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        let a = opened.db.iter_all_entries().next().unwrap().id();

        let mut phone = drive.db();
        upgrade(&mut phone);
        phone.entry_mut(a).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "older-phone");
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(1));
        });
        drive.replace(encrypt(&phone, &key()).unwrap());

        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        ours.entry_mut(a).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "newer-desktop");
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(5));
        });

        let synced = sync(&drive, &local, sync_input(&opened, ours, true)).unwrap();
        let SyncOutcome::Merged { db, .. } = synced.outcome else { panic!("expected a merge") };
        assert_eq!(user_of(&db, a), "newer-desktop");
        let history: Vec<String> = db
            .entry(a)
            .unwrap()
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(|h| h.get_username().unwrap_or("").to_string())
            .collect();
        assert!(history.contains(&"older-phone".to_string()), "the phone's version is in the history: {history:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_merge_trims_history_to_the_limits() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("trim");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        let id = opened.db.iter_all_entries().next().unwrap().id();
        let edit = |db: &mut Database, user: &str, seconds_later: i64| {
            db.entry_mut(id).unwrap().edit_tracking(|e| {
                e.set_unprotected(fields::USERNAME, user);
                e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(seconds_later));
            });
        };
        let mut phone = drive.db();
        upgrade(&mut phone);
        for i in 0..3 {
            edit(&mut phone, &format!("phone{i}"), 1 + i);
        }
        drive.replace(encrypt(&phone, &key()).unwrap());

        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        crate::ops::set_history_limits(&mut ours, Some(2), None);
        edit(&mut ours, "desktop", 10);
        let synced = sync(&drive, &local, sync_input(&opened, ours, true)).unwrap();
        let SyncOutcome::Merged { db, .. } = synced.outcome else { panic!("expected a merge") };
        assert_eq!(user_of(&db, id), "desktop");
        let history = db.entry(id).unwrap().history.as_ref().unwrap().get_entries().len();
        assert_eq!(history, 2, "both sides' versions, trimmed to the limit");
        let e = db.entry(id).unwrap();
        assert_eq!(e.historical(0).unwrap().get_username(), Some("phone2"), "the newest kept");
        assert_eq!(drive.db().entry(id).unwrap().history.as_ref().unwrap().get_entries().len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offline_edits_are_kept_and_pushed_later() {
        let drive = FakeDrive::new(fixture("test_db_with_password.kdbx"));
        let (local, dir) = temp_local("later");
        let opened = open_database(&drive, &local, key(), &info()).unwrap();
        let mut ours = opened.db.clone();
        upgrade(&mut ours);
        let id = set_user(&mut ours, 0, "typed-offline", 1);

        drive.offline.set(true);
        let e = sync(&drive, &local, sync_input(&opened, ours, true)).err().unwrap();
        assert!(is_offline(&e));
        assert!(local.state().unwrap().dirty, "edit kept on disk");

        // Next start, still offline: the edit is there.
        let reopened = open_database(&drive, &local, key(), &info()).unwrap();
        assert!(reopened.offline && reopened.dirty);
        assert_eq!(user_of(&reopened.db, id), "typed-offline");

        // Back online: it gets pushed.
        drive.offline.set(false);
        let reopened = open_database(&drive, &local, key(), &info()).unwrap();
        let input = SyncInput {
            db: reopened.db,
            key: reopened.key,
            previous_key: None,
            dirty: true,
            base_version: reopened.base_version,
            merge_ok: true,
            info: info(),
        };
        let synced = sync(&drive, &local, input).unwrap();
        assert!(matches!(synced.outcome, SyncOutcome::Pushed));
        assert_eq!(user_of(&drive.db(), id), "typed-offline");
        std::fs::remove_dir_all(dir).unwrap();
    }

    // --- merging entries with attachments (keepass-rs issue #336) ---

    /// Save and open again, as another app reading the file would.
    fn reload(db: &Database) -> Database {
        decrypt(&encrypt(db, &key()).unwrap(), &key()).unwrap()
    }

    /// The fixture with attachments, as 4.1, and an entry that has some.
    fn with_attachments() -> (Database, keepass::db::EntryId) {
        let mut db = decrypt(&fixture("test_db_kdbx3_with_attachments.kdbx"), &key()).unwrap();
        upgrade(&mut db);
        let id = db.iter_all_entries().find(|e| e.attachments().count() >= 2).expect("fixture entry with attachments").id();
        (db, id)
    }

    /// Every attachment of every entry version: (entry, history index, name) -> bytes.
    fn attachment_data(db: &Database) -> std::collections::BTreeMap<(String, Option<usize>, String), Vec<u8>> {
        let mut all = std::collections::BTreeMap::new();
        for e in db.iter_all_entries() {
            let versions = e.history.as_ref().map_or(0, |h| h.get_entries().len());
            let mut add = |index: Option<usize>, v: &keepass::db::EntryRef<'_>| {
                for (name, a) in v.attachments_named() {
                    all.insert((e.id().to_string(), index, name.to_string()), a.data.get().clone());
                }
            };
            add(None, &e);
            for i in 0..versions {
                add(Some(i), &e.historical(i).unwrap());
            }
        }
        all
    }

    fn attachment_ids(db: &Database, id: keepass::db::EntryId) -> std::collections::BTreeMap<String, usize> {
        db.entry(id).unwrap().attachments_named().map(|(name, a)| (name.to_string(), a.id().id())).collect()
    }

    /// Give an entry's attachments other numbers in the file (as another app
    /// numbering its pool in its own order does), changing nothing else.
    fn renumber(db: &mut Database, id: keepass::db::EntryId) {
        let mut atts: Vec<(usize, String, Vec<u8>)> = db
            .entry(id)
            .unwrap()
            .attachments_named()
            .map(|(n, a)| (a.id().id(), n.to_string(), a.data.get().clone()))
            .collect();
        // added back last number first, each takes the lowest free one: reversed
        atts.sort();
        let mut e = db.entry_mut(id).unwrap();
        for (_, name, _) in &atts {
            e.remove_attachment_by_name(name);
        }
        for (_, name, data) in atts.iter().rev() {
            e.add_attachment(name.clone(), keepass::db::Value::unprotected(data.clone()));
        }
    }

    /// The same attachments under other numbers are no change: nothing
    /// merged, nothing mixed up (this mixed up b.txt / a.txt on 2026-11-18).
    #[test]
    fn attachments_numbered_differently_by_another_app_are_no_change() {
        let (ours, id) = with_attachments();
        let mut phone = ours.clone();
        renumber(&mut phone, id);
        let phone = reload(&phone);
        assert_ne!(attachment_ids(&ours, id), attachment_ids(&phone, id), "the test must renumber");
        let before = attachment_data(&ours);
        assert_eq!(before, attachment_data(&phone));

        for (mut dest, source) in [(ours.clone(), phone.clone()), (phone, ours)] {
            let log = dest.merge(&source).unwrap();
            assert!(log.events.is_empty(), "{:?}", log.events);
            assert!(log.warnings.is_empty(), "{:?}", log.warnings);
            assert_eq!(attachment_data(&dest), before);
            assert_eq!(attachment_data(&reload(&dest)), before);
        }
    }

    /// A changed entry from the other side brings its attachments along,
    /// under our numbers, and its old version keeps the old ones.
    #[test]
    fn an_entry_changed_by_another_app_keeps_its_attachments_right() {
        let (ours, id) = with_attachments();
        let mut phone = ours.clone();
        renumber(&mut phone, id);
        phone.entry_mut(id).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "phone");
            e.add_attachment("new.txt", keepass::db::Value::unprotected(b"from the phone".to_vec()));
            e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(10));
        });
        let phone = reload(&phone);

        let mut dest = ours.clone();
        let log = dest.merge(&phone).unwrap();
        assert_eq!(log.events.len(), 1, "{:?}", log.events);
        let dest = reload(&dest);
        assert_eq!(user_of(&dest, id), "phone");
        let current = |db: &Database| {
            attachment_data(db).into_iter().filter(|((e, i, _), _)| *e == id.to_string() && i.is_none()).collect::<Vec<_>>()
        };
        assert_eq!(current(&dest), current(&phone));
        // every version of every entry: what the phone has, as it has it
        assert_eq!(attachment_data(&dest), attachment_data(&phone));
    }

    /// "Duplicate" leaves two attachments with the same bytes in the file.
    /// Merging must not point an entry at the other one and call it changed.
    #[test]
    #[ignore = "keepass-rs 0.18.5 (PR #378) points the entry at either copy: counted as changed, a history version added"]
    fn duplicated_attachments_are_no_change() {
        let (mut ours, id) = with_attachments();
        crate::ops::duplicate_entry(&mut ours, id).unwrap();
        let ours = reload(&ours);
        let before = attachment_data(&ours);
        // each opening orders the attachments differently in memory
        for _ in 0..20 {
            let mut dest = reload(&ours);
            let log = dest.merge(&reload(&ours)).unwrap();
            assert_eq!(attachment_data(&dest), before);
            assert!(log.events.is_empty(), "{:?}", log.events);
        }
    }
}

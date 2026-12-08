//! "Create a new database": always a local file (KDBX 4.1, Argon2id tuned for
//! this computer). Putting it on Google Drive is a separate step ("Upload to
//! Google Drive" in the vault menu).

use crate::dbsettings;
use crate::keyform::{KeyForm, KeyFormAction};
use crate::source::{LocalRemote, Source};
use crate::sync::{self, Opened, Remote};
use crate::ui_kit::{self, Status, ic};
use anyhow::Result;
use eframe::egui;
use keepass::DatabaseKey;
use keepass::db::{Database, Times};
use std::path::{Path, PathBuf};

pub enum NewDbAction {
    /// Ask where to save; the suggested file name.
    PickPath(String),
    PickKeyFile,
    Create { name: String, path: PathBuf, key: DatabaseKey },
    Cancel,
}

pub struct NewDatabase {
    name: String,
    pub path: Option<PathBuf>,
    pub key: KeyForm,
    pub busy: bool,
    pub error: Option<String>,
}

impl NewDatabase {
    pub fn new() -> Self {
        Self { name: "Passwords".into(), path: None, key: KeyForm::new(None), busy: false, error: None }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<NewDbAction> {
        let mut action = None;
        ui_kit::header(ui, ic::ICON_ADD_CIRCLE, "New database", "An encrypted KeePass file on this computer.");

        ui.add_enabled_ui(!self.busy, |ui| {
            ui.label("Name");
            ui_kit::edit_menu(
                ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(ui.available_width() - 80.0).margin(egui::vec2(10.0, 8.0))),
                false,
            );
            ui.add_space(6.0);
            ui.label("File");
            ui.horizontal(|ui| {
                match &self.path {
                    Some(p) => ui.label(p.display().to_string()),
                    None => ui.weak("Not chosen yet"),
                };
                let label = if self.path.is_some() { "Change…" } else { "Choose where to save…" };
                if ui.button(ui_kit::labeled(ic::ICON_FOLDER_OPEN, label)).clicked() {
                    action = Some(NewDbAction::PickPath(file_name_for(&self.name)));
                }
            });
            ui.add_space(10.0);
            if let Some(KeyFormAction::PickKeyFile) = self.key.ui(ui) {
                action = Some(NewDbAction::PickKeyFile);
            }
            ui.add_space(8.0);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "Encrypted with AES-256; the key derivation (Argon2id) is set up so unlocking takes \
                         about 1 s on this computer. You can change both later in Database settings.",
                    )
                    .weak(),
                )
                .wrap(),
            );
        });

        if let Some(err) = &self.error {
            ui.add_space(4.0);
            ui_kit::status(ui, Status::Problem, err);
        }
        ui.add_space(12.0);
        if self.busy {
            ui_kit::status(ui, Status::Waiting, "Creating the database (measuring this computer)…");
            return action;
        }
        let problem = if self.name.trim().is_empty() {
            Some("Give the database a name.")
        } else if self.path.is_none() {
            Some("Choose where to save it.")
        } else {
            self.key.problem()
        };
        ui.horizontal(|ui| {
            let create = ui.add_enabled(problem.is_none(), egui::Button::new(egui::RichText::new("Create").strong()).min_size(egui::vec2(120.0, 32.0)));
            if let Some(p) = problem {
                ui.weak(p);
            }
            if create.clicked()
                && let Some(path) = self.path.clone()
            {
                match self.key.key() {
                    Ok(key) => {
                        self.error = None;
                        action = Some(NewDbAction::Create { name: self.name.trim().to_string(), path, key });
                    }
                    Err(e) => self.error = Some(crate::hint::Hint::from_error(&e).message),
                }
            }
        });
        ui.add_space(10.0);
        if ui.small_button("Cancel").clicked() {
            action = Some(NewDbAction::Cancel);
        }
        action
    }
}

/// "My passwords" → "My passwords.kdbx".
fn file_name_for(name: &str) -> String {
    let clean: String = name.trim().chars().map(|c| if matches!(c, '/' | '\\' | '\0') { '-' } else { c }).collect();
    format!("{}.kdbx", if clean.is_empty() { "Passwords" } else { &clean })
}

/// `x` → `x.kdbx` (the save dialog may return a name without it).
pub fn with_kdbx_extension(path: PathBuf) -> PathBuf {
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("kdbx")) {
        path
    } else {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".kdbx");
        path.with_file_name(name)
    }
}

/// The new, empty database (KDBX 4.1, AES-256, the given key derivation).
fn build(name: &str, kdf: keepass::config::KdfConfig) -> Database {
    let mut db = Database::new();
    sync::upgrade(&mut db);
    db.config.outer_cipher_config = keepass::config::OuterCipherConfig::AES256;
    db.config.kdf_config = kdf;
    db.meta.database_name = Some(name.to_string());
    db.meta.database_name_changed = Some(Times::now());
    db.meta.recyclebin_enabled = Some(true);
    db.root_mut().name = name.to_string();
    db
}

/// Create the file and open it (worker thread; measures this computer first).
pub fn create(name: &str, path: &Path, key: DatabaseKey) -> Result<Opened> {
    let db = build(name, dbsettings::new_database_kdf()?);
    let bytes = sync::encrypt(&db, &key)?;
    let source = Source::Local(path.to_path_buf());
    // A file that was here before (the save dialog asked) may have left an offline copy.
    source.local_copy().forget()?;
    let remote = LocalRemote { path: path.to_path_buf() };
    remote.upload(bytes)?;
    sync::open_database(&remote, &source.local_copy(), key, &source.info())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_extensions() {
        assert_eq!(file_name_for("  My / passwords "), "My - passwords.kdbx");
        assert_eq!(file_name_for(""), "Passwords.kdbx");
        assert_eq!(with_kdbx_extension("/tmp/a".into()), PathBuf::from("/tmp/a.kdbx"));
        assert_eq!(with_kdbx_extension("/tmp/a.KDBX".into()), PathBuf::from("/tmp/a.KDBX"));
    }

    #[test]
    fn a_new_database_is_kdbx41_and_opens_again() {
        let kdf = keepass::config::KdfConfig::Argon2id { iterations: 1, memory: 1024 * 1024, parallelism: 1, version: argon2::Version::Version13 };
        let db = build("New", kdf.clone());
        let key = sync::make_key("pw", None).unwrap();
        let again = sync::decrypt(&sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        assert_eq!(again.meta.database_name.as_deref(), Some("New"));
        assert_eq!(again.root().name, "New");
        assert_eq!(again.config.kdf_config, kdf);
        assert_eq!(again.config.outer_cipher_config, keepass::config::OuterCipherConfig::AES256);
        assert!(!sync::needs_upgrade(&again));
    }
}

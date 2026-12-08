//! Unlocking a database and the vault view: group tree | entry list, with
//! the entry page for viewing/editing, plus the sync state shown in the
//! vault bar.
//!
//! The decrypted database only lives in memory; on disk (offline copy) and
//! on Drive it is always encrypted.

use crate::dbsettings::{DbSettingsAction, DbSettingsDialog};
use crate::editor::{self, Editor, EditorAction, Target};
use crate::icons::{self, Choice, IconCache, Pic};
use crate::keyform::{KeyForm, KeyFormAction};
use crate::source::Source;
use crate::genui::{GenAction, GeneratorDialog};
use crate::ops::{self, Deleted};
use crate::passgen;
use crate::fuzzy;
use crate::hint::{Hint, is_offline};
use crate::sync::{self, FileInfo, Opened, SyncInput, SyncOutcome, Synced};
use crate::templates;
use crate::ui_kit::{self, FOLDER_COLOR, Rich, Status, Trailing, ic};
use eframe::egui;
use keepass::DatabaseKey;
use keepass::config::KdfConfig;
use keepass::db::{Database, EntryId, EntryRef, GroupId, Times};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

// --- unlock screen ------------------------------------------------------------

pub struct Unlock {
    pub source: Source,
    password: String,
    pub key_file: Option<PathBuf>,
    pub error: Option<String>,
    focus: bool,
    /// Show the typed master password in clear text.
    show_password: bool,
}

pub enum UnlockAction {
    Unlock { password: String, key_file: Option<PathBuf> },
    PickKeyFile,
    ChooseOther,
}

impl Unlock {
    pub fn new(source: Source) -> Self {
        Self {
            source,
            password: String::new(),
            key_file: None,
            error: None,
            focus: true,
            show_password: false,
        }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<UnlockAction> {
        let mut action = None;
        let place = if self.source.is_drive() { "Cloud" } else { "This computer" };
        let location = self.source.location();
        let modified = self.source.modified_time();
        let mut subtitle = if location.is_empty() { place.to_string() } else { format!("{place} · {location}") };
        if !modified.is_empty() {
            subtitle.push_str(&format!(" · changed {}", crate::picker::pretty_time(&modified)));
        }
        ui_kit::header(ui, ic::ICON_LOCK, &self.source.display_name(), &subtitle);

        ui.label("Master password");
        let edit = ui
            .horizontal(|ui| {
                // Leave room for the show/hide button on the right.
                let eye_width = 40.0;
                let edit = ui_kit::edit_menu(
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password)
                            .password(!self.show_password)
                            .desired_width(ui.available_width() - eye_width)
                            .margin(egui::vec2(10.0, 8.0)),
                    ),
                    !self.show_password,
                );
                let (glyph, tip) = if self.show_password {
                    (ic::ICON_VISIBILITY_OFF, "Hide password")
                } else {
                    (ic::ICON_VISIBILITY, "Show password")
                };
                let eye = egui::Button::new(glyph.rich_text().size(20.0)).min_size(egui::vec2(34.0, edit.rect.height()));
                if ui.add(eye).on_hover_text(tip).clicked() {
                    self.show_password = !self.show_password;
                    // Keep typing without having to click back into the field.
                    edit.request_focus();
                }
                edit
            })
            .inner;
        if self.focus {
            edit.request_focus();
            self.focus = false;
        }
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(4.0);
        ui.horizontal(|ui| match &self.key_file {
            Some(path) => {
                let c = ui.visuals().weak_text_color();
                ui.label(ui_kit::icon(ic::ICON_KEY, 18.0, c));
                ui.label(format!("Key file: {}", path.display()));
                if ui.small_button(ic::ICON_CLOSE.rich_text().size(16.0)).on_hover_text("Don't use a key file").clicked() {
                    self.key_file = None;
                }
            }
            None => {
                if ui.small_button(ui_kit::labeled(ic::ICON_KEY, "Use a key file…")).clicked() {
                    action = Some(UnlockAction::PickKeyFile);
                }
            }
        });

        if let Some(err) = &self.error {
            ui.add_space(4.0);
            ui_kit::status(ui, Status::Problem, err);
        }
        ui.add_space(12.0);
        if ui_kit::primary_button(ui, "Unlock").clicked() || enter {
            self.error = None;
            action = Some(UnlockAction::Unlock {
                password: std::mem::take(&mut self.password),
                key_file: self.key_file.clone(),
            });
        }
        ui.add_space(16.0);
        if ui.small_button("Choose a different database…").clicked() {
            action = Some(UnlockAction::ChooseOther);
        }
        action
    }
}

impl Drop for Unlock {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

// --- vault view ------------------------------------------------------------------

pub enum VaultAction {
    Lock,
    /// Lock and go back to the start screen.
    Close,
    /// Close the window (after saving, or the user chose to discard).
    Quit,
    Copy { what: String, value: String },
    OpenUrl(String),
    SetAutoSave(bool),
    SaveGeneratorSettings(passgen::Settings),
    SetLockSettings { after_minutes: u32, with_screen: bool },
    /// Pick a key file for the new master key (answer: `on_key_file_picked`).
    PickKeyFile,
    /// Pick a file to attach to the entry being edited (`on_attachment_picked`).
    PickAttachment,
    /// Pick an image for the entry's icon (answer: `on_icon_image_picked`).
    PickIconImage,
    /// Ask where to save an attachment, then write it (unencrypted).
    SaveAttachment { name: String, data: Vec<u8> },
    /// Open a temporary copy of an attachment in the default app.
    OpenAttachment { name: String, data: Vec<u8> },
    /// Upload this database to the cloud (answer: `on_uploaded`).
    Upload { db: Box<Database>, key: DatabaseKey, name: String },
}

/// Per-computer preferences the vault shows in its Settings dialog.
#[derive(Clone)]
pub struct Prefs {
    pub auto_save: bool,
    pub generator: passgen::Settings,
    pub lock_after_minutes: u32,
    pub lock_with_screen: bool,
}

/// Work the app should run on a worker thread for the vault.
pub enum Request {
    /// Upload, or merge with a newer version in the cloud.
    Sync(Box<SyncInput>),
    /// Auto-save off (or a merge postponed): only refresh the encrypted offline copy.
    Persist { db: Box<Database>, key: DatabaseKey, base_version: Option<String>, info: FileInfo },
    /// Database settings: pick the key derivation cost for this computer.
    Tune(KdfConfig, Option<Duration>),
}

/// Questions that need an answer before going on.
#[derive(Clone, Copy)]
enum Confirm {
    /// Lock / close / quit although the latest changes couldn't be saved.
    Discard(Leave),
    /// Leave the entry page with unsaved edits.
    DiscardEdit,
    /// A KDBX 3 database was opened: it will be saved as KDBX 4.1.
    Kdbx3,
    /// Lock / quit with changes that aren't uploaded while the cloud has a
    /// version we haven't merged.
    LeaveUnmerged(Leave),
    /// Put a local database in the cloud.
    Upload,
    /// Skip the Recycle Bin.
    DeleteEntryNow(EntryId),
    /// Delete for good (in the Recycle Bin already, or no bin).
    DeleteEntry(EntryId),
    DeleteGroup(GroupId),
    EmptyBin,
}

#[derive(Clone, PartialEq)]
enum SyncStatus {
    Idle,
    /// A sync with the cloud (or the file) runs.
    Running,
    /// Saving to the offline copy only (auto-save off, or a cloud version not merged).
    Saving,
    Offline,
    Failed(String),
}

/// What the sync status in the vault bar shows (`Vault::bar`).
#[derive(Debug, PartialEq)]
enum Bar {
    Uploading,
    Syncing,
    /// Saving to the offline copy only.
    SavingHere,
    Offline { unsynced: bool },
    Failed(String),
    /// The cloud has a version not merged in. `merge_button`: after "Not now"
    /// (otherwise the banner has the button).
    Unmerged { unsynced: bool, merge_button: bool },
    /// Auto-save off, changes waiting.
    SaveButton,
    Saved,
}

/// Wait this long after an edit before uploading, so quick successive
/// edits end up in one upload.
const AUTO_SAVE_DELAY: Duration = Duration::from_millis(1500);

/// Lock or quit (copyable, for questions).
#[derive(Clone, Copy, PartialEq)]
pub enum Leave {
    Lock,
    /// Back to the start screen.
    Close,
    Quit,
}

impl Leave {
    fn of(action: &VaultAction) -> Self {
        match action {
            VaultAction::Quit => Leave::Quit,
            VaultAction::Close => Leave::Close,
            _ => Leave::Lock,
        }
    }

    fn action(self) -> VaultAction {
        match self {
            Leave::Lock => VaultAction::Lock,
            Leave::Close => VaultAction::Close,
            Leave::Quit => VaultAction::Quit,
        }
    }

    /// "lock", "close", "quit".
    fn verb(self) -> &'static str {
        match self {
            Leave::Lock => "lock",
            Leave::Close => "close",
            Leave::Quit => "quit",
        }
    }
}

/// "Change master password" dialog.
struct MasterDialog {
    form: KeyForm,
    error: Option<String>,
}

pub struct Vault {
    db: Database,
    key: DatabaseKey,
    /// Key file used for `key` (offered again when changing the master password).
    key_file: Option<PathBuf>,
    /// The key before a master password change that isn't on Drive yet.
    previous_key: Option<DatabaseKey>,
    pub source: Source,
    icons: IconCache,
    master_dialog: Option<MasterDialog>,
    uploading: bool,
    /// Signed in to the cloud: "Upload to the cloud" is offered.
    cloud_signed_in: bool,
    lock_after_minutes: u32,
    lock_with_screen: bool,
    view: View,
    editor: Option<Editor>,
    confirm: Option<Confirm>,
    settings_open: bool,
    db_settings: Option<DbSettingsDialog>,
    tune_request: Option<(KdfConfig, Option<Duration>)>,
    generator: Option<(GeneratorDialog, bool)>,
    generator_settings: passgen::Settings,
    group_dialog: Option<GroupDialog>,
    /// An image file is being picked as this group's icon.
    icon_for_group: Option<GroupId>,
    undo: Option<Undo>,

    // --- sync state ---
    // While a save or sync runs (`status` Running) the database isn't
    // changed, so these flags always describe the database in memory.
    auto_save: bool,
    base_version: Option<String>,
    /// Changes not in the offline copy yet.
    unsaved: bool,
    /// Changes not in the cloud (or the file) yet.
    unsynced: bool,
    status: SyncStatus,
    synced_at: Option<String>,
    /// The cloud has a newer version we haven't merged.
    remote_changed: bool,
    /// The user said "Not now" to merging it.
    merge_postponed: bool,
    /// The next sync may merge (the user agreed).
    merge_ok: bool,
    /// A KDBX 3 file was opened and the user hasn't agreed to saving it as
    /// KDBX 4.1 yet: nothing is saved.
    format_pending: bool,
    /// Debounced auto-save.
    due: Option<Instant>,
    /// A sync was asked for (button, banner, after unlock).
    sync_requested: bool,
    /// Lock / quit as soon as the pending save is done.
    after_save: Option<VaultAction>,
    notice: Option<String>,
    notice_since: Instant,
    /// Important notice: stays until closed.
    notice_sticky: bool,
}

/// "New group" / "Rename group" dialog.
struct GroupDialog {
    target: GroupTarget,
    name: String,
}

enum GroupTarget {
    New { parent: GroupId },
    Rename(GroupId),
}

/// Last deletion to the Recycle Bin, offered as "Undo".
struct Undo {
    text: String,
    item: UndoItem,
    previous: GroupId,
    since: Instant,
}

/// Notices and the "Undo" bar hide themselves after this long (counted from
/// when the mouse last left them).
const BANNER_TIME: Duration = Duration::from_secs(10);

/// Restart the countdown while hovered; true once it ran out (otherwise asks
/// for a repaint when it will).
fn banner_expired(ctx: &egui::Context, since: &mut Instant, hovered: bool) -> bool {
    if hovered {
        *since = Instant::now();
    }
    let left = BANNER_TIME.saturating_sub(since.elapsed());
    if left.is_zero() {
        return true;
    }
    ctx.request_repaint_after(left);
    false
}

enum UndoItem {
    Entry(EntryId),
    Group(GroupId),
}

struct View {
    /// A save or sync is running: actions that change the database wait.
    busy: bool,
    group: GroupId,
    /// Highlighted row in the list (keyboard / last opened).
    cursor: Option<EntryId>,
    expanded: HashSet<GroupId>,
    search: String,
    focus_search: bool,
}

impl Vault {
    pub fn new(opened: Opened, source: Source, key_file: Option<PathBuf>, prefs: Prefs) -> Self {
        let Prefs { auto_save, generator: generator_settings, lock_after_minutes, lock_with_screen } = prefs;
        let root = opened.db.root().id();
        let first = ops::first_group(&opened.db);
        let kdbx3 = sync::needs_upgrade(&opened.db);
        let notice = opened.offline.then(|| {
            "You're offline: this is the copy stored on this computer. Changes are kept here and \
             uploaded when you're back online."
                .to_string()
        });
        let mut vault = Self {
            db: opened.db,
            key: opened.key,
            key_file,
            previous_key: None,
            source,
            icons: IconCache::default(),
            master_dialog: None,
            uploading: false,
            cloud_signed_in: false,
            lock_after_minutes,
            lock_with_screen,
            view: View {
                busy: false,
                group: first,
                cursor: None,
                expanded: HashSet::from([root]),
                search: String::new(),
                focus_search: true,
            },
            editor: None,
            confirm: None,
            settings_open: false,
            db_settings: None,
            tune_request: None,
            generator: None,
            generator_settings,
            group_dialog: None,
            icon_for_group: None,
            undo: None,
            auto_save,
            base_version: opened.base_version,
            unsaved: false,
            // Changes made offline in an earlier session are on disk but not in the cloud.
            unsynced: opened.dirty,
            status: if opened.offline { SyncStatus::Offline } else { SyncStatus::Idle },
            synced_at: opened.synced_at,
            remote_changed: opened.remote_changed,
            merge_postponed: false,
            merge_ok: false,
            format_pending: kdbx3,
            due: None,
            // Offline edits from last time: upload right away (unless the cloud
            // moved on: then the banner asks first).
            sync_requested: !opened.offline && opened.dirty && !opened.remote_changed,
            after_save: None,
            notice,
            notice_since: Instant::now(),
            notice_sticky: false,
        };
        if kdbx3 {
            vault.confirm = Some(Confirm::Kdbx3);
        } else {
            sync::upgrade(&mut vault.db);
        }
        vault.cleanup_bin();
        vault
    }

    /// Show a notice that hides itself after a while.
    fn notify(&mut self, text: impl Into<String>) {
        self.notice = Some(text.into());
        self.notice_since = Instant::now();
        self.notice_sticky = false;
    }

    /// Show a notice that stays until closed.
    fn notify_sticky(&mut self, text: impl Into<String>) {
        self.notify(text);
        self.notice_sticky = true;
    }

    /// Apply the Recycle Bin retention setting (if it may be saved).
    fn cleanup_bin(&mut self) {
        if self.format_pending || self.is_syncing() {
            return;
        }
        let removed = ops::cleanup_bin(&mut self.db);
        if removed > 0 {
            let days = ops::retention_days(&self.db).unwrap_or_default();
            self.notify(format!("Emptied {removed} item(s) that were in the Recycle Bin for more than {days} days."));
            self.changed();
        }
    }

    pub fn info(&self) -> FileInfo {
        self.source.info()
    }

    /// Changes that would be lost (or, with a merge postponed, not uploaded)
    /// when locking or quitting right now.
    pub fn has_unsaved(&self) -> bool {
        self.editor.as_ref().is_some_and(Editor::is_dirty) || self.unsaved || self.unmerged()
    }

    /// Our changes aren't uploaded because the cloud has a version we haven't merged.
    fn unmerged(&self) -> bool {
        self.remote_changed && self.unsynced
    }

    /// A save or sync is running: the database can't be changed meanwhile.
    pub fn is_syncing(&self) -> bool {
        matches!(self.status, SyncStatus::Running | SyncStatus::Saving) || self.uploading
    }

    /// The window is being closed: save first, or ask.
    pub fn ask_quit(&mut self) {
        self.leave(VaultAction::Quit);
    }

    /// Lock or quit: wait for the save if one is pending, ask if it can't be
    /// saved or isn't uploaded.
    fn leave(&mut self, then: VaultAction) -> Option<VaultAction> {
        if self.editor.as_ref().is_some_and(Editor::is_dirty) {
            self.confirm = Some(Confirm::DiscardEdit);
            return None;
        }
        if self.unmerged() {
            self.confirm = Some(Confirm::LeaveUnmerged(Leave::of(&then)));
            return None;
        }
        if !self.unsaved {
            return Some(then);
        }
        if self.format_pending || matches!(self.status, SyncStatus::Failed(_)) {
            self.confirm = Some(Confirm::Discard(Leave::of(&then)));
            return None;
        }
        // Save now, then go.
        self.after_save = Some(then);
        self.due = Some(Instant::now());
        None
    }

    /// The app tells the vault whether a cloud account is signed in.
    pub fn set_cloud_signed_in(&mut self, signed_in: bool) {
        self.cloud_signed_in = signed_in;
    }

    /// Lock without asking (inactivity, screen locked): saves first if needed.
    /// Skipped while the entry page has unsaved edits or a question is open,
    /// so nothing typed is thrown away; tried again later. Changes not
    /// uploaded stay in the offline copy (asked about at the next unlock).
    pub fn auto_lock(&mut self) -> Option<VaultAction> {
        if self.editor.as_ref().is_some_and(Editor::is_dirty) || self.confirm.is_some() || self.master_dialog.is_some() {
            return None;
        }
        if !self.unsaved {
            return Some(VaultAction::Lock);
        }
        // Unsaved: save (at least to the offline copy), then lock.
        if !self.format_pending && !matches!(self.status, SyncStatus::Failed(_)) && self.after_save.is_none() {
            self.after_save = Some(VaultAction::Lock);
            self.due = Some(Instant::now());
        }
        None
    }

    // --- sync plumbing ----------------------------------------------------------

    /// Something changed in the database (never while a save or sync runs).
    fn changed(&mut self) {
        debug_assert!(!self.is_syncing(), "the database changed during a save or sync");
        // Edits, moves and deletes add history versions; the settings may have new limits.
        ops::trim_history(&mut self.db);
        self.unsaved = true;
        self.unsynced = true;
        if !self.format_pending {
            self.due = Some(Instant::now() + if self.auto_save { AUTO_SAVE_DELAY } else { Duration::ZERO });
        }
    }

    /// Called every frame by the app: returns work to run, if any.
    pub fn poll(&mut self) -> Option<Request> {
        if let Some((kdf, target)) = self.tune_request.take() {
            return Some(Request::Tune(kdf, target));
        }
        if self.is_syncing() || self.format_pending {
            return None;
        }
        let save_due = self.due.is_some_and(|t| Instant::now() >= t);
        // With a newer cloud version not merged, saves only go to the offline copy.
        let uploads = (self.auto_save || self.after_save.is_some()) && (!self.remote_changed || self.merge_ok);
        if self.sync_requested || (save_due && uploads) {
            self.sync_requested = false;
            self.due = None;
            return Some(self.sync_request());
        }
        if save_due && self.unsaved {
            self.due = None;
            self.status = SyncStatus::Saving;
            return Some(Request::Persist {
                db: Box::new(self.db.clone()),
                key: self.key.clone(),
                base_version: self.base_version.clone(),
                info: self.info(),
            });
        }
        None
    }

    fn sync_request(&mut self) -> Request {
        self.status = SyncStatus::Running;
        Request::Sync(Box::new(SyncInput {
            db: self.db.clone(),
            key: self.key.clone(),
            previous_key: self.previous_key.clone(),
            dirty: self.unsynced,
            base_version: self.base_version.clone(),
            merge_ok: std::mem::take(&mut self.merge_ok),
            info: self.info(),
        }))
    }

    /// Merging replaces the database in memory: not under an entry page with
    /// unsaved edits (they would be applied to a version not looked at).
    fn can_merge(&self) -> bool {
        !self.editor.as_ref().is_some_and(Editor::is_dirty)
    }

    /// "Merge" (banner, status, F5 with a newer cloud version): sync now,
    /// allowed to merge.
    fn merge_now(&mut self) {
        if self.can_merge() {
            self.merge_ok = true;
            self.request_sync();
        }
    }

    /// Next frame the vault asks for a sync (button, banner, back online).
    /// With a newer cloud version known, that's a merge (an explicit request).
    pub fn request_sync(&mut self) {
        if self.remote_changed && self.can_merge() {
            self.merge_ok = true;
        }
        self.sync_requested = true;
    }

    /// A key file for the "Change master password" dialog.
    pub fn on_key_file_picked(&mut self, path: PathBuf) {
        if let Some(d) = &mut self.master_dialog {
            d.form.key_file = Some(path);
        }
    }

    /// A file to attach to the entry being edited.
    pub fn on_attachment_picked(&mut self, result: anyhow::Result<(String, Vec<u8>)>) {
        match result {
            Ok((name, data)) => {
                if let Some(editor) = &mut self.editor {
                    editor.add_attachment(name, data);
                }
            }
            Err(e) => self.notify(format!("Couldn't attach the file: {}", Hint::from_error(&e).message)),
        }
    }

    /// An image for the icon of the entry being edited, or of a group
    /// (already a small PNG).
    pub fn on_icon_image_picked(&mut self, result: anyhow::Result<Vec<u8>>) {
        let group = self.icon_for_group.take();
        match result {
            Ok(png) => {
                if let Some(group) = group {
                    if self.is_syncing() {
                        self.notify("Still saving: try again in a moment.");
                        return;
                    }
                    match ops::set_group_icon_image(&mut self.db, group, png) {
                        Ok(()) => self.changed(),
                        Err(e) => self.notify(format!("Couldn't change the icon: {e}")),
                    }
                } else if let Some(editor) = &mut self.editor {
                    editor.set_icon_image(png);
                }
            }
            Err(e) => self.notify(format!("Couldn't use that image: {}", Hint::from_error(&e).message)),
        }
    }

    /// The database was uploaded to the cloud: from now on it lives there.
    /// Returns true if the source changed.
    pub fn on_uploaded(&mut self, result: anyhow::Result<(crate::drive::Found, Option<String>, String)>) -> bool {
        self.uploading = false;
        match result {
            Ok((found, version, synced_at)) => {
                let location = found.location();
                self.source = Source::Drive(found);
                self.base_version = version;
                self.synced_at = Some(synced_at);
                self.remote_changed = false;
                self.merge_postponed = false;
                self.previous_key = None;
                self.unsaved = false;
                self.unsynced = false;
                self.notify(format!(
                    "Uploaded to the cloud ({location}). From now on it's opened from there; the file on \
                     this computer is no longer updated."
                ));
                true
            }
            Err(e) => {
                self.notify_sticky(format!("Couldn't upload to the cloud: {}", Hint::from_error(&e).message));
                false
            }
        }
    }

    pub fn on_tuned(&mut self, result: anyhow::Result<(KdfConfig, Duration)>) {
        if let Some(dialog) = &mut self.db_settings {
            dialog.on_tuned(result);
        }
    }

    /// Returns an action to run now (e.g. lock after the save finished).
    pub fn on_synced(&mut self, result: anyhow::Result<Synced>) -> Option<VaultAction> {
        self.status = SyncStatus::Idle;
        match result {
            Ok(Synced { outcome: SyncOutcome::CloudChanged, .. }) => {
                // Nothing merged or uploaded; our changes are safe in the offline copy.
                self.unsaved = false;
                self.remote_changed = true;
            }
            Ok(synced) => {
                if matches!(synced.outcome, SyncOutcome::Pushed | SyncOutcome::Merged { .. }) {
                    // The new master key is on the other side now.
                    self.previous_key = None;
                }
                self.base_version = synced.version;
                self.synced_at = Some(synced.synced_at);
                self.unsaved = false;
                self.unsynced = false;
                let place = self.source.place();
                match synced.outcome {
                    SyncOutcome::UpToDate | SyncOutcome::Pushed | SyncOutcome::CloudChanged => {}
                    SyncOutcome::Updated { db } => {
                        self.adopt(*db);
                        self.notify(format!("Updated with the latest version from {place}."));
                    }
                    SyncOutcome::Merged { db } => {
                        self.adopt(*db);
                        self.notify(format!("Merged with the latest version from {place}."));
                    }
                    SyncOutcome::Conflict { db, copy_name, reason } => {
                        self.adopt(*db);
                        self.notify_sticky(format!(
                            "Your changes couldn't be merged with the version in {place} ({reason}). \
                             Nothing was lost: your version is saved next to it as \"{copy_name}\"."
                        ));
                    }
                }
            }
            Err(e) if is_offline(&e) => {
                self.status = SyncStatus::Offline;
                // sync() stores local edits before talking to Drive.
                self.unsaved = false;
            }
            Err(e) => self.status = SyncStatus::Failed(Hint::from_error(&e).message),
        }
        self.finish_leaving()
    }

    pub fn on_persisted(&mut self, result: anyhow::Result<()>) -> Option<VaultAction> {
        match result {
            Ok(()) => {
                self.status = SyncStatus::Idle;
                self.unsaved = false;
            }
            Err(e) => self.status = SyncStatus::Failed(Hint::from_error(&e).message),
        }
        self.finish_leaving()
    }

    fn finish_leaving(&mut self) -> Option<VaultAction> {
        let action = self.after_save.take()?;
        if self.unmerged() {
            // The merge didn't happen (the cloud changed again?): ask again.
            self.confirm = Some(Confirm::LeaveUnmerged(Leave::of(&action)));
            return None;
        }
        if !self.unsaved {
            return Some(action);
        }
        // Couldn't save: ask instead of silently discarding.
        self.confirm = Some(Confirm::Discard(Leave::of(&action)));
        None
    }

    /// Result of the periodic "did Drive change?" check.
    pub fn on_remote_version(&mut self, result: anyhow::Result<Option<String>>) {
        match result {
            Ok(version) => {
                if self.status == SyncStatus::Offline {
                    self.status = SyncStatus::Idle;
                    self.notice = None;
                    // Back online with edits made offline: upload them.
                    if self.unsynced && !self.format_pending {
                        self.sync_requested = true;
                    }
                }
                if version.is_some() && version != self.base_version {
                    self.remote_changed = true;
                }
            }
            Err(e) if is_offline(&e) => self.status = SyncStatus::Offline,
            Err(_) => {}
        }
    }

    /// "Continue" for a KDBX 3 database: from now on it's saved as KDBX 4.1.
    fn accept_kdbx4(&mut self) {
        sync::upgrade(&mut self.db);
        self.format_pending = false;
        self.cleanup_bin();
    }

    /// Replace the database with the synced version (the database didn't
    /// change during the sync, so nothing is lost).
    fn adopt(&mut self, db: Database) {
        self.db = db;
        // Other apps may save in an older format; this one always saves 4.1.
        sync::upgrade(&mut self.db);
        self.remote_changed = false;
        self.merge_postponed = false;
        if self.db.group(self.view.group).is_none() {
            self.view.group = ops::first_group(&self.db);
        }
        if let Some(editor) = &self.editor
            && !editor.is_dirty()
            && let Some(id) = editor.id()
        {
            self.editor = Editor::open(&self.db, id);
        }
        self.undo = None;
        self.cleanup_bin();
    }

    fn save_edit(&mut self) {
        let Some(editor) = self.editor.take() else { return };
        // One of the app's own templates is written into the Templates group
        // when first used.
        if let Some(t) = editor.unsaved_template()
            && let Err(e) = templates::create(&mut self.db, t)
        {
            self.notify(format!("Couldn't add the template: {e}"));
        }
        let id = match editor.target {
            Target::Existing(id) => {
                if editor.fields_changed()
                    && let Some(mut entry) = self.db.entry_mut(id)
                {
                    // edit_tracking stores the previous version in the entry's history.
                    entry.edit_tracking(|e| {
                        editor.current.apply(e);
                        editor.current.apply_extras(&mut e.as_mut());
                        e.times.last_modification = Some(Times::now());
                    });
                }
                if editor.group_changed() && ops::move_entry(&mut self.db, id, editor.group).is_ok() {
                    self.view.group = editor.group;
                }
                id
            }
            Target::New => {
                let Ok(id) = ops::new_entry(&mut self.db, editor.group) else { return };
                if let Some(mut entry) = self.db.entry_mut(id) {
                    entry.edit(|e| {
                        editor.current.apply(e);
                        editor.current.apply_extras(e);
                    });
                }
                self.view.group = editor.group;
                id
            }
        };
        self.view.cursor = Some(id);
        self.changed();
    }

    fn delete_entry(&mut self, id: EntryId) {
        if ops::entry_in_bin(&self.db, id) || ops::bin_id(&self.db).is_none() && self.db.meta.recyclebin_enabled == Some(false) {
            self.confirm = Some(Confirm::DeleteEntry(id));
            return;
        }
        let title = self.db.entry(id).map(|e| title_of(&e)).unwrap_or_default();
        match ops::delete_entry(&mut self.db, id) {
            Ok(Deleted::ToBin { previous }) => {
                self.undo = Some(Undo { text: format!("Moved \"{title}\" to the Recycle Bin."), item: UndoItem::Entry(id), previous, since: Instant::now() });
                self.editor = None;
                self.changed();
            }
            Ok(Deleted::Permanently) => {
                self.editor = None;
                self.changed();
            }
            Err(e) => self.notify(format!("Couldn't delete: {e}")),
        }
    }

    fn delete_group(&mut self, id: GroupId) {
        if ops::group_in_bin(&self.db, id) {
            self.confirm = Some(Confirm::DeleteGroup(id));
            return;
        }
        let name = self.db.group(id).map(|g| g.name.clone()).unwrap_or_default();
        match ops::delete_group(&mut self.db, id) {
            Ok(Deleted::ToBin { previous }) => {
                self.undo = Some(Undo { text: format!("Moved the group \"{name}\" to the Recycle Bin."), item: UndoItem::Group(id), previous, since: Instant::now() });
                if ops::group_in_bin(&self.db, self.view.group) {
                    self.view.group = previous;
                }
                self.changed();
            }
            Ok(Deleted::Permanently) => self.changed(),
            Err(e) => self.notify(format!("Couldn't delete: {e}")),
        }
    }

    fn undo_delete(&mut self) {
        let Some(undo) = self.undo.take() else { return };
        let result = match undo.item {
            UndoItem::Entry(id) => ops::move_entry(&mut self.db, id, undo.previous),
            UndoItem::Group(id) => ops::move_group(&mut self.db, id, undo.previous),
        };
        if result.is_ok() {
            self.changed();
        }
    }

    fn open_generator(&mut self, for_field: bool) {
        self.generator = Some((GeneratorDialog::new(self.generator_settings.clone(), for_field), for_field));
    }

    // --- UI ---------------------------------------------------------------------

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<VaultAction> {
        let mut action = None;
        let busy = self.is_syncing();
        self.view.busy = busy;
        let editing = self.editor.is_some();
        let dirty_edit = self.editor.as_ref().is_some_and(Editor::is_dirty);
        // Keys typed into a dialog must not reach the list behind it (Delete!).
        let dialog_open = self.confirm.is_some()
            || self.settings_open
            || self.master_dialog.is_some()
            || self.db_settings.is_some()
            || self.generator.is_some()
            || self.group_dialog.is_some();

        // Back (mouse button / Alt+Left): from an earlier version to the entry
        // page, leave the entry page, or clear the search.
        if !dialog_open && ui_kit::back_pressed(ui.ctx()) && !self.editor.as_mut().is_some_and(Editor::leave_version) {
            match &self.editor {
                Some(e) if e.is_dirty() => self.confirm = Some(Confirm::DiscardEdit),
                Some(_) => self.editor = None,
                None => self.view.search.clear(),
            }
        }

        // F5 / Ctrl+S (outside the entry page): sync now.
        let (f5, ctrl_s) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::NONE, egui::Key::F5),
                !editing && i.consume_key(egui::Modifiers::COMMAND, egui::Key::S),
            )
        });
        if f5 || ctrl_s {
            self.request_sync();
        }

        egui::Panel::top("vault_bar").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let accent = ui_kit::accent(ui);
                ui.label(ui_kit::icon(ic::ICON_LOCK_OPEN, 20.0, accent));
                let place = if self.source.is_drive() { "Cloud" } else { "This computer" };
                ui.strong(self.source.display_name()).on_hover_text(format!("{place} · {} · {}", self.source.location(), self.source.name()));
                ui.weak(format!("{} entries", self.db.num_entries()));
                ui.add_space(12.0);
                self.sync_status_ui(ui);

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(a) = self.app_menu(ui) {
                        action = Some(a);
                    }
                    if ui.button(ui_kit::labeled(ic::ICON_LOCK, "Lock")).on_hover_text("Ctrl+L").clicked()
                        && let Some(a) = self.leave(VaultAction::Lock)
                    {
                        action = Some(a);
                    }
                    let view = &mut self.view;
                    let search = ui_kit::edit_menu(
                        ui.add_enabled(
                            !editing,
                            egui::TextEdit::singleline(&mut view.search)
                                .hint_text("Search all entries  (Ctrl+F)")
                                .desired_width(260.0),
                        ),
                        false,
                    );
                    let ctrl_f = ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::F));
                    if !editing && (view.focus_search || ctrl_f) {
                        search.request_focus();
                        view.focus_search = false;
                    }
                    if search.changed() {
                        view.cursor = None;
                    }
                    let c = ui.visuals().weak_text_color();
                    ui.label(ui_kit::icon(ic::ICON_SEARCH, 20.0, c));
                });
            });
            ui.add_space(4.0);
        });
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::L))
            && let Some(a) = self.leave(VaultAction::Lock)
        {
            action = Some(a);
        }

        self.banners(ui);

        let choices = ops::group_choices(&self.db);
        let mut tree_action = None;
        egui::Panel::left("groups")
            .resizable(true)
            .default_size(230.0)
            .min_size(140.0)
            .show(ui, |ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.weak("Groups");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let parent = self.db.root().id();
                        // A real (framed) button, so it reads as something to click.
                        let button = egui::Button::new(ui_kit::labeled(ic::ICON_CREATE_NEW_FOLDER, "New"));
                        let add = ui
                            .add_enabled(!dirty_edit && !busy, button)
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("New group (right-click a group for one inside it)")
                            .on_disabled_hover_text(if busy { "Still saving…" } else { "Not while an entry has unsaved edits" });
                        if add.clicked() {
                            tree_action = Some(TreeAction::NewGroup { parent });
                        }
                    });
                });
                ui.separator();
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                    // Don't lose edits by wandering off to another group.
                    ui.add_enabled_ui(!dirty_edit, |ui| {
                        let root = self.db.root().id();
                        let special = [ops::bin_id(&self.db), ops::templates_id(&self.db)];
                        let (last, first): (Vec<GroupId>, Vec<GroupId>) =
                            ops::sorted_children(&self.db, root).into_iter().partition(|g| special.contains(&Some(*g)));
                        for child in first {
                            if let Some(a) = group_tree(ui, &self.db, child, 0, &mut self.view, &choices, &mut self.icons) {
                                tree_action = Some(a);
                            }
                        }
                        let editing = self.editor.as_ref().and_then(Editor::id);
                        for id in sorted_entries(&self.db, root) {
                            if let Some(a) = tree_entry(ui, &self.db, id, editing == Some(id), &choices, &mut self.icons, busy) {
                                tree_action = Some(TreeAction::Entry(a));
                            }
                        }
                        for child in last {
                            if let Some(a) = group_tree(ui, &self.db, child, 0, &mut self.view, &choices, &mut self.icons) {
                                tree_action = Some(a);
                            }
                        }
                    });
                });
            });
        let mut list_action = None;
        // Changes wait for a running save or sync (the menus are dimmed).
        if busy && matches!(tree_action, Some(TreeAction::Move { .. } | TreeAction::Delete(_) | TreeAction::EmptyBin | TreeAction::Icon(..))) {
            tree_action = None;
        }
        match tree_action {
            Some(TreeAction::Selected) => self.editor = None,
            Some(TreeAction::Entry(a)) => {
                // An entry in the root, shown in the tree.
                if matches!(a, ListAction::Open(_)) {
                    self.view.group = self.db.root().id();
                    self.view.search.clear();
                }
                list_action = Some(a);
            }
            Some(TreeAction::NewGroup { parent }) => {
                self.view.expanded.insert(parent);
                self.group_dialog = Some(GroupDialog { target: GroupTarget::New { parent }, name: String::new() });
            }
            Some(TreeAction::Rename(id)) => {
                let name = self.db.group(id).map(|g| g.name.clone()).unwrap_or_default();
                self.group_dialog = Some(GroupDialog { target: GroupTarget::Rename(id), name });
            }
            Some(TreeAction::Move { group, to }) => {
                match ops::move_group(&mut self.db, group, to) {
                    Ok(()) => {
                        self.view.expanded.insert(to);
                        self.changed();
                    }
                    Err(e) => self.notify(format!("Couldn't move the group: {e}")),
                }
            }
            Some(TreeAction::Delete(id)) => self.delete_group(id),
            Some(TreeAction::EmptyBin) => self.confirm = Some(Confirm::EmptyBin),
            Some(TreeAction::Icon(id, choice)) => {
                let icon = match choice {
                    Choice::Default => Some(None),
                    Choice::Icon(icon) => Some(Some(icon)),
                    Choice::ImageFile => {
                        self.icon_for_group = Some(id);
                        action = Some(VaultAction::PickIconImage);
                        None
                    }
                };
                if let Some(icon) = icon {
                    match ops::set_group_icon(&mut self.db, id, icon) {
                        Ok(()) => self.changed(),
                        Err(e) => self.notify(format!("Couldn't change the icon: {e}")),
                    }
                }
            }
            None => {}
        }

        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(editor) = &mut self.editor {
                match editor.ui(ui, &self.db, &mut self.icons, busy) {
                    Some(EditorAction::Back) if editor.is_dirty() => self.confirm = Some(Confirm::DiscardEdit),
                    Some(EditorAction::Back) => self.editor = None,
                    Some(EditorAction::Save | EditorAction::Delete) if busy => {}
                    Some(EditorAction::Save) => self.save_edit(),
                    Some(EditorAction::Delete) => {
                        if let Some(id) = editor.id() {
                            self.delete_entry(id);
                        }
                    }
                    Some(EditorAction::Generate) => self.open_generator(true),
                    Some(EditorAction::Copy { what, value }) => action = Some(VaultAction::Copy { what, value }),
                    Some(EditorAction::OpenUrl(url)) => action = Some(VaultAction::OpenUrl(url)),
                    Some(EditorAction::AddAttachment) => action = Some(VaultAction::PickAttachment),
                    Some(EditorAction::SaveAttachment { name, data }) => action = Some(VaultAction::SaveAttachment { name, data }),
                    Some(EditorAction::OpenAttachment { name, data }) => action = Some(VaultAction::OpenAttachment { name, data }),
                    Some(EditorAction::PickIconImage) => {
                        self.icon_for_group = None;
                        action = Some(VaultAction::PickIconImage);
                    }
                    None => {}
                }
            } else {
                list_action = list_action.take().or(entry_list(ui, &self.db, &mut self.view, &choices, !dialog_open, &mut self.icons));
            }
        });
        if let Some(a) = self.list_action(list_action) {
            action = Some(a);
        }

        if let Some(a) = self.confirm_ui(ui.ctx()) {
            action = Some(a);
        }
        if let Some(a) = self.settings_ui(ui.ctx()) {
            action = Some(a);
        }
        self.db_settings_ui(ui.ctx());
        if let Some(a) = self.master_dialog_ui(ui.ctx()) {
            action = Some(a);
        }
        if let Some(a) = self.generator_ui(ui.ctx()) {
            action = Some(a);
        }
        self.group_dialog_ui(ui.ctx());
        action
    }

    /// Carry out what the entry list (or an entry in the tree) asked for.
    fn list_action(&mut self, action: Option<ListAction>) -> Option<VaultAction> {
        let action = action?;
        // Changes wait for a running save or sync (the menus are dimmed; this
        // covers keys, e.g. Delete).
        let changes = matches!(action, ListAction::Duplicate(_) | ListAction::Move { .. } | ListAction::Delete(_) | ListAction::DeleteNow(_));
        if changes && self.is_syncing() {
            return None;
        }
        match action {
            ListAction::Open(id) => {
                self.view.cursor = Some(id);
                self.editor = Editor::open(&self.db, id);
            }
            ListAction::NewEntry => self.editor = Some(Editor::new_entry(self.view.group, &self.generator_settings)),
            ListAction::Copy { what, value } => return Some(VaultAction::Copy { what, value }),
            ListAction::OpenUrl(url) => return Some(VaultAction::OpenUrl(url)),
            ListAction::Duplicate(id) => {
                if let Ok(copy) = ops::duplicate_entry(&mut self.db, id) {
                    self.view.cursor = Some(copy);
                    self.changed();
                }
            }
            ListAction::Move { entry, to } => {
                if ops::move_entry(&mut self.db, entry, to).is_ok() {
                    self.changed();
                }
            }
            ListAction::Delete(id) => self.delete_entry(id),
            ListAction::DeleteNow(id) => self.confirm = Some(Confirm::DeleteEntryNow(id)),
        }
        None
    }

    fn generator_ui(&mut self, ctx: &egui::Context) -> Option<VaultAction> {
        let (dialog, _) = self.generator.as_mut()?;
        let result = dialog.ui(ctx)?;
        let (dialog, _) = self.generator.take()?;
        let mut action = None;
        if dialog.settings != self.generator_settings {
            self.generator_settings = dialog.settings.clone();
            action = Some(VaultAction::SaveGeneratorSettings(dialog.settings.clone()));
        }
        match result {
            GenAction::Use(password) => {
                if let Some(editor) = &mut self.editor {
                    editor.set_password(password);
                }
            }
            GenAction::Copy(value) => {
                // Keep the dialog open after copying.
                self.generator = Some((dialog, false));
                return Some(VaultAction::Copy { what: "password".into(), value });
            }
            GenAction::Close => {}
        }
        action
    }

    fn group_dialog_ui(&mut self, ctx: &egui::Context) {
        let busy = self.is_syncing();
        let Some(dialog) = &mut self.group_dialog else { return };
        let title = match dialog.target {
            GroupTarget::New { .. } => "New group",
            GroupTarget::Rename(_) => "Rename group",
        };
        let mut done = None;
        let modal = egui::Modal::new(egui::Id::unique("group_dialog")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(title);
            ui.add_space(8.0);
            let edit = ui_kit::edit_menu(ui.add(egui::TextEdit::singleline(&mut dialog.name).hint_text("Name").desired_width(f32::INFINITY)), false);
            edit.request_focus();
            let ok = !dialog.name.trim().is_empty();
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let label = if matches!(dialog.target, GroupTarget::New { .. }) { "Create" } else { "Rename" };
                let ok = ok && !busy;
                if ui.add_enabled(ok, egui::Button::new(label)).on_disabled_hover_text("Still saving…").clicked() || (enter && ok) {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
            });
        });
        if modal.should_close() && done.is_none() {
            done = Some(false);
        }
        let Some(ok) = done else { return };
        let Some(dialog) = self.group_dialog.take() else { return };
        if !ok {
            return;
        }
        match dialog.target {
            GroupTarget::New { parent } => {
                if let Ok(id) = ops::new_group(&mut self.db, parent, &dialog.name) {
                    self.view.group = id;
                    self.editor = None;
                    self.changed();
                }
            }
            GroupTarget::Rename(id) => {
                if ops::rename_group(&mut self.db, id, &dialog.name).is_ok() {
                    self.changed();
                }
            }
        }
    }

    /// What the sync status in the vault bar shows.
    fn bar(&self) -> Bar {
        if self.uploading {
            return Bar::Uploading;
        }
        match &self.status {
            SyncStatus::Running => Bar::Syncing,
            SyncStatus::Saving => Bar::SavingHere,
            SyncStatus::Offline => Bar::Offline { unsynced: self.unsynced },
            SyncStatus::Failed(msg) => Bar::Failed(msg.clone()),
            // Ours not uploaded because the cloud has a version not merged
            // in (the banner asks), or "Not now": say so until merged.
            SyncStatus::Idle if self.remote_changed && (self.merge_postponed || self.unsynced) => {
                Bar::Unmerged { unsynced: self.unsynced, merge_button: self.merge_postponed }
            }
            SyncStatus::Idle if !self.auto_save && self.unsynced => Bar::SaveButton,
            SyncStatus::Idle => Bar::Saved,
        }
    }

    /// Sync status in the vault bar, with a button only when there is something
    /// to do (retry, merge, save). Checking for changes happens by itself (every
    /// 30 s, on window focus); F5 and the ⋮ menu do it at once.
    fn sync_status_ui(&mut self, ui: &mut egui::Ui) {
        let warn = ui.visuals().warn_fg_color;
        let time = self.synced_at.as_deref().and_then(short_time).unwrap_or_default();
        let drive = self.source.is_drive();
        let sync_tip = if drive {
            "Get changes from the cloud and upload yours (F5)"
        } else {
            "Check whether another program changed the file (F5)"
        };
        match self.bar() {
            Bar::Uploading => {
                ui.spinner();
                ui.weak("Uploading to the cloud…");
            }
            Bar::Syncing => {
                ui.spinner();
                ui.weak(if drive { "Syncing…" } else { "Saving…" });
            }
            Bar::SavingHere => {
                ui.spinner();
                ui.weak(format!("Saving, not to {} yet…", self.source.place())).on_hover_text(
                    "Your changes are stored (encrypted) on this computer first; they go out with the next sync or merge.",
                );
            }
            Bar::Offline { unsynced } => {
                ui.label(ui_kit::icon(ic::ICON_CLOUD_OFF, 18.0, warn));
                let text = if unsynced { "Offline · Changes kept on this computer" } else { "Offline" };
                ui.colored_label(warn, text)
                    .on_hover_text("Changes are stored (encrypted) on this computer and uploaded when you're back online.");
                if ui.button(ui_kit::labeled(ic::ICON_SYNC, "Retry")).on_hover_text(sync_tip).clicked() {
                    self.request_sync();
                }
            }
            Bar::Failed(msg) => {
                ui.label(ui_kit::icon(ic::ICON_WARNING, 18.0, warn));
                ui.colored_label(warn, "Couldn't save").on_hover_text(msg.as_str());
                if ui.button(ui_kit::labeled(ic::ICON_SYNC, "Retry")).on_hover_text(msg.as_str()).clicked() {
                    self.request_sync();
                }
            }
            Bar::Unmerged { unsynced, merge_button } => {
                ui.label(ui_kit::icon(ic::ICON_MERGE, 18.0, warn));
                let text = if unsynced {
                    "Not uploaded · Merge needed".to_string()
                } else if drive {
                    "Changed in the cloud".to_string()
                } else {
                    "Changed by another program".to_string()
                };
                ui.colored_label(warn, text).on_hover_text(format!(
                    "{} has a newer version. Until you merge, your changes are kept on this computer only.",
                    if drive { "The cloud" } else { "The file" }
                ));
                // Without "Not now" the banner shows the button.
                if merge_button && self.merge_button(ui, "Merge…") {
                    self.merge_now();
                }
            }
            Bar::SaveButton => {
                let label = format!("Save to {}", if drive { "the cloud" } else { "file" });
                if ui.button(ui_kit::labeled(ic::ICON_CLOUD_UPLOAD, &label)).on_hover_text("Ctrl+S").clicked() {
                    self.request_sync();
                }
            }
            Bar::Saved => {
                let (glyph, saved) = if drive { (ic::ICON_CLOUD_DONE, "Saved to the cloud") } else { (ic::ICON_CHECK_CIRCLE, "Saved") };
                ui.label(ui_kit::icon(glyph, 18.0, ui_kit::OK_COLOR));
                ui.weak(if time.is_empty() { saved.to_string() } else { format!("{saved} {time}") });
            }
        }
    }

    /// A "Merge" button; dimmed while the entry page has unsaved edits.
    fn merge_button(&self, ui: &mut egui::Ui, label: &str) -> bool {
        ui.add_enabled(self.can_merge(), egui::Button::new(ui_kit::labeled(ic::ICON_MERGE, label)))
            .on_disabled_hover_text("Save or undo your edits first")
            .clicked()
    }

    fn banners(&mut self, ui: &mut egui::Ui) {
        // The reason, in full view: a tooltip alone was easy to miss. Stays
        // until a save works (Retry is next to the status in the bar).
        if let SyncStatus::Failed(msg) = &self.status {
            egui::Panel::top("save_failed").show(ui, |ui| {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let warn = ui.visuals().warn_fg_color;
                    ui.label(ui_kit::icon(ic::ICON_WARNING, 20.0, warn));
                    ui.label(format!("Couldn't save: {msg}"));
                });
                ui.add_space(4.0);
            });
        }
        if self.remote_changed && !self.merge_postponed && !self.is_syncing() && !self.format_pending {
            let drive = self.source.is_drive();
            let text = if drive {
                "This database was changed in the cloud, probably from another device."
            } else {
                "The file was changed by another program (e.g. a sync tool)."
            };
            let (mut merge, mut later) = (false, false);
            egui::Panel::top("remote_changed").show(ui, |ui| {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let accent = ui_kit::accent(ui);
                    ui.label(ui_kit::icon(ic::ICON_CLOUD_SYNC, 20.0, accent));
                    ui.label(text);
                    merge = self.merge_button(ui, "Merge");
                    later = ui.button("Not now").on_hover_text("Keep working; your changes stay on this computer until you merge").clicked();
                });
                if self.unsynced {
                    let then = if drive { "uploaded" } else { "written to the file" };
                    ui.weak(format!("Your changes are kept on this computer and {then} when you merge."));
                }
                ui.add_space(4.0);
            });
            if merge {
                self.merge_now();
            } else if later {
                self.merge_postponed = true;
            }
        }
        let busy = self.is_syncing();
        let mut undo = false;
        let mut dismiss_undo = false;
        if let Some(u) = &mut self.undo {
            let panel = egui::Panel::top("vault_undo").show(ui, |ui| {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let c = ui.visuals().weak_text_color();
                    ui.label(ui_kit::icon(ic::ICON_DELETE, 20.0, c));
                    ui.label(u.text.as_str());
                    undo = ui
                        .add_enabled(!busy, egui::Button::new(ui_kit::labeled(ic::ICON_UNDO, "Undo")))
                        .on_disabled_hover_text("Still saving…")
                        .clicked();
                    dismiss_undo = ui.small_button(ic::ICON_CLOSE.rich_text().size(15.0)).clicked();
                });
                ui.add_space(4.0);
            });
            dismiss_undo |= banner_expired(ui.ctx(), &mut u.since, panel.response.contains_pointer());
        }
        if undo {
            self.undo_delete();
        } else if dismiss_undo {
            self.undo = None;
        }
        let mut dismiss = false;
        if let Some(notice) = &self.notice {
            let panel = egui::Panel::top("vault_notice").show(ui, |ui| {
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    let accent = ui_kit::accent(ui);
                    ui.label(ui_kit::icon(ic::ICON_INFO, 20.0, accent));
                    ui.label(notice.as_str());
                    dismiss = ui.small_button(ic::ICON_CLOSE.rich_text().size(15.0)).clicked();
                });
                ui.add_space(4.0);
            });
            if !self.notice_sticky {
                dismiss |= banner_expired(ui.ctx(), &mut self.notice_since, panel.response.contains_pointer());
            }
        }
        if dismiss {
            self.notice = None;
        }
    }

    /// The ⋮ menu.
    fn app_menu(&mut self, ui: &mut egui::Ui) -> Option<VaultAction> {
        let mut action = None;
        ui.menu_button(ic::ICON_MORE_VERT.rich_text().size(20.0), |ui| {
            let sync_label = if self.source.is_drive() { "Sync now" } else { "Check for changes" };
            if ui.button(ui_kit::labeled(ic::ICON_SYNC, sync_label)).clicked() {
                self.request_sync();
                ui.close();
            }
            if ui.button(ui_kit::labeled(ic::ICON_CASINO, "Password generator…")).clicked() {
                self.open_generator(false);
                ui.close();
            }
            ui.separator();
            if ui.button(ui_kit::labeled(ic::ICON_DATABASE, "Database settings…")).clicked() {
                self.db_settings = Some(DbSettingsDialog::new(&self.db));
                ui.close();
            }
            if ui.button(ui_kit::labeled(ic::ICON_PASSWORD, "Change master password…")).clicked() {
                self.master_dialog = Some(MasterDialog { form: KeyForm::new(self.key_file.clone()), error: None });
                ui.close();
            }
            if !self.source.is_drive()
                && self.cloud_signed_in
                && ui
                    .add_enabled(!self.uploading, egui::Button::new(ui_kit::labeled(ic::ICON_CLOUD_UPLOAD, "Upload to the cloud…")))
                    .on_hover_text("Keep this database in the cloud from now on, synced with your other devices")
                    .clicked()
            {
                self.confirm = Some(Confirm::Upload);
                ui.close();
            }
            ui.separator();
            if ui.button(ui_kit::labeled(ic::ICON_SETTINGS, "Settings…")).clicked() {
                self.settings_open = true;
                ui.close();
            }
            ui.separator();
            if ui.button(ui_kit::labeled(ic::ICON_LOCK, "Lock")).clicked() {
                action = self.leave(VaultAction::Lock);
                ui.close();
            }
            if ui.button(ui_kit::labeled(ic::ICON_CLOSE, "Close database")).on_hover_text("Lock it and go back to the start screen").clicked() {
                action = self.leave(VaultAction::Close);
                ui.close();
            }
        });
        action
    }

    fn settings_ui(&mut self, ctx: &egui::Context) -> Option<VaultAction> {
        if !self.settings_open {
            return None;
        }
        let mut action = None;
        let mut auto_save = self.auto_save;
        let (mut minutes, mut with_screen) = (self.lock_after_minutes, self.lock_with_screen);
        let modal = egui::Modal::new(egui::Id::unique("vault_settings")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading("Settings");
            ui.weak("For this computer. Database settings are in the ⋮ menu.");
            ui.add_space(10.0);
            ui_kit::dialog_body(ui, |ui| {
                ui.checkbox(&mut auto_save, "Save automatically");
                ui.weak(if auto_save {
                    "Every change is saved right away (to the cloud or the file)."
                } else {
                    "Changes are kept (encrypted) on this computer until you click \"Save\"."
                });
                ui.add_space(12.0);
                ui.separator();
                ui.strong("Locking");
                ui.horizontal(|ui| {
                    let mut on = minutes > 0;
                    let mut m = if minutes > 0 { minutes } else { 10 };
                    ui.checkbox(&mut on, "Lock after")
                        .on_hover_text("Without using this app (mouse or keyboard) for that long.");
                    ui.add_enabled(on, egui::DragValue::new(&mut m).range(1..=240));
                    ui.label("minutes without use");
                    minutes = if on { m } else { 0 };
                });
                ui.checkbox(&mut with_screen, "Lock when the screen locks or the computer goes to sleep");
                ui.weak("Unsaved edits on an entry page are never thrown away: locking then waits until you save or go back.");
            });
            ui.add_space(12.0);
            if ui.button("Close").clicked() {
                self.settings_open = false;
            }
        });
        if modal.should_close() {
            self.settings_open = false;
        }
        if auto_save != self.auto_save {
            self.auto_save = auto_save;
            action = Some(VaultAction::SetAutoSave(auto_save));
            if auto_save && self.unsynced && !self.remote_changed {
                self.request_sync();
            }
        }
        if (minutes, with_screen) != (self.lock_after_minutes, self.lock_with_screen) {
            self.lock_after_minutes = minutes;
            self.lock_with_screen = with_screen;
            action = Some(VaultAction::SetLockSettings { after_minutes: minutes, with_screen });
        }
        action
    }

    fn master_dialog_ui(&mut self, ctx: &egui::Context) -> Option<VaultAction> {
        let saving = self.is_syncing();
        let dialog = self.master_dialog.as_mut()?;
        let mut action = None;
        let mut done = None;
        let modal = egui::Modal::new(egui::Id::unique("master_password")).show(ctx, |ui| {
            ui.set_width(480.0);
            ui.horizontal(|ui| {
                let accent = ui_kit::accent(ui);
                ui.label(ui_kit::icon(ic::ICON_PASSWORD, 26.0, accent));
                ui.heading("Change master password");
            });
            ui_kit::dialog_body(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(
                            "Your other devices will ask for the new password the next time they open the \
                             database (after it has synced).",
                        )
                        .weak(),
                    )
                    .wrap(),
                );
                ui.add_space(8.0);
                if let Some(KeyFormAction::PickKeyFile) = dialog.form.ui(ui) {
                    action = Some(VaultAction::PickKeyFile);
                }
                if let Some(err) = &dialog.error {
                    ui_kit::status(ui, ui_kit::Status::Problem, err);
                }
            });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let problem = dialog.form.problem();
                if ui.add_enabled(problem.is_none() && !saving, egui::Button::new("Change")).on_disabled_hover_text("Still saving…").clicked() {
                    done = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    done = Some(false);
                }
                if let Some(p) = problem {
                    ui.weak(p);
                }
            });
        });
        if modal.should_close() && done.is_none() {
            done = Some(false);
        }
        match done {
            Some(true) => match dialog.form.key() {
                Ok(key) => {
                    let key_file = dialog.form.key_file.clone();
                    self.master_dialog = None;
                    // Until it's uploaded, the other side still has the old key.
                    let old = std::mem::replace(&mut self.key, key);
                    self.previous_key.get_or_insert(old);
                    self.key_file = key_file;
                    self.db.meta.master_key_changed = Some(Times::now());
                    self.changed();
                    self.notify("Master password changed.");
                }
                Err(e) => dialog.error = Some(Hint::from_error(&e).message),
            },
            Some(false) => self.master_dialog = None,
            None => {}
        }
        action
    }

    fn db_settings_ui(&mut self, ctx: &egui::Context) {
        let saving = self.is_syncing();
        let Some(dialog) = &mut self.db_settings else { return };
        match dialog.ui(ctx, &mut self.db, saving) {
            Some(DbSettingsAction::Tune(kdf, target)) => self.tune_request = Some((kdf, target)),
            Some(DbSettingsAction::Saved { retention_changed }) => {
                self.db_settings = None;
                self.changed();
                if retention_changed {
                    self.cleanup_bin();
                }
            }
            Some(DbSettingsAction::Close) => self.db_settings = None,
            None => {}
        }
    }

    fn confirm_ui(&mut self, ctx: &egui::Context) -> Option<VaultAction> {
        let confirm = self.confirm?;
        let (busy, can_merge) = (self.is_syncing(), self.can_merge());
        let version = sync::version_name(&self.db);
        let place = self.source.place();
        let not_saved = format!("They couldn't be saved, neither to {place} nor on this computer.");
        let entry_title = |id| self.db.entry(id).map(|e| title_of(&e)).unwrap_or_default();
        // (title, text, yes, no, optional third answer)
        let (title, body, yes, no, third): (String, String, &str, &str, Option<&str>) = match confirm {
            Confirm::Discard(leave) => {
                let verb = leave.verb();
                let title = format!("{}{} and discard your latest changes?", verb[..1].to_uppercase(), &verb[1..]);
                let yes = match leave {
                    Leave::Lock => "Discard and lock",
                    Leave::Close => "Discard and close",
                    Leave::Quit => "Discard and quit",
                };
                (title, not_saved, yes, "Cancel", None)
            }
            Confirm::DiscardEdit => (
                "Discard your changes to this entry?".into(),
                "You edited this entry but didn't save it.".into(),
                "Discard",
                "Keep editing",
                None,
            ),
            Confirm::DeleteEntry(id) => (
                format!("Delete \"{}\" permanently?", entry_title(id)),
                "It's in the Recycle Bin already, so it will be gone for good (on your other devices too, once they sync).".into(),
                "Delete permanently",
                "Cancel",
                None,
            ),
            Confirm::DeleteEntryNow(id) => (
                format!("Delete \"{}\" permanently?", entry_title(id)),
                "It skips the Recycle Bin and will be gone for good (on your other devices too, once they sync).".into(),
                "Delete permanently",
                "Cancel",
                None,
            ),
            Confirm::DeleteGroup(id) => (
                format!("Delete the group \"{}\" permanently?", self.db.group(id).map(|g| g.name.clone()).unwrap_or_default()),
                "The group and everything in it will be gone for good (on your other devices too, once they sync).".into(),
                "Delete permanently",
                "Cancel",
                None,
            ),
            Confirm::EmptyBin => (
                "Empty the Recycle Bin?".into(),
                "Everything in it will be deleted for good (on your other devices too, once they sync).".into(),
                "Empty Recycle Bin",
                "Cancel",
                None,
            ),
            Confirm::Kdbx3 => (
                format!("This database is in the {version} format"),
                "Ithildin saves it in the KDBX 4.1 format, which KeePass 2.48+, KeePassXC and \
                 Keepass2Android open as well; older apps can't. Its encryption settings stay as they are."
                    .into(),
                "Continue",
                "Cancel",
                None,
            ),
            Confirm::LeaveUnmerged(leave) => (
                format!("Merge before you {}?", leave.verb()),
                format!(
                    "Your changes aren't in {place} yet, and {place} has a newer version. If you don't \
                     merge now, your changes stay (encrypted) on this computer and you're asked again next time."
                ),
                match leave {
                    Leave::Lock => "Merge and lock",
                    Leave::Close => "Merge and close",
                    Leave::Quit => "Merge and quit",
                },
                "Cancel",
                Some(match leave {
                    Leave::Lock => "Lock without merging",
                    Leave::Close => "Close without merging",
                    Leave::Quit => "Quit without merging",
                }),
            ),
            Confirm::Upload => (
                "Upload this database to the cloud?".into(),
                format!(
                    "A copy is uploaded to your cloud storage (Google Drive, top folder) as \"{}\"; \
                     you can move it there later. From then on it's opened from the cloud and synced; \
                     the file on this computer stays where it is but is no longer updated.",
                    self.source.name()
                ),
                "Upload",
                "Cancel",
                None,
            ),
        };
        #[derive(PartialEq)]
        enum Answer {
            Yes,
            No,
            Third,
        }
        let mut answer = None;
        let modal = egui::Modal::new(egui::Id::unique("vault_confirm")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.horizontal(|ui| {
                let color = if matches!(confirm, Confirm::LeaveUnmerged(_) | Confirm::Upload) { ui_kit::accent(ui) } else { ui.visuals().warn_fg_color };
                let glyph = match confirm {
                    Confirm::LeaveUnmerged(_) => ic::ICON_MERGE,
                    Confirm::Upload => ic::ICON_CLOUD_UPLOAD,
                    _ => ic::ICON_WARNING,
                };
                ui.label(ui_kit::icon(glyph, 26.0, color));
                ui.heading(title.as_str());
            });
            ui.add_space(6.0);
            ui.add(egui::Label::new(body.as_str()).wrap());
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                // Answers that change the database wait for a running save or sync.
                let changes = matches!(
                    confirm,
                    Confirm::DeleteEntry(_) | Confirm::DeleteEntryNow(_) | Confirm::DeleteGroup(_) | Confirm::EmptyBin | Confirm::Upload
                );
                let merges = matches!(confirm, Confirm::LeaveUnmerged(_));
                let enabled = !(changes && busy) && !(merges && !can_merge);
                if ui.add_enabled(enabled, egui::Button::new(yes)).on_disabled_hover_text("Still saving…").clicked() {
                    answer = Some(Answer::Yes);
                }
                if let Some(third) = third
                    && ui.button(third).clicked()
                {
                    answer = Some(Answer::Third);
                }
                if ui.button(no).clicked() {
                    answer = Some(Answer::No);
                }
            });
        });
        if modal.should_close() && answer.is_none() {
            answer = Some(Answer::No); // Escape or click outside
        }
        let answer = answer?;
        self.confirm = None;
        match (confirm, answer) {
            (Confirm::Discard(leave), Answer::Yes) => Some(leave.action()),
            (Confirm::DiscardEdit, Answer::Yes) => {
                self.editor = None;
                None
            }
            (Confirm::Kdbx3, Answer::Yes) => {
                self.accept_kdbx4();
                None
            }
            (Confirm::Kdbx3, _) => Some(VaultAction::Close),
            (Confirm::LeaveUnmerged(leave), Answer::Yes) => {
                self.after_save = Some(leave.action());
                self.merge_now();
                None
            }
            // Changes stay in the offline copy (marked as not uploaded).
            (Confirm::LeaveUnmerged(leave), Answer::Third) => Some(leave.action()),
            (Confirm::Upload, Answer::Yes) => {
                self.uploading = true;
                Some(VaultAction::Upload {
                    db: Box::new(self.db.clone()),
                    key: self.key.clone(),
                    name: self.source.name(),
                })
            }
            (Confirm::DeleteEntry(id), Answer::Yes) => {
                if ops::delete_entry(&mut self.db, id).is_ok() {
                    self.editor = None;
                    self.changed();
                }
                None
            }
            (Confirm::DeleteEntryNow(id), Answer::Yes) => {
                if ops::delete_entry_now(&mut self.db, id).is_ok() {
                    self.editor = None;
                    self.changed();
                }
                None
            }
            (Confirm::DeleteGroup(id), Answer::Yes) => {
                if ops::delete_group(&mut self.db, id).is_ok() {
                    if self.db.group(self.view.group).is_none() {
                        self.view.group = ops::bin_id(&self.db).unwrap_or(self.db.root().id());
                    }
                    self.changed();
                }
                None
            }
            (Confirm::EmptyBin, Answer::Yes) => {
                if ops::empty_bin(&mut self.db) > 0 {
                    self.changed();
                }
                None
            }
            _ => {
                self.after_save = None;
                None
            }
        }
    }
}


/// "2026-11-13T12:03:44+01:00" → "12:03" (today) or "13 Nov 12:03".
fn short_time(rfc3339: &str) -> Option<String> {
    let t = chrono::DateTime::parse_from_rfc3339(rfc3339).ok()?.with_timezone(&chrono::Local);
    let today = chrono::Local::now().date_naive();
    Some(if t.date_naive() == today { t.format("%H:%M").to_string() } else { t.format("%-d %b %H:%M").to_string() })
}

/// What happened in the group tree.
enum TreeAction {
    /// A group was selected (closes the entry page).
    Selected,
    /// Something done to an entry shown in the tree (entries directly in the root).
    Entry(ListAction),
    NewGroup { parent: GroupId },
    Rename(GroupId),
    Move { group: GroupId, to: GroupId },
    Delete(GroupId),
    EmptyBin,
    /// Picked in the group's "Change icon" menu.
    Icon(GroupId, Choice),
}

/// The entries of a group, A–Z by title.
fn sorted_entries(db: &Database, group: GroupId) -> Vec<EntryId> {
    let Some(g) = db.group(group) else { return vec![] };
    let mut entries: Vec<(String, EntryId)> = g.entries().map(|e| (title_of(&e).to_lowercase(), e.id())).collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    entries.into_iter().map(|(_, id)| id).collect()
}

/// An entry shown in the tree (only entries directly in the root): its icon
/// and title; click opens it, right-click has the entry menu.
fn tree_entry(ui: &mut egui::Ui, db: &Database, id: EntryId, open: bool, choices: &[(GroupId, String, usize)], icons: &mut IconCache, busy: bool) -> Option<ListAction> {
    let (title, expired) = db.entry(id).map(|e| (title_of(&e), editor::is_expired(&e)))?;
    let mut action = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.add_space(18.0);
        entry_pic(ui, icons, db, Some(id)).show(ui, 18.0);
        let label = if expired {
            let warn = ui.visuals().warn_fg_color;
            ui.selectable_label(open, egui::RichText::new(title).color(warn)).on_hover_text("Expired")
        } else {
            ui.selectable_label(open, title)
        };
        if label.clicked() {
            action = Some(ListAction::Open(id));
        }
        label.context_menu(|ui| {
            if let Some(a) = entry_menu(ui, db, id, choices, busy) {
                action = Some(a);
            }
        });
    });
    action
}

const TEMPLATES_HINT: &str = "Templates for new entries; not used as real entries.";

/// The picture of an entry (its icon; a key if it has none).
fn entry_pic(ui: &egui::Ui, icons: &mut IconCache, db: &Database, id: Option<EntryId>) -> Pic {
    let fallback = Pic::Symbol(ic::ICON_KEY, ui_kit::accent(ui));
    let Some(e) = id.and_then(|id| db.entry(id)) else { return fallback };
    icons.pic(ui.ctx(), db, e.icon(), fallback)
}

fn group_tree(
    ui: &mut egui::Ui,
    db: &Database,
    id: GroupId,
    depth: usize,
    view: &mut View,
    choices: &[(GroupId, String, usize)],
    icons: &mut IconCache,
) -> Option<TreeAction> {
    let group = db.group(id)?;
    let children = ops::sorted_children(db, id);
    let bin = ops::bin_id(db);
    let templates = ops::templates_id(db);
    let expanded = view.expanded.contains(&id);
    let count = group.entries().count();
    let is_root = id == db.root().id();
    let is_bin = bin == Some(id);
    let is_templates = templates == Some(id);
    let in_bin = ops::group_in_bin(db, id);
    let busy = view.busy;
    let mut action = None;

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        ui.add_space(depth as f32 * 14.0);
        if children.is_empty() {
            ui.add_space(18.0);
        } else {
            let arrow = if expanded { ic::ICON_EXPAND_MORE } else { ic::ICON_CHEVRON_RIGHT };
            let c = ui.visuals().weak_text_color();
            let button = egui::Button::new(ui_kit::icon(arrow, 18.0, c)).frame(false).min_size(egui::vec2(18.0, 0.0));
            if ui.add(button).clicked() {
                toggle(&mut view.expanded, id);
            }
        }
        let weak = ui.visuals().weak_text_color();
        let pic = if is_bin {
            Pic::Symbol(ic::ICON_DELETE, weak)
        } else if is_templates {
            Pic::Symbol(ic::ICON_DASHBOARD_CUSTOMIZE, weak)
        } else {
            // KeePass's plain folder (48) follows open/closed; other icons are shown as they are.
            let folder = if expanded && !children.is_empty() { ic::ICON_FOLDER_OPEN } else { ic::ICON_FOLDER };
            match group.icon() {
                None | Some(keepass::db::Icon::BuiltIn(48 | 49)) => Pic::Symbol(folder, FOLDER_COLOR),
                icon => icons.pic(ui.ctx(), db, icon, Pic::Symbol(folder, FOLDER_COLOR)),
            }
        };
        pic.show(ui, 18.0);
        let selected = view.group == id && view.search.trim().is_empty();
        let label = if is_templates {
            let weak = ui.visuals().weak_text_color();
            ui.selectable_label(selected, egui::RichText::new(group.name.as_str()).color(weak))
                .on_hover_text(TEMPLATES_HINT)
        } else {
            ui.selectable_label(selected, group.name.as_str())
        };
        if count > 0 {
            ui.weak(count.to_string());
        }
        if label.clicked() {
            view.group = id;
            view.cursor = None;
            view.search.clear();
            action = Some(TreeAction::Selected);
        }
        if label.double_clicked() && !children.is_empty() {
            toggle(&mut view.expanded, id);
        }
        label.context_menu(|ui| {
            // All of these change the database: they wait for a running save or sync.
            if busy {
                ui.weak("Still saving…");
            }
            ui.add_enabled_ui(!busy, |ui| {
            let mut pick = |a| {
                action = Some(a);
            };
            if is_bin {
                if ui.button(ui_kit::labeled(ic::ICON_DELETE_FOREVER, "Empty Recycle Bin…")).clicked() {
                    pick(TreeAction::EmptyBin);
                    ui.close();
                }
                return;
            }
            if !in_bin && ui.button(ui_kit::labeled(ic::ICON_CREATE_NEW_FOLDER, "New group inside…")).clicked() {
                pick(TreeAction::NewGroup { parent: id });
                ui.close();
            }
            if ui.button(ui_kit::labeled(ic::ICON_DRIVE_FILE_RENAME_OUTLINE, "Rename…")).clicked() {
                pick(TreeAction::Rename(id));
                ui.close();
            }
            if !is_templates {
                ui.menu_button(ui_kit::labeled(ic::ICON_PALETTE, "Change icon"), |ui| {
                    if let Some(choice) = icons::picker(ui, db, icons, group.icon(), None) {
                        pick(TreeAction::Icon(id, choice));
                        ui.close();
                    }
                });
            }
            if !is_root {
                ui.menu_button(ui_kit::labeled(ic::ICON_DRIVE_FILE_MOVE, "Move to"), |ui| {
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        for (to, name, d) in choices {
                            let current = group.parent().is_some_and(|p| p.id() == *to);
                            if *to != id && !current && ui.button(format!("{}{}", "    ".repeat(*d), name)).clicked() {
                                pick(TreeAction::Move { group: id, to: *to });
                                ui.close();
                            }
                        }
                    });
                });
                ui.separator();
                let label = if in_bin { "Delete permanently…" } else { "Delete" };
                if ui.button(ui_kit::labeled(ic::ICON_DELETE, label)).clicked() {
                    pick(TreeAction::Delete(id));
                    ui.close();
                }
            }
            });
        });
    });

    if expanded {
        for child in children {
            if let Some(a) = group_tree(ui, db, child, depth + 1, view, choices, icons) {
                action = Some(a);
            }
        }
    }
    action
}

fn toggle(set: &mut HashSet<GroupId>, id: GroupId) {
    if !set.remove(&id) {
        set.insert(id);
    }
}

struct Row {
    id: EntryId,
    title: String,
    subtitle: String,
    marks: Vec<u32>,
    expired: bool,
}

enum ListAction {
    Open(EntryId),
    NewEntry,
    Copy { what: String, value: String },
    OpenUrl(String),
    Duplicate(EntryId),
    Move { entry: EntryId, to: GroupId },
    Delete(EntryId),
    /// Skip the Recycle Bin (asks first).
    DeleteNow(EntryId),
}

fn entry_list(
    ui: &mut egui::Ui,
    db: &Database,
    view: &mut View,
    choices: &[(GroupId, String, usize)],
    keyboard: bool,
    icons: &mut IconCache,
) -> Option<ListAction> {
    let searching = !view.search.trim().is_empty();
    let in_bin = !searching && ops::group_in_bin(db, view.group);
    let in_templates = !searching && ops::group_in_templates(db, view.group);
    let rows: Vec<Row> = if searching {
        // Search results: best match first; the Recycle Bin and templates are left out.
        let entries: Vec<EntryRef<'_>> = db
            .iter_all_entries()
            .filter(|e| !ops::entry_in_bin(db, e.id()) && !ops::entry_in_templates(db, e.id()))
            .collect();
        fuzzy::rank(entries, &view.search, false, |e| {
            format!("{} {} {}", title_of(e), e.get_username().unwrap_or(""), e.get_url().unwrap_or(""))
        })
        .into_iter()
        .map(|(e, marks)| {
            let title = title_of(&e);
            let title_len = title.chars().count();
            Row {
                id: e.id(),
                subtitle: [group_path(&e), e.get_username().unwrap_or("").to_string()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("  ·  "),
                // Marks are only meaningful for the title part of the haystack.
                marks: marks.into_iter().filter(|&m| (m as usize) < title_len).collect(),
                expired: editor::is_expired(&e),
                title,
            }
        })
        .collect()
    } else {
        // A group: alphabetical.
        let mut rows: Vec<Row> = db
            .group(view.group)
            .map(|g| {
                g.entries()
                    .map(|e| Row {
                        id: e.id(),
                        title: title_of(&e),
                        subtitle: e.get_username().unwrap_or("").to_string(),
                        marks: Vec::new(),
                        expired: editor::is_expired(&e),
                    })
                    .collect()
            })
            .unwrap_or_default();
        rows.sort_by_cached_key(|r| (r.title.to_lowercase(), r.subtitle.to_lowercase()));
        rows
    };

    let mut action = None;
    ui.add_space(6.0);
    // The empty-state text sits in the header row, next to "New entry".
    let empty_text = rows.is_empty().then(|| match (searching, in_bin) {
        (true, _) => "Nothing matches.",
        (false, true) => "The Recycle Bin is empty.",
        (false, false) if view.group == db.root().id() && db.root().groups().next().is_some() => "Choose a group on the left.",
        (false, false) => "No entries in this group yet.",
    });
    ui.horizontal(|ui| {
        if let Some(text) = empty_text {
            ui.weak(text);
        } else if searching {
            ui.strong(format!("{} result(s)", rows.len()));
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !searching && !in_bin {
                let tip = if in_templates { "Ctrl+N" } else { "Ctrl+N · a standard entry, an ID card, a credit card, …" };
                if ui.button(ui_kit::labeled(ic::ICON_ADD, "New entry")).on_hover_text(tip).clicked() {
                    action = Some(ListAction::NewEntry);
                }
            }
            if !rows.is_empty() {
                ui.weak("Click to open · right-click for more");
            }
        });
    });
    if keyboard && !searching && !in_bin && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::N)) {
        action = Some(ListAction::NewEntry);
    }
    if in_templates {
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            let weak = ui.visuals().weak_text_color();
            ui.label(ui_kit::icon(ic::ICON_INFO, 16.0, weak));
            ui.weak(
                "These are templates for new entries, not real entries. Changing one changes the form \
                 for new entries only.",
            );
        });
    }
    ui.add_space(4.0);
    if rows.is_empty() {
        return action;
    }

    // Keyboard: arrows move the highlight, Enter opens it, Delete deletes it.
    let (down, up, enter, delete) = ui.input_mut(|i| {
        (
            keyboard && i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
            keyboard && i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
            keyboard && i.key_pressed(egui::Key::Enter),
            keyboard && i.key_pressed(egui::Key::Delete),
        )
    });
    if down || up {
        let pos = view.cursor.and_then(|id| rows.iter().position(|r| r.id == id));
        let next = match (pos, down) {
            (None, _) => 0,
            (Some(p), true) => (p + 1).min(rows.len() - 1),
            (Some(p), false) => p.saturating_sub(1),
        };
        view.cursor = Some(rows[next].id);
    }
    if enter {
        // In search, Enter opens the highlighted entry or else the best match.
        if let Some(id) = view.cursor.or_else(|| searching.then(|| rows[0].id)) {
            action = Some(ListAction::Open(id));
        }
    }
    if delete
        && !searching
        && let Some(id) = view.cursor
    {
        action = Some(ListAction::Delete(id));
    }

    egui::ScrollArea::vertical().id_salt("entry_list").auto_shrink(false).show(ui, |ui| {
        for row in &rows {
            let mut rich = Rich::new(ui).strong_marked(&row.title, &row.marks);
            if !row.subtitle.is_empty() {
                rich = rich.weak_small(&format!("\n{}", row.subtitle));
            }
            let highlighted = view.cursor == Some(row.id);
            let lead = match entry_pic(ui, icons, db, Some(row.id)) {
                Pic::Symbol(glyph, color) => ui_kit::Lead::Icon(glyph, color),
                Pic::Image(texture) => ui_kit::Lead::Image(texture),
            };
            // Expired: the whole row in the warning colour.
            let (tint, trailing) = if row.expired {
                (Some(ui.visuals().warn_fg_color), Trailing::Warn(ic::ICON_EVENT_BUSY, "Expired"))
            } else {
                (None, Trailing::None)
            };
            let resp = ui_kit::tinted_row(ui, highlighted, tint, Some(lead), rich.build(), trailing);
            if highlighted && (up || down) {
                resp.scroll_to_me(None);
            }
            if resp.clicked() {
                action = Some(ListAction::Open(row.id));
            }
            resp.context_menu(|ui| {
                if let Some(a) = entry_menu(ui, db, row.id, choices, view.busy) {
                    action = Some(a);
                }
            });
        }
    });
    action
}

/// "Copy Number", "Copy CVV", … for an entry made from a template: its
/// fields that hold something, in the template's order, then a username or
/// password the template doesn't have.
fn template_copy_items(ui: &mut egui::Ui, e: &EntryRef<'_>, t: &templates::Template) -> Option<ListAction> {
    let groups = copyable_fields(e, t);
    if groups.is_empty() {
        ui.add_enabled(false, egui::Button::new(ui_kit::labeled(ic::ICON_CONTENT_COPY, "Nothing to copy yet")));
        return None;
    }
    let mut action = None;
    for (i, group) in groups.into_iter().enumerate() {
        if i > 0 {
            ui.separator();
        }
        for (glyph, what, value) in group {
            if ui.button(ui_kit::labeled(glyph, &format!("Copy {what}"))).clicked() {
                action = Some(ListAction::Copy { what, value });
            }
        }
    }
    action
}

/// (icon, label, value) of what [`template_copy_items`] offers, in groups
/// (shown with separators between them): the template's fields (split
/// where the template has a divider), then a username / password the
/// template doesn't have.
fn copyable_fields(e: &EntryRef<'_>, t: &templates::Template) -> Vec<Vec<(ui_kit::MaterialIcon, String, String)>> {
    use templates::Kind;
    let mut groups: Vec<Vec<(ui_kit::MaterialIcon, String, String)>> = vec![vec![]];
    let value = |key: &str| e.get(key).map(str::trim).filter(|v| !v.is_empty()).map(String::from);
    for f in &t.fields {
        if f.kind == Kind::Divider {
            groups.push(vec![]);
            continue;
        }
        let copyable = matches!(f.kind, Kind::Text | Kind::Protected | Kind::Url | Kind::Multiline | Kind::Choice(_));
        if !copyable || f.key == keepass::db::fields::TITLE || f.key == keepass::db::fields::NOTES {
            continue;
        }
        let Some(v) = value(&f.key) else { continue };
        let secret = f.kind == Kind::Protected || e.fields.get(&f.key).is_some_and(|v| v.is_protected());
        let glyph = if secret { ic::ICON_PASSWORD } else { ic::ICON_CONTENT_COPY };
        groups.last_mut().expect("a group").push((glyph, f.label.clone(), v));
    }
    groups.push(vec![]);
    for (key, glyph, label) in [
        (keepass::db::fields::PASSWORD, ic::ICON_PASSWORD, "password"),
        (keepass::db::fields::USERNAME, ic::ICON_PERSON, "username"),
    ] {
        if !t.has(key)
            && let Some(v) = value(key)
        {
            groups.last_mut().expect("a group").push((glyph, label.to_string(), v));
        }
    }
    groups.retain(|g| !g.is_empty());
    groups
}

/// Right-click menu of an entry in the list.
/// `busy`: a save or sync is running; what would change the database is dimmed.
fn entry_menu(ui: &mut egui::Ui, db: &Database, id: EntryId, choices: &[(GroupId, String, usize)], busy: bool) -> Option<ListAction> {
    let e = db.entry(id)?;
    let non_empty = |v: Option<&str>| v.map(str::trim).filter(|v| !v.is_empty()).map(String::from);
    let password = e.get_password().filter(|p| !p.is_empty()).map(String::from);
    let username = non_empty(e.get_username());
    let url = non_empty(e.get_url());
    let parent = e.parent().id();
    let in_bin = ops::entry_in_bin(db, id);

    let mut action = None;
    let item = |ui: &mut egui::Ui, glyph, label: &str, enabled: bool| {
        ui.add_enabled(enabled, egui::Button::new(ui_kit::labeled(glyph, label))).clicked()
    };
    // Copying, then the URL, then the rest, each part with a separator after it.
    let template = templates::link_in(&e.fields).and_then(|uuid| templates::find(db, uuid));
    match &template {
        // Made from a template (ID card, …): copy what it holds, in its order.
        Some(t) => {
            if let Some(a) = template_copy_items(ui, &e, t) {
                action = Some(a);
            }
        }
        None => {
            if item(ui, ic::ICON_PASSWORD, "Copy password", password.is_some()) {
                action = password.map(|value| ListAction::Copy { what: "password".into(), value });
            }
            if item(ui, ic::ICON_PERSON, "Copy username", username.is_some()) {
                action = username.map(|value| ListAction::Copy { what: "username".into(), value });
            }
        }
    }
    ui.separator();
    // A template entry shows the URL part only when there is a URL.
    if template.is_none() || url.is_some() {
        if item(ui, ic::ICON_OPEN_IN_NEW, "Open URL", url.is_some()) {
            action = url.as_deref().map(|u| ListAction::OpenUrl(editor::web_address(u)));
        }
        if item(ui, ic::ICON_LINK, "Copy URL", url.is_some()) {
            action = url.map(|value| ListAction::Copy { what: "URL".into(), value });
        }
        ui.separator();
    }
    if item(ui, ic::ICON_EDIT, "Open / edit", true) {
        action = Some(ListAction::Open(id));
    }
    // What changes the database waits for a running save or sync.
    if busy {
        ui.weak("Still saving…");
    }
    ui.add_enabled_ui(!busy, |ui| {
    if !in_bin && item(ui, ic::ICON_CONTENT_COPY, "Duplicate", true) {
        action = Some(ListAction::Duplicate(id));
    }
    let move_label = if in_bin { "Restore to" } else { "Move to" };
    let move_icon = if in_bin { ic::ICON_RESTORE_FROM_TRASH } else { ic::ICON_DRIVE_FILE_MOVE };
    ui.menu_button(ui_kit::labeled(move_icon, move_label), |ui| {
        egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
            for (to, name, depth) in choices {
                if *to != parent && ui.button(format!("{}{}", "    ".repeat(*depth), name)).clicked() {
                    action = Some(ListAction::Move { entry: id, to: *to });
                    ui.close();
                }
            }
        });
    });
    ui.separator();
    if in_bin {
        if item(ui, ic::ICON_DELETE_FOREVER, "Delete permanently…", true) {
            action = Some(ListAction::Delete(id));
        }
    } else {
        // Hovering "Delete" offers the shortcut past the Recycle Bin.
        let delete = ui.add(egui::Button::new(ui_kit::labeled(ic::ICON_DELETE, "Delete")).right_text(ic::ICON_CHEVRON_RIGHT.rich_text()));
        if delete.clicked() {
            action = Some(ListAction::Delete(id));
        }
        egui::containers::menu::SubMenu::new().show(ui, &delete, |ui| {
            if ui.button(ui_kit::labeled(ic::ICON_DELETE_FOREVER, "Delete permanently…")).on_hover_text("Skip the Recycle Bin").clicked() {
                action = Some(ListAction::DeleteNow(id));
                ui.close();
            }
        });
    }
    });
    if action.is_some() {
        ui.close();
    }
    action
}

fn title_of(e: &EntryRef<'_>) -> String {
    match e.get_title() {
        Some(t) if !t.trim().is_empty() => t.to_string(),
        _ => "(untitled)".to_string(),
    }
}

/// "Internet › Shopping" (root group left out).
fn group_path(e: &EntryRef<'_>) -> String {
    let db = e.database();
    let mut names = Vec::new();
    let mut current = Some(e.parent().id());
    while let Some(id) = current {
        let Some(g) = db.group(id) else { break };
        let parent = g.parent().map(|p| p.id());
        if parent.is_none() {
            break; // root
        }
        names.push(g.name.clone());
        current = parent;
    }
    names.reverse();
    names.join(" › ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
    }

    fn open_bytes(bytes: &[u8], password: &str, key_file: Option<&Path>) -> anyhow::Result<Database> {
        sync::decrypt(bytes, &sync::make_key(password, key_file)?)
    }

    fn message(e: anyhow::Error) -> String {
        Hint::from_error(&e).message
    }

    #[test]
    fn opens_kdbx31_with_password() {
        let db = open_bytes(&fixture("test_db_with_password.kdbx"), "demopass", None).unwrap();
        assert!(db.num_entries() > 0);
        let titles: Vec<String> = db.iter_all_entries().map(|e| title_of(&e)).collect();
        assert!(!titles.is_empty());
    }

    #[test]
    fn wrong_password_is_explained() {
        let e = open_bytes(&fixture("test_db_with_password.kdbx"), "nope", None).unwrap_err();
        assert_eq!(message(e), "Wrong master password or key file.");
    }

    #[test]
    fn empty_key_is_explained() {
        let e = open_bytes(&fixture("test_db_with_password.kdbx"), "", None).unwrap_err();
        assert!(message(e).contains("Enter your master password"));
    }

    #[test]
    fn opens_kdbx4_with_password_and_key_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let key = dir.join("test_db_kdbx4_with_keyfile_v2.keyx");
        let bytes = fixture("test_db_kdbx4_with_keyfile_v2.kdbx");
        open_bytes(&bytes, "demopass", Some(&key)).unwrap();
        assert!(open_bytes(&bytes, "demopass", None).is_err(), "key file must be required");
    }

    #[test]
    fn attachments_and_group_paths() {
        let db = open_bytes(&fixture("test_db_kdbx3_with_attachments.kdbx"), "demopass", None).unwrap();
        let with_attachments = db.iter_all_entries().filter(|e| e.attachments_named().count() > 0).count();
        assert!(with_attachments > 0);
        // Entries directly in the root group have an empty path (root is left out).
        for e in db.iter_all_entries() {
            let path = group_path(&e);
            if e.parent().id() == db.root().id() {
                assert!(path.is_empty());
            }
        }
    }

    fn vault_for(db: Database) -> Vault {
        let opened = Opened {
            db,
            key: sync::make_key("demopass", None).unwrap(),
            base_version: Some("v1".into()),
            dirty: false,
            offline: false,
            remote_changed: false,
            synced_at: None,
        };
        let meta = crate::drive::FileMeta {
            id: "id".into(),
            name: "test.kdbx".into(),
            mime_type: String::new(),
            modified_time: String::new(),
            head_revision_id: None,
            md5_checksum: None,
            parents: vec![],
            trashed: false,
        };
        let prefs = Prefs { auto_save: true, generator: passgen::Settings::default(), lock_after_minutes: 10, lock_with_screen: true };
        Vault::new(opened, Source::Drive(crate::drive::Found { meta, path: vec![] }), None, prefs)
    }

    fn kdbx4() -> Database {
        let mut db = open_bytes(&fixture("test_db_with_password.kdbx"), "demopass", None).unwrap();
        sync::upgrade(&mut db);
        db
    }

    fn requested(vault: &mut Vault) -> Request {
        vault.request_sync();
        vault.poll().expect("a job")
    }

    fn synced(outcome: SyncOutcome) -> anyhow::Result<Synced> {
        Ok(Synced { outcome, version: Some("v2".into()), synced_at: "now".into() })
    }

    #[test]
    fn a_cloud_change_is_asked_about_and_not_now_keeps_changes_local() {
        let mut vault = vault_for(kdbx4());
        vault.changed();
        let Request::Sync(input) = requested(&mut vault) else { panic!("sync") };
        assert!(!input.merge_ok, "a sync may not merge on its own");
        vault.on_synced(synced(SyncOutcome::CloudChanged));
        assert!(vault.remote_changed && !vault.merge_postponed, "the banner asks");
        assert!(!vault.unsaved && vault.unsynced, "kept on this computer, not uploaded");
        // "Not now".
        vault.merge_postponed = true;
        // More edits: only the offline copy, no upload.
        vault.changed();
        vault.due = Some(Instant::now());
        assert!(matches!(vault.poll(), Some(Request::Persist { .. })));
        vault.on_persisted(Ok(()));
        // Locking asks.
        assert!(vault.leave(VaultAction::Lock).is_none());
        assert!(matches!(vault.confirm, Some(Confirm::LeaveUnmerged(Leave::Lock))));
        vault.confirm = None;
        // Not while the entry page has unsaved edits.
        let id = vault.db.iter_all_entries().next().unwrap().id();
        vault.editor = Editor::open(&vault.db, id);
        vault.editor.as_mut().unwrap().current.title.push('!');
        vault.merge_now();
        assert!(vault.poll().is_none(), "Merge is dimmed meanwhile");
        vault.editor = None;
        // "Merge": the next sync may merge.
        vault.merge_now();
        let Some(Request::Sync(input)) = vault.poll() else { panic!("sync") };
        assert!(input.merge_ok && input.dirty);
        let merged = vault.db.clone();
        vault.on_synced(synced(SyncOutcome::Merged { db: Box::new(merged) }));
        assert!(!vault.remote_changed && !vault.merge_postponed && !vault.unsynced);
        assert_eq!(vault.notice.as_deref(), Some("Merged with the latest version from the cloud."));
    }

    /// The phone saved, then an entry was saved here: that save only goes to
    /// the offline copy, and the bar must not claim it reached the cloud.
    #[test]
    fn the_bar_tells_an_edit_kept_here_from_one_in_the_cloud() {
        let mut vault = vault_for(kdbx4());
        assert_eq!(vault.bar(), Bar::Saved);
        // The 30 s check sees the phone's version: the banner asks, nothing of ours waits.
        vault.on_remote_version(Ok(Some("v2".into())));
        assert!(vault.remote_changed && !vault.merge_postponed);
        assert_eq!(vault.bar(), Bar::Saved);

        // Saved an entry: to the offline copy only.
        vault.changed();
        vault.due = Some(Instant::now());
        assert!(matches!(vault.poll(), Some(Request::Persist { .. })));
        assert_eq!(vault.bar(), Bar::SavingHere, "not \"Syncing\"");
        assert!(vault.is_syncing(), "nothing changes meanwhile, as during a sync");
        vault.on_persisted(Ok(()));
        assert_eq!(vault.bar(), Bar::Unmerged { unsynced: true, merge_button: false }, "the banner has the button");

        // "Not now": the bar gets the button.
        vault.merge_postponed = true;
        assert_eq!(vault.bar(), Bar::Unmerged { unsynced: true, merge_button: true });

        // Merge: uploads ours with the phone's.
        vault.merge_now();
        let Some(Request::Sync(input)) = vault.poll() else { panic!("sync") };
        assert!(input.merge_ok && input.dirty);
        assert_eq!(vault.bar(), Bar::Syncing);
        let merged = vault.db.clone();
        vault.on_synced(synced(SyncOutcome::Merged { db: Box::new(merged) }));
        assert_eq!(vault.bar(), Bar::Saved);
    }

    #[test]
    fn the_bar_with_auto_save_off() {
        let mut vault = vault_for(kdbx4());
        vault.auto_save = false;
        vault.changed();
        vault.due = Some(Instant::now());
        assert!(matches!(vault.poll(), Some(Request::Persist { .. })));
        vault.on_persisted(Ok(()));
        assert_eq!(vault.bar(), Bar::SaveButton, "waiting for \"Save to the cloud\"");
        // The cloud changed meanwhile: "Save" couldn't upload without merging.
        vault.on_remote_version(Ok(Some("v2".into())));
        assert_eq!(vault.bar(), Bar::Unmerged { unsynced: true, merge_button: false });
    }

    #[test]
    fn nothing_changes_while_a_sync_runs() {
        let mut vault = vault_for(kdbx4());
        let id = vault.db.iter_all_entries().find(|e| !ops::entry_in_bin(&vault.db, e.id())).unwrap().id();
        vault.changed();
        let Request::Sync(_) = requested(&mut vault) else { panic!("sync") };
        assert!(vault.is_syncing());
        vault.list_action(Some(ListAction::Delete(id)));
        assert!(!ops::entry_in_bin(&vault.db, id), "the Delete key waits too");
        vault.on_synced(synced(SyncOutcome::Pushed));
        vault.list_action(Some(ListAction::Delete(id)));
        assert!(ops::entry_in_bin(&vault.db, id));
    }

    #[test]
    fn new_entry_from_a_template_adds_the_template_once() {
        let mut vault = vault_for(kdbx4());
        let wlan = |db: &Database| templates::choices(db).into_iter().find(|t| t.title == "Wireless LAN").unwrap();
        assert!(wlan(&vault.db).is_unsaved());
        for _ in 0..2 {
            vault.list_action(Some(ListAction::NewEntry));
            let t = wlan(&vault.db);
            let editor = vault.editor.as_mut().unwrap();
            editor.set_kind(&vault.db, Some(&t));
            editor.current.title = "Home".into();
            vault.save_edit();
        }
        let template = wlan(&vault.db);
        assert!(!template.is_unsaved(), "written into the database");
        let link = templates::hex(template.uuid);
        let made: Vec<_> = vault.db.iter_all_entries().filter(|e| e.get(templates::LINK) == Some(link.as_str())).collect();
        assert_eq!(made.len(), 2);
        assert!(made.iter().all(|e| e.get("SSID") == Some("")));
        assert_eq!(vault.db.iter_all_entries().filter(|e| templates::is_template(e)).count(), 1, "not duplicated");
    }

    #[test]
    fn template_entries_offer_their_fields_to_copy() {
        let mut db = kdbx4();
        let t = templates::choices(&db).into_iter().find(|t| t.title == "Credit card").unwrap();
        templates::create(&mut db, &t).unwrap();
        let root = db.root().id();
        let id = ops::new_entry(&mut db, root).unwrap();
        db.entry_mut(id).unwrap().edit(|e| {
            e.set_unprotected(templates::LINK, templates::hex(t.uuid));
            e.set_unprotected("Number", "4111 1111");
            e.set_protected("PIN", "1234");
            e.set_unprotected("Card holder", "");
            e.set_unprotected(keepass::db::fields::USERNAME, "ana");
        });
        let t = templates::find(&db, t.uuid).unwrap();
        let groups: Vec<Vec<(String, String)>> = copyable_fields(&db.entry(id).unwrap(), &t)
            .into_iter()
            .map(|g| g.into_iter().map(|(_, what, value)| (what, value)).collect())
            .collect();
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        let expected = vec![vec![pair("Number", "4111 1111"), pair("PIN", "1234")], vec![pair("username", "ana")]];
        assert_eq!(groups, expected, "in order, empty ones left out, username/password apart");
        assert_eq!(editor::web_address("192.168.1.1"), "http://192.168.1.1");
        assert_eq!(editor::web_address(" https://x.org "), "https://x.org");
    }

    #[test]
    fn auto_lock_never_drops_edits_in_progress() {
        let mut vault = vault_for(kdbx4());
        assert!(matches!(vault.auto_lock(), Some(VaultAction::Lock)), "nothing unsaved: lock");
        let id = vault.db.iter_all_entries().next().unwrap().id();
        vault.editor = Editor::open(&vault.db, id);
        vault.editor.as_mut().unwrap().current.title.push('!');
        assert!(vault.auto_lock().is_none(), "entry page with edits: wait");
        vault.editor = None;
        vault.changed();
        assert!(vault.auto_lock().is_none(), "unsaved change: save first");
        assert!(matches!(vault.after_save, Some(VaultAction::Lock)), "then lock");
    }

    #[test]
    fn new_master_password_keeps_the_old_key_until_synced() {
        let mut vault = vault_for(kdbx4());
        let old = vault.key.clone();
        vault.master_dialog = Some(MasterDialog { form: KeyForm::new(None), error: None });
        let new = sync::make_key("new", None).unwrap();
        // What the dialog does on "Change".
        vault.previous_key.get_or_insert(std::mem::replace(&mut vault.key, new.clone()));
        vault.changed();
        let Request::Sync(input) = requested(&mut vault) else { panic!("sync") };
        assert!(input.previous_key.is_some() && input.dirty);
        let bytes = sync::encrypt(&vault.db, &old).unwrap();
        assert!(sync::decrypt(&bytes, input.previous_key.as_ref().unwrap()).is_ok(), "previous = old key");
        vault.on_synced(synced(SyncOutcome::Pushed));
        assert!(vault.previous_key.is_none(), "uploaded: old key no longer needed");
    }

    #[test]
    fn after_an_upload_the_database_lives_on_drive() {
        let mut vault = vault_for(kdbx4());
        vault.source = Source::Local("/tmp/x.kdbx".into());
        vault.changed();
        let meta = crate::drive::FileMeta {
            id: "new-id".into(),
            name: "x.kdbx".into(),
            mime_type: String::new(),
            modified_time: String::new(),
            head_revision_id: Some("r1".into()),
            md5_checksum: None,
            parents: vec!["root".into()],
            trashed: false,
        };
        let found = crate::drive::Found { meta, path: vec!["My Drive".into()] };
        assert!(vault.on_uploaded(Ok((found, Some("r1".into()), "now".into()))));
        assert!(vault.source.is_drive());
        assert_eq!(vault.base_version.as_deref(), Some("r1"));
        assert!(!vault.unsynced);
        assert!(!vault.has_unsaved());
    }

    fn updated(db: Database) -> anyhow::Result<Synced> {
        synced(SyncOutcome::Updated { db: Box::new(db) })
    }

    fn edit_and_save(vault: &mut Vault) -> Vec<u8> {
        let id = vault.db.iter_all_entries().next().unwrap().id();
        vault.db.entry_mut(id).unwrap().set_unprotected(keepass::db::fields::USERNAME, "edited");
        vault.changed();
        let Request::Sync(input) = vault.sync_request() else { panic!("expected a sync") };
        vault.status = SyncStatus::Idle;
        sync::encrypt(&input.db, &input.key).expect("the database must be writable")
    }

    #[test]
    fn kdbx3_is_asked_about_once_when_opened() {
        let kdbx3 = open_bytes(&fixture("test_db_with_password.kdbx"), "demopass", None).unwrap();
        let mut vault = vault_for(kdbx3.clone());
        assert!(matches!(vault.confirm, Some(Confirm::Kdbx3)));
        vault.request_sync();
        assert!(vault.poll().is_none(), "nothing is saved before the answer");
        vault.confirm = None;
        vault.accept_kdbx4();
        edit_and_save(&mut vault);
        // The phone saved it as KDBX 3.1 again: taken over and saved as 4.1 without asking.
        vault.on_synced(updated(kdbx3));
        edit_and_save(&mut vault);
        assert!(vault.confirm.is_none(), "no second question");
    }

    #[test]
    fn kdbx4_is_saved_as_41_without_asking() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_db_with_password.kdbx");
        let mut kdbx40 = open_bytes(&std::fs::read(path).unwrap(), "demopass", None).unwrap();
        kdbx40.config.version = keepass::config::DatabaseVersion::KDB4(0);
        let mut vault = vault_for(kdbx40.clone());
        assert!(vault.confirm.is_none() && !vault.format_pending);
        vault.on_synced(updated(kdbx40));
        edit_and_save(&mut vault);
        assert!(vault.confirm.is_none());
    }

    #[test]
    fn garbage_is_not_a_database() {
        let e = open_bytes(b"definitely not keepass", "demopass", None).unwrap_err();
        let msg = message(e);
        assert!(msg.contains("doesn't look like a KeePass database"), "got: {msg}");
    }

    #[test]
    fn close_saves_first_and_asks_like_lock() {
        let mut vault = vault_for(kdbx4());
        assert!(matches!(vault.leave(VaultAction::Close), Some(VaultAction::Close)), "nothing unsaved: close");
        vault.changed();
        assert!(vault.leave(VaultAction::Close).is_none(), "unsaved: save first");
        assert!(matches!(vault.after_save, Some(VaultAction::Close)));
        vault.remote_changed = true;
        vault.after_save = None;
        assert!(vault.leave(VaultAction::Close).is_none());
        assert!(matches!(vault.confirm, Some(Confirm::LeaveUnmerged(Leave::Close))));
    }
}

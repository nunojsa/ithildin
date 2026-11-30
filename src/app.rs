//! The egui front end. All network and crypto work runs on worker threads and
//! reports back through a channel, so the UI never blocks.
//!
//! Flow: start screen (recent databases, open a file, open from Google Drive,
//! create one) → unlock → vault. The Google sign-in lives alongside (top bar,
//! a dialog while signing in) and is only needed for Drive databases.

use crate::auth::{self, Session};
use crate::clipboard::SecretClipboard;
use crate::config::{self, Config, GoogleConfig};
use crate::dbsettings;
use crate::drive::{self, Found, User};
use crate::hint::{Hint, is_offline};
use crate::home::{self, DriveStatus, HomeAction};
use crate::lockwatch;
use crate::newdb::{self, NewDatabase, NewDbAction};
use crate::picker::{self, Picker};
use crate::setup::{self, Setup};
use crate::source::{LocalRemote, NoSession, Source};
use crate::sync::{self, DriveRemote, Opened, Remote, Synced};
use crate::ui_kit::{self, Status, ic};
use crate::vault::{Prefs, Request, Unlock, UnlockAction, Vault, VaultAction};
use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

/// Copied secrets are wiped from the clipboard after this long.
const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(30);
/// How often to ask Drive (or the file) whether the open database changed elsewhere.
const REMOTE_CHECK_EVERY: Duration = Duration::from_secs(30);

/// Runs jobs on worker threads and delivers their message to the UI.
#[derive(Clone)]
pub struct Spawner {
    tx: Sender<Msg>,
    ctx: egui::Context,
}

impl Spawner {
    pub fn run(&self, job: impl FnOnce() -> Msg + Send + 'static) {
        let this = self.clone();
        std::thread::spawn(move || this.send(job()));
    }

    pub fn send(&self, msg: Msg) {
        let _ = self.tx.send(msg);
        self.ctx.request_repaint();
    }
}

enum Screen {
    /// Recent databases, open, create.
    Home,
    /// Connecting Google Drive (first time).
    Setup(Box<Setup>),
    Picking(Box<Picker>),
    Create(Box<NewDatabase>),
    Locked(Box<Unlock>),
    Unlocking(Box<Source>),
    Open(Box<Vault>),
}

/// Google Drive access, independent of the screen.
#[derive(Default)]
struct Google {
    session: Option<Arc<Session>>,
    user: Option<User>,
    /// Restoring the saved session at start.
    restoring: bool,
    /// The browser sign-in is running.
    signing_in: Option<SigningIn>,
}

struct SigningIn {
    url: Option<String>,
    cancel: Arc<AtomicBool>,
}

/// Where to go once signed in with Google.
#[derive(Clone, Copy, PartialEq)]
enum AfterSignIn {
    Stay,
    PickDrive,
}

pub enum Msg {
    AuthUrl(String),
    Restored(anyhow::Result<Option<Session>>),
    SignedIn(anyhow::Result<Session>),
    SignedOut(anyhow::Result<()>),
    User(anyhow::Result<User>),
    ClientFilePicked(Option<PathBuf>),
    /// Fresh details of a remembered Drive database (by file ID).
    DriveFileRefreshed(String, anyhow::Result<Box<Found>>),
    Picker(picker::Event),
    LocalFilePicked(Option<PathBuf>),
    UnlockKeyFilePicked(Option<PathBuf>),
    NewDbPathPicked(Option<PathBuf>),
    NewDbKeyFilePicked(Option<PathBuf>),
    Created(PathBuf, anyhow::Result<Box<Opened>>),
    Unlocked(anyhow::Result<Box<Opened>>),
    Synced(Box<anyhow::Result<Synced>>),
    Persisted(anyhow::Result<()>),
    RemoteVersion(anyhow::Result<Option<String>>),
    Tuned(anyhow::Result<(keepass::config::KdfConfig, Duration)>),
    VaultKeyFilePicked(Option<PathBuf>),
    AttachmentPicked(Option<anyhow::Result<(String, Vec<u8>)>>),
    AttachmentSaved(Option<anyhow::Result<PathBuf>>),
    IconImagePicked(Option<anyhow::Result<Vec<u8>>>),
    Uploaded(anyhow::Result<(Found, Option<String>, String)>),
    /// The screen got locked or the computer is going to sleep.
    ScreenLocked,
}

pub struct App {
    config: Config,
    screen: Screen,
    google: Google,
    after_sign_in: AfterSignIn,
    error: Option<Hint>,
    spawner: Spawner,
    rx: Receiver<Msg>,
    secret_clipboard: SecretClipboard,
    /// (what was copied, when to clear the clipboard)
    clipboard: Option<(String, Instant)>,
    /// The user confirmed closing the window despite unsaved changes.
    allow_close: bool,
    last_remote_check: Instant,
    was_focused: bool,
    /// Last mouse/keyboard use, for locking after inactivity.
    last_activity: Instant,
    /// Screen locked: lock the vault as soon as that's possible without losing edits.
    lock_requested: Option<Instant>,
    /// Key file used on the unlock screen (offered again for a new master key).
    unlock_key_file: Option<PathBuf>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        ui_kit::apply_style(&cc.egui_ctx);
        let (tx, rx) = channel();
        let spawner = Spawner { tx, ctx: cc.egui_ctx.clone() };
        let (config, error) = match config::load() {
            Ok(cfg) => (cfg, None),
            Err(e) => (Config::default(), Some(Hint::new(format!("Your saved settings could not be read ({e:#}).")))),
        };
        let watcher = spawner.clone();
        lockwatch::watch(move || watcher.send(Msg::ScreenLocked));

        let mut app = Self {
            config,
            screen: Screen::Home,
            google: Google::default(),
            after_sign_in: AfterSignIn::Stay,
            error,
            spawner,
            rx,
            secret_clipboard: SecretClipboard::new(),
            clipboard: None,
            allow_close: false,
            last_remote_check: Instant::now(),
            was_focused: true,
            last_activity: Instant::now(),
            lock_requested: None,
            unlock_key_file: None,
        };
        if let Some(google) = app.config.google.clone() {
            app.google.restoring = true;
            app.spawner.run(move || Msg::Restored(auth::restore(&google)));
        }
        // Straight to the last database, if there is one.
        if let Some(last) = app.config.recent.first().cloned() {
            app.screen = Screen::Locked(Box::new(Unlock::new(Source::from_recent(&last))));
        }
        app
    }

    fn show_error(&mut self, e: &anyhow::Error) {
        self.error = Some(Hint::from_error(e));
    }

    fn save_config(&mut self) {
        if let Err(e) = config::save(&self.config) {
            self.show_error(&e);
        }
    }

    fn vault(&mut self) -> Option<&mut Vault> {
        match &mut self.screen {
            Screen::Open(v) => Some(v),
            _ => None,
        }
    }

    fn prefs(&self) -> Prefs {
        let s = &self.config.settings;
        Prefs {
            auto_save: s.auto_save,
            generator: s.generator.clone(),
            lock_after_minutes: s.lock_after_minutes,
            lock_with_screen: s.lock_with_screen,
        }
    }

    fn drive_status(&self) -> DriveStatus {
        if self.google.session.is_some() {
            DriveStatus::SignedIn
        } else if self.google.restoring || self.google.signing_in.is_some() {
            DriveStatus::Busy
        } else if self.config.google.is_some() {
            DriveStatus::SignedOut
        } else {
            DriveStatus::NotConnected
        }
    }

    // --- Google -------------------------------------------------------------------

    fn import_client(&mut self, google: GoogleConfig) {
        self.config.google = Some(google);
        if let Err(e) = config::save(&self.config) {
            if let Screen::Setup(s) = &mut self.screen {
                s.error = Some(format!("{e:#}"));
            }
            return;
        }
        self.screen = Screen::Home;
        self.start_sign_in(true, self.after_sign_in);
    }

    /// Sign in with Google (the wizard first if Google Drive isn't connected yet).
    fn start_sign_in(&mut self, new_client: bool, then: AfterSignIn) {
        self.after_sign_in = then;
        let Some(cfg) = self.config.google.clone() else {
            self.screen = Screen::Setup(Box::new(Setup::new(None, true)));
            return;
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let c = cancel.clone();
        let spawner = self.spawner.clone();
        self.spawner.run(move || {
            if new_client {
                // A stored token belongs to the previous client; drop it.
                let _ = auth::sign_out();
            }
            Msg::SignedIn(auth::sign_in(&cfg, &c, move |url| spawner.send(Msg::AuthUrl(url))))
        });
        self.error = None;
        self.google.signing_in = Some(SigningIn { url: None, cancel });
    }

    fn enter_signed_in(&mut self, session: Session) {
        let session = Arc::new(session);
        let s = session.clone();
        self.spawner.run(move || Msg::User(drive::about(&s)));
        self.google.session = Some(session);
        self.refresh_drive_source();
        // Check the open database right away.
        self.last_remote_check = Instant::now() - REMOTE_CHECK_EVERY;
        if std::mem::replace(&mut self.after_sign_in, AfterSignIn::Stay) == AfterSignIn::PickDrive {
            self.choose_from_drive();
        }
    }

    /// The unlock screen of a Drive database shows remembered details; ask
    /// Drive for the current ones (name, folder, modified).
    fn refresh_drive_source(&mut self) {
        let Some(session) = self.google.session.clone() else { return };
        let Screen::Locked(unlock) = &self.screen else { return };
        let Source::Drive(found) = &unlock.source else { return };
        let id = found.meta.id.clone();
        self.spawner.run(move || Msg::DriveFileRefreshed(id.clone(), drive::get(&session, &id).map(Box::new)));
    }

    fn sign_out(&mut self) {
        // A Drive database can't stay open without its account.
        if matches!(&self.screen, Screen::Open(v) if v.source.is_drive()) {
            self.lock();
        }
        self.google.session = None;
        self.google.user = None;
        self.spawner.run(|| Msg::SignedOut(auth::sign_out()));
    }

    // --- choosing and opening -----------------------------------------------------

    fn pick_file(&self, title: &'static str, filter: Option<(&'static str, &'static [&'static str])>, done: fn(Option<PathBuf>) -> Msg) {
        self.spawner.run(move || {
            let mut dialog = rfd::FileDialog::new().set_title(title);
            if let Some((name, exts)) = filter {
                dialog = dialog.add_filter(name, exts);
            }
            done(dialog.pick_file())
        });
    }

    fn choose_from_drive(&mut self) {
        match self.google.session.clone() {
            Some(session) => self.screen = Screen::Picking(Box::new(Picker::new(session, self.spawner.clone()))),
            None => self.start_sign_in(false, AfterSignIn::PickDrive),
        }
    }

    /// Show the unlock screen for `source` and remember it as the most recent.
    fn open_source(&mut self, source: Source) {
        self.config.remember(source.recent());
        self.save_config();
        self.screen = Screen::Locked(Box::new(Unlock::new(source)));
        self.refresh_drive_source();
    }

    fn unlock(&mut self, password: String, key_file: Option<PathBuf>) {
        let Screen::Locked(unlock) = &self.screen else { return };
        let source = unlock.source.clone();
        let session = self.google.session.clone();
        self.unlock_key_file = key_file.clone();
        let job_source = source.clone();
        self.spawner.run(move || {
            let mut password = password;
            let key = sync::make_key(&password, key_file.as_deref());
            zeroize::Zeroize::zeroize(&mut password);
            let result = key.and_then(|key| {
                let source = job_source;
                with_remote(&source, session.as_deref(), |remote| {
                    sync::open_database(remote, &source.local_copy(), key, &source.info())
                })
            });
            Msg::Unlocked(result.map(Box::new))
        });
        self.screen = Screen::Unlocking(Box::new(source));
    }

    fn open_vault(&mut self, opened: Opened, source: Source, key_file: Option<PathBuf>) {
        self.config.remember(source.recent());
        self.save_config();
        self.screen = Screen::Open(Box::new(Vault::new(opened, source, key_file, self.prefs())));
        self.last_remote_check = Instant::now();
        self.last_activity = Instant::now();
        self.lock_requested = None;
    }

    fn lock(&mut self) {
        self.clear_clipboard_now();
        delete_open_copies();
        self.lock_requested = None;
        if let Screen::Open(v) = &self.screen {
            let source = v.source.clone();
            // Dropping the vault drops (and zeroizes) the decrypted database.
            self.screen = Screen::Locked(Box::new(Unlock::new(source)));
        }
    }

    // --- clipboard ----------------------------------------------------------------

    fn copy(&mut self, ctx: &egui::Context, what: String, value: String) {
        self.secret_clipboard.copy(ctx, value);
        self.clipboard = Some((what, Instant::now() + CLIPBOARD_TIMEOUT));
    }

    fn clear_clipboard_now(&mut self) {
        if self.clipboard.take().is_some() {
            self.secret_clipboard.clear(&self.spawner.ctx);
        }
    }

    // --- messages -----------------------------------------------------------------

    fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::AuthUrl(u) => {
                if let Some(s) = &mut self.google.signing_in {
                    s.url = Some(u);
                }
            }
            Msg::Restored(Ok(Some(session))) => {
                self.google.restoring = false;
                self.enter_signed_in(session);
            }
            Msg::SignedIn(Ok(session)) => {
                self.google.signing_in = None;
                self.enter_signed_in(session);
            }
            Msg::Restored(Ok(None)) => self.google.restoring = false,
            Msg::Restored(Err(e)) => {
                self.google.restoring = false;
                if !is_offline(&e) {
                    self.show_error(&e);
                }
            }
            Msg::SignedIn(Err(e)) => {
                self.google.signing_in = None;
                self.after_sign_in = AfterSignIn::Stay;
                // A cancelled sign-in is not an error worth showing.
                if !format!("{e}").contains("cancelled") {
                    self.show_error(&e);
                }
            }
            Msg::SignedOut(res) => {
                if let Err(e) = res {
                    self.show_error(&e);
                }
            }
            Msg::User(res) => match res {
                Ok(u) => self.google.user = Some(u),
                // Offline: the top bar shows it; not worth an error.
                Err(e) if is_offline(&e) => {}
                Err(e) => self.show_error(&e),
            },
            Msg::ClientFilePicked(path) => {
                let Screen::Setup(s) = &mut self.screen else { return };
                s.picking = false;
                if let Some(path) = path {
                    match config::read_client_file(&path) {
                        Ok(google) => {
                            let name = path.file_name().unwrap_or_default().to_string_lossy();
                            s.accept(google, name.into_owned());
                        }
                        Err(e) => s.error = Some(format!("{e:#}")),
                    }
                }
            }
            Msg::DriveFileRefreshed(id, result) => {
                let Screen::Locked(unlock) = &mut self.screen else { return };
                if !matches!(&unlock.source, Source::Drive(f) if f.meta.id == id) {
                    return;
                }
                match result {
                    Ok(found) => unlock.source = Source::Drive(*found),
                    // Offline: the remembered details will do.
                    Err(e) if is_offline(&e) => {}
                    Err(e) => {
                        let hint = Hint::from_error(&e);
                        unlock.error = Some(format!("Cloud: {} You can still unlock the copy on this computer.", hint.message));
                    }
                }
            }
            Msg::Picker(event) => {
                if let Screen::Picking(p) = &mut self.screen {
                    p.on_event(event);
                }
            }
            Msg::LocalFilePicked(Some(path)) => self.open_source(Source::Local(path)),
            Msg::UnlockKeyFilePicked(path) => {
                if let Screen::Locked(unlock) = &mut self.screen
                    && path.is_some()
                {
                    unlock.key_file = path;
                }
            }
            Msg::NewDbPathPicked(Some(path)) => {
                if let Screen::Create(c) = &mut self.screen {
                    c.path = Some(newdb::with_kdbx_extension(path));
                }
            }
            Msg::NewDbKeyFilePicked(Some(path)) => {
                if let Screen::Create(c) = &mut self.screen {
                    c.key.key_file = Some(path);
                }
            }
            Msg::LocalFilePicked(None) | Msg::NewDbPathPicked(None) | Msg::NewDbKeyFilePicked(None) | Msg::VaultKeyFilePicked(None) => {}
            Msg::Created(path, result) => {
                let Screen::Create(c) = &mut self.screen else { return };
                match result {
                    Ok(opened) => {
                        let key_file = c.key.key_file.clone();
                        self.open_vault(*opened, Source::Local(path), key_file);
                    }
                    Err(e) => {
                        c.busy = false;
                        c.error = Some(Hint::from_error(&e).message);
                    }
                }
            }
            Msg::Unlocked(res) => {
                let Screen::Unlocking(source) = &self.screen else { return };
                let source = (**source).clone();
                match res {
                    Ok(opened) => {
                        let key_file = self.unlock_key_file.take();
                        self.open_vault(*opened, source, key_file);
                    }
                    Err(e) => {
                        let mut message = Hint::from_error(&e).message;
                        if source.is_drive() && self.google.session.is_none() && message.contains("doesn't have a copy") {
                            message = "Sign in (top right) to open this database: this computer has no copy of it yet.".into();
                        }
                        let mut unlock = Unlock::new(source);
                        unlock.key_file = self.unlock_key_file.take();
                        unlock.error = Some(message);
                        self.screen = Screen::Locked(Box::new(unlock));
                    }
                }
            }
            Msg::Synced(result) => {
                if let Some(v) = self.vault()
                    && let Some(action) = v.on_synced(*result)
                {
                    self.vault_action(action);
                }
            }
            Msg::Persisted(result) => {
                if let Some(v) = self.vault()
                    && let Some(action) = v.on_persisted(result)
                {
                    self.vault_action(action);
                }
            }
            Msg::RemoteVersion(result) => {
                if let Some(v) = self.vault() {
                    v.on_remote_version(result);
                }
            }
            Msg::Tuned(result) => {
                if let Some(v) = self.vault() {
                    v.on_tuned(result);
                }
            }
            Msg::VaultKeyFilePicked(Some(path)) => {
                if let Some(v) = self.vault() {
                    v.on_key_file_picked(path);
                }
            }
            Msg::AttachmentPicked(Some(result)) => {
                if let Some(v) = self.vault() {
                    v.on_attachment_picked(result);
                }
            }
            Msg::AttachmentSaved(Some(Err(e))) => self.show_error(&e),
            Msg::IconImagePicked(Some(result)) => {
                if let Some(v) = self.vault() {
                    v.on_icon_image_picked(result);
                }
            }
            Msg::IconImagePicked(None) => {}
            Msg::AttachmentPicked(None) | Msg::AttachmentSaved(_) => {}
            Msg::Uploaded(result) => {
                let Some(v) = self.vault() else { return };
                let before = v.source.recent();
                if v.on_uploaded(result) {
                    let now = v.source.recent();
                    self.config.forget(&before);
                    self.config.remember(now);
                    self.save_config();
                }
            }
            Msg::ScreenLocked => {
                if self.config.settings.lock_with_screen && matches!(self.screen, Screen::Open(_)) {
                    self.lock_requested = Some(Instant::now());
                }
            }
        }
    }

    /// Run the vault's work on worker threads.
    fn run_vault_jobs(&mut self) {
        let spawner = self.spawner.clone();
        let session = self.google.session.clone();
        let Screen::Open(vault) = &mut self.screen else { return };
        while let Some(request) = vault.poll() {
            let source = vault.source.clone();
            let session = session.clone();
            match request {
                Request::Sync(input) => spawner.run(move || {
                    let result = with_remote(&source, session.as_deref(), |remote| sync::sync(remote, &source.local_copy(), *input));
                    Msg::Synced(Box::new(result))
                }),
                Request::Persist { db, key, base_version, info } => spawner.run(move || {
                    let result = sync::persist(&source.local_copy(), &db, &key, base_version, &info);
                    Msg::Persisted(result)
                }),
                Request::Tune(kdf, target) => spawner.run(move || Msg::Tuned(dbsettings::measure_or_tune(kdf, target))),
            }
        }
    }

    /// Ask Drive (or the file) whether the open database changed elsewhere.
    fn check_remote(&mut self) {
        let session = self.google.session.clone();
        let Screen::Open(vault) = &self.screen else { return };
        if vault.is_syncing() || (vault.source.is_drive() && session.is_none()) {
            return;
        }
        let source = vault.source.clone();
        self.spawner.run(move || Msg::RemoteVersion(with_remote(&source, session.as_deref(), |remote| remote.version())));
    }

    fn vault_action(&mut self, action: VaultAction) {
        let ctx = self.spawner.ctx.clone();
        match action {
            VaultAction::Lock => self.lock(),
            VaultAction::Close => {
                self.lock();
                self.screen = Screen::Home;
            }
            VaultAction::Quit => {
                self.allow_close = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            VaultAction::Copy { what, value } => self.copy(&ctx, what, value),
            VaultAction::OpenUrl(url) => setup::open_url(&url),
            VaultAction::SaveGeneratorSettings(settings) => {
                self.config.settings.generator = settings;
                self.save_config();
            }
            VaultAction::SetAutoSave(on) => {
                self.config.settings.auto_save = on;
                self.save_config();
            }
            VaultAction::SetLockSettings { after_minutes, with_screen } => {
                self.config.settings.lock_after_minutes = after_minutes;
                self.config.settings.lock_with_screen = with_screen;
                self.save_config();
            }
            VaultAction::PickKeyFile => self.pick_file("Select a key file", None, Msg::VaultKeyFilePicked),
            VaultAction::PickAttachment => self.spawner.run(|| {
                let picked = rfd::FileDialog::new().set_title("Attach a file").pick_file();
                Msg::AttachmentPicked(picked.map(|path| {
                    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                    std::fs::read(&path).map(|data| (name, data)).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))
                }))
            }),
            VaultAction::PickIconImage => self.spawner.run(|| {
                let picked = rfd::FileDialog::new().set_title("Choose an icon image").add_filter("PNG image", &["png"]).pick_file();
                Msg::IconImagePicked(picked.map(|path| {
                    let bytes = std::fs::read(&path).map_err(|e| anyhow::anyhow!("cannot read {}: {e}", path.display()))?;
                    crate::icons::icon_png(&bytes)
                }))
            }),
            VaultAction::SaveAttachment { name, data } => self.spawner.run(move || {
                let picked = rfd::FileDialog::new().set_title("Save a copy (not encrypted)").set_file_name(&name).save_file();
                Msg::AttachmentSaved(picked.map(|path| write_private(&path, &data).map(|()| path)))
            }),
            VaultAction::OpenAttachment { name, data } => {
                if let Err(e) = open_copy(&name, &data) {
                    self.show_error(&e);
                }
            }
            VaultAction::Upload { db, key, name } => {
                let Some(session) = self.google.session.clone() else {
                    let err = anyhow::Error::from(Hint::new("Sign in first (top right), then try again."));
                    if let Some(v) = self.vault() {
                        v.on_uploaded(Err(err));
                    }
                    return;
                };
                self.spawner.run(move || {
                    let result = (|| {
                        let bytes = sync::encrypt(&db, &key)?;
                        let meta = drive::create(&session, &name, "root", bytes.clone())?;
                        let found = Found { meta, path: vec!["My Drive".into()] };
                        let version = found.meta.version();
                        let source = Source::Drive(found.clone());
                        let synced_at = sync::store_synced(&source.local_copy(), &bytes, &source.info(), version.clone())?;
                        Ok((found, version, synced_at))
                    })();
                    Msg::Uploaded(result)
                });
            }
        }
    }

    /// Lock after inactivity, or after the screen was locked.
    fn auto_lock(&mut self, ctx: &egui::Context) {
        // Checked before this frame's input counts: coming back after a long
        // absence (the first mouse move) must still lock.
        let minutes = self.config.settings.lock_after_minutes;
        let idle = minutes > 0 && self.last_activity.elapsed() >= Duration::from_secs(u64::from(minutes) * 60);
        let active = ctx.input(|i| !i.events.is_empty() || i.pointer.is_moving());
        if active && !idle {
            self.last_activity = Instant::now();
            // Back at the computer (screen unlocked again) before we could lock.
            if self.lock_requested.is_some_and(|t| t.elapsed() > Duration::from_secs(2)) {
                self.lock_requested = None;
            }
        }
        if !(idle || self.lock_requested.is_some()) {
            return;
        }
        if let Some(v) = self.vault()
            && let Some(action) = v.auto_lock()
        {
            self.vault_action(action);
        } else if active && idle {
            // Couldn't lock (unsaved edits on an entry page) and the user is back.
            self.last_activity = Instant::now();
        }
    }

    // --- UI -----------------------------------------------------------------------

    /// Google account (or sign-in), top right.
    fn top_bar(&mut self, ui: &mut egui::Ui) {
        let drive_vault_unsaved = matches!(&self.screen, Screen::Open(v) if v.source.is_drive() && v.has_unsaved());
        let status = self.drive_status();
        let mut sign_in = false;
        let mut sign_out = false;
        let mut other_key = false;
        egui::Panel::top("top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let weak = ui.visuals().weak_text_color();
                    match status {
                        DriveStatus::SignedIn => {
                            let email = self.google.user.as_ref().map(|u| u.email_address.clone());
                            let name = self.google.user.as_ref().map(|u| u.display_name.clone()).unwrap_or_default();
                            let label = email.clone().unwrap_or_else(|| "Cloud".into());
                            let account = (ui_kit::icon(ic::ICON_ACCOUNT_CIRCLE, 20.0, weak), egui::RichText::new(label).color(weak));
                            let menu = ui.menu_button(account, |ui| {
                                let out = ui.add_enabled(!drive_vault_unsaved, egui::Button::new(ui_kit::labeled(ic::ICON_LOGOUT, "Sign out")));
                                if out.on_disabled_hover_text("You have changes that aren't saved yet").clicked() {
                                    sign_out = true;
                                    ui.close();
                                }
                                if ui.button("Use a different Google app key…").clicked() {
                                    other_key = true;
                                    ui.close();
                                }
                            });
                            menu.response.on_hover_text(format!("Cloud storage (Google Drive): signed in as {name}"));
                            if email.is_none() {
                                ui.spinner();
                            }
                        }
                        DriveStatus::Busy => {
                            ui.weak("Signing in with Google…");
                            ui.spinner();
                        }
                        DriveStatus::SignedOut => {
                            ui.menu_button(ic::ICON_MORE_VERT.rich_text().size(18.0), |ui| {
                                if ui.button("Use a different Google app key…").clicked() {
                                    other_key = true;
                                    ui.close();
                                }
                            });
                            sign_in = ui
                                .button(ui_kit::labeled(ic::ICON_LOGIN, "Sign in with Google"))
                                .on_hover_text("Needed for databases in the cloud (Google Drive)")
                                .clicked();
                        }
                        DriveStatus::NotConnected => {}
                    }
                });
            });
        });
        if sign_in {
            self.start_sign_in(false, AfterSignIn::Stay);
        }
        if sign_out {
            self.sign_out();
        }
        if other_key && !matches!(self.screen, Screen::Open(_)) {
            self.screen = Screen::Setup(Box::new(Setup::new(None, true)));
        } else if other_key {
            self.error = Some(Hint::new("Lock the database first, then choose a different Google app key."));
        }
    }

    fn bottom_bars(&mut self, ui: &mut egui::Ui) {
        if let Some((what, at)) = &self.clipboard {
            let left = at.saturating_duration_since(Instant::now()).as_secs() + 1;
            egui::Panel::bottom("clipboard").show(ui, |ui| {
                ui.add_space(2.0);
                ui_kit::status(ui, Status::Ok, &format!("Copied the {what}. The clipboard will be cleared in {left} s."));
            });
        }

        let Some(hint) = &self.error else { return };
        let mut dismiss = false;
        egui::Panel::bottom("error").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let c = ui.visuals().error_fg_color;
                ui.label(ui_kit::icon(ic::ICON_WARNING, 18.0, c));
                ui.label(hint.message.as_str());
            });
            ui.horizontal(|ui| {
                if let Some((label, url)) = &hint.link
                    && ui.button((egui::RichText::new(label), ic::ICON_OPEN_IN_NEW.rich_text().size(16.0))).clicked()
                {
                    setup::open_url(url);
                }
                dismiss = ui.button("Dismiss").clicked();
            });
            ui.add_space(4.0);
        });
        if dismiss {
            self.error = None;
        }
    }

    /// The browser sign-in, as a dialog over whatever is on screen.
    fn signing_in_ui(&mut self, ctx: &egui::Context) {
        let Some(s) = &self.google.signing_in else { return };
        egui::Modal::new(egui::Id::unique("signing_in")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui_kit::header(ui, ic::ICON_LANGUAGE, "Continue in your browser", "");
            ui_kit::task(ui, 1, "Choose your Google account.");
            ui_kit::task(ui, 2, "If Google says the app **isn't verified**: click **Advanced**, then **Go to Ithildin** (or the app name you gave it).");
            ui_kit::task(ui, 3, "Allow access to **Google Drive** and click **Continue**.");
            ui.add_space(12.0);
            ui_kit::status(ui, Status::Waiting, "Waiting for Google…");
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    s.cancel.store(true, Ordering::Relaxed);
                }
                if let Some(url) = &s.url
                    && ui.link("Browser didn't open?").clicked()
                {
                    setup::open_url(url);
                }
            });
        });
    }

    fn central(&mut self, ui: &mut egui::Ui) {
        let drive = self.drive_status();
        let signed_in = self.google.session.is_some();
        // Back (mouse button / Alt+Left) on the screens before a database is open.
        // (The vault handles it itself.)
        let modal = self.google.signing_in.is_some();
        let creating = matches!(&self.screen, Screen::Create(c) if c.busy);
        let stays = matches!(self.screen, Screen::Open(_) | Screen::Home | Screen::Unlocking(_));
        if !modal && !creating && !stays && ui_kit::back_pressed(ui.ctx()) {
            if matches!(self.screen, Screen::Setup(_)) {
                self.after_sign_in = AfterSignIn::Stay;
            }
            self.screen = Screen::Home;
            return;
        }
        match &mut self.screen {
            Screen::Home => {
                let recent = self.config.recent.clone();
                match ui_kit::card(ui, |ui| home::ui(ui, &recent, drive)) {
                    Some(HomeAction::Open(r)) => self.open_source(Source::from_recent(&r)),
                    Some(HomeAction::Forget(r)) => {
                        self.config.forget(&r);
                        self.save_config();
                    }
                    Some(HomeAction::OpenFile) => {
                        self.pick_file("Open a KeePass database", Some(("KeePass database", &["kdbx"])), Msg::LocalFilePicked)
                    }
                    Some(HomeAction::OpenDrive) => self.choose_from_drive(),
                    Some(HomeAction::Create) => self.screen = Screen::Create(Box::new(NewDatabase::new())),
                    None => {}
                }
            }
            Screen::Setup(setup) => match setup.ui(ui) {
                Some(setup::Action::Connect(google)) => self.import_client(google),
                Some(setup::Action::PickFile) => {
                    setup.picking = true;
                    self.pick_file(
                        "Select the downloaded Google client JSON file",
                        Some(("Google client (JSON)", &["json"])),
                        Msg::ClientFilePicked,
                    );
                }
                Some(setup::Action::Cancel) => {
                    self.after_sign_in = AfterSignIn::Stay;
                    self.screen = Screen::Home;
                }
                None => {}
            },
            Screen::Picking(picker) => {
                let mut back = false;
                let picked = ui_kit::card(ui, |ui| {
                    let picked = picker.ui(ui);
                    ui.add_space(10.0);
                    back = ui.small_button(ui_kit::labeled(ic::ICON_ARROW_BACK, "Back")).clicked();
                    picked
                });
                if let Some(file) = picked {
                    self.open_source(Source::Drive(file));
                } else if back {
                    self.screen = Screen::Home;
                }
            }
            Screen::Create(form) => match ui_kit::card(ui, |ui| form.ui(ui)) {
                Some(NewDbAction::PickPath(suggested)) => self.spawner.run(move || {
                    let mut dialog = rfd::FileDialog::new()
                        .set_title("Save the new database as")
                        .add_filter("KeePass database", &["kdbx"])
                        .set_file_name(&suggested);
                    if let Some(dir) = dirs::document_dir().or_else(dirs::home_dir) {
                        dialog = dialog.set_directory(dir);
                    }
                    Msg::NewDbPathPicked(dialog.save_file())
                }),
                Some(NewDbAction::PickKeyFile) => self.pick_file("Select a key file", None, Msg::NewDbKeyFilePicked),
                Some(NewDbAction::Create { name, path, key }) => {
                    form.busy = true;
                    self.spawner.run(move || {
                        let result = newdb::create(&name, &path, key);
                        Msg::Created(path, result.map(Box::new))
                    });
                }
                Some(NewDbAction::Cancel) => self.screen = Screen::Home,
                None => {}
            },
            Screen::Locked(unlock) => match ui_kit::card(ui, |ui| unlock.ui(ui)) {
                Some(UnlockAction::Unlock { password, key_file }) => self.unlock(password, key_file),
                Some(UnlockAction::PickKeyFile) => self.pick_file("Select your KeePass key file", None, Msg::UnlockKeyFilePicked),
                Some(UnlockAction::ChooseOther) => self.screen = Screen::Home,
                None => {}
            },
            Screen::Unlocking(source) => {
                let text = format!("Unlocking **{}**…", source.display_name());
                ui_kit::card(ui, |ui| ui_kit::status(ui, Status::Waiting, &text));
            }
            Screen::Open(vault) => {
                vault.set_cloud_signed_in(signed_in);
                if let Some(action) = vault.ui(ui) {
                    self.vault_action(action);
                }
            }
        }
    }
}

/// Run `f` with the right "remote" for `source`: Drive (or, signed out, a
/// stand-in that behaves like being offline) or the local file.
fn with_remote<T>(source: &Source, session: Option<&Session>, f: impl FnOnce(&dyn Remote) -> anyhow::Result<T>) -> anyhow::Result<T> {
    match (source, session) {
        (Source::Drive(found), Some(session)) => f(&DriveRemote {
            session,
            file_id: found.meta.id.clone(),
            parent: found.meta.parents.first().cloned(),
        }),
        (Source::Drive(_), None) => f(&NoSession),
        (Source::Local(path), _) => f(&LocalRemote { path: path.clone() }),
    }
}

/// A saved attachment copy: readable by the user only.
/// Where "Open" puts its temporary copies of attachments: in
/// `$XDG_RUNTIME_DIR` (in memory, only this user can read it), one folder per
/// running app so another instance's copies are left alone.
fn open_copies_dir() -> anyhow::Result<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or_else(|| {
        Hint::new("Can't open attachments: XDG_RUNTIME_DIR isn't set, and the copy must not go to the disk. Use \"Save a copy\" instead.")
    })?;
    Ok(PathBuf::from(runtime).join(format!("{}-{}", config::APP_DIR, std::process::id())))
}

/// Write a temporary copy of an attachment (read-only, under its own name so
/// the right app opens it) and open it in the default app. The copies stay
/// until the database is locked or closed, or the app quits: there's no way
/// to tell when the other app has read the file.
fn open_copy(name: &str, data: &[u8]) -> anyhow::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    // A folder per copy: two entries' "scan.pdf" don't meet.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = open_copies_dir()?.join(NEXT.fetch_add(1, Ordering::Relaxed).to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| anyhow::anyhow!("cannot create {}: {e}", dir.display()))?;
    // Only the file name: an attachment named "../x" stays in the folder.
    let file_name = std::path::Path::new(name).file_name().map_or("attachment".into(), |n| n.to_owned());
    let path = dir.join(file_name);
    write_private(&path, data)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400))?;
    open::that_detached(&path).map_err(|e| anyhow::anyhow!("couldn't open {name}: {e}"))
}

/// Delete the temporary copies "Open" made (on lock, close and quit).
pub fn delete_open_copies() {
    if let Ok(dir) = open_copies_dir() {
        // Nothing there (nothing was opened) is the usual case.
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn write_private(path: &std::path::Path, data: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| anyhow::anyhow!("cannot write {}: {e}", path.display()))?;
    f.write_all(data)?;
    Ok(())
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.rx.try_recv() {
            self.handle(msg);
        }
        self.run_vault_jobs();
        // Notice changes made elsewhere: periodically, and when the window
        // comes back to the foreground.
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let regained_focus = focused && !self.was_focused;
        self.was_focused = focused;
        if matches!(self.screen, Screen::Open(_)) {
            if regained_focus || self.last_remote_check.elapsed() >= REMOTE_CHECK_EVERY {
                self.last_remote_check = Instant::now();
                self.check_remote();
            }
            self.auto_lock(ctx);
            ctx.request_repaint_after(Duration::from_secs(5));
        }
        // Closing the window with unsaved changes: save first / ask.
        if ctx.input(|i| i.viewport().close_requested())
            && !self.allow_close
            && let Some(vault) = self.vault()
            && vault.has_unsaved()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            vault.ask_quit();
        }
        if let Some((_, at)) = &self.clipboard {
            let now = Instant::now();
            if now >= *at {
                self.clear_clipboard_now();
            } else {
                // Tick once a second for the countdown.
                ctx.request_repaint_after((*at - now).min(Duration::from_secs(1)));
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.top_bar(ui);
        self.bottom_bars(ui);
        egui::CentralPanel::default().show(ui, |ui| self.central(ui));
        self.signing_in_ui(ui.ctx());
    }
}

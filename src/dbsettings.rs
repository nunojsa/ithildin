//! "Database settings": everything stored in the database itself, so it
//! applies on every device: name, Recycle Bin retention, history limits,
//! encryption and key derivation (how expensive it is to turn the master password into the key).

use crate::{ops, sync, ui_kit, ui_kit::ic};
use anyhow::{Context, Result};
use eframe::egui;
use keepass::DatabaseKey;
use keepass::config::{KdfConfig, OuterCipherConfig};
use keepass::db::{Database, Times};
use std::time::{Duration, Instant};

/// Unlock times offered by "Pick for", with their hover text; the third is the default.
const TARGETS: [(Duration, &str, &str); 5] = [
    (Duration::from_millis(500), "0.5 s", "Faster unlocking; good if your phone is slow."),
    (Duration::from_millis(700), "0.7 s", "A bit faster than the default; for slower phones."),
    (Duration::from_secs(1), "1 s", "A good balance."),
    (Duration::from_millis(1500), "1.5 s", "Stronger; unlocking on a phone may take a few seconds."),
    (Duration::from_secs(2), "2 s", "Strongest offered; only if all your devices are fast."),
];
const DEFAULT_TARGET: usize = 2;
/// Measuring stops once within this fraction of the target.
const TOLERANCE: f64 = 0.1;
/// A measured time further off the chosen one than this gets a hint.
const HINT_TOLERANCE: f64 = 0.2;
/// After a cost field is changed, wait this long for more changes before measuring.
const SETTLE: Duration = Duration::from_millis(700);

/// What to do once the fields stop changing.
#[derive(Clone, Copy, PartialEq)]
enum Job {
    /// Memory or parallelism changed: pick the iterations for the chosen time again.
    Pick,
    /// Iterations or rounds set by hand: keep them, show how long they take.
    Measure,
}
/// Starting values when switching to Argon2.
const ARGON2_MEMORY_MIB: u64 = 64;
const ARGON2_PARALLELISM: u32 = 2;
const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum KdfKind {
    Argon2id,
    Argon2d,
    Aes,
}

impl KdfKind {
    fn of(kdf: &KdfConfig) -> Self {
        match kdf {
            KdfConfig::Argon2id { .. } => Self::Argon2id,
            KdfConfig::Argon2 { .. } => Self::Argon2d,
            _ => Self::Aes,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Argon2id => "Argon2id (recommended)",
            Self::Argon2d => "Argon2d",
            Self::Aes => "AES-KDF",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Argon2id => {
                "Needs CPU time and memory for every password guess, which makes attacks with \
                 graphics cards expensive. The variant recommended today."
            }
            Self::Argon2d => {
                "Like Argon2id, but slightly more resistant to graphics cards and less to \
                 side-channel attacks. KeePass's default."
            }
            Self::Aes => {
                "Repeated AES encryption: CPU time only, so graphics cards can test guesses \
                 cheaply. The only choice in KDBX 3; Keepass2Android then saves the file as KDBX 3.1."
            }
        }
    }
}

/// The values being edited; written to the database on "Save".
#[derive(Clone, PartialEq)]
struct Draft {
    name: String,
    retention: Option<u32>,
    /// Old versions kept per entry: how many, how many bytes (`None` = unlimited).
    history_items: Option<usize>,
    history_size: Option<u64>,
    /// "Delete all old versions" was pressed.
    delete_history: bool,
    cipher: OuterCipherConfig,
    kdf: KdfConfig,
}

impl Draft {
    fn of(db: &Database) -> Self {
        let (history_items, history_size) = ops::history_limits(db);
        Self {
            name: db.meta.database_name.clone().unwrap_or_default(),
            retention: ops::retention_days(db),
            history_items,
            history_size,
            delete_history: false,
            cipher: db.config.outer_cipher_config.clone(),
            kdf: db.config.kdf_config.clone(),
        }
    }
}

pub enum DbSettingsAction {
    /// On a worker thread, see [`measure_or_tune`]: pick the cost for this KDF
    /// and unlock time, or (`None`) only measure it.
    Tune(KdfConfig, Option<Duration>),
    /// The database was changed.
    Saved { retention_changed: bool },
    Close,
}

pub struct DbSettingsDialog {
    original: Draft,
    draft: Draft,
    tuning: bool,
    /// Index into `TARGETS`.
    target: usize,
    /// A field changed: run this once it has settled.
    pending: Option<(Job, Instant)>,
    /// Last measurement, shown while the settings still match it.
    measured: Option<(KdfConfig, Duration)>,
    error: Option<String>,
}

impl DbSettingsDialog {
    pub fn new(db: &Database) -> Self {
        let draft = Draft::of(db);
        Self { original: draft.clone(), draft, tuning: false, target: DEFAULT_TARGET, pending: None, measured: None, error: None }
    }

    pub fn on_tuned(&mut self, result: Result<(KdfConfig, Duration)>) {
        self.tuning = false;
        match result {
            // Only if the user didn't switch to another KDF meanwhile.
            Ok((kdf, took)) if KdfKind::of(&kdf) == KdfKind::of(&self.draft.kdf) => {
                self.draft.kdf = kdf.clone();
                self.measured = Some((kdf, took));
            }
            Ok(_) => {}
            Err(e) => self.error = Some(format!("Couldn't measure: {e:#}")),
        }
    }

    /// `saving`: the database is being saved or synced; "Save" waits.
    pub fn ui(&mut self, ctx: &egui::Context, db: &mut Database, saving: bool) -> Option<DbSettingsAction> {
        let mut action = None;
        let modal = egui::Modal::new(egui::Id::unique("db_settings")).show(ctx, |ui| {
            ui.set_width(500.0);
            ui.horizontal(|ui| {
                let accent = ui_kit::accent(ui);
                ui.label(ui_kit::icon(ic::ICON_DATABASE, 26.0, accent));
                ui.heading("Database settings");
            });
            ui.weak("Stored in the database, so they apply on all your devices.");
            ui.add_space(10.0);

            ui_kit::dialog_body(ui, |ui| {
                self.general_ui(ui);
                ui.add_space(12.0);
                ui.separator();
                self.history_ui(ui, ops::history_count(db));
                ui.add_space(12.0);
                ui.separator();
                if let Some(a) = self.security_ui(ui) {
                    action = Some(a);
                }
                ui.add_space(12.0);
                ui.separator();
                ui.weak(format_line(db)).on_hover_text(
                    "Ithildin saves in KDBX 4.1. Other apps save in the oldest format that can hold \
                     the database, so with AES-KDF the file may come back as KDBX 3.1.",
                );
            });
            ui.add_space(12.0);

            ui.horizontal(|ui| {
                let changed = self.draft != self.original;
                let busy = self.tuning || self.pending.is_some();
                let save = ui
                    .add_enabled(changed && !busy && !saving, egui::Button::new("Save"))
                    .on_disabled_hover_text(if busy {
                        "Still measuring…"
                    } else if saving {
                        "Still saving…"
                    } else {
                        "Nothing changed"
                    });
                if save.clicked() {
                    let retention_changed = self.draft.retention != self.original.retention;
                    self.apply(db);
                    action = Some(DbSettingsAction::Saved { retention_changed });
                }
                if ui.button("Cancel").clicked() {
                    action = Some(DbSettingsAction::Close);
                }
            });
        });
        if modal.should_close() && action.is_none() {
            action = Some(DbSettingsAction::Close);
        }
        action
    }

    fn general_ui(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("db_general").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Name").on_hover_text(
                "The name stored inside the database; KeePass apps show it. The file name on \
                 Google Drive stays as it is.",
            );
            ui_kit::edit_menu(ui.add(egui::TextEdit::singleline(&mut self.draft.name).hint_text("No name").desired_width(300.0)), false);
            ui.end_row();

            ui.label("Recycle Bin");
            ui.horizontal(|ui| {
                let mut cleanup = self.draft.retention.is_some();
                let mut days = self.draft.retention.unwrap_or(30);
                ui.checkbox(&mut cleanup, "Delete items in it after")
                    .on_hover_text("Items deleted for good this way can't be restored, on any device.");
                ui.add_enabled(cleanup, egui::DragValue::new(&mut days).range(1..=3650));
                ui.label("days");
                self.draft.retention = cleanup.then_some(days);
            });
            ui.end_row();
        });
    }

    /// `versions`, `entries`: old versions in the database, and how many entries have some.
    fn history_ui(&mut self, ui: &mut egui::Ui, (versions, entries): (usize, usize)) {
        ui.strong("History").on_hover_text(
            "Each time an entry changes, its previous version is kept. Beyond these limits \
             the oldest versions are deleted, on every device.",
        );
        ui.add_space(4.0);
        let d = &mut self.draft;
        ui.horizontal(|ui| {
            let mut limit = d.history_items.is_some();
            let mut n = d.history_items.unwrap_or(ops::HISTORY_MAX_ITEMS);
            ui.checkbox(&mut limit, "At most").on_hover_text("Off: no limit.");
            ui.add_enabled(limit, egui::DragValue::new(&mut n).range(0..=10_000))
                .on_hover_text("0 keeps no old versions.");
            ui.label("versions per entry");
            d.history_items = limit.then_some(n);
        });
        ui.horizontal(|ui| {
            let mut limit = d.history_size.is_some();
            let bytes = d.history_size.unwrap_or(ops::HISTORY_MAX_SIZE);
            let shown = bytes.div_ceil(MIB);
            let mut mb = shown;
            ui.checkbox(&mut limit, "At most").on_hover_text("Off: no limit.");
            ui.add_enabled(limit, egui::DragValue::new(&mut mb).range(0..=10_000))
                .on_hover_text("Each version counts its attachments in full, even unchanged ones.");
            ui.label("MB per entry");
            // Only when changed: a value that isn't whole MB stays as it is.
            d.history_size = limit.then_some(if mb != shown { mb * MIB } else { bytes });
        });
        ui.horizontal(|ui| {
            if d.delete_history {
                ui.weak(format!("{} will be deleted on Save.", plural(versions, "old version")));
                if ui.button("Keep them").clicked() {
                    d.delete_history = false;
                }
            } else {
                let delete = ui
                    .add_enabled(versions > 0, egui::Button::new(ui_kit::labeled(ic::ICON_DELETE, "Delete all old versions")))
                    .on_hover_text("Deletes every entry's old versions, on every device. They can't be restored.")
                    .on_disabled_hover_text("There are no old versions.");
                if delete.clicked() {
                    d.delete_history = true;
                }
                if versions > 0 {
                    ui.weak(format!("{} in {}", plural(versions, "version"), plural(entries, "entry")));
                }
            }
        });
    }

    fn security_ui(&mut self, ui: &mut egui::Ui) -> Option<DbSettingsAction> {
        let mut action = None;
        ui.strong("Security");
        ui.add_space(4.0);
        egui::Grid::new("db_security").num_columns(2).spacing([12.0, 8.0]).show(ui, |ui| {
            ui.label("Encryption").on_hover_text("The cipher that encrypts the database file.");
            egui::ComboBox::from_id_salt("db_cipher")
                .selected_text(cipher_label(&self.draft.cipher))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.draft.cipher, OuterCipherConfig::AES256, "AES-256")
                        .on_hover_text("The KeePass default. Fast on any computer or phone with AES hardware support.");
                    ui.selectable_value(&mut self.draft.cipher, OuterCipherConfig::ChaCha20, "ChaCha20")
                        .on_hover_text("Equally secure; faster on devices without AES hardware support. Needs KDBX 4.");
                    // Kept selectable only if the database already uses it.
                    if !matches!(self.original.cipher, OuterCipherConfig::AES256 | OuterCipherConfig::ChaCha20) {
                        let label = cipher_label(&self.original.cipher);
                        ui.selectable_value(&mut self.draft.cipher, self.original.cipher.clone(), label);
                    }
                });
            ui.end_row();

            ui.label("Key derivation").on_hover_text(
                "Turns your master password into the encryption key. It is slow on purpose: \
                 whoever gets a copy of the file has to pay that cost for every password they try.",
            );
            let current = KdfKind::of(&self.draft.kdf);
            let mut kind = current;
            egui::ComboBox::from_id_salt("db_kdf").selected_text(kind.label()).show_ui(ui, |ui| {
                for k in [KdfKind::Argon2id, KdfKind::Argon2d, KdfKind::Aes] {
                    ui.selectable_value(&mut kind, k, k.label()).on_hover_text(k.hint());
                }
            });
            ui.end_row();
            if kind != current {
                self.draft.kdf = switch_kdf(&self.draft.kdf, kind, &self.original.kdf);
                // A fresh KDF: pick its cost for this computer right away.
                action = Some(self.start_tuning());
            }

            if let Some(job) = self.cost_rows(ui) {
                // The latest change decides: iterations typed after a memory change are kept.
                self.pending = Some((job, Instant::now()));
                self.measured = None;
            }
        });
        if let Some((job, since)) = self.pending
            && !self.tuning
        {
            let left = SETTLE.saturating_sub(since.elapsed());
            if left.is_zero() {
                action = Some(match job {
                    Job::Pick => self.start_tuning(),
                    Job::Measure => self.start_measuring(),
                });
            } else {
                ui.ctx().request_repaint_after(left);
            }
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let pick = ui
                .add_enabled(!self.tuning, egui::Button::new(ui_kit::labeled(ic::ICON_SPEED, "Pick for")))
                .on_hover_text(
                    "Measures this computer and sets the iterations (or rounds) so that unlocking \
                     takes about this long here.",
                );
            let before = self.target;
            ui.add_enabled_ui(!self.tuning, |ui| {
                egui::ComboBox::from_id_salt("db_target").selected_text(TARGETS[self.target].1).width(70.0).show_ui(ui, |ui| {
                    for (i, (_, label, hint)) in TARGETS.iter().enumerate() {
                        ui.selectable_value(&mut self.target, i, *label).on_hover_text(*hint);
                    }
                });
            });
            ui.label("here");
            if pick.clicked() || self.target != before {
                action = Some(self.start_tuning());
            }
            if self.tuning || self.pending.is_some() {
                ui.spinner();
                ui.weak("Measuring…");
            } else if let Some((kdf, took)) = &self.measured
                && *kdf == self.draft.kdf
            {
                let (chosen, label, _) = TARGETS[self.target];
                let off = (took.as_secs_f64() / chosen.as_secs_f64() - 1.0).abs();
                let hint = if off > HINT_TOLERANCE {
                    format!(" ({label} chosen: press \"Pick for\" to adjust the iterations)")
                } else {
                    String::new()
                };
                ui.weak(format!("Unlocking takes about {:.1} s on this computer.{hint}", took.as_secs_f64()));
            }
        });
        if let Some(err) = &self.error {
            ui_kit::status(ui, ui_kit::Status::Problem, err);
        }
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new(
                    "Every device runs this each time it unlocks the database. Phones are usually \
                     slower than computers: check how long yours takes once the change has synced.",
                )
                .weak(),
            )
            .wrap(),
        );
        action
    }

    fn start_tuning(&mut self) -> DbSettingsAction {
        self.tuning = true;
        self.pending = None;
        self.error = None;
        DbSettingsAction::Tune(self.draft.kdf.clone(), Some(TARGETS[self.target].0))
    }

    fn start_measuring(&mut self) -> DbSettingsAction {
        self.tuning = true;
        self.pending = None;
        self.error = None;
        DbSettingsAction::Tune(self.draft.kdf.clone(), None)
    }

    /// Raw cost parameters of the selected KDF; returns what to do if one changed.
    fn cost_rows(&mut self, ui: &mut egui::Ui) -> Option<Job> {
        let tuning = self.tuning;
        let before = self.draft.kdf.clone();
        match &mut self.draft.kdf {
            KdfConfig::Argon2id { iterations, memory, parallelism, .. }
            | KdfConfig::Argon2 { iterations, memory, parallelism, .. } => {
                ui.label("Iterations").on_hover_text(
                    "How many passes Argon2 makes over its memory. Unlocking time grows in \
                     proportion; \"Pick for\" sets this one.",
                );
                ui.add_enabled(!tuning, egui::DragValue::new(iterations).range(1..=10_000));
                ui.end_row();

                ui.label("Memory").on_hover_text(
                    "Memory needed for every password guess. More memory makes attacks with \
                     graphics cards much more expensive, but every device must have it free \
                     when unlocking. 64 MiB suits phones. Changing it picks the iterations \
                     again for the chosen time.",
                );
                let shown = (*memory / MIB).max(1);
                let mut mib = shown;
                ui.horizontal(|ui| {
                    ui.add_enabled(!tuning, egui::DragValue::new(&mut mib).range(1..=2048));
                    ui.label("MiB");
                });
                // Only when changed: a value that isn't whole MiB stays as it is.
                if mib != shown {
                    *memory = mib * MIB;
                }
                ui.end_row();

                ui.label("Parallelism").on_hover_text(
                    "How many threads may share the work. Apps that use several CPU cores \
                     unlock faster; it doesn't change how much an attacker has to compute. \
                     Changing it picks the iterations again for the chosen time.",
                );
                ui.add_enabled(!tuning, egui::DragValue::new(parallelism).range(1..=16));
                ui.end_row();
            }
            KdfConfig::Aes { rounds } => {
                ui.label("Rounds").on_hover_text(
                    "How many times the key is encrypted with AES (Keepass2Android calls it \
                     \"encryption cycles\"). Unlocking time grows in proportion.",
                );
                ui.add_enabled(!tuning, egui::DragValue::new(rounds).range(1_000..=1_000_000_000).speed(10_000));
                ui.end_row();
            }
            _ => {}
        }
        job_for(&before, &self.draft.kdf)
    }

    fn apply(&self, db: &mut Database) {
        let (d, o) = (&self.draft, &self.original);
        if d.name != o.name {
            let name = d.name.trim();
            db.meta.database_name = (!name.is_empty()).then(|| name.to_string());
            db.meta.database_name_changed = Some(Times::now());
        }
        if d.retention != o.retention {
            ops::set_retention_days(db, d.retention);
        }
        if (d.history_items, d.history_size) != (o.history_items, o.history_size) {
            ops::set_history_limits(db, d.history_items, d.history_size);
        }
        if d.delete_history {
            ops::delete_history(db);
        }
        db.config.outer_cipher_config = d.cipher.clone();
        db.config.kdf_config = d.kdf.clone();
    }
}

fn plural(n: usize, word: &str) -> String {
    match (n, word) {
        (1, _) => format!("1 {word}"),
        (_, "entry") => format!("{n} entries"),
        _ => format!("{n} {word}s"),
    }
}

fn cipher_label(c: &OuterCipherConfig) -> &'static str {
    match c {
        OuterCipherConfig::AES256 => "AES-256",
        OuterCipherConfig::ChaCha20 => "ChaCha20",
        OuterCipherConfig::Twofish => "Twofish",
        _ => "Other",
    }
}

fn format_line(db: &Database) -> String {
    if sync::needs_upgrade(db) {
        format!("Format: {} (saving upgrades it to KDBX 4.1)", sync::version_name(db))
    } else {
        format!("Format: {}", sync::version_name(db))
    }
}

/// The KDF the user picked, with sensible starting values: Argon2 variants
/// keep each other's parameters; back to the database's own KDF restores it.
fn switch_kdf(current: &KdfConfig, to: KdfKind, original: &KdfConfig) -> KdfConfig {
    if KdfKind::of(original) == to {
        return original.clone();
    }
    let (iterations, memory, parallelism) = match current {
        KdfConfig::Argon2id { iterations, memory, parallelism, .. }
        | KdfConfig::Argon2 { iterations, memory, parallelism, .. } => (*iterations, *memory, *parallelism),
        _ => (2, ARGON2_MEMORY_MIB * MIB, ARGON2_PARALLELISM),
    };
    let version = argon2::Version::Version13;
    match to {
        KdfKind::Argon2id => KdfConfig::Argon2id { iterations, memory, parallelism, version },
        KdfKind::Argon2d => KdfConfig::Argon2 { iterations, memory, parallelism, version },
        KdfKind::Aes => KdfConfig::Aes { rounds: 1_000_000 },
    }
}

// --- measuring -------------------------------------------------------------------

/// What a change to the cost fields asks for: the iterations (or rounds) set by
/// hand are kept and measured; other parameters changed re-pick the iterations.
fn job_for(before: &KdfConfig, after: &KdfConfig) -> Option<Job> {
    if after == before {
        None
    } else if cost(after) != cost(before) {
        Some(Job::Measure)
    } else {
        Some(Job::Pick)
    }
}

/// The cost knob of a KDF: Argon2 iterations or AES rounds.
fn cost(kdf: &KdfConfig) -> u64 {
    match kdf {
        KdfConfig::Argon2id { iterations, .. } | KdfConfig::Argon2 { iterations, .. } => *iterations,
        KdfConfig::Aes { rounds } => *rounds,
        _ => 1,
    }
}

fn with_cost(kdf: &KdfConfig, n: u64) -> KdfConfig {
    let mut kdf = kdf.clone();
    match &mut kdf {
        KdfConfig::Argon2id { iterations, .. } | KdfConfig::Argon2 { iterations, .. } => *iterations = n,
        KdfConfig::Aes { rounds } => *rounds = n,
        _ => {}
    }
    kdf
}

/// How long one key derivation takes here: the time to save an empty
/// database, which runs the KDF once, exactly like unlocking does.
pub fn kdf_time(kdf: &KdfConfig) -> Result<Duration> {
    let mut db = Database::new();
    db.config.kdf_config = kdf.clone();
    let key = DatabaseKey::new().with_password("measure");
    let start = Instant::now();
    db.save(&mut Vec::new(), key).context("cannot run the key derivation")?;
    Ok(start.elapsed())
}

/// Pick the cost for `target` (see [`tune`]), or with `None` only measure `kdf`
/// as it is.
pub fn measure_or_tune(kdf: KdfConfig, target: Option<Duration>) -> Result<(KdfConfig, Duration)> {
    match target {
        Some(target) => tune(&kdf, target),
        None => {
            let took = kdf_time(&kdf)?;
            Ok((kdf, took))
        }
    }
}

/// Key derivation for a new database: Argon2id with the starting values,
/// iterations picked for the default unlock time (worker thread, ~2 s).
pub fn new_database_kdf() -> Result<KdfConfig> {
    let start = KdfConfig::Argon2id {
        iterations: 2,
        memory: ARGON2_MEMORY_MIB * MIB,
        parallelism: ARGON2_PARALLELISM,
        version: argon2::Version::Version13,
    };
    Ok(tune(&start, TARGETS[DEFAULT_TARGET].0)?.0)
}

/// Allowed cost range per KDF (same as the dialog's fields).
fn cost_range(kdf: &KdfConfig) -> (u64, u64) {
    if matches!(kdf, KdfConfig::Aes { .. }) { (1_000, 1_000_000_000) } else { (1, 10_000) }
}

/// Set the cost so one key derivation takes about `target` here; returns the
/// new settings and the measured time.
///
/// Time grows linearly with the cost, but very short runs are unreliable (CPU
/// still at its idle clock, memory allocated fresh, the app busy). So: double
/// the cost until a run takes a quarter of the target (which also warms the
/// CPU up), scale from there, then correct once if still off.
pub fn tune(kdf: &KdfConfig, target: Duration) -> Result<(KdfConfig, Duration)> {
    let (min, max) = cost_range(kdf);
    let mut n = if matches!(kdf, KdfConfig::Aes { .. }) { 100_000 } else { 1 };
    let mut took = kdf_time(&with_cost(kdf, n))?;
    while took < target / 4 && n < max {
        n = (n * 2).min(max);
        took = kdf_time(&with_cost(kdf, n))?;
    }
    for _ in 0..2 {
        let off = took.as_secs_f64() / target.as_secs_f64() - 1.0;
        if off.abs() <= TOLERANCE {
            break;
        }
        let scaled = (n as f64 * target.as_secs_f64() / took.as_secs_f64().max(1e-6)).round() as u64;
        let next = scaled.clamp(min, max);
        if next == n {
            break;
        }
        n = next;
        took = kdf_time(&with_cost(kdf, n))?;
    }
    Ok((with_cost(kdf, n), took))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argon2id(iterations: u64) -> KdfConfig {
        KdfConfig::Argon2id { iterations, memory: 8 * MIB, parallelism: 2, version: argon2::Version::Version13 }
    }

    #[test]
    fn tuning_scales_the_cost_to_the_target() {
        let target = Duration::from_millis(200);
        let (tuned, took) = tune(&argon2id(1), target).unwrap();
        assert!(cost(&tuned) >= 1);
        assert!(matches!(tuned, KdfConfig::Argon2id { memory, parallelism: 2, .. } if memory == 8 * MIB));
        // Generous: tests run in parallel on a busy machine.
        assert!(took > target / 2 && took < target * 2, "took {took:?}");
        let (aes, _) = tune(&KdfConfig::Aes { rounds: 1 }, Duration::from_millis(50)).unwrap();
        assert!(cost(&aes) > 1_000, "AES rounds: {}", cost(&aes));
    }

    #[test]
    fn edits_pick_again_or_only_measure() {
        let base = argon2id(5);
        assert!(job_for(&base, &base).is_none());
        assert!(job_for(&base, &argon2id(9)) == Some(Job::Measure), "iterations by hand: kept");
        let KdfConfig::Argon2id { iterations, parallelism, version, .. } = base.clone() else { unreachable!() };
        let more_memory = KdfConfig::Argon2id { iterations, memory: 64 * MIB, parallelism, version };
        assert!(job_for(&base, &more_memory) == Some(Job::Pick));
        let more_threads = KdfConfig::Argon2id { iterations, memory: 8 * MIB, parallelism: 4, version };
        assert!(job_for(&base, &more_threads) == Some(Job::Pick));
        let aes = KdfConfig::Aes { rounds: 1_000_000 };
        assert!(job_for(&aes, &KdfConfig::Aes { rounds: 2_000_000 }) == Some(Job::Measure));
    }

    #[test]
    fn switching_kdf_keeps_or_restores_parameters() {
        let aes = KdfConfig::Aes { rounds: 60_000 };
        let a = switch_kdf(&aes, KdfKind::Argon2id, &aes);
        assert!(
            matches!(a, KdfConfig::Argon2id { memory, parallelism, .. } if memory == ARGON2_MEMORY_MIB * MIB && parallelism == ARGON2_PARALLELISM)
        );
        let d = switch_kdf(&argon2id(7), KdfKind::Argon2d, &aes);
        assert!(matches!(d, KdfConfig::Argon2 { iterations: 7, .. }));
        assert_eq!(switch_kdf(&d, KdfKind::Aes, &aes), aes, "back to the original: its own rounds");
    }

    #[test]
    fn new_settings_survive_saving() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_db_with_password.kdbx");
        let key = sync::make_key("demopass", None).unwrap();
        let mut db = sync::decrypt(&std::fs::read(path).unwrap(), &key).unwrap();
        sync::upgrade(&mut db);
        let mut dialog = DbSettingsDialog::new(&db);
        dialog.draft.name = "  My passwords ".into();
        dialog.draft.cipher = OuterCipherConfig::ChaCha20;
        dialog.draft.kdf = argon2id(3);
        assert_eq!((dialog.draft.history_items, dialog.draft.history_size), (Some(10), Some(6 * MIB)));
        dialog.draft.history_items = Some(3);
        dialog.draft.history_size = None;
        dialog.apply(&mut db);

        let reopened = sync::decrypt(&sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        assert_eq!(reopened.meta.database_name.as_deref(), Some("My passwords"));
        assert!(reopened.meta.database_name_changed.is_some());
        assert_eq!(reopened.config.outer_cipher_config, OuterCipherConfig::ChaCha20);
        assert_eq!(reopened.config.kdf_config, argon2id(3));
        assert_eq!(ops::history_limits(&reopened), (Some(3), None));
        assert_eq!((reopened.meta.history_max_items, reopened.meta.history_max_size), (Some(3), Some(-1)));
        assert_eq!(reopened.num_entries(), db.num_entries());
    }
}

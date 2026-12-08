//! "Choose your database": two ways to find the file on Google Drive.
//!
//! * Search: fuzzy find as you type, keyboard driven (↑/↓/Enter).
//! * Browse: folders and breadcrumbs, including shared drives.
//!
//! Both show only `.kdbx` files unless "Show all files" is ticked.

use crate::app::{Msg, Spawner};
use crate::auth::Session;
use crate::drive::{self, FileMeta, Found, Root};
use crate::fuzzy;
use crate::ui_kit::{self, FOLDER_COLOR, Rich, Status, Trailing, ic};
use eframe::egui;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Wait this long after the last keystroke before asking Drive.
const DEBOUNCE: Duration = Duration::from_millis(300);
const MAX_ROWS: usize = 200;

pub enum Event {
    Databases(anyhow::Result<Vec<Found>>),
    Remote { generation: u64, term: String, result: anyhow::Result<Vec<Found>> },
    Roots(anyhow::Result<Vec<Root>>),
    Listing { generation: u64, result: anyhow::Result<Vec<FileMeta>> },
}

enum Load<T> {
    Loading,
    Ready(T),
    Failed(String),
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Search,
    Browse,
}

pub struct Picker {
    session: Arc<Session>,
    spawner: Spawner,
    mode: Mode,
    show_all: bool,

    // Search
    databases: Load<Vec<Found>>,
    query: String,
    edited_at: Option<Instant>,
    remote: Option<(String, Load<Vec<Found>>)>,
    remote_generation: u64,
    cursor: usize,
    focus_search: bool,

    // Browse
    roots: Option<Load<Vec<Root>>>,
    crumbs: Vec<(String, String)>,
    listing: Option<Load<Vec<FileMeta>>>,
    listing_generation: u64,
}

impl Picker {
    pub fn new(session: Arc<Session>, spawner: Spawner) -> Self {
        let s = session.clone();
        spawner.run(move || Msg::Picker(Event::Databases(drive::find_databases(&s))));
        Self {
            session,
            spawner,
            mode: Mode::Search,
            show_all: false,
            databases: Load::Loading,
            query: String::new(),
            edited_at: None,
            remote: None,
            remote_generation: 0,
            cursor: 0,
            focus_search: true,
            roots: None,
            crumbs: vec![("root".into(), "My Drive".into())],
            listing: None,
            listing_generation: 0,
        }
    }

    pub fn on_event(&mut self, event: Event) {
        match event {
            Event::Databases(r) => self.databases = load(r),
            Event::Remote { generation, term, result } => {
                if generation == self.remote_generation {
                    self.remote = Some((term, load(result)));
                }
            }
            Event::Roots(r) => self.roots = Some(load(r)),
            Event::Listing { generation, result } => {
                if generation == self.listing_generation {
                    self.listing = Some(load(result));
                }
            }
        }
    }

    /// Returns the file the user picked.
    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<Found> {
        ui.heading("Choose your database");
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.mode, Mode::Search, ui_kit::labeled(ic::ICON_SEARCH, "Search"));
            ui.selectable_value(&mut self.mode, Mode::Browse, ui_kit::labeled(ic::ICON_FOLDER_OPEN, "Browse"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.checkbox(&mut self.show_all, "Show all files").changed() && self.show_all {
                    // Search right away with what's typed already.
                    self.edited_at = Some(Instant::now() - DEBOUNCE);
                }
            });
        });
        ui.separator();
        match self.mode {
            Mode::Search => self.search_ui(ui),
            Mode::Browse => self.browse_ui(ui),
        }
    }

    // --- Search ---------------------------------------------------------------

    fn search_ui(&mut self, ui: &mut egui::Ui) -> Option<Found> {
        // Arrow keys move the selection instead of the text cursor.
        let (down, up) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
                i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
            )
        });

        let hint = if self.show_all { "Search all files…" } else { "Type to filter, e.g.  pass" };
        let edit = ui_kit::edit_menu(
            ui.add(
                egui::TextEdit::singleline(&mut self.query)
                    .hint_text(hint)
                    .desired_width(f32::INFINITY)
                    .margin(egui::vec2(10.0, 8.0)),
            ),
            false,
        );
        if self.focus_search {
            edit.request_focus();
            self.focus_search = false;
        }
        if edit.changed() {
            self.cursor = 0;
            self.edited_at = Some(Instant::now());
        }
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        self.maybe_search_drive(ui.ctx());

        // Candidates: all .kdbx files, plus Drive search hits for "all files".
        let mut candidates: Vec<&Found> = match &self.databases {
            Load::Ready(found) => found.iter().collect(),
            _ => Vec::new(),
        };
        if self.show_all
            && let Some((_, Load::Ready(hits))) = &self.remote
        {
            for hit in hits {
                if !candidates.iter().any(|c| c.meta.id == hit.meta.id) {
                    candidates.push(hit);
                }
            }
        }
        let ranked = fuzzy::rank(candidates, &self.query, true, |f| f.haystack());

        if !ranked.is_empty() {
            if down {
                self.cursor = (self.cursor + 1).min(ranked.len() - 1);
            }
            if up {
                self.cursor = self.cursor.saturating_sub(1);
            }
            self.cursor = self.cursor.min(ranked.len() - 1);
        }
        if enter && let Some((f, _)) = ranked.get(self.cursor) {
            return Some((*f).clone());
        }

        ui.add_space(4.0);
        match &self.databases {
            Load::Loading => ui_kit::status(ui, Status::Waiting, "Looking for KeePass databases on your Drive…"),
            Load::Failed(e) => ui_kit::status(ui, Status::Problem, e),
            Load::Ready(_) => {}
        }
        if self.show_all {
            match &self.remote {
                _ if self.query.trim().is_empty() => {
                    ui.weak("Type a name to search all your files.");
                }
                Some((_, Load::Loading)) => ui_kit::status(ui, Status::Waiting, "Searching all files…"),
                Some((_, Load::Failed(e))) => ui_kit::status(ui, Status::Problem, e),
                _ => {}
            }
        }
        if matches!(self.databases, Load::Ready(_)) && ranked.is_empty() {
            let msg = match (self.query.trim().is_empty(), self.show_all) {
                (true, _) => "No .kdbx files found. Try **Browse**, or tick **Show all files**.",
                (false, false) => "No matching .kdbx file. Not named .kdbx? Tick **Show all files**.",
                (false, true) => "Nothing matches.",
            };
            ui_kit::rich(ui, msg);
        }

        let mut picked = None;
        egui::ScrollArea::vertical()
            .max_height(380.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (i, (f, marks)) in ranked.iter().take(MAX_ROWS).enumerate() {
                    let offset = f.haystack().chars().count() - f.meta.name.chars().count();
                    let name_marks = fuzzy::marks_in_suffix(marks, offset);
                    let job = Rich::new(ui)
                        .strong_marked(&f.meta.name, &name_marks)
                        .weak_small(&format!("\n{}", f.location()))
                        .build();
                    let when = pretty_time(&f.meta.modified_time);
                    let lead = file_icon(ui, &f.meta);
                    let row = ui_kit::list_row(ui, i == self.cursor, Some(lead), job, Trailing::Text(&when));
                    if i == self.cursor && (up || down) {
                        row.scroll_to_me(None);
                    }
                    if row.clicked() {
                        picked = Some((*f).clone());
                    }
                }
            });
        if !ranked.is_empty() {
            ui.weak("Arrow keys to move, Enter to open");
        }
        picked
    }

    fn maybe_search_drive(&mut self, ctx: &egui::Context) {
        if !self.show_all {
            return;
        }
        let Some(edited) = self.edited_at else { return };
        let wait = DEBOUNCE.saturating_sub(edited.elapsed());
        if !wait.is_zero() {
            ctx.request_repaint_after(wait);
            return;
        }
        self.edited_at = None;
        // Drive matches word prefixes, so ask for the longest word typed.
        let Some(term) = self
            .query
            .split(|c: char| c.is_whitespace() || c == '/')
            .max_by_key(|w| w.chars().count())
            .filter(|w| w.chars().count() >= 2)
            .map(str::to_string)
        else {
            return;
        };
        if matches!(&self.remote, Some((t, Load::Ready(_) | Load::Loading)) if *t == term) {
            return;
        }
        self.remote_generation += 1;
        let generation = self.remote_generation;
        self.remote = Some((term.clone(), Load::Loading));
        let s = self.session.clone();
        self.spawner.run(move || {
            let result = drive::search_names(&s, &term);
            Msg::Picker(Event::Remote { generation, term, result })
        });
    }

    // --- Browse ---------------------------------------------------------------

    fn browse_ui(&mut self, ui: &mut egui::Ui) -> Option<Found> {
        if self.roots.is_none() {
            self.roots = Some(Load::Loading);
            let s = self.session.clone();
            self.spawner.run(move || Msg::Picker(Event::Roots(drive::roots(&s))));
        }
        if self.listing.is_none() {
            self.open_folder(None);
        }

        // Drives (only worth showing if there is more than "My Drive").
        let mut go_root = None;
        if let Some(Load::Ready(roots)) = &self.roots
            && roots.len() > 1
        {
            ui.horizontal_wrapped(|ui| {
                for r in roots {
                    let current = self.crumbs.first().is_some_and(|c| c.0 == r.id);
                    let glyph = if r.id == "root" { ic::ICON_HARD_DRIVE } else { ic::ICON_FOLDER_SHARED };
                    if ui.selectable_label(current, ui_kit::labeled(glyph, &r.name)).clicked() {
                        go_root = Some(r.clone());
                    }
                }
            });
        }
        if let Some(r) = go_root {
            self.crumbs = vec![(r.id, r.name)];
            self.open_folder(None);
        }

        // Breadcrumbs.
        let mut go_up_to = None;
        ui.horizontal_wrapped(|ui| {
            let last = self.crumbs.len() - 1;
            for (i, (_, name)) in self.crumbs.iter().enumerate() {
                if i > 0 {
                    let c = ui.visuals().weak_text_color();
                    ui.label(ui_kit::icon(ic::ICON_CHEVRON_RIGHT, 18.0, c));
                }
                if i == last {
                    ui.strong(name);
                } else if ui.link(name).clicked() {
                    go_up_to = Some(i);
                }
            }
        });
        if let Some(i) = go_up_to {
            self.crumbs.truncate(i + 1);
            self.open_folder(None);
        }
        ui.add_space(4.0);

        let mut enter = None;
        let mut picked = None;
        match &self.listing {
            None | Some(Load::Loading) => ui_kit::status(ui, Status::Waiting, "Loading folder…"),
            Some(Load::Failed(e)) => ui_kit::status(ui, Status::Problem, e),
            Some(Load::Ready(files)) => {
                let hidden = files
                    .iter()
                    .filter(|f| !f.is_folder() && !f.is_kdbx() && !self.show_all)
                    .count();
                let visible: Vec<&FileMeta> = files
                    .iter()
                    .filter(|f| f.is_folder() || f.is_kdbx() || self.show_all)
                    .collect();
                if visible.is_empty() {
                    ui.weak(if files.is_empty() { "This folder is empty." } else { "No .kdbx files or folders here." });
                }
                egui::ScrollArea::vertical()
                    .max_height(380.0)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for f in visible.iter().take(MAX_ROWS) {
                            let when = pretty_time(&f.modified_time);
                            let trailing = if f.is_folder() {
                                Trailing::Icon(ic::ICON_CHEVRON_RIGHT)
                            } else {
                                Trailing::Text(&when)
                            };
                            let job = Rich::new(ui).strong(&f.name).build();
                            let lead = file_icon(ui, f);
                            if ui_kit::list_row(ui, false, Some(lead), job, trailing).clicked() {
                                if f.is_folder() {
                                    enter = Some((f.id.clone(), f.name.clone()));
                                } else {
                                    picked = Some(Found {
                                        meta: (*f).clone(),
                                        path: self.crumbs.iter().map(|c| c.1.clone()).collect(),
                                    });
                                }
                            }
                        }
                    });
                if hidden > 0 {
                    ui_kit::rich(
                        ui,
                        &format!("{hidden} other file(s) hidden. Tick **Show all files** to see them."),
                    );
                }
            }
        }
        if let Some(folder) = enter {
            self.open_folder(Some(folder));
        }
        picked
    }

    /// Enter `sub` (or reload the current crumb) and list it.
    fn open_folder(&mut self, sub: Option<(String, String)>) {
        if let Some(sub) = sub {
            self.crumbs.push(sub);
        }
        let Some((id, _)) = self.crumbs.last() else { return };
        self.listing_generation += 1;
        let generation = self.listing_generation;
        self.listing = Some(Load::Loading);
        let (s, id) = (self.session.clone(), id.clone());
        self.spawner
            .run(move || Msg::Picker(Event::Listing { generation, result: drive::list_folder(&s, &id) }));
    }
}

/// Folder, KeePass database or any other file.
fn file_icon(ui: &egui::Ui, f: &FileMeta) -> (ui_kit::MaterialIcon, egui::Color32) {
    if f.is_folder() {
        (ic::ICON_FOLDER, FOLDER_COLOR)
    } else if f.is_kdbx() {
        (ic::ICON_KEY, ui_kit::accent(ui))
    } else {
        (ic::ICON_DESCRIPTION, ui.visuals().weak_text_color())
    }
}

fn load<T>(r: anyhow::Result<T>) -> Load<T> {
    match r {
        Ok(v) => Load::Ready(v),
        Err(e) => Load::Failed(crate::hint::Hint::from_error(&e).message),
    }
}

/// `2026-11-14T10:22:33.123Z` → `2026-11-14 10:22`
pub fn pretty_time(rfc3339: &str) -> String {
    match (rfc3339.get(..10), rfc3339.get(11..16)) {
        (Some(date), Some(time)) => format!("{date} {time}"),
        _ => rfc3339.to_string(),
    }
}

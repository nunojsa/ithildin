//! An entry's earlier versions (its history): the "History" menu of the entry
//! page, showing a version (the entry page itself, read-only), and restoring
//! one.
//!
//! Restoring loads the version into the page as unsaved changes: Save keeps
//! it (the version it replaces goes into the history, as with any edit),
//! "Undo changes" goes back. Nothing in the database changes before Save.

use super::*;

/// An earlier version being looked at.
pub(super) struct Viewing {
    index: usize,
    /// When it was saved (UTC).
    saved: Option<NaiveDateTime>,
    fields: Fields,
    /// Its hidden fields shown (apart from the page's own).
    revealed: HashSet<Key>,
}

/// While the page shows an earlier version: what the top bar needs, and what
/// it asked for.
pub(super) struct ReadOnly {
    index: usize,
    saved: Option<NaiveDateTime>,
    /// The page (the current version) has unsaved edits: no restoring.
    page_dirty: bool,
    pub(super) exit: Option<Pick>,
}

/// A choice in the History menu, or the buttons of a shown version.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Pick {
    Current,
    Version(usize),
    Restore,
}

/// The entry's versions, newest first: `None` = the current one, then the
/// earlier ones by their place in the history; with when each was saved.
fn versions(db: &Database, id: EntryId) -> Vec<(Option<usize>, Option<NaiveDateTime>)> {
    let Some(e) = db.entry(id) else { return vec![] };
    let count = e.history.as_ref().map_or(0, |h| h.get_entries().len());
    let earlier = (0..count).filter_map(|i| Some((Some(i), e.historical(i)?.times.last_modification)));
    std::iter::once((None, e.times.last_modification)).chain(earlier).collect()
}

fn when(saved: Option<NaiveDateTime>) -> String {
    saved.map_or_else(|| "Unknown date".into(), |t| to_local(t).format("%Y-%m-%d %H:%M").to_string())
}

impl Editor {
    /// The page, or (while a version is looked at) that version in the page,
    /// read-only.
    pub fn ui(&mut self, ui: &mut egui::Ui, db: &Database, icons: &mut IconCache, busy: bool) -> Option<EditorAction> {
        let Some(mut v) = self.viewing.take() else {
            return self.page(ui, db, icons, busy);
        };
        self.read_only = Some(ReadOnly { index: v.index, saved: v.saved, page_dirty: self.is_dirty(), exit: None });
        std::mem::swap(&mut self.current, &mut v.fields);
        std::mem::swap(&mut self.revealed, &mut v.revealed);
        let action = self.page(ui, db, icons, busy);
        std::mem::swap(&mut self.current, &mut v.fields);
        std::mem::swap(&mut self.revealed, &mut v.revealed);
        let exit = self.read_only.take().and_then(|r| r.exit);
        self.after_viewing(db, v, exit);
        action
    }

    /// What the shown version's buttons asked for (`None`: keep showing it).
    fn after_viewing(&mut self, db: &Database, v: Viewing, exit: Option<Pick>) {
        match exit {
            None => self.viewing = Some(v),
            Some(Pick::Current) => self.scroll_to_top = true,
            Some(Pick::Version(i)) => self.view_version(db, i),
            Some(Pick::Restore) => {
                self.current = v.fields;
                self.scroll_to_top = true;
            }
        }
    }

    /// Back from an earlier version to the page (the mouse back button);
    /// false if none is shown.
    pub fn leave_version(&mut self) -> bool {
        if self.viewing.take().is_none() {
            return false;
        }
        self.scroll_to_top = true;
        true
    }

    /// Look at the earlier version `index`.
    fn view_version(&mut self, db: &Database, index: usize) {
        let Some(v) = self.id().and_then(|id| db.entry(id)).and_then(|e| {
            let v = e.historical(index)?;
            Some(Viewing { index, saved: v.times.last_modification, fields: Fields::from_entry(&v), revealed: HashSet::new() })
        }) else {
            return;
        };
        self.viewing = Some(v);
        self.scroll_to_top = true;
    }

    /// The "History" button of an existing entry: a menu of its versions.
    pub(super) fn history_menu(&mut self, ui: &mut egui::Ui, db: &Database) {
        let Some(id) = self.id() else { return };
        let lines = versions(db, id);
        if lines.len() < 2 {
            return;
        }
        let shown = self.read_only.as_ref().map(|r| r.index);
        let mut pick = None;
        ui.menu_button(ui_kit::labeled(ic::ICON_HISTORY, &format!("History ({})", lines.len() - 1)), |ui| {
            for (index, saved) in &lines {
                let selected = *index == shown;
                let text = match index {
                    None => format!("{}  (current)", when(*saved)),
                    Some(_) => when(*saved),
                };
                if ui.selectable_label(selected, text).clicked() {
                    pick = Some(index.map_or(Pick::Current, Pick::Version));
                    ui.close();
                }
                if index.is_none() {
                    ui.separator();
                }
            }
        })
        .response
        .on_hover_text("Earlier versions of this entry, newest first");
        match (pick, &mut self.read_only) {
            (Some(p), Some(r)) => r.exit = Some(p),
            (Some(Pick::Version(i)), None) => self.view_version(db, i),
            _ => {}
        }
    }

    /// The top bar while a version is shown: which one, back, History, Restore.
    pub(super) fn version_bar(&mut self, ui: &mut egui::Ui, db: &Database) {
        let Some(r) = &self.read_only else { return };
        let (saved, page_dirty) = (r.saved, r.page_dirty);
        let mut pick = None;
        ui.horizontal(|ui| {
            if ui.button(ui_kit::labeled(ic::ICON_ARROW_BACK, "Current version")).on_hover_text("Esc").clicked() {
                pick = Some(Pick::Current);
            }
            ui.strong(format!("Version of {}", when(saved)));
            ui.weak("(read-only)");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let restore = ui
                    .add_enabled(!page_dirty, egui::Button::new(ui_kit::labeled(ic::ICON_RESTORE, "Restore this version")))
                    .on_hover_text("Puts this version's values in the page; Save keeps them, Undo changes goes back")
                    .on_disabled_hover_text("Save or undo your edits first");
                if restore.clicked() {
                    pick = Some(Pick::Restore);
                }
                self.history_menu(ui, db);
            });
        });
        if let (Some(p), Some(r)) = (pick, &mut self.read_only) {
            r.exit = Some(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_db() -> Database {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_db_with_password.kdbx");
        let key = crate::sync::make_key("demopass", None).unwrap();
        let mut db = crate::sync::decrypt(&std::fs::read(path).unwrap(), &key).unwrap();
        crate::sync::upgrade(&mut db);
        db
    }

    /// Save the page as the vault does (`save_edit`).
    fn save(db: &mut Database, editor: &Editor) {
        let id = editor.id().unwrap();
        db.entry_mut(id).unwrap().edit_tracking(|e| {
            editor.current.apply(e);
            editor.current.apply_extras(&mut e.as_mut());
            e.times.last_modification = Some(Times::now() + chrono::Duration::minutes(5));
        });
    }

    /// A new entry edited twice: user + password + a file, then notes + another file content.
    fn entry_with_history(db: &mut Database) -> EntryId {
        let root = db.root().id();
        let id = ops::new_entry(db, root).unwrap();
        let later = |minutes| Some(Times::now() + chrono::Duration::minutes(minutes));
        db.entry_mut(id).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::USERNAME, "ana");
            e.set_protected(fields::PASSWORD, "old secret");
            e.as_mut().add_attachment("key.txt", Value::protected(b"old key".to_vec()));
            e.times.last_modification = later(1);
        });
        db.entry_mut(id).unwrap().edit_tracking(|e| {
            e.set_unprotected(fields::NOTES, "new notes");
            e.set_protected(fields::PASSWORD, "new secret");
            e.as_mut().add_attachment("key.txt", Value::protected(b"new key".to_vec()));
            e.times.last_modification = later(2);
        });
        id
    }

    /// Draw the page once (offscreen), as the app does every frame.
    fn frame(editor: &mut Editor, db: &Database) {
        let ctx = egui::Context::default();
        crate::ui_kit::apply_style(&ctx);
        let mut icons = IconCache::default();
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(900.0, 700.0))),
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                editor.ui(ui, db, &mut icons, false);
            });
        });
        out.textures_delta.clear();
    }

    #[test]
    fn the_menu_lists_the_versions_newest_first() {
        let mut db = fixture_db();
        let id = entry_with_history(&mut db);
        let lines = versions(&db, id);
        assert_eq!(lines.iter().map(|l| l.0).collect::<Vec<_>>(), [None, Some(0), Some(1)], "current first");
        assert!(lines[0].1 > lines[1].1 && lines[1].1 > lines[2].1, "newest first");
    }

    #[test]
    fn a_version_is_shown_in_the_page_and_changes_nothing() {
        let mut db = fixture_db();
        let id = entry_with_history(&mut db);
        let mut editor = Editor::open(&db, id).unwrap();
        editor.view_version(&db, 0);
        frame(&mut editor, &db);
        assert!(editor.viewing.is_some(), "still shown after a frame");
        assert!(editor.read_only.is_none(), "read-only only while drawing");
        assert_eq!(editor.current.password, "new secret", "the page keeps the current version");
        assert!(!editor.is_dirty(), "looking changes nothing");
    }

    #[test]
    fn restoring_puts_the_version_in_the_page_until_saved() {
        let mut db = fixture_db();
        let id = entry_with_history(&mut db);
        let mut editor = Editor::open(&db, id).unwrap();
        editor.view_version(&db, 0);
        frame(&mut editor, &db);
        // "Restore this version" (a click can't be simulated here)
        let v = editor.viewing.take().unwrap();
        editor.after_viewing(&db, v, Some(Pick::Restore));
        assert!(editor.viewing.is_none(), "back to the page");
        assert!(editor.is_dirty(), "restored values are unsaved changes");
        assert_eq!(editor.current.password, "old secret");
        assert_eq!(db.entry(id).unwrap().get_password(), Some("new secret"), "the database is unchanged");

        save(&mut db, &editor);
        let key = crate::sync::make_key("demopass", None).unwrap();
        let db = crate::sync::decrypt(&crate::sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        let e = db.entry(id).unwrap();
        assert_eq!((e.get_username(), e.get_password()), (Some("ana"), Some("old secret")));
        assert_eq!(e.get(fields::NOTES).unwrap_or(""), "", "notes as in that version");
        assert_eq!(e.attachment_by_name("key.txt").unwrap().data.get(), b"old key");
        let replaced = e.historical(0).unwrap();
        assert_eq!(replaced.get_password(), Some("new secret"), "the replaced version is in the history");
        assert_eq!(replaced.attachment_by_name("key.txt").unwrap().data.get(), b"new key");
        assert_eq!(versions(&db, id).len(), 4);
    }

    #[test]
    fn back_leaves_the_page_as_it_was() {
        let mut db = fixture_db();
        let id = entry_with_history(&mut db);
        let mut editor = Editor::open(&db, id).unwrap();
        editor.current.title = "typed".into();
        editor.view_version(&db, 1);
        frame(&mut editor, &db);
        assert_eq!(editor.viewing.as_ref().unwrap().fields.username, "", "the oldest version: the new entry");
        assert_eq!(editor.current.title, "typed", "edits kept while looking");
        let v = editor.viewing.take().unwrap();
        editor.after_viewing(&db, v, Some(Pick::Current));
        assert!(editor.viewing.is_none());
        assert_eq!(editor.current.title, "typed", "and after going back");

        // the mouse back button: to the page, not out of it
        editor.view_version(&db, 0);
        assert!(editor.leave_version(), "left the version");
        assert!(editor.viewing.is_none() && editor.current.title == "typed");
        assert!(!editor.leave_version(), "on the page: nothing to leave, the vault closes the page");
    }
}

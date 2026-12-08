//! The entry page: shows one entry and lets the user edit it, or fills in a
//! new one.
//!
//! Edits happen on a copy of the fields; "Save" writes them back into the
//! database (keeping the previous version in the entry's history, like
//! KeePass does).

use crate::datepick;
use crate::genui;
use crate::icons::{self, Choice, IconCache, Pic};
use crate::ops;
use crate::passgen;
use crate::templates::{self, Kind, Template};
use crate::ui_kit::{self, ic};
use chrono::{Datelike, Local, NaiveDateTime, TimeZone};
use std::collections::HashSet;
use eframe::egui;
use keepass::db::{Database, Entry, EntryId, EntryMut, EntryRef, GroupId, Icon, Times, Value, fields};
use uuid::Uuid;
use zeroize::Zeroize;

mod history;

/// Bookkeeping fields of KeePass entry templates (the KPEntryTemplates
/// format, also used by Keepass2Android), e.g. `_etm_template_uuid` on an
/// entry made from a template. Not shown, but kept when saving, so other apps
/// still recognise the entry (the template link is edited through
/// `Fields::template`).
const TEMPLATE_PREFIX: &str = "_etm_";

fn is_hidden(name: &str) -> bool {
    name.starts_with(TEMPLATE_PREFIX)
}

#[derive(Clone, PartialEq, Default)]
pub struct Fields {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    custom: Vec<CustomField>,
    attachments: Vec<Attachment>,
    icon: Option<Icon>,
    /// An image picked as the icon, stored on Save (PNG).
    new_icon: Option<Vec<u8>>,
    /// The entry expires at `expiry`.
    expires: bool,
    /// UTC, as stored in the database.
    expiry: NaiveDateTime,
    /// The template the entry is made from (`_etm_template_uuid`).
    template: Option<Uuid>,
}

/// A file attached to the entry (kept encrypted inside the database).
#[derive(Clone, PartialEq)]
struct Attachment {
    name: String,
    data: Value<Vec<u8>>,
}

#[derive(Clone, PartialEq)]
struct CustomField {
    name: String,
    value: String,
    protected: bool,
}

/// Which value of `Fields` a row of the entry page edits.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Username,
    Password,
    Url,
    Custom(String),
}

impl Fields {
    fn from_entry(e: &EntryRef<'_>) -> Self {
        let get = |k: &str| e.get(k).unwrap_or("").to_string();
        let mut custom: Vec<CustomField> = e
            .fields
            .iter()
            .filter(|(k, _)| !fields::KNOWN_FIELDS.contains(&k.as_str()) && !is_hidden(k))
            .map(|(k, v)| CustomField { name: k.clone(), value: v.to_string(), protected: v.is_protected() })
            .collect();
        custom.sort_by(|a, b| a.name.cmp(&b.name));
        let mut attachments: Vec<Attachment> =
            e.attachments_named().map(|(name, a)| Attachment { name: name.to_string(), data: a.data.clone() }).collect();
        attachments.sort_by(|a, b| a.name.cmp(&b.name));
        Self {
            title: get(fields::TITLE),
            username: get(fields::USERNAME),
            password: get(fields::PASSWORD),
            url: get(fields::URL),
            notes: get(fields::NOTES),
            custom,
            attachments,
            icon: e.icon().cloned(),
            new_icon: None,
            expires: e.times.expires == Some(true),
            expiry: e.times.expiry,
            template: templates::link_in(&e.fields),
        }
    }

    fn value_mut(&mut self, key: &Key) -> Option<&mut String> {
        match key {
            Key::Username => Some(&mut self.username),
            Key::Password => Some(&mut self.password),
            Key::Url => Some(&mut self.url),
            Key::Custom(name) => self.custom.iter_mut().find(|c| c.name == *name).map(|c| &mut c.value),
        }
    }

    fn value(&self, key: &Key) -> &str {
        match key {
            Key::Username => &self.username,
            Key::Password => &self.password,
            Key::Url => &self.url,
            Key::Custom(name) => self.custom.iter().find(|c| c.name == *name).map_or("", |c| c.value.as_str()),
        }
    }

    /// Every field of the template's form exists (empty if new), so it can
    /// be filled in; other apps also create them all. Fields the template
    /// hides are stored protected.
    fn add_template_fields(&mut self, t: &Template) {
        for f in &t.fields {
            let standard = fields::KNOWN_FIELDS.contains(&f.key.as_str());
            if standard || f.key.starts_with('@') || f.kind == Kind::Divider {
                continue;
            }
            let protected = f.kind == Kind::Protected;
            match self.custom.iter_mut().find(|c| c.name == f.key) {
                Some(c) => c.protected |= protected,
                None => self.custom.push(CustomField { name: f.key.clone(), value: String::new(), protected }),
            }
        }
    }

    /// Move a value into another (empty) field; a custom field it came from
    /// is removed.
    fn move_value(&mut self, from: &Key, to: &Key) {
        let Some(value) = self.value_mut(from).map(std::mem::take) else { return };
        if let Key::Custom(name) = from {
            self.custom.retain(|c| c.name != *name);
        }
        if let Some(target) = self.value_mut(to) {
            target.zeroize();
            *target = value;
        }
    }

    /// Icon and attachments (they need the database, not just the entry).
    /// A removed attachment stays in the entry's history (the version filed
    /// on Save still has it), so it can be restored from there.
    pub fn apply_extras(&self, e: &mut EntryMut<'_>) {
        if let Some(png) = &self.new_icon {
            e.set_icon_custom_new(png.clone());
        } else if e.icon() != self.icon.as_ref() {
            match &self.icon {
                None => e.set_icon_none(),
                Some(Icon::BuiltIn(n)) => e.set_icon_builtin(*n),
                Some(Icon::Custom(id)) => {
                    if e.set_icon_custom(*id).is_err() {
                        e.set_icon_none();
                    }
                }
            }
        }
        let existing: Vec<(String, Value<Vec<u8>>)> =
            e.as_ref().attachments_named().map(|(name, a)| (name.to_string(), a.data.clone())).collect();
        for (name, data) in &existing {
            if !self.attachments.iter().any(|a| a.name == *name && a.data == *data) {
                e.remove_attachment_by_name(name);
            }
        }
        for a in &self.attachments {
            if !existing.iter().any(|(name, data)| *name == a.name && *data == a.data) {
                e.add_attachment(a.name.clone(), a.data.clone());
            }
        }
    }

    /// Write the fields into `e`, keeping each field's protection flag
    /// (the password is protected by default). Custom fields that were
    /// removed in the editor are removed from the entry; hidden ones stay.
    pub fn apply(&self, e: &mut Entry) {
        set(e, fields::TITLE, &self.title);
        set(e, fields::USERNAME, &self.username);
        set(e, fields::PASSWORD, &self.password);
        set(e, fields::URL, &self.url);
        set(e, fields::NOTES, &self.notes);
        e.fields.retain(|k, _| {
            fields::KNOWN_FIELDS.contains(&k.as_str()) || is_hidden(k) || self.custom.iter().any(|c| c.name == *k)
        });
        for c in &self.custom {
            let value = if c.protected { Value::protected(c.value.clone()) } else { Value::unprotected(c.value.clone()) };
            e.set(c.name.clone(), value);
        }
        if templates::link_in(&e.fields) != self.template {
            match self.template {
                Some(uuid) => e.set(templates::LINK, Value::unprotected(templates::hex(uuid))),
                None => {
                    e.fields.remove(templates::LINK);
                }
            }
        }
        if e.times.expires.unwrap_or(false) != self.expires {
            e.times.expires = Some(self.expires);
        }
        if self.expires {
            e.times.expiry = self.expiry;
        }
    }
}

fn set(e: &mut Entry, key: &str, value: &str) {
    let protected = e.fields.get(key).map_or(key == fields::PASSWORD, |v| v.is_protected());
    let value = if protected { Value::protected(value) } else { Value::unprotected(value) };
    e.set(key, value);
}

impl Drop for Fields {
    fn drop(&mut self) {
        self.password.zeroize();
        for c in &mut self.custom {
            c.value.zeroize();
        }
    }
}

/// What to open for a URL field: "192.168.1.1" or "example.com" (no
/// scheme) as a web address.
pub fn web_address(value: &str) -> String {
    let value = value.trim();
    if value.contains("://") || value.starts_with("mailto:") { value.to_string() } else { format!("http://{value}") }
}

/// Has the entry's expiry date passed?
pub fn is_expired(e: &Entry) -> bool {
    e.times.expires == Some(true) && e.times.expiry <= Times::now()
}

#[derive(Clone, Copy, PartialEq)]
pub enum Target {
    Existing(EntryId),
    /// Not in the database yet; created on Save.
    New,
}

pub enum EditorAction {
    Back,
    Save,
    Delete,
    /// Open the password generator for the password field.
    Generate,
    Copy { what: String, value: String },
    OpenUrl(String),
    /// Pick a file to attach (answer: `Editor::add_attachment`).
    AddAttachment,
    /// Save a copy of an attachment to disk.
    SaveAttachment { name: String, data: Vec<u8> },
    /// Open a temporary copy of an attachment in the default app.
    OpenAttachment { name: String, data: Vec<u8> },
    /// Pick an image file for the icon (answer: `Editor::set_icon_image`).
    PickIconImage,
}

pub struct Editor {
    pub target: Target,
    original: Fields,
    pub current: Fields,
    original_group: GroupId,
    pub group: GroupId,
    /// The template of a new entry, if it isn't in the database yet (one of
    /// the app's own; written on Save).
    unsaved_template: Option<Template>,
    /// A new entry's generated password (belongs to a standard entry only).
    generated: String,
    /// Hidden fields the user chose to show (each has its own eye button).
    revealed: HashSet<Key>,
    /// An earlier version shown instead of the page (read-only).
    viewing: Option<history::Viewing>,
    /// Set while the page draws an earlier version: nothing can be changed.
    read_only: Option<history::ReadOnly>,
    /// Show the page from the top (on its first frame).
    scroll_to_top: bool,
    focus_title: bool,
    new_field: Option<(String, bool)>,
}

impl Drop for Editor {
    fn drop(&mut self) {
        self.generated.zeroize();
    }
}

/// One row of the entry page.
enum Row {
    Field {
        key: Key,
        label: String,
        kind: Kind,
        /// Not part of the entry's template (offered to be moved into it).
        extra: bool,
    },
    Notes(String),
    Expiry(String),
    Divider(String),
}

/// What the entry page shows, in order: the template's form (or the usual
/// fields), then the fields the template doesn't have.
struct Layout {
    title_hint: String,
    rows: Vec<Row>,
    /// Fields not in the template (after "Other fields").
    extras: Vec<Row>,
    /// Notes / expiry not in the form: shown at their usual place.
    notes: bool,
    expiry: bool,
}

impl Layout {
    fn new(f: &Fields, saved: &Fields, template: Option<&Template>) -> Self {
        let field = |key: Key, label: &str, kind: Kind, extra: bool| Row::Field { key, label: label.to_string(), kind, extra };
        let custom = |c: &CustomField, extra: bool| {
            let kind = if c.protected { Kind::Protected } else { Kind::Text };
            field(Key::Custom(c.name.clone()), &c.name, kind, extra)
        };
        let Some(t) = template else {
            let mut rows = vec![
                field(Key::Username, "Username", Kind::Text, false),
                field(Key::Password, "Password", Kind::Protected, false),
                field(Key::Url, "URL", Kind::Url, false),
            ];
            rows.extend(f.custom.iter().map(|c| custom(c, false)));
            return Self { title_hint: "Title".into(), rows, extras: vec![], notes: true, expiry: true };
        };
        let mut layout = Self { title_hint: "Title".into(), rows: vec![], extras: vec![], notes: true, expiry: true };
        for tf in &t.fields {
            let row = match tf.key.as_str() {
                fields::TITLE => {
                    layout.title_hint = tf.label.clone();
                    continue;
                }
                fields::USERNAME => field(Key::Username, &tf.label, Kind::Text, false),
                fields::PASSWORD => field(Key::Password, &tf.label, Kind::Protected, false),
                fields::URL => field(Key::Url, &tf.label, Kind::Url, false),
                fields::NOTES => {
                    layout.notes = false;
                    Row::Notes(tf.label.clone())
                }
                templates::EXPIRY => {
                    layout.expiry = false;
                    Row::Expiry(tf.label.clone())
                }
                _ if tf.kind == Kind::Divider => Row::Divider(tf.label.clone()),
                key => {
                    // A field stored as protected stays hidden.
                    let protected = f.custom.iter().any(|c| c.name == key && c.protected);
                    let kind = if protected { Kind::Protected } else { tf.kind.clone() };
                    field(Key::Custom(key.to_string()), &tf.label, kind, false)
                }
            };
            layout.rows.push(row);
        }
        // Standard fields the form doesn't have, if they hold something.
        for (key, name, label, kind) in [
            (Key::Username, fields::USERNAME, "Username", Kind::Text),
            (Key::Password, fields::PASSWORD, "Password", Kind::Protected),
            (Key::Url, fields::URL, "URL", Kind::Url),
        ] {
            if !t.has(name) && !(f.value(&key).is_empty() && saved.value(&key).is_empty()) {
                layout.extras.push(field(key, label, kind, true));
            }
        }
        layout.extras.extend(f.custom.iter().filter(|c| !t.has(&c.name)).map(|c| custom(c, true)));
        layout
    }

    /// Empty fields of the form a value can be moved into.
    fn targets(&self, f: &Fields) -> Vec<(Key, String)> {
        self.rows
            .iter()
            .filter_map(|r| match r {
                Row::Field { key, label, kind: Kind::Text | Kind::Protected | Kind::Url | Kind::Multiline, .. }
                    if f.value(key).is_empty() =>
                {
                    Some((key.clone(), label.clone()))
                }
                _ => None,
            })
            .collect()
    }
}

impl Editor {
    pub fn open(db: &Database, id: EntryId) -> Option<Self> {
        let entry = db.entry(id)?;
        let mut fields = Fields::from_entry(&entry);
        if let Some(t) = fields.template.and_then(|uuid| templates::find(db, uuid)) {
            fields.add_template_fields(&t);
        }
        let group = entry.parent().id();
        Some(Self {
            target: Target::Existing(id),
            original: fields.clone(),
            current: fields,
            original_group: group,
            group,
            unsaved_template: None,
            generated: String::new(),
            revealed: HashSet::new(),
            viewing: None,
            read_only: None,
            scroll_to_top: true,
            focus_title: false,
            new_field: None,
        })
    }

    /// A new entry in `group`, with a freshly generated password.
    pub fn new_entry(group: GroupId, generator: &passgen::Settings) -> Self {
        let mut current = Fields::default();
        let generated = passgen::generate(generator).value;
        current.password = generated.clone();
        Self {
            target: Target::New,
            original: Fields::default(),
            current,
            original_group: group,
            group,
            unsaved_template: None,
            generated,
            revealed: HashSet::new(),
            viewing: None,
            read_only: None,
            scroll_to_top: true,
            focus_title: true,
            new_field: None,
        }
    }

    /// What a new entry is: a standard entry (`None`) or made from a
    /// template. The title, notes, expiry and anything typed are kept; the
    /// icon and the generated password follow the kind unless changed.
    pub fn set_kind(&mut self, db: &Database, kind: Option<&Template>) {
        let old = self.template(db);
        let f = &mut self.current;
        if let Some(old) = &old {
            f.custom.retain(|c| !c.value.is_empty() || !old.has(&c.name));
        }
        if f.new_icon.is_none() && f.icon == old.as_ref().and_then(|t| t.icon.clone()) {
            f.icon = kind.and_then(|t| t.icon.clone());
        }
        match kind {
            Some(_) if f.password == self.generated => f.password.zeroize(),
            None if f.password.is_empty() => f.password = self.generated.clone(),
            _ => {}
        }
        f.template = kind.map(|t| t.uuid);
        if let Some(t) = kind {
            f.add_template_fields(t);
        }
        self.unsaved_template = kind.filter(|t| t.is_unsaved()).cloned();
    }

    pub fn id(&self) -> Option<EntryId> {
        match self.target {
            Target::Existing(id) => Some(id),
            Target::New => None,
        }
    }

    /// The template of a new entry that has to be written into the database first.
    pub fn unsaved_template(&self) -> Option<&Template> {
        self.unsaved_template.as_ref()
    }

    /// The entry's template: in the database, or one about to be written.
    fn template(&self, db: &Database) -> Option<Template> {
        let uuid = self.current.template?;
        templates::find(db, uuid).or_else(|| self.unsaved_template.clone().filter(|t| t.uuid == uuid))
    }

    pub fn fields_changed(&self) -> bool {
        self.current != self.original
    }

    pub fn group_changed(&self) -> bool {
        self.group != self.original_group
    }

    pub fn is_dirty(&self) -> bool {
        self.fields_changed() || self.group_changed()
    }

    /// A picked image (already made a small PNG) as the entry's icon.
    pub fn set_icon_image(&mut self, png: Vec<u8>) {
        self.current.new_icon = Some(png);
    }

    /// A picked file; a name already used gets " (2)" etc.
    pub fn add_attachment(&mut self, name: String, data: Vec<u8>) {
        let taken = |n: &str| self.current.attachments.iter().any(|a| a.name == n);
        let mut unique = name.clone();
        let mut i = 2;
        while taken(&unique) {
            unique = match name.rsplit_once('.') {
                Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({i}).{ext}"),
                _ => format!("{name} ({i})"),
            };
            i += 1;
        }
        self.current.attachments.push(Attachment { name: unique, data: Value::protected(data) });
    }

    /// The generator's "Use this password".
    pub fn set_password(&mut self, password: String) {
        self.current.password.zeroize();
        self.current.password = password;
    }

    /// The entry page (see `ui`). `busy`: a save or sync is running; Save and
    /// Delete wait for it (the edits themselves can go on).
    fn page(&mut self, ui: &mut egui::Ui, db: &Database, icons: &mut IconCache, busy: bool) -> Option<EditorAction> {
        let mut action = None;
        let is_new = self.target == Target::New;
        let ro = self.read_only.is_some();
        let template = self.template(db);
        if let Some(t) = &template {
            // The template may have changed meanwhile (synced from elsewhere).
            if !ro && self.original.template == self.current.template {
                self.original.add_template_fields(t);
            }
            self.current.add_template_fields(t);
        }
        let dirty = self.is_dirty();

        // Keyboard: Ctrl+S saves, Escape goes back.
        let (save_key, esc) = ui.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::COMMAND, egui::Key::S),
                i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            )
        });
        if let Some(r) = &mut self.read_only {
            if esc {
                r.exit = Some(history::Pick::Current);
            }
        } else if esc {
            action = Some(EditorAction::Back);
        }
        if save_key && (dirty || is_new) && !busy && !ro {
            action = Some(EditorAction::Save);
        }

        ui.add_space(6.0);
        if ro {
            self.version_bar(ui, db);
        } else {
            ui.horizontal(|ui| {
                if ui.button(ui_kit::labeled(ic::ICON_ARROW_BACK, "Back")).on_hover_text("Esc").clicked() {
                    action = Some(EditorAction::Back);
                }
                if is_new {
                    ui.strong("New entry");
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let label = if is_new { "Create" } else { "Save" };
                    let save = ui
                        .add_enabled((dirty || is_new) && !busy, egui::Button::new(ui_kit::labeled(ic::ICON_CHECK, label)))
                        .on_hover_text("Ctrl+S")
                        .on_disabled_hover_text(if busy { "Still saving…" } else { "Nothing changed" });
                    if save.clicked() {
                        action = Some(EditorAction::Save);
                    }
                    if !is_new && dirty && ui.button("Undo changes").clicked() {
                        self.current = self.original.clone();
                        self.group = self.original_group;
                    }
                    if !is_new {
                        let in_bin = ops::group_in_bin(db, self.original_group);
                        let tip = if in_bin { "Delete permanently" } else { "Move to the Recycle Bin" };
                        let delete = egui::Button::new(ic::ICON_DELETE.rich_text().size(18.0));
                        if ui.add_enabled(!busy, delete).on_hover_text(tip).on_disabled_hover_text("Still saving…").clicked() {
                            action = Some(EditorAction::Delete);
                        }
                        self.history_menu(ui, db);
                    }
                });
            });
        }
        ui.separator();

        let layout = Layout::new(&self.current, &self.original, template.as_ref());
        let mut moved = None;
        let mut new_kind = None;

        // Its own scroll position (not the entry list's), starting at the top.
        let mut area = egui::ScrollArea::vertical().id_salt(if ro { "entry_version" } else { "entry_page" }).auto_shrink(false);
        if std::mem::take(&mut self.scroll_to_top) {
            area = area.vertical_scroll_offset(0.0);
        }
        area.show(ui, |ui| {
            // The page follows the window's width. Room on the right for the
            // scroll bar, which floats over the content.
            let scroll = &ui.spacing().scroll;
            ui.set_max_width(ui.available_width() - scroll.bar_width - scroll.bar_outer_margin);
            ui.add_space(8.0);
            if is_new && !ops::group_in_templates(db, self.group) {
                new_kind = kind_picker(ui, db, template.as_ref());
                ui.add_space(12.0);
            }
            if !ro && self.current.expires && self.current.expiry <= Times::now() {
                expired_banner(ui, self.current.expiry);
                ui.add_space(8.0);
            }

            // Title, big.
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!ro, |ui| {
                    if let Some(a) = self.icon_button(ui, db, icons) {
                        action = Some(a);
                    }
                });
                let title = ui_kit::edit_menu(
                    ui.add_enabled(
                        !ro,
                        egui::TextEdit::singleline(&mut self.current.title)
                            .font(egui::TextStyle::Heading)
                            .hint_text(layout.title_hint.as_str())
                            .desired_width(f32::INFINITY)
                            .frame(egui::Frame::NONE),
                    ),
                    false,
                );
                if self.focus_title {
                    title.request_focus();
                    self.focus_title = false;
                }
            });
            ui.horizontal(|ui| {
                ui.add_enabled_ui(!ro, |ui| group_picker(ui, db, &mut self.group));
                if let Some(t) = &template {
                    ui.add_space(12.0);
                    let c = ui.visuals().weak_text_color();
                    let tip = "Made from this template: it decides which fields the entry shows, and in which order";
                    ui.label(ui_kit::icon(ic::ICON_DASHBOARD_CUSTOMIZE, 16.0, c)).on_hover_text(tip);
                    ui.weak(t.title.as_str()).on_hover_text(tip);
                }
            });
            ui.add_space(10.0);

            let targets = layout.targets(&self.current);
            for row in &layout.rows {
                self.row_ui(ui, row, &[], &mut action, &mut moved);
            }
            if !layout.extras.is_empty() {
                ui.add_space(10.0);
                ui.weak(egui::RichText::new("Other fields").small())
                    .on_hover_text("Fields this entry has that aren't part of its template");
                ui.separator();
                for row in &layout.extras {
                    self.row_ui(ui, row, &targets, &mut action, &mut moved);
                }
            }

            if !ro {
                self.add_field_ui(ui);
            }

            if layout.expiry {
                self.row_ui(ui, &Row::Expiry(String::new()), &[], &mut action, &mut moved);
            }
            if layout.notes {
                self.row_ui(ui, &Row::Notes("Notes".into()), &[], &mut action, &mut moved);
            }

            attachments_ui(ui, &mut self.current.attachments, &self.original.attachments, ro, &mut action);

            if let Some(id) = self.id().filter(|_| !ro) {
                info_footer(ui, db, id);
            }
        });
        if !ro && ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::G)) {
            action = Some(EditorAction::Generate);
        }
        if let Some((from, to)) = moved {
            self.current.move_value(&from, &to);
        }
        if let Some(kind) = new_kind {
            self.set_kind(db, kind.as_ref());
        }
        action
    }

    /// One row; `targets`: form fields an extra field's value can move into.
    /// A hidden field's eye button: show or hide that field only.
    fn toggle_reveal(&mut self, key: &Key) {
        if !self.revealed.remove(key) {
            self.revealed.insert(key.clone());
        }
    }

    fn row_ui(&mut self, ui: &mut egui::Ui, row: &Row, targets: &[(Key, String)], action: &mut Option<EditorAction>, moved: &mut Option<(Key, Key)>) {
        // An earlier version: shown the same way, nothing can be changed.
        let ro = self.read_only.is_some();
        let f = &mut self.current;
        match row {
            Row::Divider(label) => {
                ui.add_space(10.0);
                ui.strong(label);
                ui.separator();
            }
            Row::Notes(label) => {
                field_label(ui, label);
                ui_kit::edit_menu(
                    ui.add_enabled(
                        !ro,
                        egui::TextEdit::multiline(&mut f.notes)
                            .desired_rows(5)
                            .desired_width(f32::INFINITY)
                            .margin(egui::vec2(10.0, 8.0)),
                    ),
                    false,
                );
            }
            Row::Expiry(label) => {
                // Without a label (not part of a template): just "☐ Expires".
                if label.is_empty() {
                    ui.add_space(6.0);
                } else {
                    field_label(ui, label);
                }
                ui.add_enabled_ui(!ro, |ui| expiry_ui(ui, &mut f.expires, &mut f.expiry));
            }
            Row::Field { key, label, kind, extra } => {
                field_label(ui, label);
                let removable = !ro && matches!(key, Key::Custom(_)) && (*extra || f.template.is_none());
                let mut reveal = self.revealed.contains(key);
                let masked = is_masked(&self.revealed, key, kind);
                let Some(value) = f.value_mut(key) else { return };
                let what = match key {
                    Key::Username if label == "Username" => "username".to_string(),
                    Key::Password if label == "Password" => "password".to_string(),
                    _ => label.clone(),
                };
                let mut remove = false;
                let mut buttons = |ui: &mut egui::Ui, value: &str, reveal: &mut bool| {
                    if *key == Key::Password || *kind == Kind::Protected {
                        let (glyph, tip) =
                            if *reveal { (ic::ICON_VISIBILITY_OFF, "Hide") } else { (ic::ICON_VISIBILITY, "Show") };
                        if ui.button(glyph.rich_text().size(18.0)).on_hover_text(tip).clicked() {
                            *reveal = !*reveal;
                        }
                    }
                    if *key == Key::Password
                        && !ro
                        && ui.button(ic::ICON_CASINO.rich_text().size(18.0)).on_hover_text("Generate a password (Ctrl+G)").clicked()
                    {
                        *action = Some(EditorAction::Generate);
                    }
                    if *kind == Kind::Url {
                        let has_url = !value.trim().is_empty();
                        if ui
                            .add_enabled(has_url, egui::Button::new(ic::ICON_OPEN_IN_NEW.rich_text().size(18.0)))
                            .on_hover_text("Open in browser")
                            .clicked()
                        {
                            *action = Some(EditorAction::OpenUrl(web_address(value)));
                        }
                    }
                    copy_button(ui, &what, value, action);
                    if *extra && !ro && !targets.is_empty() && !value.is_empty() {
                        ui.menu_button(ic::ICON_MOVE_UP.rich_text().size(18.0), |ui| {
                            ui.weak("Move into");
                            for (to, to_label) in targets {
                                if ui.button(to_label).clicked() {
                                    *moved = Some((key.clone(), to.clone()));
                                    ui.close();
                                }
                            }
                        })
                        .response
                        .on_hover_text("Move into a field of the template");
                    }
                    if removable && ui.button(ic::ICON_CLOSE.rich_text().size(18.0)).on_hover_text("Remove this field").clicked() {
                        remove = true;
                    }
                };
                match kind {
                    Kind::Multiline => {
                        ui_kit::edit_menu(
                            ui.add_enabled(!ro, egui::TextEdit::multiline(value).desired_rows(3).desired_width(f32::INFINITY).margin(egui::vec2(10.0, 8.0))),
                            false,
                        );
                    }
                    Kind::Checkbox => {
                        let mut on = value.trim().eq_ignore_ascii_case("true");
                        if ui.add_enabled(!ro, egui::Checkbox::without_text(&mut on)).changed() {
                            value.zeroize();
                            *value = if on { "True" } else { "False" }.to_string();
                        }
                    }
                    Kind::Choice(options) => {
                        ui.add_enabled_ui(!ro, |ui| {
                            egui::ComboBox::from_id_salt(("choice", label)).selected_text(value.as_str()).show_ui(ui, |ui| {
                                for o in options {
                                    ui.selectable_value(value, o.clone(), o);
                                }
                            });
                        });
                    }
                    _ => {
                        let width = field(ui, value, masked, !ro, |ui, value| buttons(ui, value, &mut reveal));
                        if *key == Key::Password && !value.is_empty() {
                            // As wide as the field above it.
                            ui.scope(|ui| {
                                ui.set_max_width(width);
                                genui::strength_bar(ui, passgen::estimate_bits(value), true);
                            });
                        }
                    }
                }
                if remove && let Key::Custom(name) = key {
                    f.custom.retain(|c| c.name != *name);
                }
                if reveal != self.revealed.contains(key) {
                    self.toggle_reveal(key);
                }
            }
        }
    }

    /// "Add field" and the form for it.
    fn add_field_ui(&mut self, ui: &mut egui::Ui) {
        let f = &mut self.current;
        ui.add_space(6.0);
        match &mut self.new_field {
            None => {
                if ui.small_button(ui_kit::labeled(ic::ICON_ADD, "Add field")).clicked() {
                    self.new_field = Some((String::new(), false));
                }
            }
            Some((name, protected)) => {
                let mut done = None;
                ui.horizontal(|ui| {
                    let edit = ui_kit::edit_menu(ui.add(egui::TextEdit::singleline(name).hint_text("Field name").desired_width(200.0)), false);
                    edit.request_focus();
                    ui.checkbox(protected, "Hidden");
                    let taken = fields::KNOWN_FIELDS.contains(&name.trim()) || f.custom.iter().any(|c| c.name == name.trim());
                    let reserved = is_hidden(name.trim()) || name.trim().starts_with('@');
                    let ok = !name.trim().is_empty() && !taken && !reserved;
                    let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.add_enabled(ok, egui::Button::new("Add")).clicked() || (enter && ok) {
                        done = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        done = Some(false);
                    }
                    if taken {
                        ui.weak("already exists");
                    } else if reserved {
                        ui.weak(format!("names starting with {TEMPLATE_PREFIX} or @ are reserved for templates"));
                    }
                });
                if let Some(add) = done {
                    if add {
                        f.custom.push(CustomField { name: name.trim().to_string(), value: String::new(), protected: *protected });
                    }
                    self.new_field = None;
                }
            }
        }
    }
}

/// Standard · ID card · Credit card · …: what a new entry is. Returns the
/// choice if it changed (`Some(None)`: standard).
fn kind_picker(ui: &mut egui::Ui, db: &Database, current: Option<&Template>) -> Option<Option<Template>> {
    /// Shown as buttons; more go into "More".
    const SHOWN: usize = 4;
    let is = |t: &Template| {
        current.is_some_and(|c| c.uuid == t.uuid || (c.is_unsaved() && t.is_unsaved() && c.title == t.title))
    };
    let symbol = |t: &Template| match t.icon {
        Some(Icon::BuiltIn(n)) => icons::builtin(n),
        _ => ic::ICON_DASHBOARD_CUSTOMIZE,
    };
    let chip = |ui: &mut egui::Ui, selected: bool, glyph: ui_kit::MaterialIcon, label: &str| {
        let button = egui::Button::selectable(selected, ui_kit::labeled(glyph, label)).min_size(egui::vec2(0.0, 34.0));
        ui.add(button)
    };
    let choices = templates::choices(db);
    let mut picked = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        if chip(ui, current.is_none(), ic::ICON_KEY, "Standard").on_hover_text("Username, password, URL").clicked() && current.is_some() {
            picked = Some(None);
        }
        for t in choices.iter().take(SHOWN) {
            let fields: Vec<&str> = t.fields.iter().filter(|f| f.key != "Title").map(|f| f.label.as_str()).take(4).collect();
            if chip(ui, is(t), symbol(t), &t.title).on_hover_text(fields.join(" · ")).clicked() && !is(t) {
                picked = Some(Some(t.clone()));
            }
        }
        let rest = &choices[SHOWN.min(choices.len())..];
        if !rest.is_empty() {
            let chosen = rest.iter().find(|t| is(t));
            let label = chosen.map_or("More".to_string(), |t| t.title.clone());
            let glyph = chosen.map_or(ic::ICON_EXPAND_MORE, symbol);
            let more = chip(ui, chosen.is_some(), glyph, &label).on_hover_text("Other templates");
            egui::Popup::menu(&more).show(|ui| {
                for t in rest {
                    if ui.button(ui_kit::labeled(symbol(t), &t.title)).clicked() && !is(t) {
                        picked = Some(Some(t.clone()));
                    }
                }
            });
        }
    });
    picked
}

/// Local time ↔ the UTC time stored in the database.
fn to_local(utc: NaiveDateTime) -> NaiveDateTime {
    Local.from_utc_datetime(&utc).naive_local()
}

fn to_utc(local: NaiveDateTime) -> NaiveDateTime {
    Local.from_local_datetime(&local).earliest().map_or(local, |t| t.naive_utc())
}

/// "☑ Expires  [📅 31 Dec 2029]  [🕓 23:59]".
fn expiry_ui(ui: &mut egui::Ui, expires: &mut bool, expiry: &mut NaiveDateTime) {
    ui.horizontal(|ui| {
        if ui.checkbox(expires, "Expires").changed() && *expires && *expiry <= Times::now() {
            // A fresh expiry date: a year from today, end of the day.
            let today = Local::now().date_naive();
            let day = today.with_year(today.year() + 1).unwrap_or(today);
            *expiry = to_utc(day.and_hms_opt(23, 59, 0).unwrap_or_default());
        }
        if !*expires {
            return;
        }
        let local = to_local(*expiry);
        let (mut day, mut time) = (local.date(), local.time());
        ui.add_space(8.0);
        let mut changed = datepick::date(ui, "expiry", &mut day);
        changed |= datepick::time(ui, "expiry", &mut time);
        if changed {
            *expiry = to_utc(day.and_time(time));
        }
    });
}

/// "⌛ Expired on 12 Mar 2025 (3 months ago)" across the top of the entry page.
fn expired_banner(ui: &mut egui::Ui, expiry: NaiveDateTime) {
    let warn = ui.visuals().warn_fg_color;
    let local = to_local(expiry);
    let ago = ago(local.date(), Local::now().date_naive());
    egui::Frame::new()
        .fill(warn.gamma_multiply(0.12))
        .stroke(egui::Stroke::new(1.0, warn.gamma_multiply(0.6)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(ui_kit::icon(ic::ICON_EVENT_BUSY, 22.0, warn));
                ui.label(egui::RichText::new("Expired").strong().color(warn));
                ui.label(format!("on {} ({ago}). Set a new expiry date below if it was renewed.", local.format("%-d %b %Y")));
            });
        });
}

/// "today", "3 days ago", "2 months ago", "1 year ago".
fn ago(then: chrono::NaiveDate, today: chrono::NaiveDate) -> String {
    let days = (today - then).num_days();
    let unit = |n: i64, one: &str| if n == 1 { format!("1 {one} ago") } else { format!("{n} {one}s ago") };
    match days {
        i64::MIN..=0 => "today".into(),
        1..=59 => unit(days, "day"),
        60..=729 => unit(days / 30, "month"),
        _ => unit(days / 365, "year"),
    }
}

/// "in 📁 Work ▾": choosing another group moves the entry on Save.
fn group_picker(ui: &mut egui::Ui, db: &Database, group: &mut GroupId) {
    let choices = ops::group_choices(db);
    let current = choices.iter().find(|(id, ..)| id == group).map(|(_, name, _)| name.clone()).unwrap_or_default();
    ui.horizontal(|ui| {
        let c = ui.visuals().weak_text_color();
        ui.weak("in");
        ui.label(ui_kit::icon(ic::ICON_FOLDER, 16.0, ui_kit::FOLDER_COLOR));
        egui::ComboBox::from_id_salt("entry_group")
            .selected_text(egui::RichText::new(current).color(c))
            .show_ui(ui, |ui| {
                for (id, name, depth) in choices {
                    let label = format!("{}{}", "    ".repeat(depth), name);
                    ui.selectable_value(group, id, label);
                }
            });
    });
}

fn field_label(ui: &mut egui::Ui, label: &str) {
    ui.add_space(6.0);
    ui.weak(label);
}

/// A single-line field with buttons on its right, filling the row: the field
/// gets the width its buttons leave (measured, kept from the last frame).
/// Returns the field's width.
/// `editable`: false for an earlier version (dimmed; its buttons still work).
fn field(ui: &mut egui::Ui, value: &mut String, masked: bool, editable: bool, buttons: impl FnOnce(&mut egui::Ui, &str)) -> f32 {
    ui.horizontal(|ui| {
        // The text field's own id: unique per row (the row's `ui.id()` isn't).
        let id = ui.next_auto_id().with("buttons_width");
        let buttons_width = ui.data(|d| d.get_temp::<f32>(id)).unwrap_or(0.0);
        let gap = if buttons_width > 0.0 { ui.spacing().item_spacing.x } else { 0.0 };
        let width = (ui.available_width() - buttons_width - gap).max(120.0);
        ui_kit::edit_menu(
            ui.add_enabled(
                editable,
                egui::TextEdit::singleline(value).password(masked).desired_width(width).margin(egui::vec2(10.0, 7.0)),
            ),
            masked,
        );
        let start = ui.cursor().min.x;
        let snapshot = value.clone();
        buttons(ui, &snapshot);
        let measured = (ui.min_rect().max.x - start).max(0.0);
        if (measured - buttons_width).abs() > 0.5 {
            // Buttons came or went (or first frame): lay the row out again.
            ui.data_mut(|d| d.insert_temp(id, measured));
            ui.ctx().request_discard("entry field buttons measured");
        }
        width
    })
    .inner
}

/// Is this field's value hidden right now (a protected kind not shown)?
fn is_masked(revealed: &HashSet<Key>, key: &Key, kind: &Kind) -> bool {
    *kind == Kind::Protected && !revealed.contains(key)
}

fn copy_button(ui: &mut egui::Ui, what: &str, value: &str, action: &mut Option<EditorAction>) {
    let button = egui::Button::new(ic::ICON_CONTENT_COPY.rich_text().size(18.0));
    if ui
        .add_enabled(!value.is_empty(), button)
        .on_hover_text(format!("Copy {what}"))
        .clicked()
    {
        *action = Some(EditorAction::Copy { what: what.to_string(), value: value.to_string() });
    }
}

impl Editor {
    /// The entry's icon; clicking it opens the picker.
    fn icon_button(&mut self, ui: &mut egui::Ui, db: &Database, icons: &mut IconCache) -> Option<EditorAction> {
        let f = &mut self.current;
        let fallback = Pic::Symbol(ic::ICON_KEY, ui_kit::accent(ui));
        let pic = match &f.new_icon {
            Some(png) => icons.preview(ui.ctx(), png).map(Pic::Image).unwrap_or(fallback),
            None => icons.pic(ui.ctx(), db, f.icon.as_ref(), fallback),
        };
        let response = icon_tile(ui, pic);
        let mut action = None;
        egui::Popup::menu(&response).show(|ui| {
            let choice = icons::picker(ui, db, icons, f.icon.as_ref(), f.new_icon.as_deref());
            match choice {
                Some(Choice::Default) => {
                    f.icon = None;
                    f.new_icon = None;
                }
                Some(Choice::Icon(icon)) => {
                    f.icon = Some(icon);
                    f.new_icon = None;
                }
                Some(Choice::ImageFile) => action = Some(EditorAction::PickIconImage),
                None => return,
            }
            ui.close();
        });
        action
    }
}

/// The entry's icon in a rounded tile with a small pencil badge: clearly
/// something to click (opens the icon picker).
fn icon_tile(ui: &mut egui::Ui, pic: Pic) -> egui::Response {
    const SIZE: f32 = 48.0;
    const ICON: f32 = 30.0;
    let (rect, response) = ui.allocate_exact_size(egui::vec2(SIZE, SIZE), egui::Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text("Change the icon");
    let visuals = ui.visuals();
    let accent = ui_kit::accent(ui);
    let (fill, stroke) = if response.hovered() || response.has_focus() {
        (visuals.widgets.hovered.weak_bg_fill, egui::Stroke::new(1.5, accent))
    } else {
        (visuals.widgets.inactive.weak_bg_fill, visuals.widgets.inactive.bg_stroke)
    };
    let painter = ui.painter();
    painter.rect(rect, 10.0, fill, stroke, egui::StrokeKind::Inside);
    let center = rect.center();
    match pic {
        Pic::Symbol(symbol, color) => {
            painter.text(center, egui::Align2::CENTER_CENTER, symbol.codepoint, egui::FontId::new(ICON, symbol.font_family()), color);
        }
        Pic::Image(texture) => {
            let r = egui::Rect::from_center_size(center, egui::vec2(ICON, ICON));
            let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
            painter.image(texture, r, uv, egui::Color32::WHITE);
        }
    }
    // The pencil badge, bottom right.
    let badge = egui::pos2(rect.right() - 6.0, rect.bottom() - 6.0);
    painter.circle(badge, 9.0, accent, egui::Stroke::new(2.0, visuals.panel_fill));
    let pencil = ic::ICON_EDIT;
    painter.text(badge, egui::Align2::CENTER_CENTER, pencil.codepoint, egui::FontId::new(11.0, pencil.font_family()), visuals.panel_fill);
    response
}

/// Attached files: open, save a copy, remove, add (`read_only`: an earlier version, open and save a copy only).
fn attachments_ui(ui: &mut egui::Ui, list: &mut Vec<Attachment>, saved: &[Attachment], read_only: bool, action: &mut Option<EditorAction>) {
    if read_only && list.is_empty() {
        return;
    }
    field_label(ui, "Attachments");
    let weak = ui.visuals().weak_text_color();
    let mut remove = None;
    for (i, a) in list.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(ui_kit::icon(ic::ICON_ATTACH_FILE, 18.0, weak));
            ui.label(&a.name);
            ui.weak(human_size(a.data.get().len()));
            if !read_only && !saved.contains(a) {
                ui.weak("(new)");
            }
            let open_tip = "Open in your default app. The copy it opens isn't encrypted; it's deleted when you lock or close the database.";
            if ui.button(ic::ICON_OPEN_IN_NEW.rich_text().size(18.0)).on_hover_text(open_tip).clicked() {
                *action = Some(EditorAction::OpenAttachment { name: a.name.clone(), data: a.data.get().clone() });
            }
            let save_tip = "Save a copy to a file. That copy is not encrypted.";
            if ui.button(ic::ICON_DOWNLOAD.rich_text().size(18.0)).on_hover_text(save_tip).clicked() {
                *action = Some(EditorAction::SaveAttachment { name: a.name.clone(), data: a.data.get().clone() });
            }
            let remove_tip = "Remove (you can still undo until you save; after saving, the entry's History still has it)";
            if !read_only && ui.button(ic::ICON_CLOSE.rich_text().size(18.0)).on_hover_text(remove_tip).clicked() {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        list.remove(i);
    }
    if !read_only && ui.small_button(ui_kit::labeled(ic::ICON_ADD, "Attach a file…")).on_hover_text("Stored encrypted inside the database").clicked() {
        *action = Some(EditorAction::AddAttachment);
    }
}

/// 1234567 → "1.2 MB".
fn human_size(bytes: usize) -> String {
    match bytes {
        b if b < 1000 => format!("{b} B"),
        b if b < 1_000_000 => format!("{:.1} kB", b as f64 / 1e3),
        b => format!("{:.1} MB", b as f64 / 1e6),
    }
}

/// Tags and modification time, read-only (the history: the History button).
fn info_footer(ui: &mut egui::Ui, db: &Database, id: EntryId) {
    let Some(e) = db.entry(id) else { return };
    ui.add_space(16.0);
    ui.separator();
    let weak = ui.visuals().weak_text_color();
    let line = |ui: &mut egui::Ui, glyph: ui_kit::MaterialIcon, text: String| {
        ui.horizontal_wrapped(|ui| {
            ui.label(ui_kit::icon(glyph, 16.0, weak));
            ui.weak(text);
        });
    };
    if !e.tags.is_empty() {
        line(ui, ic::ICON_SELL, e.tags.join(", "));
    }
    if let Some(modified) = e.times.last_modification {
        line(ui, ic::ICON_SCHEDULE, format!("Modified {}", to_local(modified).format("%Y-%m-%d %H:%M")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass::db::Times;

    fn fixture_db() -> Database {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_db_with_password.kdbx");
        crate::sync::decrypt(&std::fs::read(path).unwrap(), &crate::sync::make_key("demopass", None).unwrap()).unwrap()
    }

    #[test]
    fn editing_updates_fields_and_keeps_history() {
        let mut db = fixture_db();
        let id = db.iter_all_entries().next().unwrap().id();
        let history_before = db.entry(id).unwrap().history.as_ref().map_or(0, |h| h.get_entries().len());

        let mut editor = Editor::open(&db, id).unwrap();
        assert!(!editor.is_dirty());
        editor.current.username = "alice".into();
        editor.current.password = "s3cret!".into();
        assert!(editor.is_dirty());

        db.entry_mut(id).unwrap().edit_tracking(|e| {
            editor.current.apply(e);
            e.times.last_modification = Some(Times::now());
        });

        let e = db.entry(id).unwrap();
        assert_eq!(e.get_username(), Some("alice"));
        assert_eq!(e.get_password(), Some("s3cret!"));
        assert!(e.fields[fields::PASSWORD].is_protected(), "password must stay protected");
        let history_after = e.history.as_ref().map_or(0, |h| h.get_entries().len());
        assert_eq!(history_after, history_before + 1, "previous version goes to history");
    }

    #[test]
    fn undo_is_not_dirty() {
        let db = fixture_db();
        let id = db.iter_all_entries().next().unwrap().id();
        let mut editor = Editor::open(&db, id).unwrap();
        editor.current.title.push('x');
        assert!(editor.is_dirty());
        editor.current = editor.original.clone();
        assert!(!editor.is_dirty());
    }

    #[test]
    fn new_entries_get_a_generated_password() {
        let db = fixture_db();
        let editor = Editor::new_entry(db.root().id(), &passgen::Settings::default());
        assert_eq!(editor.current.password.chars().count(), passgen::Settings::default().length);
        assert!(editor.id().is_none());
    }

    #[test]
    fn removed_custom_fields_are_removed() {
        let mut db = fixture_db();
        let id = db.iter_all_entries().next().unwrap().id();
        let before = Editor::open(&db, id).unwrap().current.custom.len();
        db.entry_mut(id).unwrap().set_unprotected("PIN", "1234");
        let mut editor = Editor::open(&db, id).unwrap();
        assert_eq!(editor.current.custom.len(), before + 1);
        editor.current.custom.retain(|c| c.name != "PIN");
        db.entry_mut(id).unwrap().edit(|e| editor.current.apply(e));
        let e = db.entry(id).unwrap();
        assert!(e.get("PIN").is_none());
        assert_eq!(Editor::open(&db, id).unwrap().current.custom.len(), before, "other custom fields kept");
    }

    #[test]
    fn template_fields_are_hidden_but_kept() {
        let mut db = fixture_db();
        let id = db.iter_all_entries().next().unwrap().id();
        db.entry_mut(id).unwrap().set_unprotected("_etm_template_uuid", "A7B525BD0CECC84EB9F0CEDC0B49B5B8");
        db.entry_mut(id).unwrap().set_unprotected("Number", "123");
        let mut editor = Editor::open(&db, id).unwrap();
        assert!(editor.current.custom.iter().all(|c| !c.name.starts_with("_etm_")), "not shown");
        assert!(editor.current.custom.iter().any(|c| c.name == "Number"));
        editor.current.custom.retain(|c| c.name != "Number");
        db.entry_mut(id).unwrap().edit(|e| editor.current.apply(e));
        let e = db.entry(id).unwrap();
        assert!(e.get("Number").is_none(), "removed in the editor");
        assert_eq!(e.get("_etm_template_uuid"), Some("A7B525BD0CECC84EB9F0CEDC0B49B5B8"), "kept");
    }

    #[test]
    fn icons_are_saved_with_the_entry() {
        let mut db = fixture_db();
        crate::sync::upgrade(&mut db);
        let key = crate::sync::make_key("demopass", None).unwrap();
        let ids: Vec<EntryId> = db.iter_all_entries().take(2).map(|e| e.id()).collect();
        // A built-in icon on the first entry.
        let mut editor = Editor::open(&db, ids[0]).unwrap();
        editor.current.icon = Some(Icon::BuiltIn(37));
        assert!(editor.is_dirty());
        db.entry_mut(ids[0]).unwrap().edit_tracking(|e| editor.current.apply_extras(&mut e.as_mut()));
        // An image on the second.
        let mut editor = Editor::open(&db, ids[1]).unwrap();
        let png = {
            let mut out = std::io::Cursor::new(Vec::new());
            image::DynamicImage::ImageRgba8(image::RgbaImage::new(16, 16)).write_to(&mut out, image::ImageFormat::Png).unwrap();
            out.into_inner()
        };
        editor.set_icon_image(png);
        db.entry_mut(ids[1]).unwrap().edit_tracking(|e| editor.current.apply_extras(&mut e.as_mut()));

        let again = crate::sync::decrypt(&crate::sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        assert_eq!(again.entry(ids[0]).unwrap().icon(), Some(&Icon::BuiltIn(37)));
        assert!(matches!(again.entry(ids[1]).unwrap().icon(), Some(Icon::Custom(_))));
        assert!(again.num_custom_icons() >= 1);
        // Back to the default.
        let mut editor = Editor::open(&db, ids[0]).unwrap();
        editor.current.icon = None;
        db.entry_mut(ids[0]).unwrap().edit(|e| editor.current.apply_extras(e));
        assert_eq!(db.entry(ids[0]).unwrap().icon(), None);
    }

    /// The app's own ID card template, written into the database.
    fn id_card(db: &mut Database) -> Template {
        let t = templates::choices(db).into_iter().find(|t| t.title == "ID card").unwrap();
        templates::create(db, &t).unwrap();
        templates::find(db, t.uuid).unwrap()
    }

    #[test]
    fn new_entries_from_a_template_get_its_fields_and_link() {
        let mut db = fixture_db();
        let t = templates::choices(&db).into_iter().find(|t| t.title == "ID card").unwrap();
        let mut editor = Editor::new_entry(db.root().id(), &passgen::Settings::default());
        editor.current.title = "Passport".into();
        editor.set_kind(&db, Some(&t));
        assert!(editor.unsaved_template().is_some(), "written on Save");
        assert!(editor.current.password.is_empty(), "no generated password for a card");
        assert_eq!(editor.current.title, "Passport", "typed text kept");
        assert_eq!(editor.current.icon, Some(Icon::BuiltIn(9)), "the template's icon");
        *editor.current.value_mut(&Key::Custom("Number".into())).unwrap() = "123456".into();
        editor.current.expires = true;
        editor.current.expiry = Times::now() + chrono::Duration::days(365);

        templates::create(&mut db, editor.unsaved_template().unwrap()).unwrap();
        let id = ops::new_entry(&mut db, editor.group).unwrap();
        db.entry_mut(id).unwrap().edit(|e| {
            editor.current.apply(e);
            editor.current.apply_extras(e);
        });
        let e = db.entry(id).unwrap();
        assert_eq!(e.get(templates::LINK), Some(templates::hex(t.uuid).as_str()));
        assert_eq!(e.get("Number"), Some("123456"));
        assert_eq!(e.get("Tax number"), Some(""), "every field of the form exists");
        assert_eq!(e.times.expires, Some(true));
        assert!(!is_expired(&e));

        // Shown again with the template's form.
        let again = Editor::open(&db, id).unwrap();
        let layout = Layout::new(&again.current, &again.original, templates::find(&db, t.uuid).as_ref());
        let labels: Vec<String> = layout
            .rows
            .iter()
            .map(|r| match r {
                Row::Field { label, .. } | Row::Expiry(label) | Row::Notes(label) | Row::Divider(label) => label.clone(),
            })
            .collect();
        assert_eq!(labels, ["Number", "Name", "Place of issue", "Date of issue", "Expiry date", "Social security number", "Tax number"]);
        assert!(!layout.expiry, "the expiry date is part of the form");
        assert!(layout.extras.is_empty());
        assert!(!again.is_dirty());
    }

    #[test]
    fn switching_the_kind_of_a_new_entry_keeps_what_was_typed() {
        let db = fixture_db();
        let choose = |title: &str| templates::choices(&db).into_iter().find(|t| t.title == title).unwrap();
        let mut editor = Editor::new_entry(db.root().id(), &passgen::Settings::default());
        let generated = editor.current.password.clone();
        editor.set_kind(&db, Some(&choose("ID card")));
        assert_eq!(editor.current.icon, Some(Icon::BuiltIn(9)), "the template's icon");
        *editor.current.value_mut(&Key::Custom("Name".into())).unwrap() = "Ana".into();
        editor.set_kind(&db, Some(&choose("Wireless LAN")));
        assert_eq!(editor.current.icon, Some(Icon::BuiltIn(12)), "icon follows the kind");
        assert!(editor.current.custom.iter().any(|c| c.name == "Name" && c.value == "Ana"), "typed value kept");
        assert!(editor.current.custom.iter().all(|c| c.name != "Tax number"), "empty ID card fields gone");
        assert!(editor.current.custom.iter().any(|c| c.name == "SSID"));
        editor.current.icon = Some(Icon::BuiltIn(61));
        editor.set_kind(&db, None);
        assert_eq!(editor.current.icon, Some(Icon::BuiltIn(61)), "an icon picked by hand stays");
        assert_eq!(editor.current.password, generated, "standard: the generated password is back");
        assert!(editor.current.template.is_none() && editor.unsaved_template().is_none());
    }

    /// Each hidden field has its own eye button (the AP password once showed the Wi-Fi one too).
    #[test]
    fn showing_one_hidden_field_leaves_the_others_hidden() {
        let db = fixture_db();
        let wlan = templates::choices(&db).into_iter().find(|t| t.title == "Wireless LAN").unwrap();
        let mut editor = Editor::new_entry(db.root().id(), &passgen::Settings::default());
        editor.set_kind(&db, Some(&wlan));
        let layout = Layout::new(&editor.current, &editor.original, Some(&wlan));
        let hidden: Vec<(Key, Kind)> = layout
            .rows
            .iter()
            .filter_map(|r| match r {
                Row::Field { key, kind: Kind::Protected, .. } => Some((key.clone(), Kind::Protected)),
                _ => None,
            })
            .collect();
        let ap = Key::Custom("AP password".into());
        assert!(hidden.iter().any(|(k, _)| *k == Key::Password) && hidden.iter().any(|(k, _)| *k == ap), "two hidden fields");
        assert!(hidden.iter().all(|(k, kind)| is_masked(&editor.revealed, k, kind)), "all hidden at first");

        editor.toggle_reveal(&ap);
        assert!(!is_masked(&editor.revealed, &ap, &Kind::Protected), "the AP password is shown");
        assert!(hidden.iter().filter(|(k, _)| *k != ap).all(|(k, kind)| is_masked(&editor.revealed, k, kind)), "the others stay hidden");
        editor.toggle_reveal(&ap);
        assert!(is_masked(&editor.revealed, &ap, &Kind::Protected), "hidden again");
    }

    #[test]
    fn other_fields_can_move_into_the_template() {
        let mut db = fixture_db();
        let t = id_card(&mut db);
        let id = db.iter_all_entries().find(|e| !templates::is_template(e)).unwrap().id();
        // Made from the template elsewhere, with a field the template doesn't have.
        db.entry_mut(id).unwrap().set_unprotected(templates::LINK, templates::hex(t.uuid));
        db.entry_mut(id).unwrap().set_unprotected("Issued by", "Lisbon");
        let mut editor = Editor::open(&db, id).unwrap();
        assert!(!editor.is_dirty(), "empty template fields don't count as a change");
        let layout = Layout::new(&editor.current, &editor.original, Some(&t));
        assert!(layout.extras.iter().any(|r| matches!(r, Row::Field { key: Key::Custom(n), extra: true, .. } if n == "Issued by")));
        let targets = layout.targets(&editor.current);
        assert!(targets.iter().any(|(k, _)| *k == Key::Custom("Place of issue".into())));
        *editor.current.value_mut(&Key::Custom("Number".into())).unwrap() = "999".into();
        let targets = Layout::new(&editor.current, &editor.original, Some(&t)).targets(&editor.current);
        assert!(!targets.iter().any(|(k, _)| *k == Key::Custom("Number".into())), "not into a filled field");
        editor.current.move_value(&Key::Custom("Issued by".into()), &Key::Custom("Place of issue".into()));
        assert!(editor.current.custom.iter().all(|c| c.name != "Issued by"));

        db.entry_mut(id).unwrap().edit(|e| editor.current.apply(e));
        let e = db.entry(id).unwrap();
        assert_eq!(e.get("Place of issue"), Some("Lisbon"));
        assert!(e.get("Issued by").is_none());
        assert_eq!(e.get(templates::LINK), Some(templates::hex(t.uuid).as_str()), "link kept");
    }

    #[test]
    fn expiry_is_saved_and_expired_entries_are_recognised() {
        let mut db = fixture_db();
        let id = db.iter_all_entries().next().unwrap().id();
        let mut editor = Editor::open(&db, id).unwrap();
        assert!(!editor.current.expires);
        let yesterday = Times::now() - chrono::Duration::days(1);
        editor.current.expires = true;
        editor.current.expiry = yesterday;
        db.entry_mut(id).unwrap().edit(|e| editor.current.apply(e));
        let e = db.entry(id).unwrap();
        assert_eq!((e.times.expires, e.times.expiry), (Some(true), yesterday));
        assert!(is_expired(&e));
        let mut editor = Editor::open(&db, id).unwrap();
        editor.current.expires = false;
        db.entry_mut(id).unwrap().edit(|e| editor.current.apply(e));
        assert!(!is_expired(&db.entry(id).unwrap()));
        assert_eq!(to_utc(to_local(yesterday)), yesterday, "local time round-trips");
        let d = |y, m, day| chrono::NaiveDate::from_ymd_opt(y, m, day).unwrap();
        assert_eq!(ago(d(2026, 11, 17), d(2026, 11, 17)), "today");
        assert_eq!(ago(d(2026, 11, 14), d(2026, 11, 17)), "3 days ago");
        assert_eq!(ago(d(2026, 8, 1), d(2026, 11, 17)), "3 months ago");
        assert_eq!(ago(d(2024, 1, 1), d(2026, 11, 17)), "2 years ago");
    }
}

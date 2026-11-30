//! Entry templates: the KPEntryTemplates format (a KeePass 2 plugin), also
//! read and written by Keepass2Android. Not part of the KDBX format itself.
//!
//! A template is an entry in the Templates group (`Meta.entry_templates_group`)
//! marked `_etm_template = 1`. For every field of the form it has
//! `_etm_title_<field>` (label), `_etm_type_<field>` ("Inline",
//! "Protected Inline", "Date Time", …) and `_etm_position_<field>` (order).
//! An entry made from a template points at it with `_etm_template_uuid`
//! (the template's UUID, 32 hex digits). `@exp_date` stands for the entry's
//! standard KeePass expiry date, not for a field.
//!
//! The Templates group is the only source of templates, whichever app made
//! them; nothing here is specific to one app. This app knows three templates
//! of its own (ID card, credit card, Wireless LAN): offered when the group
//! has no template of that name, and written into it when first used.

use crate::ops;
use anyhow::{Result, anyhow};
use keepass::db::{Database, Entry, EntryId, Icon, Times, Value, fields};
use std::collections::HashMap;
use uuid::Uuid;

/// An entry's fields.
type FieldMap = HashMap<String, Value<String>>;

/// Marks an entry as a template.
pub const MARK: &str = "_etm_template";
/// On an entry made from a template: the template's UUID.
pub const LINK: &str = "_etm_template_uuid";
const TITLE: &str = "_etm_title_";
const TYPE: &str = "_etm_type_";
const POSITION: &str = "_etm_position_";
const OPTIONS: &str = "_etm_options_";
/// The entry's expiry date (`Times::expires` / `Times::expiry`).
pub const EXPIRY: &str = "@exp_date";

/// How a template field is edited.
#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Text,
    /// Hidden value (e.g. a PIN).
    Protected,
    Url,
    /// Several lines.
    Multiline,
    /// "True" / "False".
    Checkbox,
    /// One of these values.
    Choice(Vec<String>),
    /// Only a heading between fields.
    Divider,
    /// The entry's expiry date.
    Expiry,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    /// The entry field it is stored in (`Number`, `UserName`, `@exp_date`, …).
    pub key: String,
    pub label: String,
    pub kind: Kind,
    position: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Template {
    pub uuid: Uuid,
    pub title: String,
    pub icon: Option<Icon>,
    /// In the template's order.
    pub fields: Vec<Field>,
    /// One of the app's own, not in the database yet: index in `OWN`.
    unsaved: Option<usize>,
}

impl Template {
    /// Not in the database yet (written by [`create`] when first used).
    pub fn is_unsaved(&self) -> bool {
        self.unsaved.is_some()
    }

    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.key == key)
    }

    pub fn has(&self, key: &str) -> bool {
        self.field(key).is_some()
    }
}

/// `A7B525BD0CECC84EB9F0CEDC0B49B5B8` (how the format writes UUIDs).
pub fn hex(uuid: Uuid) -> String {
    uuid.simple().to_string().to_uppercase()
}

fn parse_hex(s: &str) -> Option<Uuid> {
    Uuid::try_parse(s.trim()).ok()
}

/// The template an entry was made from (its `_etm_template_uuid`).
pub fn link_in(fields: &FieldMap) -> Option<Uuid> {
    parse_hex(&fields.get(LINK)?.to_string())
}

pub fn is_template(e: &Entry) -> bool {
    e.fields.contains_key(MARK)
}

fn kind_of(key: &str, type_: &str, options: &str) -> Option<Kind> {
    if key == EXPIRY {
        return Some(Kind::Expiry);
    }
    if key.starts_with('@') {
        // @confirm (password repeat), @override (override URL), @tags: not shown.
        return None;
    }
    let lines = options.trim().parse::<u32>().unwrap_or(1);
    Some(match type_ {
        "Protected Inline" | "Protected Popout" => Kind::Protected,
        "Inline URL" => Kind::Url,
        "Inline" if lines > 1 => Kind::Multiline,
        "Popout" | "RichTextbox" => Kind::Multiline,
        "Checkbox" => Kind::Checkbox,
        "Listbox" => Kind::Choice(options.split(',').map(str::trim).filter(|o| !o.is_empty()).map(String::from).collect()),
        "Divider" => Kind::Divider,
        // "Inline", and dates other than the expiry (stored as text in the
        // writing computer's date format).
        _ => Kind::Text,
    })
}

/// Label to show for a field: the template's title, or a readable name.
fn label_of(key: &str, title: &str) -> String {
    let title = title.trim();
    if key == EXPIRY && (title.is_empty() || title.starts_with('@')) {
        return "Expiry date".into();
    }
    if title.is_empty() || title == key {
        return match key {
            fields::USERNAME => "Username".into(),
            fields::PASSWORD => "Password".into(),
            fields::URL => "URL".into(),
            fields::NOTES => "Notes".into(),
            fields::TITLE => "Title".into(),
            _ => key.to_string(),
        };
    }
    title.to_string()
}

/// A template entry's form.
pub fn parse(e: &Entry) -> Option<Template> {
    if !is_template(e) {
        return None;
    }
    Some(Template {
        uuid: e.id().uuid(),
        title: e.get(fields::TITLE).filter(|t| !t.trim().is_empty()).unwrap_or("Template").to_string(),
        icon: e.icon().cloned(),
        fields: form(&e.fields),
        unsaved: None,
    })
}

/// The fields a template defines, in order.
fn form(map: &FieldMap) -> Vec<Field> {
    let read = |prefix: &str, key: &str| map.get(&format!("{prefix}{key}")).map(|v| v.to_string()).unwrap_or_default();
    let mut fields: Vec<Field> = map
        .keys()
        .filter_map(|k| k.strip_prefix(TITLE))
        .filter_map(|key| {
            let kind = kind_of(key, &read(TYPE, key), &read(OPTIONS, key))?;
            Some(Field {
                key: key.to_string(),
                label: label_of(key, &read(TITLE, key)),
                kind,
                position: read(POSITION, key).trim().parse().unwrap_or(i64::MAX),
            })
        })
        .collect();
    fields.sort_by(|a, b| a.position.cmp(&b.position).then_with(|| a.key.cmp(&b.key)));
    fields
}

// --- the templates this app offers -------------------------------------------------

/// A template this app can write into the database.
struct Own {
    title: &'static str,
    icon: usize,
    /// (field, type) in order.
    fields: &'static [(&'static str, &'static str)],
}

const OWN: [Own; 3] = [
    Own {
        title: "ID card",
        icon: 9, // Identity
        fields: &[
            ("Number", "Inline"),
            ("Name", "Inline"),
            ("Place of issue", "Inline"),
            ("Date of issue", "Inline"),
            (EXPIRY, "Date Time"),
            ("Social security number", "Inline"),
            ("Tax number", "Inline"),
        ],
    },
    Own {
        title: "Credit card",
        icon: 37, // Home banking
        fields: &[
            ("Number", "Inline"),
            ("CVV", "Protected Inline"),
            ("PIN", "Protected Inline"),
            ("Card holder", "Inline"),
            (EXPIRY, "Date Time"),
        ],
    },
    Own {
        title: "Wireless LAN",
        icon: 12, // IR communication
        fields: &[
            ("SSID", "Inline"),
            (fields::PASSWORD, "Protected Inline"),
            // The access point's (router's) own login.
            ("AP username", "Inline"),
            ("AP password", "Protected Inline"),
            ("AP IP address", "Inline URL"),
        ],
    },
];

/// The format's definition fields (`_etm_template` and the per-field ones).
fn define(map: &mut FieldMap, own: &Own) {
    map.insert(MARK.into(), Value::unprotected("1"));
    for (i, (key, type_)) in own.fields.iter().enumerate() {
        map.insert(format!("{POSITION}{key}"), Value::unprotected(i.to_string()));
        map.insert(format!("{TITLE}{key}"), Value::unprotected(*key));
        map.insert(format!("{TYPE}{key}"), Value::unprotected(*type_));
    }
}

/// One of the app's own, as it will be written (with a new UUID).
fn own_template(index: usize) -> Template {
    let own = &OWN[index];
    let mut map = FieldMap::new();
    define(&mut map, own);
    Template {
        uuid: EntryId::new().uuid(),
        title: own.title.into(),
        icon: Some(Icon::BuiltIn(own.icon)),
        fields: form(&map),
        unsaved: Some(index),
    }
}

/// A template in the database, by its UUID.
pub fn find(db: &Database, uuid: Uuid) -> Option<Template> {
    db.entry(EntryId::from_uuid(uuid)).and_then(|e| parse(&e))
}

/// The templates in the Templates group.
fn in_group(db: &Database) -> Vec<Template> {
    let Some(group) = ops::templates_id(db).and_then(|id| db.group(id)) else { return vec![] };
    group.entries().filter_map(|e| parse(&e)).collect()
}

/// Templates to make a new entry from, A–Z: the ones in the Templates group,
/// and those of the app's own the group has no template of that name for.
pub fn choices(db: &Database) -> Vec<Template> {
    let mut out = in_group(db);
    let taken = |title: &str, out: &[Template]| out.iter().any(|t| t.title.trim().eq_ignore_ascii_case(title));
    for (i, own) in OWN.iter().enumerate() {
        if !taken(own.title, &out) {
            out.push(own_template(i));
        }
    }
    out.sort_by_key(|t| t.title.to_lowercase());
    out
}

/// Write one of the app's own templates (from [`choices`]) into the
/// Templates group, created too if there is none.
pub fn create(db: &mut Database, t: &Template) -> Result<()> {
    let Some(index) = t.unsaved else { return Ok(()) };
    let id = EntryId::from_uuid(t.uuid);
    if db.entry(id).is_some() {
        return Ok(());
    }
    let own = &OWN[index];
    let group = ensure_group(db);
    let mut g = db.group_mut(group).ok_or_else(|| anyhow!("templates group not found"))?;
    let mut e = g.add_entry_with_id(id).map_err(|e| anyhow!("{e}"))?;
    e.set(fields::TITLE, Value::unprotected(own.title));
    e.set_icon_builtin(own.icon);
    define(&mut e.fields, own);
    Ok(())
}

/// The Templates group; created (and set in the database) if there is none.
fn ensure_group(db: &mut Database) -> keepass::db::GroupId {
    if let Some(id) = ops::templates_id(db) {
        return id;
    }
    let mut root = db.root_mut();
    let mut g = root.add_group();
    g.name = "Templates".into();
    g.set_icon_builtin(48);
    let id = g.id();
    db.meta.entry_templates_group = Some(id.uuid());
    db.meta.entry_templates_group_changed = Some(Times::now());
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A template as KPEntryTemplates writes it (titles differ from field names).
    fn plugin_template(db: &mut Database) -> Uuid {
        let group = ensure_group(db);
        let mut g = db.group_mut(group).unwrap();
        let mut e = g.add_entry();
        e.set(MARK, Value::unprotected("1"));
        e.set(fields::TITLE, Value::unprotected("Registration Key"));
        for (key, title, type_, pos, options) in [
            ("Title", "Software Name", "Inline", "0", ""),
            ("UserName", "Name Registered To", "Inline", "1", ""),
            ("Password", "License Key", "Protected Inline", "2", ""),
            ("URL", "URL", "Inline URL", "3", ""),
            ("@exp_date", "Expiry Date", "Date Time", "4", ""),
            ("@confirm", "Confirm", "Protected Inline", "5", ""),
            ("Edition", "Edition", "Listbox", "6", "Home, Pro"),
            ("Remarks", "Remarks", "Inline", "7", "3"),
        ] {
            e.set(format!("{TITLE}{key}"), Value::unprotected(title));
            e.set(format!("{TYPE}{key}"), Value::unprotected(type_));
            e.set(format!("{POSITION}{key}"), Value::unprotected(pos));
            e.set(format!("{OPTIONS}{key}"), Value::unprotected(options));
        }
        e.id().uuid()
    }

    #[test]
    fn templates_are_read_in_order_with_their_labels() {
        let mut db = Database::new();
        let uuid = plugin_template(&mut db);
        let t = find(&db, uuid).unwrap();
        let labels: Vec<&str> = t.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(labels, ["Software Name", "Name Registered To", "License Key", "URL", "Expiry Date", "Edition", "Remarks"], "@confirm left out");
        assert_eq!(t.field("Password").unwrap().kind, Kind::Protected);
        assert_eq!(t.field("URL").unwrap().kind, Kind::Url);
        assert_eq!(t.field(EXPIRY).unwrap().kind, Kind::Expiry);
        assert_eq!(t.field("Edition").unwrap().kind, Kind::Choice(vec!["Home".into(), "Pro".into()]));
        assert_eq!(t.field("Remarks").unwrap().kind, Kind::Multiline);
        assert!(choices(&db).iter().any(|c| c.uuid == uuid), "offered with the app's own");
        assert_eq!(choices(&db).len(), 4);
    }

    fn own(db: &Database, title: &str) -> Template {
        choices(db).into_iter().find(|t| t.title == title).unwrap()
    }

    #[test]
    fn own_templates_are_offered_and_written_when_used() {
        let mut db = Database::new();
        let titles: Vec<String> = choices(&db).into_iter().map(|t| t.title).collect();
        assert_eq!(titles, ["Credit card", "ID card", "Wireless LAN"], "A–Z");
        let id_card = own(&db, "ID card");
        assert!(id_card.is_unsaved());
        assert_eq!(id_card.fields.len(), 7);
        assert_eq!(id_card.field(EXPIRY).unwrap().label, "Expiry date");

        create(&mut db, &id_card).unwrap();
        let group = ops::templates_id(&db).expect("Templates group created and set");
        let e = db.entry(EntryId::from_uuid(id_card.uuid)).unwrap();
        assert_eq!(e.parent().id(), group);
        assert_eq!(e.get(MARK), Some("1"));
        assert_eq!(e.get("_etm_title_Number"), Some("Number"));
        assert_eq!(e.get("_etm_type_@exp_date"), Some("Date Time"));
        assert_eq!(e.get("_etm_position_Tax number"), Some("6"));
        assert_eq!(e.icon(), Some(&Icon::BuiltIn(9)));
        let stored = find(&db, id_card.uuid).unwrap();
        assert!(!stored.is_unsaved());
        assert_eq!((stored.title.as_str(), &stored.fields), ("ID card", &id_card.fields), "same form once written");
        assert_eq!(own(&db, "ID card"), stored, "now offered from the database");
        assert_eq!(choices(&db).len(), 3, "not twice");

        let wlan = own(&db, "Wireless LAN");
        create(&mut db, &wlan).unwrap();
        assert_eq!(db.entry(EntryId::from_uuid(wlan.uuid)).unwrap().parent().id(), group, "same group");
        assert_eq!(find(&db, wlan.uuid).unwrap().field("Password").unwrap().kind, Kind::Protected);
    }

    #[test]
    fn templates_in_the_group_are_offered_as_they_are() {
        let mut db = Database::new();
        let group = ensure_group(&mut db);
        // Made by another app, in another language, without the extra fields.
        let mut g = db.group_mut(group).unwrap();
        let mut e = g.add_entry();
        e.set(MARK, Value::unprotected("1"));
        e.set(fields::TITLE, Value::unprotected("id card"));
        e.set("_etm_title_Número", Value::unprotected("Número"));
        e.set("_etm_type_Número", Value::unprotected("Inline"));
        e.set("_etm_position_Número", Value::unprotected("0"));
        let theirs = e.id().uuid();
        let modified = e.times.last_modification;
        let offered = choices(&db);
        assert_eq!(offered.len(), 3, "the same name: the app's own ID card isn't offered");
        let t = offered.iter().find(|t| t.uuid == theirs).unwrap();
        assert!(!t.is_unsaved());
        assert_eq!(t.fields.iter().map(|f| f.key.as_str()).collect::<Vec<_>>(), ["Número"], "shown as it is");
        create(&mut db, t).unwrap();
        assert_eq!(db.entry(EntryId::from_uuid(theirs)).unwrap().times.last_modification, modified, "never rewritten");
    }

    #[test]
    fn links_are_read_in_any_case() {
        let mut map = FieldMap::new();
        map.insert(LINK.into(), Value::unprotected("a7b525bd0cecc84eb9f0cedc0b49b5b8"));
        let uuid = link_in(&map).unwrap();
        assert_eq!(hex(uuid), "A7B525BD0CECC84EB9F0CEDC0B49B5B8");
    }
}

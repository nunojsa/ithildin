//! Changes to the database structure: creating, duplicating, moving and
//! deleting entries and groups, the Recycle Bin and its automatic cleanup.
//!
//! Every operation records what KDBX merging needs (location-changed times,
//! deleted-object tombstones), so other devices pick the change up instead of
//! resurrecting deleted items.

use anyhow::{Result, anyhow, bail};
use keepass::db::{CustomDataItem, CustomDataValue, Database, EntryId, GroupId, Icon, Times, Value, fields};
use std::ops::Deref;

/// Database-level setting (stored inside the database, so it applies on all
/// computers): delete Recycle Bin items after this many days.
const RETENTION_KEY: &str = "ithildin.RecycleBinRetentionDays";
/// KeePass's built-in "recycle bin" icon.
const RECYCLE_BIN_ICON: usize = 43;

pub enum Deleted {
    /// Moved to the Recycle Bin; can be undone.
    ToBin { previous: GroupId },
    /// Gone for good (it was in the Recycle Bin already, or the bin is disabled).
    Permanently,
}

// --- Recycle Bin -----------------------------------------------------------------

pub fn bin_id(db: &Database) -> Option<GroupId> {
    db.recycle_bin().map(|g| g.id())
}

fn bin_enabled(db: &Database) -> bool {
    db.meta.recyclebin_enabled != Some(false)
}

/// The Recycle Bin, created (like KeePass does) on first use.
fn ensure_bin(db: &mut Database) -> Option<GroupId> {
    if !bin_enabled(db) {
        return None;
    }
    if let Some(id) = bin_id(db) {
        return Some(id);
    }
    let mut root = db.root_mut();
    let mut bin = root.add_group();
    bin.name = "Recycle Bin".into();
    bin.enable_autotype = Some(false);
    bin.enable_searching = Some(false);
    bin.set_icon_builtin(RECYCLE_BIN_ICON);
    let id = bin.id();
    db.meta.recyclebin_enabled = Some(true);
    db.meta.recyclebin_uuid = Some(id.uuid());
    db.meta.recyclebin_changed = Some(Times::now());
    Some(id)
}

// --- entry templates -------------------------------------------------------------

/// The group holding entry templates ("Templates"), as set in the database.
pub fn templates_id(db: &Database) -> Option<GroupId> {
    let id = GroupId::from_uuid(db.meta.entry_templates_group?);
    db.group(id).map(|g| g.id())
}

/// What the root group is called in the UI: it's not shown as a group, its
/// entries and groups are simply "at the top level".
pub const TOP_LEVEL: &str = "Top level";

/// The groups directly in the root, A–Z, then the Templates group, then the
/// Recycle Bin.
pub fn sorted_children(db: &Database, id: GroupId) -> Vec<GroupId> {
    let Some(group) = db.group(id) else { return vec![] };
    let mut children: Vec<(String, GroupId)> = group.groups().map(|g| (g.name.to_lowercase(), g.id())).collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));
    let (bin, templates) = (bin_id(db), templates_id(db));
    children.sort_by_key(|(_, g)| (Some(*g) == bin, Some(*g) == templates));
    children.into_iter().map(|(_, g)| g).collect()
}

/// The group to show first: the first regular top-level group (not the
/// Templates group or the Recycle Bin), else the root.
pub fn first_group(db: &Database) -> GroupId {
    let root = db.root().id();
    let special = [bin_id(db), templates_id(db)];
    sorted_children(db, root).into_iter().find(|g| !special.contains(&Some(*g))).unwrap_or(root)
}

/// Is this group the templates group or inside it?
pub fn group_in_templates(db: &Database, group: GroupId) -> bool {
    let Some(templates) = templates_id(db) else { return false };
    is_within(db, group, templates)
}

pub fn entry_in_templates(db: &Database, entry: EntryId) -> bool {
    db.entry(entry).is_some_and(|e| group_in_templates(db, e.parent().id()))
}

/// Is `group` the group `ancestor` or somewhere below it?
fn is_within(db: &Database, group: GroupId, ancestor: GroupId) -> bool {
    let mut current = Some(group);
    while let Some(id) = current {
        if id == ancestor {
            return true;
        }
        current = db.group(id).and_then(|g| g.parent().map(|p| p.id()));
    }
    false
}

/// Is this group the Recycle Bin or inside it?
pub fn group_in_bin(db: &Database, group: GroupId) -> bool {
    let Some(bin) = bin_id(db) else { return false };
    let mut current = Some(group);
    while let Some(id) = current {
        if id == bin {
            return true;
        }
        current = db.group(id).and_then(|g| g.parent().map(|p| p.id()));
    }
    false
}

pub fn entry_in_bin(db: &Database, entry: EntryId) -> bool {
    db.entry(entry).is_some_and(|e| group_in_bin(db, e.parent().id()))
}

pub fn delete_entry(db: &mut Database, id: EntryId) -> Result<Deleted> {
    let entry = db.entry(id).ok_or_else(|| anyhow!("entry not found"))?;
    let previous = entry.parent().id();
    if !group_in_bin(db, previous)
        && let Some(bin) = ensure_bin(db)
    {
        move_entry(db, id, bin)?;
        return Ok(Deleted::ToBin { previous });
    }
    delete_entry_now(db, id)?;
    Ok(Deleted::Permanently)
}

/// Delete for good, skipping the Recycle Bin. Records a tombstone so other
/// devices delete it too.
pub fn delete_entry_now(db: &mut Database, id: EntryId) -> Result<()> {
    db.entry_mut(id).ok_or_else(|| anyhow!("entry not found"))?.track_changes().remove();
    Ok(())
}

pub fn delete_group(db: &mut Database, id: GroupId) -> Result<Deleted> {
    if id == db.root().id() {
        bail!("the top group can't be deleted");
    }
    if bin_id(db) == Some(id) {
        bail!("the Recycle Bin can't be deleted; empty it instead");
    }
    let group = db.group(id).ok_or_else(|| anyhow!("group not found"))?;
    let previous = group.parent().map(|p| p.id()).ok_or_else(|| anyhow!("group has no parent"))?;
    if templates_id(db) == Some(id) {
        // No longer the Templates group (KeePass does the same).
        db.meta.entry_templates_group = None;
        db.meta.entry_templates_group_changed = Some(Times::now());
    }
    if !group_in_bin(db, previous)
        && let Some(bin) = ensure_bin(db)
    {
        move_group(db, id, bin)?;
        return Ok(Deleted::ToBin { previous });
    }
    db.group_mut(id)
        .ok_or_else(|| anyhow!("group not found"))?
        .track_changes()
        .remove()
        .map_err(|e| anyhow!("{e}"))?;
    Ok(Deleted::Permanently)
}

/// Delete everything in the Recycle Bin. Returns how many items were removed.
pub fn empty_bin(db: &mut Database) -> usize {
    remove_from_bin(db, |_| true)
}

/// Remove Recycle Bin items that have been there longer than the retention
/// period (if one is set). Returns how many items were removed.
pub fn cleanup_bin(db: &mut Database) -> usize {
    let Some(days) = retention_days(db) else { return 0 };
    let cutoff = Times::now() - chrono::Duration::days(i64::from(days));
    remove_from_bin(db, |times| times.location_changed.or(times.last_modification).is_some_and(|t| t < cutoff))
}

fn remove_from_bin(db: &mut Database, expired: impl Fn(&Times) -> bool) -> usize {
    let Some(bin) = db.recycle_bin() else { return 0 };
    let entries: Vec<EntryId> = bin.entries().filter(|e| expired(&e.times)).map(|e| e.id()).collect();
    let groups: Vec<GroupId> = bin.groups().filter(|g| expired(&g.times)).map(|g| g.id()).collect();
    let removed = entries.len() + groups.len();
    for id in entries {
        if let Some(mut e) = db.entry_mut(id) {
            e.track_changes().remove();
        }
    }
    for id in groups {
        if let Some(mut g) = db.group_mut(id) {
            let _ = g.track_changes().remove();
        }
    }
    removed
}

pub fn retention_days(db: &Database) -> Option<u32> {
    match db.meta.custom_data.get(RETENTION_KEY)?.value.as_ref()? {
        CustomDataValue::String(s) => s.parse().ok().filter(|d| *d > 0),
        CustomDataValue::Binary(_) => None,
    }
}

/// `None` (off) is stored as "0", not removed: a merge never removes custom
/// data, but takes the newer item, so "off" wins over an older "on".
pub fn set_retention_days(db: &mut Database, days: Option<u32>) {
    db.meta.custom_data.insert(
        RETENTION_KEY.into(),
        CustomDataItem {
            value: Some(CustomDataValue::String(days.unwrap_or(0).to_string())),
            last_modification_time: Some(Times::now()),
        },
    );
    db.meta.settings_changed = Some(Times::now());
}

// --- entries -------------------------------------------------------------------------

pub fn move_entry(db: &mut Database, id: EntryId, to: GroupId) -> Result<()> {
    if db.entry(id).ok_or_else(|| anyhow!("entry not found"))?.parent().id() == to {
        return Ok(());
    }
    let mut entry = db.entry_mut(id).ok_or_else(|| anyhow!("entry not found"))?;
    entry.move_to(to).map_err(|e| anyhow!("{e}"))?;
    // Merging uses this to decide where the entry lives.
    entry.times.location_changed = Some(Times::now());
    Ok(())
}

/// New empty entry in `group`; returns its id.
pub fn new_entry(db: &mut Database, group: GroupId) -> Result<EntryId> {
    let mut g = db.group_mut(group).ok_or_else(|| anyhow!("group not found"))?;
    Ok(g.add_entry().id())
}

/// Copy of an entry (fields, tags, attachments), titled "… - Copy", in the same group.
pub fn duplicate_entry(db: &mut Database, id: EntryId) -> Result<EntryId> {
    let source = db.entry(id).ok_or_else(|| anyhow!("entry not found"))?;
    let group = source.parent().id();
    let original = source.deref().clone();
    let attachments: Vec<(String, Value<Vec<u8>>)> =
        source.attachments_named().map(|(name, a)| (name.to_string(), a.data.clone())).collect();

    let mut g = db.group_mut(group).ok_or_else(|| anyhow!("group not found"))?;
    let mut copy = g.add_entry();
    let copy_id = copy.id();
    for (k, v) in &original.fields {
        copy.set(k.clone(), v.clone());
    }
    let title = original.get(fields::TITLE).unwrap_or("");
    copy.set_unprotected(fields::TITLE, format!("{title} - Copy"));
    copy.tags = original.tags.clone();
    copy.custom_data = original.custom_data.clone();
    copy.autotype = original.autotype.clone();
    copy.override_url = original.override_url.clone();
    for (name, data) in attachments {
        copy.add_attachment(name, data);
    }
    Ok(copy_id)
}

// --- groups --------------------------------------------------------------------------

pub fn new_group(db: &mut Database, parent: GroupId, name: &str) -> Result<GroupId> {
    let mut p = db.group_mut(parent).ok_or_else(|| anyhow!("group not found"))?;
    let mut g = p.add_group();
    g.name = name.trim().to_string();
    Ok(g.id())
}

pub fn rename_group(db: &mut Database, id: GroupId, name: &str) -> Result<()> {
    let mut g = db.group_mut(id).ok_or_else(|| anyhow!("group not found"))?;
    g.name = name.trim().to_string();
    g.times.last_modification = Some(Times::now());
    Ok(())
}

/// A built-in or custom icon for a group (`None`: the plain folder).
pub fn set_group_icon(db: &mut Database, id: GroupId, icon: Option<Icon>) -> Result<()> {
    let mut g = db.group_mut(id).ok_or_else(|| anyhow!("group not found"))?;
    match icon {
        None => g.set_icon_none(),
        Some(Icon::BuiltIn(n)) => g.set_icon_builtin(n),
        Some(Icon::Custom(c)) => g.set_icon_custom(c).map_err(|e| anyhow!("{e}"))?,
    }
    g.times.last_modification = Some(Times::now());
    Ok(())
}

/// An image (a small PNG) as the group's icon, stored in the database.
pub fn set_group_icon_image(db: &mut Database, id: GroupId, png: Vec<u8>) -> Result<()> {
    let mut g = db.group_mut(id).ok_or_else(|| anyhow!("group not found"))?;
    g.set_icon_custom_new(png);
    g.times.last_modification = Some(Times::now());
    Ok(())
}

pub fn move_group(db: &mut Database, id: GroupId, to: GroupId) -> Result<()> {
    if id == to || is_descendant(db, to, id) {
        bail!("a group can't be moved into itself");
    }
    let mut g = db.group_mut(id).ok_or_else(|| anyhow!("group not found"))?;
    g.track_changes().move_to(to).map_err(|e| anyhow!("{e}"))
}

/// Is `group` inside `ancestor`?
fn is_descendant(db: &Database, group: GroupId, ancestor: GroupId) -> bool {
    let mut current = db.group(group).and_then(|g| g.parent().map(|p| p.id()));
    while let Some(id) = current {
        if id == ancestor {
            return true;
        }
        current = db.group(id).and_then(|g| g.parent().map(|p| p.id()));
    }
    false
}

/// Groups to choose from in "Move to" menus: tree order, alphabetical,
/// Recycle Bin left out. Each with its depth for indentation.
pub fn group_choices(db: &Database) -> Vec<(GroupId, String, usize)> {
    let bin = bin_id(db);
    let mut out = Vec::new();
    fn walk(db: &Database, id: GroupId, depth: usize, bin: Option<GroupId>, out: &mut Vec<(GroupId, String, usize)>) {
        let Some(g) = db.group(id) else { return };
        let name = if g.parent().is_none() { TOP_LEVEL.to_string() } else { g.name.clone() };
        out.push((id, name, depth));
        let mut children: Vec<(String, GroupId)> =
            g.groups().filter(|c| Some(c.id()) != bin).map(|c| (c.name.to_lowercase(), c.id())).collect();
        children.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, child) in children {
            walk(db, child, depth + 1, bin, out);
        }
    }
    walk(db, db.root().id(), 0, bin, &mut out);
    out
}

// --- history ---------------------------------------------------------------------

/// KeePass's defaults for the history limits, used while the database doesn't
/// set them (they are stored in it, so they apply on every device).
pub const HISTORY_MAX_ITEMS: usize = 10;
pub const HISTORY_MAX_SIZE: u64 = 6 * 1024 * 1024;

/// The database's history limits per entry: versions, and bytes as KeePass
/// counts them ([`version_size`]). `None` = unlimited (stored as -1).
pub fn history_limits(db: &Database) -> (Option<usize>, Option<u64>) {
    let items = db.meta.history_max_items.map_or(Some(HISTORY_MAX_ITEMS), |n| usize::try_from(n).ok());
    let size = db.meta.history_max_size.map_or(Some(HISTORY_MAX_SIZE), |n| u64::try_from(n).ok());
    (items, size)
}

pub fn set_history_limits(db: &mut Database, items: Option<usize>, size: Option<u64>) {
    db.meta.history_max_items = Some(items.map_or(-1, |n| n as isize));
    db.meta.history_max_size = Some(size.map_or(-1, |n| n as isize));
}

/// The size KeePass gives an entry version (`PwEntry.GetSize`): text counts
/// 2 bytes per character, attachments their full size (also when versions
/// share one), plus fixed amounts per item. Matching it means every app
/// trims the same versions.
fn version_size(v: &keepass::db::EntryRef<'_>) -> u64 {
    let chars = |s: &str| s.encode_utf16().count() as u64;
    let mut bytes = 276 + v.fields.len() as u64 * 40;
    let mut text: u64 = v.fields.iter().map(|(k, val)| chars(k) + chars(val.get())).sum();
    for (name, a) in v.attachments_named() {
        bytes += 65 + a.data.get().len() as u64;
        text += chars(name);
    }
    if let Some(at) = &v.autotype {
        text += chars(at.default_sequence.as_deref().unwrap_or(""));
        bytes += at.associations.len() as u64 * 24;
        text += at.associations.iter().map(|a| chars(&a.window) + chars(&a.sequence)).sum::<u64>();
    }
    text += chars(v.override_url.as_deref().unwrap_or(""));
    bytes += v.tags.len() as u64 * 8;
    text += v.tags.iter().map(|t| chars(t)).sum::<u64>();
    bytes += v.custom_data.len() as u64 * 16;
    for (k, item) in &v.custom_data {
        text += chars(k);
        if let Some(CustomDataValue::String(s)) = &item.value {
            text += chars(s);
        }
    }
    bytes + text * 2
}

/// Trim every entry's history to the database's limits, KeePass's way: drop
/// the oldest version (by modification time) while there are too many, then
/// while they are too big together. Attachments only the dropped versions
/// used leave the file. Returns how many versions were dropped.
///
/// KeePass does this after merging and when the limits change; here after
/// every change and merge (the others are already within the limits then).
pub fn trim_history(db: &mut Database) -> usize {
    let (max_items, max_size) = history_limits(db);
    // (entry, positions of the versions to keep)
    let mut trims: Vec<(EntryId, Vec<usize>)> = Vec::new();
    for e in db.iter_all_entries() {
        let count = e.history.as_ref().map_or(0, |h| h.get_entries().len());
        // (position, modification time, size)
        let mut kept: Vec<(usize, Option<chrono::NaiveDateTime>, u64)> = (0..count)
            .filter_map(|i| e.historical(i).map(|v| (i, v.times.last_modification, version_size(&v))))
            .collect();
        // the first of equally old ones, like KeePass
        let drop_oldest = |kept: &mut Vec<(usize, Option<chrono::NaiveDateTime>, u64)>| {
            if let Some(oldest) = kept.iter().enumerate().min_by_key(|(_, v)| v.1).map(|(i, _)| i) {
                kept.remove(oldest);
            }
        };
        if let Some(max) = max_items {
            while kept.len() > max {
                drop_oldest(&mut kept);
            }
        }
        if let Some(max) = max_size {
            while kept.iter().map(|v| v.2).sum::<u64>() > max {
                drop_oldest(&mut kept);
            }
        }
        if kept.len() < count {
            trims.push((e.id(), kept.into_iter().map(|v| v.0).collect()));
        }
    }
    let mut dropped = 0;
    for (id, keep) in trims {
        let Some(mut entry) = db.entry_mut(id) else { continue };
        let Some(old) = entry.history.take() else { continue };
        dropped += old.get_entries().len() - keep.len();
        let mut history = keepass::db::History::default();
        // add_entry puts each version first: the oldest goes in first
        for &i in keep.iter().rev() {
            history.add_entry(old.get_entries()[i].clone());
        }
        entry.history = Some(history);
    }
    if dropped > 0 {
        db.remove_unused_attachments();
    }
    dropped
}

/// Old versions in the database: (versions, entries that have some).
pub fn history_count(db: &Database) -> (usize, usize) {
    db.iter_all_entries()
        .map(|e| e.history.as_ref().map_or(0, |h| h.get_entries().len()))
        .filter(|&n| n > 0)
        .fold((0, 0), |(versions, entries), n| (versions + n, entries + 1))
}

/// Delete every old version of every entry (and the attachments only they used).
pub fn delete_history(db: &mut Database) {
    let ids: Vec<EntryId> = db.iter_all_entries().filter(|e| e.history.is_some()).map(|e| e.id()).collect();
    for id in ids {
        if let Some(mut entry) = db.entry_mut(id) {
            entry.history = None;
        }
    }
    db.remove_unused_attachments();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> Database {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_db_with_password.kdbx");
        crate::sync::decrypt(&std::fs::read(path).unwrap(), &crate::sync::make_key("demopass", None).unwrap()).unwrap()
    }

    #[test]
    fn delete_goes_to_bin_then_permanently() {
        let mut db = db();
        let id = db.iter_all_entries().find(|e| !entry_in_bin(&db, e.id())).unwrap().id();
        let parent = db.entry(id).unwrap().parent().id();
        let Deleted::ToBin { previous } = delete_entry(&mut db, id).unwrap() else { panic!("expected bin") };
        assert_eq!(previous, parent);
        assert!(entry_in_bin(&db, id));
        assert!(db.entry(id).unwrap().times.location_changed.is_some());
        assert!(matches!(delete_entry(&mut db, id).unwrap(), Deleted::Permanently));
        assert!(db.entry(id).is_none());
        assert!(db.deleted_objects.contains_key(&id.uuid()), "tombstone for other devices");
    }

    #[test]
    fn undo_moves_back() {
        let mut db = db();
        let id = db.iter_all_entries().find(|e| !entry_in_bin(&db, e.id())).unwrap().id();
        let Deleted::ToBin { previous } = delete_entry(&mut db, id).unwrap() else { panic!() };
        move_entry(&mut db, id, previous).unwrap();
        assert!(!entry_in_bin(&db, id));
        assert_eq!(db.entry(id).unwrap().parent().id(), previous);
    }

    #[test]
    fn groups_new_rename_move_delete() {
        let mut db = db();
        let root = db.root().id();
        let a = new_group(&mut db, root, " Work ").unwrap();
        assert_eq!(db.group(a).unwrap().name, "Work");
        let b = new_group(&mut db, a, "Sub").unwrap();
        rename_group(&mut db, b, "Projects").unwrap();
        assert!(move_group(&mut db, a, b).is_err(), "no moving into own child");
        let e = new_entry(&mut db, b).unwrap();
        assert!(matches!(delete_group(&mut db, a).unwrap(), Deleted::ToBin { .. }));
        assert!(group_in_bin(&db, b) && entry_in_bin(&db, e));
        assert!(matches!(delete_group(&mut db, a).unwrap(), Deleted::Permanently));
        assert!(db.group(b).is_none() && db.entry(e).is_none());
        assert!(delete_group(&mut db, root).is_err());
    }

    #[test]
    fn group_icons_are_set_and_saved() {
        let mut db = db();
        let root = db.root().id();
        let g = new_group(&mut db, root, "Bank").unwrap();
        db.group_mut(g).unwrap().times.last_modification = Some(Times::now() - chrono::Duration::days(1));
        let before = db.group(g).unwrap().times.last_modification;
        set_group_icon(&mut db, g, Some(Icon::BuiltIn(37))).unwrap();
        assert_eq!(db.group(g).unwrap().icon(), Some(&Icon::BuiltIn(37)));
        assert!(db.group(g).unwrap().times.last_modification > before, "so merging keeps the change");
        let png = {
            let mut out = std::io::Cursor::new(Vec::new());
            image::DynamicImage::ImageRgba8(image::RgbaImage::new(8, 8)).write_to(&mut out, image::ImageFormat::Png).unwrap();
            out.into_inner()
        };
        set_group_icon_image(&mut db, g, png).unwrap();
        crate::sync::upgrade(&mut db);
        let key = crate::sync::make_key("demopass", None).unwrap();
        let again = crate::sync::decrypt(&crate::sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        let Some(Icon::Custom(id)) = again.group(g).unwrap().icon().cloned() else { panic!("custom icon expected") };
        assert!(again.custom_icon(id).is_some());
        set_group_icon(&mut db, g, None).unwrap();
        assert_eq!(db.group(g).unwrap().icon(), None);
    }

    #[test]
    fn duplicate_copies_fields_and_attachments() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test_db_kdbx3_with_attachments.kdbx");
        let mut db = crate::sync::decrypt(&std::fs::read(path).unwrap(), &crate::sync::make_key("demopass", None).unwrap()).unwrap();
        let id = db.iter_all_entries().find(|e| e.attachments_named().count() > 0).unwrap().id();
        let copy = duplicate_entry(&mut db, id).unwrap();
        let (orig, dup) = (db.entry(id).unwrap(), db.entry(copy).unwrap());
        assert_eq!(dup.get_title().unwrap(), format!("{} - Copy", orig.get_title().unwrap_or("")));
        assert_eq!(dup.get_password(), orig.get_password());
        assert_eq!(dup.attachments_named().count(), orig.attachments_named().count());
        assert_ne!(dup.id(), orig.id());
    }

    #[test]
    fn retention_cleanup_only_removes_old_items() {
        let mut db = db();
        let ids: Vec<EntryId> = db.iter_all_entries().filter(|e| !entry_in_bin(&db, e.id())).take(2).map(|e| e.id()).collect();
        assert_eq!(ids.len(), 2);
        for id in &ids {
            delete_entry(&mut db, *id).unwrap();
        }
        // The first one was binned 40 days ago.
        db.entry_mut(ids[0]).unwrap().times.location_changed = Some(Times::now() - chrono::Duration::days(40));
        assert_eq!(cleanup_bin(&mut db), 0, "no retention set: nothing removed");
        set_retention_days(&mut db, Some(30));
        assert_eq!(retention_days(&db), Some(30));
        assert_eq!(cleanup_bin(&mut db), 1);
        assert!(db.entry(ids[0]).is_none() && db.entry(ids[1]).is_some());
        set_retention_days(&mut db, None);
        assert_eq!(retention_days(&db), None);
    }

    #[test]
    fn retention_survives_saving() {
        let mut db = db();
        set_retention_days(&mut db, Some(14));
        crate::sync::upgrade(&mut db);
        let key = crate::sync::make_key("demopass", None).unwrap();
        let reopened = crate::sync::decrypt(&crate::sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        assert_eq!(retention_days(&reopened), Some(14));
    }

    /// Turned off here, still on in the other side's (older) version: a merge
    /// keeps it off, whichever side is the base.
    #[test]
    fn retention_turned_off_survives_a_merge() {
        let mut on = db();
        crate::sync::upgrade(&mut on);
        set_retention_days(&mut on, Some(30));
        let earlier = Some(Times::now() - chrono::Duration::minutes(5));
        on.meta.custom_data.get_mut(RETENTION_KEY).unwrap().last_modification_time = earlier;
        on.meta.settings_changed = earlier;
        let key = crate::sync::make_key("demopass", None).unwrap();
        let on = crate::sync::decrypt(&crate::sync::encrypt(&on, &key).unwrap(), &key).unwrap();
        let mut off = on.clone();
        set_retention_days(&mut off, None);

        let mut dest = off.clone();
        dest.merge(&on).unwrap();
        assert_eq!(retention_days(&dest), None, "ours (off) as the base");
        let mut dest = on.clone();
        dest.merge(&off).unwrap();
        assert_eq!(retention_days(&dest), None, "theirs (on) as the base");
    }

    #[test]
    fn choices_leave_out_the_bin() {
        let mut db = db();
        let id = db.iter_all_entries().next().unwrap().id();
        delete_entry(&mut db, id).unwrap();
        let bin = bin_id(&db).unwrap();
        assert!(group_choices(&db).iter().all(|(g, _, _)| *g != bin));
    }

    #[test]
    fn templates_group_is_recognised() {
        let mut db = db();
        let root = db.root().id();
        assert_eq!(templates_id(&db), None, "none set");
        let templates = new_group(&mut db, root, "Templates").unwrap();
        let sub = new_group(&mut db, templates, "Cards").unwrap();
        let card = new_entry(&mut db, sub).unwrap();
        let normal = new_entry(&mut db, root).unwrap();
        db.meta.entry_templates_group = Some(templates.uuid());
        assert_eq!(templates_id(&db), Some(templates));
        assert!(group_in_templates(&db, templates) && group_in_templates(&db, sub));
        assert!(entry_in_templates(&db, card));
        assert!(!entry_in_templates(&db, normal) && !group_in_templates(&db, root));
    }

    #[test]
    fn deleting_the_templates_group_unsets_it() {
        let mut db = db();
        let root = db.root().id();
        let templates = new_group(&mut db, root, "Templates").unwrap();
        db.meta.entry_templates_group = Some(templates.uuid());
        assert!(matches!(delete_group(&mut db, templates).unwrap(), Deleted::ToBin { .. }));
        assert_eq!(templates_id(&db), None, "an ordinary group in the Recycle Bin now");
        assert!(db.meta.entry_templates_group_changed.is_some());
    }

    #[test]
    fn top_level_groups_are_sorted_with_bin_last() {
        let mut db = db();
        let root = db.root().id();
        let b = new_group(&mut db, root, "beta").unwrap();
        let a = new_group(&mut db, root, "Alpha").unwrap();
        let some = db.iter_all_entries().next().unwrap().id();
        delete_entry(&mut db, some).unwrap(); // creates the Recycle Bin
        let bin = bin_id(&db).unwrap();
        let children = sorted_children(&db, root);
        let pos = |g| children.iter().position(|c| *c == g).unwrap();
        assert!(pos(a) < pos(b), "A–Z, ignoring case");
        assert_eq!(*children.last().unwrap(), bin, "bin last");
        let choices = group_choices(&db);
        assert_eq!(choices[0], (root, TOP_LEVEL.to_string(), 0), "the root is offered as \"Top level\"");
        assert_ne!(first_group(&db), bin, "never the Recycle Bin first");
        let empty = Database::new();
        assert_eq!(first_group(&empty), empty.root().id(), "no groups: the root");
    }

    /// A new entry edited `n + 1` times: `n` old versions with user names
    /// "v0" (oldest) … plus the empty entry as first filed (older still); each
    /// edit a minute after the previous one.
    fn with_versions(db: &mut Database, n: usize) -> EntryId {
        let root = db.root().id();
        let id = new_entry(db, root).unwrap();
        let created = Times::now();
        for i in 0..=n {
            db.entry_mut(id).unwrap().edit_tracking(|e| {
                e.set_unprotected(fields::USERNAME, format!("v{i}"));
                e.times.last_modification = Some(created + chrono::Duration::minutes(i as i64 + 1));
            });
        }
        id
    }

    fn version_names(db: &Database, id: EntryId) -> Vec<String> {
        let e = db.entry(id).unwrap();
        let n = e.history.as_ref().map_or(0, |h| h.get_entries().len());
        (0..n).map(|i| e.historical(i).unwrap().get_username().unwrap_or("").to_string()).collect()
    }

    #[test]
    fn history_limits_default_to_keepass_and_negative_is_unlimited() {
        let mut db = Database::new();
        assert_eq!(history_limits(&db), (Some(10), Some(6 * 1024 * 1024)));
        set_history_limits(&mut db, None, Some(0));
        assert_eq!((db.meta.history_max_items, db.meta.history_max_size), (Some(-1), Some(0)));
        assert_eq!(history_limits(&db), (None, Some(0)));
    }

    #[test]
    fn history_keeps_the_newest_versions() {
        let mut db = db();
        let id = with_versions(&mut db, 12);
        // the first edit_tracking files the empty new entry: 13 versions
        assert_eq!(version_names(&db, id).len(), 13);
        assert_eq!(trim_history(&mut db), 3);
        let names = version_names(&db, id);
        assert_eq!(names.len(), 10);
        assert_eq!(names.first().map(String::as_str), Some("v11"), "newest first, as before");
        assert_eq!(names.last().map(String::as_str), Some("v2"));
        assert_eq!(trim_history(&mut db), 0, "within the limits now");

        set_history_limits(&mut db, Some(0), None);
        trim_history(&mut db);
        assert!(version_names(&db, id).is_empty(), "0 keeps none");
    }

    #[test]
    fn history_drops_the_oldest_by_time_not_position() {
        let mut db = db();
        let id = with_versions(&mut db, 3);
        // the newest version on the list claims to be the oldest
        if let Some(h) = db.entry_mut(id).unwrap().history.as_mut() {
            let mut versions = h.get_entries().clone();
            versions[0].times.last_modification = Some(Times::now() - chrono::Duration::days(30));
            let mut new = keepass::db::History::default();
            for v in versions.into_iter().rev() {
                new.add_entry(v);
            }
            *h = new;
        }
        set_history_limits(&mut db, Some(3), None);
        trim_history(&mut db);
        assert_eq!(version_names(&db, id), ["v1", "v0", ""]);
    }

    #[test]
    fn history_size_counts_attachments_and_drops_what_only_old_versions_used() {
        let mut db = db();
        let root = db.root().id();
        let id = new_entry(&mut db, root).unwrap();
        let big = vec![7u8; 3 * 1024 * 1024];
        for (i, byte) in [1u8, 2, 3].into_iter().enumerate() {
            db.entry_mut(id).unwrap().edit_tracking(|e| {
                e.set_unprotected(fields::USERNAME, format!("v{i}"));
                e.add_attachment("scan.jpg", Value::Unprotected(vec![byte; big.len()]));
                e.times.last_modification = Some(Times::now() + chrono::Duration::seconds(i as i64 + 1));
            });
        }
        // versions: v1 + scan 2, v0 + scan 1, the empty entry; current: v2 + scan 3
        let before = db.num_attachments();
        assert_eq!(trim_history(&mut db), 2, "6 MiB: two 3 MiB scans plus text don't fit");
        assert_eq!(version_names(&db, id), ["v1"]);
        assert_eq!(db.num_attachments(), before - 1, "scan 1 only the dropped version used");

        crate::sync::upgrade(&mut db);
        let key = crate::sync::make_key("demopass", None).unwrap();
        let reopened = crate::sync::decrypt(&crate::sync::encrypt(&db, &key).unwrap(), &key).unwrap();
        let e = reopened.entry(id).unwrap();
        assert_eq!(e.attachment_by_name("scan.jpg").unwrap().data.get()[0], 3);
        assert_eq!(e.historical(0).unwrap().attachment_by_name("scan.jpg").unwrap().data.get()[0], 2);
    }

    #[test]
    fn deleting_history_removes_every_old_version() {
        let mut db = db();
        let a = with_versions(&mut db, 2);
        db.entry_mut(a).unwrap().edit_tracking(|e| {
            e.add_attachment("old.txt", Value::Unprotected(b"old".to_vec()));
        });
        db.entry_mut(a).unwrap().edit_tracking(|e| e.as_mut().remove_attachment_by_name("old.txt"));
        let b = with_versions(&mut db, 1);
        let (versions, entries) = history_count(&db);
        assert!(versions >= 8 && entries >= 2, "{versions} in {entries}");
        let attachments = db.num_attachments();

        delete_history(&mut db);
        assert_eq!(history_count(&db), (0, 0));
        assert!(version_names(&db, a).is_empty() && version_names(&db, b).is_empty());
        assert_eq!(db.num_attachments(), attachments - 1, "old.txt went with the versions");
    }
}

//! Entry and group icons.
//!
//! KeePass stores a number per entry/group ("built-in icon" 0–68) and every
//! app draws its own picture for it; ours are Material Symbols, matching the
//! rest of the UI. Custom icons are images (PNG) stored inside the database.

use crate::ui_kit::{self, ic};
use eframe::egui::{self, Color32};
use egui_material_icons::MaterialIcon;
use keepass::db::{CustomIconId, Database, Icon};
use std::collections::HashMap;

/// KeePass's built-in icons, in KeePass's order (`PwIcon`), as Material Symbols.
const BUILTIN: [MaterialIcon; 69] = [
    ic::ICON_KEY,              // 0 Key
    ic::ICON_PUBLIC,           // 1 World
    ic::ICON_WARNING,          // 2 Warning
    ic::ICON_DNS,              // 3 Network server
    ic::ICON_FOLDER_SPECIAL,   // 4 Marked directory
    ic::ICON_FORUM,            // 5 User communication
    ic::ICON_EXTENSION,        // 6 Parts
    ic::ICON_EDIT_NOTE,        // 7 Notepad
    ic::ICON_LANGUAGE,         // 8 World socket
    ic::ICON_BADGE,            // 9 Identity
    ic::ICON_DESCRIPTION,      // 10 Paper ready
    ic::ICON_PHOTO_CAMERA,     // 11 Digicam
    ic::ICON_SETTINGS_REMOTE,  // 12 IR communication
    ic::ICON_VPN_KEY,          // 13 Multiple keys
    ic::ICON_BOLT,             // 14 Energy
    ic::ICON_SCANNER,          // 15 Scanner
    ic::ICON_TRAVEL_EXPLORE,   // 16 World star
    ic::ICON_ALBUM,            // 17 CD-ROM
    ic::ICON_MONITOR,          // 18 Monitor
    ic::ICON_MAIL,             // 19 E-mail
    ic::ICON_SETTINGS,         // 20 Configuration
    ic::ICON_CONTENT_PASTE,    // 21 Clipboard ready
    ic::ICON_NOTE_ADD,         // 22 Paper new
    ic::ICON_DESKTOP_WINDOWS,  // 23 Screen
    ic::ICON_POWER,            // 24 Energy careful
    ic::ICON_INBOX,            // 25 E-mail box
    ic::ICON_SAVE,             // 26 Disk
    ic::ICON_HARD_DRIVE,       // 27 Drive
    ic::ICON_MOVIE,            // 28 QuickTime
    ic::ICON_TERMINAL,         // 29 Terminal encrypted
    ic::ICON_CODE,             // 30 Console
    ic::ICON_PRINT,            // 31 Printer
    ic::ICON_APPS,             // 32 Program icons
    ic::ICON_PLAY_ARROW,       // 33 Run
    ic::ICON_TUNE,             // 34 Settings
    ic::ICON_COMPUTER,         // 35 World computer
    ic::ICON_ARCHIVE,          // 36 Archive
    ic::ICON_ACCOUNT_BALANCE,  // 37 Home banking
    ic::ICON_STORAGE,          // 38 Drive (Windows)
    ic::ICON_SCHEDULE,         // 39 Clock
    ic::ICON_MANAGE_SEARCH,    // 40 E-mail search
    ic::ICON_FLAG,             // 41 Paper flag
    ic::ICON_MEMORY,           // 42 Memory
    ic::ICON_DELETE,           // 43 Recycle Bin
    ic::ICON_STICKY_NOTE_2,    // 44 Note
    ic::ICON_CANCEL,           // 45 Expired
    ic::ICON_INFO,             // 46 Info
    ic::ICON_INVENTORY_2,      // 47 Package
    ic::ICON_FOLDER,           // 48 Folder
    ic::ICON_FOLDER_OPEN,      // 49 Folder open
    ic::ICON_FOLDER_ZIP,       // 50 Folder package
    ic::ICON_LOCK_OPEN,        // 51 Lock open
    ic::ICON_LOCK,             // 52 Paper locked
    ic::ICON_CHECK_CIRCLE,     // 53 Checked
    ic::ICON_EDIT,             // 54 Pen
    ic::ICON_IMAGE,            // 55 Thumbnail
    ic::ICON_MENU_BOOK,        // 56 Book
    ic::ICON_LIST,             // 57 List
    ic::ICON_MANAGE_ACCOUNTS,  // 58 User key
    ic::ICON_HANDYMAN,         // 59 Tool
    ic::ICON_HOME,             // 60 Home
    ic::ICON_STAR,             // 61 Star
    ic::ICON_PETS,             // 62 Tux
    ic::ICON_HISTORY_EDU,      // 63 Feather
    ic::ICON_NUTRITION,        // 64 Apple
    ic::ICON_ARTICLE,          // 65 Wiki
    ic::ICON_PAYMENTS,         // 66 Money
    ic::ICON_VERIFIED,         // 67 Certificate
    ic::ICON_SMARTPHONE,       // 68 BlackBerry
];

/// KeePass's names for its built-in icons (hover text in the picker).
const NAMES: [&str; 69] = [
    "Key", "World", "Warning", "Network server", "Marked folder", "Chat", "Parts", "Notepad",
    "World socket", "Identity", "Document", "Camera", "Remote control", "Keys", "Energy", "Scanner",
    "World star", "CD-ROM", "Monitor", "E-mail", "Configuration", "Clipboard", "New document",
    "Screen", "Power", "Inbox", "Disk", "Drive", "Video", "Terminal", "Console", "Printer",
    "Programs", "Run", "Settings", "Computer", "Archive", "Banking", "Storage", "Clock",
    "E-mail search", "Flag", "Memory", "Recycle Bin", "Note", "Expired", "Info", "Package",
    "Folder", "Open folder", "Folder package", "Unlocked", "Locked", "Checked", "Pen", "Picture",
    "Book", "List", "User key", "Tool", "Home", "Star", "Tux", "Feather", "Apple", "Wiki",
    "Money", "Certificate", "Phone",
];

/// The largest side of a custom icon stored from an image file (KeePass uses
/// small icons; this keeps the database small).
const CUSTOM_ICON_SIZE: u32 = 64;

/// What was picked in [`picker`].
pub enum Choice {
    /// No icon of its own (shown as a key).
    Default,
    Icon(Icon),
    /// Ask for an image file.
    ImageFile,
}

/// Grid of icons to choose from. `new_image`: a picked image not saved yet.
pub fn picker(ui: &mut egui::Ui, db: &Database, cache: &mut IconCache, current: Option<&Icon>, new_image: Option<&[u8]>) -> Option<Choice> {
    let mut choice = None;
    let accent = ui_kit::accent(ui);
    let cell = egui::vec2(32.0, 32.0);
    ui.set_max_width(10.0 * (cell.x + 6.0));
    ui.weak("Icon");
    ui.horizontal_wrapped(|ui| {
        for (n, symbol) in BUILTIN.iter().enumerate() {
            let selected = new_image.is_none() && current == Some(&Icon::BuiltIn(n));
            let button = egui::Button::new(symbol.rich_text().size(20.0).color(accent)).selected(selected).min_size(cell);
            if ui.add(button).on_hover_text(NAMES[n]).clicked() {
                choice = Some(Choice::Icon(Icon::BuiltIn(n)));
            }
        }
    });
    let customs: Vec<CustomIconId> = db.iter_all_custom_icons().map(|i| i.id()).collect();
    if !customs.is_empty() || new_image.is_some() {
        ui.separator();
        ui.weak("Images in this database");
        ui.horizontal_wrapped(|ui| {
            if let Some(bytes) = new_image
                && let Some(texture) = cache.preview(ui.ctx(), bytes)
            {
                let image = egui::Image::new((texture, egui::vec2(20.0, 20.0)));
                ui.add(egui::Button::image(image).selected(true).min_size(cell)).on_hover_text("New (saved with the entry)");
            }
            for id in customs {
                let Some(texture) = cache.texture(ui.ctx(), db, id) else { continue };
                let selected = new_image.is_none() && current == Some(&Icon::Custom(id));
                let image = egui::Image::new((texture, egui::vec2(20.0, 20.0)));
                if ui.add(egui::Button::image(image).selected(selected).min_size(cell)).clicked() {
                    choice = Some(Choice::Icon(Icon::Custom(id)));
                }
            }
        });
    }
    ui.separator();
    ui.horizontal(|ui| {
        if ui.button("Default").on_hover_text("No icon of its own").clicked() {
            choice = Some(Choice::Default);
        }
        if ui.button(ui_kit::labeled(ic::ICON_IMAGE, "Use an image file…")).on_hover_text("A PNG image; stored (small) inside the database").clicked() {
            choice = Some(Choice::ImageFile);
        }
    });
    choice
}

/// An image file made into a custom icon: PNG, at most 64×64 pixels.
pub fn icon_png(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let image = image::load_from_memory(bytes).map_err(|e| anyhow::anyhow!("not a PNG image this app can read ({e})"))?;
    let image = if image.width() > CUSTOM_ICON_SIZE || image.height() > CUSTOM_ICON_SIZE {
        image.resize(CUSTOM_ICON_SIZE, CUSTOM_ICON_SIZE, image::imageops::FilterType::Lanczos3)
    } else {
        image
    };
    let mut out = std::io::Cursor::new(Vec::new());
    image.write_to(&mut out, image::ImageFormat::Png)?;
    Ok(out.into_inner())
}

/// The symbol for a built-in icon number (the key for unknown numbers).
pub fn builtin(id: usize) -> MaterialIcon {
    BUILTIN.get(id).copied().unwrap_or(ic::ICON_KEY)
}

/// What to draw for an entry or group.
#[derive(Clone, Copy)]
pub enum Pic {
    Symbol(MaterialIcon, Color32),
    Image(egui::TextureId),
}

impl Pic {
    pub fn show(self, ui: &mut egui::Ui, size: f32) -> egui::Response {
        match self {
            Pic::Symbol(icon, color) => ui.label(ui_kit::icon(icon, size, color)),
            Pic::Image(id) => ui.add(egui::Image::new((id, egui::vec2(size, size)))),
        }
    }
}

/// Custom icons decoded into textures, once per icon.
#[derive(Default)]
pub struct IconCache {
    textures: HashMap<CustomIconId, Option<egui::TextureHandle>>,
    /// A picked image not in the database yet (bytes, texture).
    preview: Option<(Vec<u8>, Option<egui::TextureHandle>)>,
}

fn to_texture(ctx: &egui::Context, name: String, bytes: &[u8]) -> Option<egui::TextureHandle> {
    let image = image::load_from_memory(bytes).ok()?.to_rgba8();
    let size = [image.width() as usize, image.height() as usize];
    let color = egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
    Some(ctx.load_texture(name, color, egui::TextureOptions::LINEAR))
}

impl IconCache {
    /// The picture for `icon`; `fallback` for no icon or an unreadable image.
    pub fn pic(&mut self, ctx: &egui::Context, db: &Database, icon: Option<&Icon>, fallback: Pic) -> Pic {
        let symbol_color = match fallback {
            Pic::Symbol(_, c) => c,
            Pic::Image(_) => Color32::GRAY,
        };
        match icon {
            Some(Icon::BuiltIn(n)) => Pic::Symbol(builtin(*n), symbol_color),
            Some(Icon::Custom(id)) => match self.texture(ctx, db, *id) {
                Some(t) => Pic::Image(t),
                None => fallback,
            },
            None => fallback,
        }
    }

    fn texture(&mut self, ctx: &egui::Context, db: &Database, id: CustomIconId) -> Option<egui::TextureId> {
        let handle = self.textures.entry(id).or_insert_with(|| {
            let icon = db.custom_icon(id)?;
            to_texture(ctx, format!("custom-icon-{}", id.uuid()), &icon.data)
        });
        handle.as_ref().map(|h| h.id())
    }

    /// Texture for an image that isn't in the database yet.
    pub fn preview(&mut self, ctx: &egui::Context, bytes: &[u8]) -> Option<egui::TextureId> {
        if self.preview.as_ref().is_none_or(|(b, _)| b != bytes) {
            self.preview = Some((bytes.to_vec(), to_texture(ctx, "custom-icon-preview".into(), bytes)));
        }
        self.preview.as_ref()?.1.as_ref().map(|h| h.id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_number_has_a_symbol() {
        assert_eq!(builtin(0).codepoint, ic::ICON_KEY.codepoint);
        assert_eq!(builtin(43).codepoint, ic::ICON_DELETE.codepoint, "Recycle Bin");
        assert_eq!(builtin(48).codepoint, ic::ICON_FOLDER.codepoint);
        assert_eq!(builtin(68).codepoint, ic::ICON_SMARTPHONE.codepoint);
        assert_eq!(builtin(999).codepoint, ic::ICON_KEY.codepoint, "unknown: key");
        assert_eq!(NAMES.len(), BUILTIN.len());
    }

    #[test]
    fn image_files_become_small_pngs() {
        let big = image::RgbaImage::from_pixel(300, 150, image::Rgba([200, 10, 10, 255]));
        let mut png = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgba8(big).write_to(&mut png, image::ImageFormat::Png).unwrap();
        let icon = icon_png(png.get_ref()).unwrap();
        let back = image::load_from_memory(&icon).unwrap();
        assert_eq!((back.width(), back.height()), (64, 32), "fits 64×64, keeps the aspect ratio");
        assert!(icon_png(b"not an image").is_err());
    }
}

//! The start screen: recent databases, open a file, open from Google Drive,
//! create a new database. The cloud is one option, not a requirement.

use crate::config::Recent;
use crate::source::Source;
use crate::ui_kit::{self, Rich, Trailing, ic};
use eframe::egui;

pub enum HomeAction {
    Open(Recent),
    Forget(Recent),
    OpenFile,
    OpenDrive,
    Create,
}

/// What the start screen needs to know about the cloud connection.
#[derive(Clone, Copy, PartialEq)]
pub enum DriveStatus {
    NotConnected,
    SignedOut,
    /// Signing in or restoring the session.
    Busy,
    SignedIn,
}

pub fn ui(ui: &mut egui::Ui, recent: &[Recent], drive: DriveStatus) -> Option<HomeAction> {
    let mut action = None;
    ui_kit::header(ui, ic::ICON_KEY, "Your password databases", "KeePass files, kept in the cloud or on this computer.");

    if recent.is_empty() {
        ui.weak("No databases yet: open one you have, or create a new one.");
    } else {
        ui.strong("Recent");
        ui.add_space(2.0);
        for (i, r) in recent.iter().enumerate() {
            let source = Source::from_recent(r);
            let (glyph, place) = match r {
                Recent::Drive { .. } => (ic::ICON_CLOUD, "Cloud"),
                Recent::Local { .. } => (ic::ICON_COMPUTER, "This computer"),
            };
            let location = source.location();
            let sub = if location.is_empty() { place.to_string() } else { format!("{place} · {location}") };
            let job = Rich::new(ui).strong_marked(&source.display_name(), &[]).weak_small(&format!("\n{sub}")).build();
            let lead = (glyph, ui_kit::accent(ui));
            let row = ui_kit::list_row(ui, false, Some(lead), job, Trailing::None)
                .on_hover_text("Unlock · right-click to remove it from this list");
            if row.clicked() || (i == 0 && ui.input(|inp| inp.key_pressed(egui::Key::Enter))) {
                action = Some(HomeAction::Open(r.clone()));
            }
            row.context_menu(|ui| {
                if ui.button(ui_kit::labeled(ic::ICON_CLOSE, "Remove from this list")).on_hover_text("The file itself stays where it is.").clicked() {
                    action = Some(HomeAction::Forget(r.clone()));
                    ui.close();
                }
            });
        }
    }

    ui.add_space(14.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(ui_kit::labeled(ic::ICON_FILE_OPEN, "Open a file…")).on_hover_text("A .kdbx file on this computer").clicked() {
            action = Some(HomeAction::OpenFile);
        }
        let drive_hint = match drive {
            DriveStatus::NotConnected => "Connect your cloud storage first (Google Drive; a few one-time steps)",
            DriveStatus::SignedOut => "Sign in first (top right)",
            DriveStatus::Busy => "Signing in…",
            DriveStatus::SignedIn => "Choose a .kdbx file in your cloud storage",
        };
        let open_drive = ui
            .add_enabled(drive != DriveStatus::Busy, egui::Button::new(ui_kit::labeled(ic::ICON_CLOUD, "Open from the cloud…")))
            .on_hover_text(drive_hint)
            .on_disabled_hover_text(drive_hint);
        if open_drive.clicked() {
            action = Some(HomeAction::OpenDrive);
        }
        if ui.button(ui_kit::labeled(ic::ICON_ADD_CIRCLE, "Create a new database…")).clicked() {
            action = Some(HomeAction::Create);
        }
    });
    action
}

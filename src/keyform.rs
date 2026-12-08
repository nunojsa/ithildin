//! Choosing a master password (and optional key file): used when creating a
//! database and when changing its master password.

use crate::genui;
use crate::passgen::{self, Mode};
use crate::sync;
use crate::ui_kit::{self, ic};
use anyhow::Result;
use eframe::egui;
use keepass::DatabaseKey;
use std::path::PathBuf;
use zeroize::Zeroize;

/// Words in a suggested passphrase (EFF list: ~12.9 bits each).
const SUGGESTED_WORDS: usize = 6;

pub enum KeyFormAction {
    PickKeyFile,
}

pub struct KeyForm {
    password: String,
    confirm: String,
    show: bool,
    pub key_file: Option<PathBuf>,
    /// A suggested passphrase and its exact strength (estimates are for typed ones).
    suggested: Option<(String, f64)>,
    focus: bool,
}

impl KeyForm {
    pub fn new(key_file: Option<PathBuf>) -> Self {
        Self { password: String::new(), confirm: String::new(), show: false, key_file, suggested: None, focus: true }
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<KeyFormAction> {
        let mut action = None;
        ui.label("Master password");
        ui.horizontal(|ui| {
            let buttons = 80.0;
            let edit = ui_kit::edit_menu(
                ui.add(
                    egui::TextEdit::singleline(&mut self.password)
                        .password(!self.show)
                        .desired_width(ui.available_width() - buttons)
                        .margin(egui::vec2(10.0, 8.0)),
                ),
                !self.show,
            );
            if self.focus {
                edit.request_focus();
                self.focus = false;
            }
            let (glyph, tip) = if self.show { (ic::ICON_VISIBILITY_OFF, "Hide") } else { (ic::ICON_VISIBILITY, "Show") };
            if ui.add(egui::Button::new(glyph.rich_text().size(20.0)).min_size(egui::vec2(34.0, edit.rect.height()))).on_hover_text(tip).clicked() {
                self.show = !self.show;
            }
            let suggest = egui::Button::new(ic::ICON_CASINO.rich_text().size(20.0)).min_size(egui::vec2(34.0, edit.rect.height()));
            if ui.add(suggest).on_hover_text("Suggest a passphrase: random words, easy to type, very strong").clicked() {
                let settings = passgen::Settings { mode: Mode::Passphrase, words: SUGGESTED_WORDS, ..Default::default() };
                let generated = passgen::generate(&settings);
                self.password.zeroize();
                self.password = generated.value.clone();
                self.suggested = Some((generated.value, generated.bits));
                self.show = true;
                self.confirm.clear();
            }
        });
        let suggested = self.suggested.as_ref().filter(|(s, _)| *s == self.password).map(|(_, bits)| *bits);
        if !self.password.is_empty() {
            match suggested {
                Some(bits) => genui::strength_bar(ui, bits, false),
                None => genui::strength_bar(ui, passgen::estimate_bits(&self.password), true),
            }
        }
        if self.show {
            if suggested.is_some() {
                ui.weak("Write it down or store it somewhere safe: without it, the database can't be opened.");
            }
        } else {
            ui.add_space(4.0);
            ui.label("Repeat it");
            ui_kit::edit_menu(
                ui.add(
                    egui::TextEdit::singleline(&mut self.confirm)
                        .password(true)
                        .desired_width(ui.available_width() - 80.0)
                        .margin(egui::vec2(10.0, 8.0)),
                ),
                true,
            );
            if !self.confirm.is_empty() && self.confirm != self.password {
                ui_kit::status(ui, ui_kit::Status::Problem, "The two don't match yet.");
            }
        }

        ui.add_space(6.0);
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
                let tip = "Optional: an existing file that is needed in addition to the password. \
                           Keep a backup of it: without it, the database can't be opened.";
                if ui.small_button(ui_kit::labeled(ic::ICON_KEY, "Also require a key file…")).on_hover_text(tip).clicked() {
                    action = Some(KeyFormAction::PickKeyFile);
                }
            }
        });
        action
    }

    /// Why it can't be used yet, if anything.
    pub fn problem(&self) -> Option<&'static str> {
        if self.password.is_empty() && self.key_file.is_none() {
            Some("Choose a master password.")
        } else if !self.show && self.confirm != self.password {
            Some("Repeat the master password.")
        } else {
            None
        }
    }

    pub fn key(&self) -> Result<DatabaseKey> {
        sync::make_key(&self.password, self.key_file.as_deref())
    }
}

impl Drop for KeyForm {
    fn drop(&mut self) {
        self.password.zeroize();
        self.confirm.zeroize();
        if let Some((s, _)) = &mut self.suggested {
            s.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_a_matching_password_or_a_key_file() {
        let mut f = KeyForm::new(None);
        assert!(f.problem().is_some());
        f.password = "correct horse".into();
        assert_eq!(f.problem(), Some("Repeat the master password."));
        f.confirm = "correct horse".into();
        assert!(f.problem().is_none());
        f.show = true;
        f.confirm.clear();
        assert!(f.problem().is_none(), "visible: no repeat needed");
        let mut k = KeyForm::new(Some("/key".into()));
        k.show = true;
        assert!(k.problem().is_none(), "a key file alone is enough");
    }
}

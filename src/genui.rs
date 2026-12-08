//! The password generator dialog, and the strength bar used under password
//! fields.

use crate::passgen::{self, Generated, Mode, Settings};
use crate::ui_kit::{self, ic};
use eframe::egui::{self, Color32, FontId, TextFormat, text::LayoutJob};
use zeroize::Zeroize;

pub enum GenAction {
    /// Put this password into the field the generator was opened from.
    Use(String),
    Copy(String),
    Close,
}

pub struct GeneratorDialog {
    pub settings: Settings,
    current: Generated,
    /// Opened from a password field ("Use this") or on its own ("Copy").
    for_field: bool,
}

impl GeneratorDialog {
    pub fn new(settings: Settings, for_field: bool) -> Self {
        let current = passgen::generate(&settings);
        Self { settings, current, for_field }
    }

    pub fn ui(&mut self, ctx: &egui::Context) -> Option<GenAction> {
        let mut action = None;
        let before = self.settings.clone();
        let modal = egui::Modal::new(egui::Id::unique("password_generator")).show(ctx, |ui| {
            ui.set_width(480.0);
            ui.horizontal(|ui| {
                let accent = ui_kit::accent(ui);
                ui.label(ui_kit::icon(ic::ICON_CASINO, 26.0, accent));
                ui.heading("Password generator");
            });
            ui.add_space(10.0);

            ui_kit::dialog_body(ui, |ui| {
                // Preview, coloured by character class.
                egui::Frame::new()
                    .fill(ui.visuals().extreme_bg_color)
                    .corner_radius(8)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let mut job = coloured(ui, &self.current.value);
                            job.wrap.max_width = ui.available_width() - 80.0;
                            ui.label(job);
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.button(ic::ICON_CONTENT_COPY.rich_text().size(18.0)).on_hover_text("Copy").clicked() {
                                    action = Some(GenAction::Copy(self.current.value.clone()));
                                }
                                if ui.button(ic::ICON_AUTORENEW.rich_text().size(18.0)).on_hover_text("Generate another").clicked() {
                                    self.regenerate();
                                }
                            });
                        });
                    });
                ui.add_space(6.0);
                strength_bar(ui, self.current.bits, false);
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.settings.mode, Mode::Password, "Random characters");
                    ui.radio_value(&mut self.settings.mode, Mode::Passphrase, "Words (passphrase)");
                });
                ui.add_space(6.0);
                let s = &mut self.settings;
                match s.mode {
                    Mode::Password => {
                        ui.horizontal(|ui| {
                            ui.label("Length");
                            ui.add(egui::Slider::new(&mut s.length, 8..=64));
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut s.upper, "A–Z");
                            ui.checkbox(&mut s.lower, "a–z");
                            ui.checkbox(&mut s.digits, "0–9");
                            ui.checkbox(&mut s.symbols, "!#$…");
                        });
                        ui.checkbox(&mut s.avoid_lookalikes, "Avoid look-alikes (0 O 1 l I …)");
                    }
                    Mode::Passphrase => {
                        ui.horizontal(|ui| {
                            ui.label("Words");
                            ui.add(egui::Slider::new(&mut s.words, 3..=12));
                        });
                        ui.horizontal(|ui| {
                            ui.label("Separator");
                            ui_kit::edit_menu(ui.add(egui::TextEdit::singleline(&mut s.separator).desired_width(40.0).char_limit(3)), false);
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut s.capitalize, "Capitalize words");
                            ui.checkbox(&mut s.add_number, "Add a digit");
                        });
                    }
                }
            });

            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if self.for_field {
                    if ui.button(ui_kit::labeled(ic::ICON_CHECK, "Use this password")).clicked() {
                        action = Some(GenAction::Use(self.current.value.clone()));
                    }
                    if ui.button("Cancel").clicked() {
                        action = Some(GenAction::Close);
                    }
                } else if ui.button("Close").clicked() {
                    action = Some(GenAction::Close);
                }
            });
        });
        if self.settings != before {
            self.regenerate();
        }
        if modal.should_close() && action.is_none() {
            action = Some(GenAction::Close);
        }
        action
    }

    fn regenerate(&mut self) {
        self.current.value.zeroize();
        self.current = passgen::generate(&self.settings);
    }
}

impl Drop for GeneratorDialog {
    fn drop(&mut self) {
        self.current.value.zeroize();
    }
}

/// Monospace text with digits and symbols in their own colours, so similar
/// characters are easier to tell apart.
fn coloured(ui: &egui::Ui, text: &str) -> LayoutJob {
    let font = FontId::monospace(20.0);
    let normal = ui.visuals().strong_text_color();
    let digit = Color32::from_rgb(0x4a, 0x9e, 0xff);
    let symbol = Color32::from_rgb(0xf0, 0x8c, 0x3c);
    let mut job = LayoutJob::default();
    for c in text.chars() {
        let color = if c.is_ascii_digit() {
            digit
        } else if c.is_ascii_punctuation() {
            symbol
        } else {
            normal
        };
        job.append(&c.to_string(), 0.0, TextFormat { font_id: font.clone(), color, ..Default::default() });
    }
    job
}

/// "Strong · 104 bits" bar. `estimated` for passwords typed by the user.
pub fn strength_bar(ui: &mut egui::Ui, bits: f64, estimated: bool) {
    let (label, fraction) = passgen::strength_label(bits);
    let color = match fraction {
        f if f < 0.3 => Color32::from_rgb(0xd9, 0x4a, 0x4a),
        f if f < 0.5 => Color32::from_rgb(0xe0, 0x9a, 0x3a),
        f if f < 0.7 => Color32::from_rgb(0xc8, 0xc0, 0x3a),
        _ => ui_kit::OK_COLOR,
    };
    let text = if estimated { format!("{label} (estimate)") } else { format!("{label} · {bits:.0} bits") };
    ui.add(
        egui::ProgressBar::new(fraction)
            .fill(color)
            .desired_height(14.0)
            .corner_radius(4)
            .text(egui::RichText::new(text).small().color(Color32::WHITE)),
    );
}

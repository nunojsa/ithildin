//! Date and time inputs: buttons showing the date / time that open a month
//! calendar / hours and minutes to pick from.

use crate::ui_kit::{self, ic};
use chrono::{Datelike, Local, Months, NaiveDate, NaiveTime, Timelike};
use eframe::egui;

const WEEKDAYS: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Sizes are fixed, so nothing moves under the mouse while paging.
const GAP: f32 = 2.0;
const DAY: egui::Vec2 = egui::vec2(34.0, 28.0);
/// Seven days wide.
const WIDTH: f32 = 7.0 * DAY.x + 6.0 * GAP;
/// Weekday names and six weeks high.
const HEIGHT: f32 = 7.0 * DAY.y + 6.0 * GAP;
/// Months and years: 3 × 4, filling the same space as the days.
const BIG: egui::Vec2 = egui::vec2((WIDTH - 2.0 * GAP) / 3.0, (HEIGHT - 3.0 * GAP) / 4.0);
const ARROW: egui::Vec2 = egui::vec2(28.0, 26.0);

/// What the calendar shows.
#[derive(Clone, Copy, PartialEq)]
enum View {
    Days,
    Months,
    /// Twelve years.
    Years,
}

#[derive(Clone, Copy)]
struct State {
    /// First day of the month on show.
    shown: NaiveDate,
    view: View,
}

/// "📅 31 Dec 2029"; clicking opens a calendar. Returns true if changed.
pub fn date(ui: &mut egui::Ui, id_salt: &str, date: &mut NaiveDate) -> bool {
    let id = ui.make_persistent_id(("datepick", id_salt));
    let popup_id = id.with("popup");
    let button = egui::Button::new(ui_kit::labeled(ic::ICON_CALENDAR_MONTH, &date.format("%-d %b %Y").to_string()));
    let response = ui.add(button).on_hover_text("Choose a date");
    let mut changed = false;
    egui::Popup::menu(&response)
        .id(popup_id)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            // Starts at the chosen date's month.
            let mut state: State =
                ui.data_mut(|d| d.get_temp(id)).unwrap_or(State { shown: first_of_month(*date), view: View::Days });
            if let Some(picked) = calendar(ui, &mut state, *date) {
                *date = picked;
                changed = true;
                ui.close();
            }
            ui.data_mut(|d| d.insert_temp(id, state));
        });
    if !egui::Popup::is_id_open(ui.ctx(), popup_id) {
        ui.data_mut(|d| d.remove::<State>(id));
    }
    changed
}

fn first_of_month(d: NaiveDate) -> NaiveDate {
    d.with_day(1).unwrap_or(d)
}

fn months(d: NaiveDate, n: i32) -> NaiveDate {
    let m = Months::new(n.unsigned_abs());
    if n < 0 { d.checked_sub_months(m) } else { d.checked_add_months(m) }.unwrap_or(d)
}

/// Header, then days, months or years; returns the clicked day.
fn calendar(ui: &mut egui::Ui, state: &mut State, selected: NaiveDate) -> Option<NaiveDate> {
    ui.set_width(WIDTH);
    ui.spacing_mut().item_spacing = egui::vec2(GAP, GAP);
    let today = Local::now().date_naive();
    let year = state.shown.year();
    let first_year = year - year.rem_euclid(12);

    // ‹  [September] [2029]  ›   — the arrows stay where they are.
    let (step, back_tip, next_tip) = match state.view {
        View::Days => (1, "Previous month", "Next month"),
        View::Months => (12, "Previous year", "Next year"),
        View::Years => (144, "Earlier years", "Later years"),
    };
    ui.horizontal(|ui| {
        let arrow = |ui: &mut egui::Ui, glyph: ui_kit::MaterialIcon, tip: &str| {
            ui.add_sized(ARROW, egui::Button::new(glyph.rich_text().size(20.0)).frame(false)).on_hover_text(tip).clicked()
        };
        if arrow(ui, ic::ICON_CHEVRON_LEFT, back_tip) {
            state.shown = months(state.shown, -step);
        }
        let middle = egui::vec2(WIDTH - 2.0 * (ARROW.x + GAP), ARROW.y);
        ui.allocate_ui_with_layout(middle, egui::Layout::left_to_right(egui::Align::Center), |ui| {
            let title = |ui: &mut egui::Ui, width: f32, text: String, tip: &str| {
                let button = egui::Button::new(egui::RichText::new(text).strong()).frame(false);
                let response = ui.add_sized(egui::vec2(width, ARROW.y), button);
                if tip.is_empty() { response.clicked() } else { response.on_hover_text(tip).clicked() }
            };
            match state.view {
                View::Days => {
                    let (month_w, year_w) = (112.0, 64.0);
                    ui.add_space((middle.x - month_w - year_w - GAP) / 2.0);
                    if title(ui, month_w, state.shown.format("%B").to_string(), "Choose the month") {
                        state.view = View::Months;
                    }
                    if title(ui, year_w, year.to_string(), "Choose the year") {
                        state.view = View::Years;
                    }
                }
                View::Months => {
                    if title(ui, middle.x, year.to_string(), "Choose the year") {
                        state.view = View::Years;
                    }
                }
                View::Years => {
                    title(ui, middle.x, format!("{first_year} – {}", first_year + 11), "");
                }
            }
        });
        if arrow(ui, ic::ICON_CHEVRON_RIGHT, next_tip) {
            state.shown = months(state.shown, step);
        }
    });
    ui.add_space(4.0);

    let mut picked = None;
    let big = |ui: &mut egui::Ui, selected: bool, current: bool, text: &str| {
        let mut text = egui::RichText::new(text);
        if current {
            text = text.underline();
        }
        ui.add(egui::Button::selectable(selected, text).min_size(BIG)).clicked()
    };
    egui::Grid::new("calendar").spacing(egui::vec2(GAP, GAP)).min_col_width(0.0).show(ui, |ui| match state.view {
        View::Days => {
            for name in WEEKDAYS {
                ui.add_sized(DAY, egui::Label::new(egui::RichText::new(name).weak()));
            }
            ui.end_row();
            // Always six weeks: the size never changes.
            let start = state.shown - chrono::Duration::days(state.shown.weekday().num_days_from_monday() as i64);
            for i in 0..42 {
                let day = start + chrono::Duration::days(i);
                let mut text = egui::RichText::new(day.day().to_string());
                if day.month() != state.shown.month() {
                    text = text.weak();
                }
                if day == today {
                    text = text.underline();
                }
                let response = ui.add(egui::Button::selectable(day == selected, text).min_size(DAY));
                let response = if day == today { response.on_hover_text("Today") } else { response };
                if response.clicked() {
                    picked = Some(day);
                }
                if i % 7 == 6 {
                    ui.end_row();
                }
            }
        }
        View::Months => {
            for (i, name) in MONTHS.iter().enumerate() {
                let month = i as u32 + 1;
                let current = year == today.year() && month == today.month();
                if big(ui, month == state.shown.month(), current, name) {
                    state.shown = state.shown.with_month(month).unwrap_or(state.shown);
                    state.view = View::Days;
                }
                if i % 3 == 2 {
                    ui.end_row();
                }
            }
        }
        View::Years => {
            for i in 0..12 {
                let y = first_year + i;
                if big(ui, y == year, y == today.year(), &y.to_string()) {
                    state.shown = state.shown.with_year(y).unwrap_or(state.shown);
                    state.view = View::Months;
                }
                if i % 3 == 2 {
                    ui.end_row();
                }
            }
        }
    });
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if ui.small_button("Today").clicked() {
            picked = Some(today);
        }
        for years in [1, 5, 10] {
            let label = if years == 1 { "+1 year".to_string() } else { format!("+{years} years") };
            if ui.small_button(label).on_hover_text(format!("{years} year(s) from today")).clicked() {
                picked = today.checked_add_months(Months::new(12 * years));
            }
        }
    });
    picked
}

/// "🕓 16:30"; clicking opens hours and minutes to pick from. Returns true
/// if changed.
pub fn time(ui: &mut egui::Ui, id_salt: &str, time: &mut NaiveTime) -> bool {
    let id = ui.make_persistent_id(("timepick", id_salt));
    let button = egui::Button::new(ui_kit::labeled(ic::ICON_SCHEDULE, &time.format("%H:%M").to_string()));
    let response = ui.add(button).on_hover_text("Choose a time");
    let mut changed = false;
    egui::Popup::menu(&response)
        .id(id.with("popup"))
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        .show(|ui| {
            let cell = egui::vec2(34.0, 26.0);
            let grid = |ui: &mut egui::Ui, salt: &str, values: &mut dyn Iterator<Item = u32>, current: u32| {
                let mut picked = None;
                egui::Grid::new(salt).spacing(egui::vec2(2.0, 2.0)).show(ui, |ui| {
                    for (i, v) in values.enumerate() {
                        if i > 0 && i % 6 == 0 {
                            ui.end_row();
                        }
                        if ui.add(egui::Button::selectable(v == current, format!("{v:02}")).min_size(cell)).clicked() {
                            picked = Some(v);
                        }
                    }
                });
                picked
            };
            ui.weak("Hour");
            if let Some(h) = grid(ui, "hours", &mut (0..24), time.hour()) {
                *time = time.with_hour(h).unwrap_or(*time);
                changed = true;
            }
            ui.add_space(6.0);
            ui.weak("Minute");
            if let Some(m) = grid(ui, "minutes", &mut (0..60).step_by(5), time.minute()) {
                *time = time.with_minute(m).unwrap_or(*time);
                changed = true;
                ui.close();
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                for (label, h, m) in [("Start of the day", 0, 0), ("End of the day", 23, 59)] {
                    if ui.small_button(label).clicked()
                        && let Some(t) = NaiveTime::from_hms_opt(h, m, time.second())
                    {
                        *time = t;
                        changed = true;
                        ui.close();
                    }
                }
            });
        });
    changed
}

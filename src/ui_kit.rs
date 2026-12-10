//! Small set of shared widgets so every screen has the same look:
//! a centered card, a step indicator, a primary button and `**bold**` text.

use eframe::egui::{
    self, Align, Align2, Color32, FontId, Layout, Response, RichText, Stroke, TextFormat, TextStyle,
    text::LayoutJob,
};

pub use egui_material_icons::MaterialIcon;
pub use egui_material_icons::icons as ic;

const CARD_WIDTH: f32 = 620.0;
pub const FOLDER_COLOR: Color32 = Color32::from_rgb(0xe0, 0xa4, 0x3a);
pub const OK_COLOR: Color32 = Color32::from_rgb(0x3a, 0xb0, 0x5a);

pub fn apply_style(ctx: &egui::Context) {
    // Material Symbols: crisp vector icons instead of egui's fallback emoji font.
    egui_material_icons::initialize(ctx);
    ctx.all_styles_mut(|style| {
        style.text_styles.insert(TextStyle::Heading, FontId::proportional(26.0));
        style.text_styles.insert(TextStyle::Body, FontId::proportional(15.0));
        style.text_styles.insert(TextStyle::Button, FontId::proportional(15.0));
        style.text_styles.insert(TextStyle::Small, FontId::proportional(12.0));
        style.spacing.button_padding = egui::vec2(14.0, 7.0);
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    });
}

/// The "back" gesture: the mouse's back button or Alt+Left.
pub fn back_pressed(ctx: &egui::Context) -> bool {
    ctx.input_mut(|i| i.pointer.button_pressed(egui::PointerButton::Extra1) || i.consume_key(egui::Modifiers::ALT, egui::Key::ArrowLeft))
}

pub fn accent(ui: &egui::Ui) -> Color32 {
    ui.visuals().selection.bg_fill
}

/// A centered, rounded panel. Contents are laid out left-aligned.
pub fn card<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let width = (ui.available_width() - 32.0).min(CARD_WIDTH);
    ui.add_space(24.0);
    ui.vertical_centered(|ui| {
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
            .corner_radius(14)
            .inner_margin(32)
            .show(ui, |ui| {
                ui.set_width(width - 64.0);
                ui.with_layout(Layout::top_down(Align::Min), add_contents).inner
            })
            .inner
    })
    .inner
}

/// Height of a dialog outside its scrolling middle: title, buttons, margins.
const DIALOG_OUTSIDE_SCROLL: f32 = 170.0;

/// A text field's right-click menu: Cut, Copy, Paste, Select all, doing what
/// Ctrl+X / C / V / A do (eframe turns the commands into the same events, with
/// the system clipboard). `secret`: a hidden value, which egui won't copy: no
/// Cut / Copy. Use on the response of every `TextEdit`.
pub fn edit_menu(response: Response, secret: bool) -> Response {
    use egui::text::{CCursor, CCursorRange};
    use egui::text_edit::TextEditState;
    let ctx = response.ctx.clone();
    let id = response.id;
    // egui moves the cursor to a right-press too, and drops the selection when
    // the field loses the focus (to the menu): remember the selection until the
    // press, show it again when the menu opens, put it back for the command.
    let kept_id = id.with("edit_menu_selection");
    let kept = || ctx.data(|d| d.get_temp::<CCursorRange>(kept_id));
    let restore = |range: Option<CCursorRange>| {
        if let (Some(mut state), Some(range)) = (TextEditState::load(&ctx, id), range) {
            state.cursor.set_char_range(Some(range));
            state.store(&ctx, id);
        }
    };
    let b = egui::PointerButton::Secondary;
    let pressed_here = response.hovered() && ctx.input(|i| i.pointer.button_pressed(b));
    let right_button = ctx.input(|i| i.pointer.button_down(b) || i.pointer.button_released(b));
    // The field already moved the cursor (and painted it) this pass: put the
    // selection back at once, while the button is held, and on the release.
    if pressed_here || (right_button && response.is_pointer_button_down_on()) || response.secondary_clicked() {
        restore(kept());
        if pressed_here {
            // This pass painted the collapsed cursor: redo it, the next pass
            // gets no press, so the field paints the restored selection.
            ctx.request_discard("edit_menu: keep the selection on a right press");
        }
    } else if !right_button
        && !response.context_menu_opened()
        && let Some(range) = TextEditState::load(&ctx, id).and_then(|s| s.cursor.char_range())
    {
        ctx.data_mut(|d| d.insert_temp(kept_id, range));
    }
    response.context_menu(|ui| {
        let selected = kept().is_some_and(|r| !r.is_empty());
        let mut command = None;
        if !secret {
            if ui.add_enabled(selected, egui::Button::new("Cut")).clicked() {
                command = Some(egui::ViewportCommand::RequestCut);
            }
            if ui.add_enabled(selected, egui::Button::new("Copy")).clicked() {
                command = Some(egui::ViewportCommand::RequestCopy);
            }
        }
        if ui.button("Paste").clicked() {
            command = Some(egui::ViewportCommand::RequestPaste);
        }
        let mut select_all = false;
        if ui.button("Select all").clicked() {
            select_all = true;
        }
        if select_all {
            // The end is clamped to the text's length when the field uses it.
            restore(Some(CCursorRange::two(CCursor::new(0), CCursor::new(usize::MAX))));
        } else if command.is_some() {
            restore(kept());
        }
        if command.is_some() || select_all {
            // The command goes to the focused field; clicking the menu took the focus.
            ctx.memory_mut(|m| m.request_focus(id));
            if let Some(command) = command {
                ctx.send_viewport_cmd(command);
            }
            ui.close();
        }
    });
    response
}

/// The middle of a dialog: scrolls in a small window, so the title above and
/// the buttons below stay in view.
pub fn dialog_body<R>(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let max_height = (ui.ctx().content_rect().height() - DIALOG_OUTSIDE_SCROLL).max(120.0);
    egui::ScrollArea::vertical().max_height(max_height).auto_shrink([false, true]).show(ui, add_contents).inner
}

/// An icon in its own font family, at `size`, in `color`.
pub fn icon(icon: MaterialIcon, size: f32, color: Color32) -> RichText {
    icon.rich_text().size(size).color(color)
}

/// Icon followed by text, for buttons: `ui.button(ui_kit::labeled(ic::ICON_LOCK, "Lock"))`.
pub fn labeled(icon: MaterialIcon, text: &str) -> (RichText, RichText) {
    (icon.rich_text().size(17.0), RichText::new(text))
}

/// Big icon + title + one-line subtitle at the top of a card.
pub fn header(ui: &mut egui::Ui, glyph: MaterialIcon, title: &str, subtitle: &str) {
    let color = accent(ui);
    ui.label(icon(glyph, 44.0, color));
    ui.add_space(4.0);
    ui.heading(title);
    if !subtitle.is_empty() {
        ui.add(egui::Label::new(RichText::new(subtitle).weak()).wrap());
    }
    ui.add_space(12.0);
}

pub fn primary_button(ui: &mut egui::Ui, label: &str) -> Response {
    let text = RichText::new(label).size(16.0).strong().color(Color32::WHITE);
    primary(ui, text)
}

/// Primary button with a trailing icon, e.g. "Continue →" or "Open ↗".
pub fn primary_button_icon(ui: &mut egui::Ui, label: &str, trailing: MaterialIcon) -> Response {
    let text = RichText::new(label).size(16.0).strong().color(Color32::WHITE);
    primary(ui, (text, icon(trailing, 18.0, Color32::WHITE)))
}

fn primary<'a>(ui: &mut egui::Ui, atoms: impl egui::IntoAtoms<'a>) -> Response {
    ui.add(
        egui::Button::new(atoms)
            .fill(accent(ui))
            .corner_radius(8)
            .min_size(egui::vec2(240.0, 42.0)),
    )
}

/// A label where `**text**` is rendered bold; wraps to the available width.
pub fn rich(ui: &mut egui::Ui, text: &str) -> Response {
    let font = TextStyle::Body.resolve(ui.style());
    let normal = ui.visuals().text_color();
    let strong = ui.visuals().strong_text_color();
    let mut job = LayoutJob::default();
    for (i, part) in text.split("**").enumerate() {
        let bold = i % 2 == 1;
        job.append(
            part,
            0.0,
            TextFormat {
                font_id: font.clone(),
                // egui's default font has no bold face; "strong" is a brighter colour.
                color: if bold { strong } else { normal },
                ..Default::default()
            },
        );
    }
    job.wrap.max_width = ui.available_width();
    ui.label(job)
}

/// Numbered instruction row: (n) text
pub fn task(ui: &mut egui::Ui, n: usize, text: &str) {
    ui.horizontal_top(|ui| {
        number_bubble(ui, &n.to_string(), false);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.add_space(2.0);
            rich(ui, text);
        });
    });
}

fn number_bubble(ui: &mut egui::Ui, text: &str, filled: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
    let c = accent(ui);
    let painter = ui.painter();
    if filled {
        painter.circle_filled(rect.center(), 12.0, c);
    } else {
        painter.circle_stroke(rect.center(), 11.0, Stroke::new(1.5, c));
    }
    let color = if filled { Color32::WHITE } else { ui.visuals().strong_text_color() };
    painter.text(rect.center(), Align2::CENTER_CENTER, text, FontId::proportional(13.0), color);
}

/// Horizontal progress indicator: ●───●───○───○
pub fn stepper(ui: &mut egui::Ui, labels: &[&str], current: usize) {
    let width = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 54.0), egui::Sense::hover());
    let painter = ui.painter();
    let accent = accent(ui);
    let idle = ui.visuals().widgets.noninteractive.bg_stroke.color;
    let weak = ui.visuals().weak_text_color();
    let strong = ui.visuals().strong_text_color();

    let n = labels.len().max(1);
    let step = width / n as f32;
    let y = rect.top() + 14.0;
    let x = |i: usize| rect.left() + step * (i as f32 + 0.5);

    for i in 1..n {
        let color = if i <= current { accent } else { idle };
        painter.line_segment(
            [egui::pos2(x(i - 1) + 14.0, y), egui::pos2(x(i) - 14.0, y)],
            Stroke::new(2.0, color),
        );
    }
    for (i, label) in labels.iter().enumerate() {
        let center = egui::pos2(x(i), y);
        let symbol = if i < current {
            painter.circle_filled(center, 12.0, accent);
            let check = ic::ICON_CHECK;
            (check.codepoint.to_string(), FontId::new(16.0, check.font_family()), Color32::WHITE)
        } else if i == current {
            painter.circle_filled(center, 12.0, accent);
            painter.circle_stroke(center, 15.0, Stroke::new(1.5, accent));
            ((i + 1).to_string(), FontId::proportional(13.0), Color32::WHITE)
        } else {
            painter.circle_stroke(center, 11.0, Stroke::new(1.5, idle));
            ((i + 1).to_string(), FontId::proportional(13.0), weak)
        };
        painter.text(center, Align2::CENTER_CENTER, symbol.0, symbol.1, symbol.2);
        painter.text(
            egui::pos2(center.x, y + 26.0),
            Align2::CENTER_CENTER,
            *label,
            FontId::proportional(12.5),
            if i == current { strong } else { weak },
        );
    }
}

/// Status line with a coloured lead symbol.
pub fn status(ui: &mut egui::Ui, kind: Status, text: &str) {
    ui.horizontal_top(|ui| {
        match kind {
            Status::Waiting => {
                ui.spinner();
            }
            Status::Ok => {
                ui.label(icon(ic::ICON_CHECK_CIRCLE, 18.0, OK_COLOR));
            }
            Status::Problem => {
                let c = ui.visuals().error_fg_color;
                ui.label(icon(ic::ICON_WARNING, 18.0, c));
            }
        }
        ui.vertical(|ui| rich(ui, text));
    });
}

#[derive(Clone, Copy)]
pub enum Status {
    Waiting,
    Ok,
    Problem,
}

/// What is drawn at the right end of a [`list_row`].
pub enum Trailing<'a> {
    None,
    Text(&'a str),
    /// Icon and text in the warning colour (e.g. "⌛ Expired").
    Warn(MaterialIcon, &'a str),
    Icon(MaterialIcon),
}

const LEAD_ICON_SIZE: f32 = 22.0;
const LEAD_COLUMN: f32 = 34.0;

/// What is drawn at the left end of a [`list_row`].
pub enum Lead {
    Icon(MaterialIcon, Color32),
    /// E.g. a custom entry icon from the database.
    Image(egui::TextureId),
}

impl From<(MaterialIcon, Color32)> for Lead {
    fn from((icon, color): (MaterialIcon, Color32)) -> Self {
        Lead::Icon(icon, color)
    }
}

/// A full-width clickable row, like an item in a list view: an optional
/// coloured icon in a fixed column, the text, and something right-aligned.
pub fn list_row(
    ui: &mut egui::Ui,
    selected: bool,
    lead: Option<impl Into<Lead>>,
    job: LayoutJob,
    trailing: Trailing<'_>,
) -> Response {
    tinted_row(ui, selected, None, lead, job, trailing)
}

/// A [`list_row`] in a colour of its own (e.g. expired entries): the row is
/// shaded with `tint` and has a bar of it at its left edge.
pub fn tinted_row(
    ui: &mut egui::Ui,
    selected: bool,
    tint: Option<Color32>,
    lead: Option<impl Into<Lead>>,
    mut job: LayoutJob,
    trailing: Trailing<'_>,
) -> Response {
    let pad = egui::vec2(10.0, 6.0);
    let width = ui.available_width();
    let weak = ui.visuals().weak_text_color();
    let right_galley = match trailing {
        Trailing::None => None,
        Trailing::Text(t) => Some(ui.painter().layout_no_wrap(t.to_string(), TextStyle::Small.resolve(ui.style()), weak)),
        Trailing::Warn(i, t) => {
            let color = ui.visuals().warn_fg_color;
            let mut job = LayoutJob::default();
            let format = |font_id| TextFormat { font_id, color, valign: egui::Align::Center, ..Default::default() };
            job.append(i.codepoint, 0.0, format(FontId::new(16.0, i.font_family())));
            job.append(t, 4.0, format(TextStyle::Small.resolve(ui.style())));
            Some(ui.painter().layout_job(job))
        }
        Trailing::Icon(i) => Some(ui.painter().layout_no_wrap(
            i.codepoint.to_string(),
            FontId::new(20.0, i.font_family()),
            weak,
        )),
    };
    let lead = lead.map(Into::into);
    let lead_image = match &lead {
        Some(Lead::Image(t)) => Some(*t),
        _ => None,
    };
    let lead_galley = match lead {
        Some(Lead::Icon(i, color)) => {
            Some(ui.painter().layout_no_wrap(i.codepoint.to_string(), FontId::new(LEAD_ICON_SIZE, i.font_family()), color))
        }
        _ => None,
    };
    let lead_w = if lead_galley.is_some() || lead_image.is_some() { LEAD_COLUMN } else { 0.0 };
    let right_w = right_galley.as_ref().map_or(0.0, |g| g.size().x + 12.0);
    job.wrap.max_width = (width - 2.0 * pad.x - lead_w - right_w).max(40.0);
    let galley = ui.painter().layout_job(job);

    let height = galley.size().y.max(LEAD_ICON_SIZE) + 2.0 * pad.y;
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::click());
    let visuals = ui.visuals();
    let bg = if selected {
        Some(visuals.selection.bg_fill.gamma_multiply(0.45))
    } else if let Some(tint) = tint {
        Some(tint.gamma_multiply(if resp.hovered() { 0.26 } else { 0.16 }))
    } else if resp.hovered() {
        Some(visuals.widgets.hovered.weak_bg_fill)
    } else {
        None
    };
    let painter = ui.painter();
    if let Some(bg) = bg {
        painter.rect_filled(rect, 6.0, bg);
    }
    if let Some(tint) = tint {
        let bar = egui::Rect::from_min_size(rect.min, egui::vec2(4.0, rect.height()));
        painter.rect_filled(bar, egui::CornerRadius { nw: 6, sw: 6, ne: 0, se: 0 }, tint);
    }
    if let Some(g) = lead_galley {
        let pos = egui::pos2(
            rect.left() + pad.x + (LEAD_COLUMN - g.size().x) / 2.0 - 4.0,
            rect.center().y - g.size().y / 2.0,
        );
        painter.galley(pos, g, visuals.text_color());
    }
    if let Some(texture) = lead_image {
        let size = LEAD_ICON_SIZE - 2.0;
        let min = egui::pos2(rect.left() + pad.x + (LEAD_COLUMN - size) / 2.0 - 4.0, rect.center().y - size / 2.0);
        let uv = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0));
        painter.image(texture, egui::Rect::from_min_size(min, egui::vec2(size, size)), uv, Color32::WHITE);
    }
    let text_pos = egui::pos2(rect.left() + pad.x + lead_w, rect.center().y - galley.size().y / 2.0);
    painter.galley(text_pos, galley, visuals.text_color());
    if let Some(g) = right_galley {
        let pos = egui::pos2(rect.right() - pad.x - g.size().x, rect.center().y - g.size().y / 2.0);
        painter.galley(pos, g, weak);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Builder for rich `LayoutJob`s (bold / weak / highlighted runs).
pub struct Rich<'a> {
    ui: &'a egui::Ui,
    job: LayoutJob,
}

impl<'a> Rich<'a> {
    pub fn new(ui: &'a egui::Ui) -> Self {
        Self { ui, job: LayoutJob::default() }
    }

    fn push(mut self, text: &str, color: Color32, style: TextStyle, background: Color32) -> Self {
        self.job.append(
            text,
            0.0,
            TextFormat {
                font_id: style.resolve(self.ui.style()),
                color,
                background,
                ..Default::default()
            },
        );
        self
    }

    pub fn strong(self, text: &str) -> Self {
        let c = self.ui.visuals().strong_text_color();
        self.push(text, c, TextStyle::Body, Color32::TRANSPARENT)
    }

    pub fn weak_small(self, text: &str) -> Self {
        let c = self.ui.visuals().weak_text_color();
        self.push(text, c, TextStyle::Small, Color32::TRANSPARENT)
    }

    /// `text` in bold, with the characters at `marks` (char indices) highlighted.
    pub fn strong_marked(mut self, text: &str, marks: &[u32]) -> Self {
        let strong = self.ui.visuals().strong_text_color();
        let mark_bg = accent(self.ui).gamma_multiply(0.55);
        let mut run = String::new();
        let mut run_marked = false;
        for (i, ch) in text.chars().enumerate() {
            let marked = marks.binary_search(&(i as u32)).is_ok();
            if marked != run_marked && !run.is_empty() {
                let bg = if run_marked { mark_bg } else { Color32::TRANSPARENT };
                self = self.push(&std::mem::take(&mut run), strong, TextStyle::Body, bg);
            }
            run_marked = marked;
            run.push(ch);
        }
        if !run.is_empty() {
            let bg = if run_marked { mark_bg } else { Color32::TRANSPARENT };
            self = self.push(&run, strong, TextStyle::Body, bg);
        }
        self
    }

    pub fn build(self) -> LayoutJob {
        self.job
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One frame: a text field with the menu, and `events` as this frame's input.
    fn frame(ctx: &egui::Context, text: &mut String, events: Vec<egui::Event>) -> (egui::Id, egui::FullOutput) {
        let mut id = egui::Id::NULL;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(600.0, 400.0))),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| {
            egui::CentralPanel::default().show(ui, |ui| {
                id = edit_menu(ui.add(egui::TextEdit::singleline(text)), false).id;
            });
        });
        out.textures_delta.clear();
        (id, out)
    }

    fn click(pos: egui::Pos2, button: egui::PointerButton) -> [Vec<egui::Event>; 2] {
        let event = |pressed| egui::Event::PointerButton { pos, button, pressed, modifiers: Default::default() };
        [vec![egui::Event::PointerMoved(pos), event(true)], vec![event(false)]]
    }

    fn selection(ctx: &egui::Context, id: egui::Id) -> Option<std::ops::Range<usize>> {
        let range = egui::text_edit::TextEditState::load(ctx, id)?.cursor.char_range()?;
        let r = range.as_sorted_char_range();
        Some(r.start.into()..r.end.into())
    }

    /// Where a text shape saying `label` was drawn (the menu's buttons).
    fn find(out: &egui::FullOutput, label: &str) -> Option<egui::Pos2> {
        out.shapes.iter().find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == label => Some(t.visual_bounding_rect().center()),
            _ => None,
        })
    }

    /// A field holding "hello world" with "hello" selected and focused.
    fn selected_field(ctx: &egui::Context, text: &mut String) -> (egui::Id, egui::Rect) {
        let (id, out) = frame(ctx, text, vec![]);
        let field = out
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "hello world" => Some(t.visual_bounding_rect()),
                _ => None,
            })
            .unwrap();
        let mut state = egui::text_edit::TextEditState::load(ctx, id).unwrap();
        state.cursor.set_char_range(Some(egui::text::CCursorRange::two(egui::text::CCursor::new(0), egui::text::CCursor::new(5))));
        state.store(ctx, id);
        ctx.memory_mut(|m| m.request_focus(id));
        frame(ctx, text, vec![]);
        (id, field)
    }

    /// Right-click the field, click `label` in the menu; the commands sent.
    fn menu(ctx: &egui::Context, text: &mut String, field: egui::Rect, label: &str) -> Vec<egui::ViewportCommand> {
        // At the end of the text: the press moves the cursor there.
        let [press, release] = click(field.right_center() - egui::vec2(2.0, 0.0), egui::PointerButton::Secondary);
        frame(ctx, text, press);
        frame(ctx, text, release);
        let (_, out) = frame(ctx, text, vec![]);
        let at = find(&out, label).unwrap_or_else(|| panic!("the menu shows {label}"));
        let [press, release] = click(at, egui::PointerButton::Primary);
        frame(ctx, text, press);
        let (_, out) = frame(ctx, text, release);
        out.viewport_output[&egui::ViewportId::ROOT].commands.clone()
    }

    fn copied(out: &egui::FullOutput) -> Vec<String> {
        out.platform_output
            .commands
            .iter()
            .filter_map(|c| match c {
                egui::OutputCommand::CopyText(t) => Some(t.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn right_click_copy_copies_the_selection() {
        let ctx = egui::Context::default();
        let mut text = "hello world".to_string();
        let (id, field) = selected_field(&ctx, &mut text);
        let commands = menu(&ctx, &mut text, field, "Copy");
        assert!(commands.iter().any(|c| matches!(c, egui::ViewportCommand::RequestCopy)), "{commands:?}");
        assert_eq!(selection(&ctx, id), Some(0..5), "the selection survived the right-click");
        // eframe answers the command with a copy event in the next frame.
        let (_, out) = frame(&ctx, &mut text, vec![egui::Event::Copy]);
        assert_eq!(copied(&out), ["hello"]);
    }

    #[test]
    fn right_press_keeps_the_selection_in_every_frame() {
        let ctx = egui::Context::default();
        let mut text = "hello world".to_string();
        let (id, field) = selected_field(&ctx, &mut text);
        let [press, release] = click(field.right_center() - egui::vec2(2.0, 0.0), egui::PointerButton::Secondary);
        // The frame shown for the press must already have it (no flicker).
        let (_, out) = frame(&ctx, &mut text, press);
        assert_eq!(selection(&ctx, id), Some(0..5), "selection kept on the press");
        assert_eq!(out.platform_output.num_completed_passes, 2, "the collapsed pass was discarded");
        frame(&ctx, &mut text, vec![]);
        assert_eq!(selection(&ctx, id), Some(0..5), "selection kept while held");
        frame(&ctx, &mut text, release);
        assert_eq!(selection(&ctx, id), Some(0..5), "selection kept on the release");
    }

    #[test]
    fn right_click_paste_replaces_the_selection() {
        let ctx = egui::Context::default();
        let mut text = "hello world".to_string();
        let (_, field) = selected_field(&ctx, &mut text);
        let commands = menu(&ctx, &mut text, field, "Paste");
        assert!(commands.iter().any(|c| matches!(c, egui::ViewportCommand::RequestPaste)), "{commands:?}");
        frame(&ctx, &mut text, vec![egui::Event::Paste("bye".into())]);
        assert_eq!(text, "bye world");
    }

    #[test]
    fn right_click_select_all_selects_everything() {
        let ctx = egui::Context::default();
        let mut text = "hello world".to_string();
        let (_, field) = selected_field(&ctx, &mut text);
        menu(&ctx, &mut text, field, "Select all");
        let (_, out) = frame(&ctx, &mut text, vec![egui::Event::Copy]);
        assert_eq!(copied(&out), ["hello world"]);
    }
}

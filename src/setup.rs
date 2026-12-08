//! Google Drive wizard: registers Ithildin in the user's own Google account.
//!
//! One page per step, a progress indicator and a single primary action per
//! page. The last manual step ends with Google downloading a JSON file; the
//! wizard watches ~/Downloads and moves on by itself when it appears.
//!
//! On a second computer the Google Cloud steps are skipped: the same app key
//! (`client_secret_*.json`) works everywhere, only the sign-in is per machine.

use crate::config::{self, DownloadedClient, GoogleConfig};
use crate::ui_kit::{self, Status, ic};
use eframe::egui;
use std::time::{Duration, Instant, SystemTime};

const RESCAN_EVERY: Duration = Duration::from_secs(1);

/// Creates (or selects) a project and enables the Drive API in one flow.
const ENABLE_API_URL: &str = "https://console.cloud.google.com/flows/enableapi?apiid=drive.googleapis.com";
const BRANDING_URL: &str = "https://console.cloud.google.com/auth/overview";
const AUDIENCE_URL: &str = "https://console.cloud.google.com/auth/audience";
const CREATE_CLIENT_URL: &str = "https://console.cloud.google.com/auth/clients/create";
const CLIENTS_URL: &str = "https://console.cloud.google.com/auth/clients";

const NEW_STEPS: &[&str] = &["Welcome", "Turn on Drive", "Sign-in screen", "App key", "Connect"];
const EXISTING_STEPS: &[&str] = &["Welcome", "App key", "Connect"];

#[derive(Clone)]
enum Page {
    Welcome,
    EnableDrive,
    SignInScreen,
    AppKey,
    /// Second computer: import the key created earlier.
    Existing,
    Connect { client: GoogleConfig, source: String },
}

pub enum Action {
    /// Save this client and sign in.
    Connect(GoogleConfig),
    /// Open the system file picker (runs on a worker thread).
    PickFile,
    /// Leave the wizard without changes (only when re-running it).
    Cancel,
}

pub struct Setup {
    page: Page,
    /// Took the "already set up on another computer" route.
    existing: bool,
    notice: Option<String>,
    can_cancel: bool,
    pub picking: bool,
    pub error: Option<String>,
    /// Files downloaded after this moment move the wizard on automatically.
    started: SystemTime,
    detected: Option<DownloadedClient>,
    last_scan: Option<Instant>,
    pasted: String,
    client_id: String,
    client_secret: String,
}

impl Setup {
    pub fn new(notice: Option<String>, can_cancel: bool) -> Self {
        Self {
            page: Page::Welcome,
            existing: false,
            notice,
            can_cancel,
            picking: false,
            error: None,
            started: SystemTime::now(),
            detected: None,
            last_scan: None,
            pasted: String::new(),
            client_id: String::new(),
            client_secret: String::new(),
        }
    }

    /// Called by the app when the file picker returned a valid client.
    pub fn accept(&mut self, client: GoogleConfig, source: String) {
        self.error = None;
        self.page = Page::Connect { client, source };
    }

    fn steps(&self) -> (&'static [&'static str], usize) {
        let index = match (&self.page, self.existing) {
            (Page::Welcome, _) => 0,
            (Page::EnableDrive, _) => 1,
            (Page::SignInScreen, _) => 2,
            (Page::AppKey, _) => 3,
            (Page::Existing, _) => 1,
            (Page::Connect { .. }, true) => 2,
            (Page::Connect { .. }, false) => 4,
        };
        (if self.existing { EXISTING_STEPS } else { NEW_STEPS }, index)
    }

    pub fn ui(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        if matches!(self.page, Page::AppKey | Page::Existing) {
            self.watch_downloads(ui.ctx());
        }

        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui_kit::card(ui, |ui| {
                    let (labels, index) = self.steps();
                    ui_kit::stepper(ui, labels, index);
                    ui.add_space(16.0);
                    let action = match self.page.clone() {
                        Page::Welcome => self.welcome(ui),
                        Page::EnableDrive => self.enable_drive(ui),
                        Page::SignInScreen => self.sign_in_screen(ui),
                        Page::AppKey => self.app_key(ui),
                        Page::Existing => self.existing_key(ui),
                        Page::Connect { client, source } => self.connect(ui, client, &source),
                    };
                    if let Some(err) = &self.error {
                        ui.add_space(8.0);
                        ui_kit::status(ui, Status::Problem, err);
                    }
                    action
                })
            })
            .inner
    }

    // --- pages ----------------------------------------------------------------

    fn welcome(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        ui_kit::header(
            ui,
            ic::ICON_SHIELD_LOCK,
            "Let's connect your Google Drive",
            "Your database stays an encrypted file on your Drive. It is only ever unlocked here, on this computer.",
        );
        if let Some(notice) = &self.notice {
            ui_kit::status(ui, Status::Problem, notice);
            ui.add_space(8.0);
        }
        ui_kit::rich(
            ui,
            "Google only lets apps into Drive once they are registered. Because Ithildin is \
             **your** app, you register it in **your own Google account**: free, about \
             **3 minutes**, and only once.",
        );
        ui.add_space(8.0);
        ui_kit::rich(ui, "Each step opens the right Google page for you. Keep this window next to it.");
        ui.add_space(20.0);

        let mut action = None;
        ui.horizontal(|ui| {
            if ui_kit::primary_button_icon(ui, "Get started", ic::ICON_ARROW_FORWARD).clicked() {
                self.existing = false;
                self.page = Page::EnableDrive;
            }
            if self.can_cancel && ui.button("Cancel").clicked() {
                action = Some(Action::Cancel);
            }
        });
        ui.add_space(16.0);
        ui.horizontal_wrapped(|ui| {
            ui.weak("Already set up on another computer?");
            if ui.link("Use your existing app key").clicked() {
                self.existing = true;
                self.error = None;
                self.page = Page::Existing;
            }
        });
        action
    }

    fn enable_drive(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        ui_kit::header(
            ui,
            ic::ICON_CLOUD,
            "Turn on Google Drive access",
            "Google keeps your app's registration in a \"project\".",
        );
        if ui_kit::primary_button_icon(ui, "Open Google Cloud", ic::ICON_OPEN_IN_NEW).clicked() {
            open_url(ENABLE_API_URL);
        }
        ui.add_space(14.0);
        ui_kit::rich(ui, "On that page:");
        ui_kit::task(ui, 1, "Choose **Create a project** (any name, e.g. Ithildin), or pick one you already have.");
        ui_kit::task(ui, 2, "Click **Next**, then **Enable**.");
        self.nav(ui, Page::Welcome, Some(Page::SignInScreen), "I've enabled it")
    }

    fn sign_in_screen(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        ui_kit::header(
            ui,
            ic::ICON_LOCK_PERSON,
            "Set up the sign-in screen",
            "This is the page Google shows when you sign in to Ithildin.",
        );
        if ui_kit::primary_button_icon(ui, "Open sign-in settings", ic::ICON_OPEN_IN_NEW).clicked() {
            open_url(BRANDING_URL);
        }
        ui.add_space(14.0);
        ui_kit::rich(ui, "On that page:");
        ui_kit::task(ui, 1, "Click **Get started**. App name: **Ithildin**, and your own email in both email fields.");
        ui_kit::task(ui, 2, "Audience: **External**. Accept, then **Create**.");
        ui_kit::task(ui, 3, "Go to **Audience** and click **Publish app**.");
        ui.horizontal(|ui| {
            ui.add_space(32.0);
            if ui.small_button(("Open Audience", ic::ICON_OPEN_IN_NEW.rich_text().size(15.0))).clicked() {
                open_url(AUDIENCE_URL);
            }
        });
        ui.add_space(4.0);
        ui.add(
            egui::Label::new(
                egui::RichText::new(
                    "Why publish? Otherwise Google signs you out every 7 days. Nobody else can find \
                     or use your app, and Google doesn't need to review it.",
                )
                .small()
                .weak(),
            )
            .wrap(),
        );
        self.nav(ui, Page::EnableDrive, Some(Page::AppKey), "Done")
    }

    fn app_key(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        ui_kit::header(
            ui,
            ic::ICON_DOWNLOAD,
            "Create the app key",
            "The key lets Ithildin ask you for access. It is not a password and can't open your database.",
        );
        if ui_kit::primary_button_icon(ui, "Create the key", ic::ICON_OPEN_IN_NEW).clicked() {
            open_url(CREATE_CLIENT_URL);
        }
        ui.add_space(14.0);
        ui_kit::rich(ui, "On that page:");
        ui_kit::task(ui, 1, "Application type: **Desktop app**, then **Create**.");
        ui_kit::task(ui, 2, "In the popup, click **Download JSON**.");
        ui.add_space(12.0);

        let mut action = None;
        match &self.detected {
            Some(d) if d.modified < self.started => {
                let name = file_name(d);
                if let Ok(client) = &d.parsed {
                    ui_kit::status(
                        ui,
                        Status::Ok,
                        &format!("There's already a key in Downloads: **{name}** ({}).", ago(d.modified)),
                    );
                    if ui.button("Use that one").clicked() {
                        self.accept(client.clone(), name);
                    }
                }
            }
            Some(d) => {
                if let Err(e) = &d.parsed {
                    ui_kit::status(ui, Status::Problem, &format!("**{}** can't be used: {e}", file_name(d)));
                }
            }
            None => {}
        }
        ui_kit::status(ui, Status::Waiting, "Waiting for the download, I'll continue on my own…");

        ui.add_space(10.0);
        egui::CollapsingHeader::new("The file went somewhere else?").show(ui, |ui| {
            let label = if self.picking { "Choosing…" } else { "Choose the file…" };
            if ui.add_enabled(!self.picking, egui::Button::new(label)).clicked() {
                action = Some(Action::PickFile);
            }
            ui.add_space(6.0);
            self.paste_or_type(ui);
        });

        if let Some(a) = self.nav(ui, Page::SignInScreen, None, "") {
            action = Some(a);
        }
        action
    }

    fn existing_key(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        ui_kit::header(
            ui,
            ic::ICON_KEY,
            "Use your existing app key",
            "The same key works on all your computers. Only the sign-in is per computer.",
        );
        ui_kit::rich(
            ui,
            "That's the **client_secret_….json** file Google Cloud gave you when you first set up \
             Ithildin.",
        );
        ui.add_space(12.0);

        let mut action = None;
        let mut found = false;
        match &self.detected {
            Some(d) => {
                let name = file_name(d);
                match &d.parsed {
                    Ok(client) => {
                        found = true;
                        ui_kit::status(
                            ui,
                            Status::Ok,
                            &format!("Found **{name}** in Downloads ({}).", ago(d.modified)),
                        );
                        ui.add_space(8.0);
                        if ui_kit::primary_button(ui, "Use this file").clicked() {
                            self.accept(client.clone(), name);
                        }
                    }
                    Err(e) => ui_kit::status(ui, Status::Problem, &format!("**{name}** in Downloads can't be used: {e}")),
                }
            }
            None => ui_kit::status(
                ui,
                Status::Waiting,
                "Not in your Downloads folder. Choose it below, or copy it into Downloads and it shows up here.",
            ),
        }

        ui.add_space(10.0);
        let label = match (self.picking, found) {
            (true, _) => "Choosing…",
            (false, true) => "Choose a different file…",
            (false, false) => "Choose the file…",
        };
        let pick = if found || self.picking {
            ui.add_enabled(!self.picking, egui::Button::new(label)).clicked()
        } else {
            ui_kit::primary_button(ui, label).clicked()
        };
        if pick {
            action = Some(Action::PickFile);
        }

        ui.add_space(10.0);
        egui::CollapsingHeader::new("Paste it, or enter the ID and secret").show(ui, |ui| self.paste_or_type(ui));
        egui::CollapsingHeader::new("Don't have the file anymore?").show(ui, |ui| {
            ui_kit::rich(
                ui,
                "Google only shows the secret once, when it's created, so the file can't be \
                 downloaded again. Two ways out:",
            );
            ui_kit::task(
                ui,
                1,
                "Copy **~/.config/ithildin/config.toml** from your other computer to the same \
                 place here and restart Ithildin. That skips this wizard completely.",
            );
            ui_kit::task(
                ui,
                2,
                "Or open your key in Google Cloud, click **Add secret**, and enter the Client ID and \
                 the new secret above. Your other computers keep working with the old secret as \
                 long as you don't delete it.",
            );
            ui.horizontal(|ui| {
                ui.add_space(32.0);
                if ui.small_button(("Open your app keys", ic::ICON_OPEN_IN_NEW.rich_text().size(15.0))).clicked() {
                    open_url(CLIENTS_URL);
                }
            });
        });

        if let Some(a) = self.nav(ui, Page::Welcome, None, "") {
            action = Some(a);
        }
        action
    }

    /// Fallbacks shared by both key pages: paste the JSON, or type ID + secret.
    fn paste_or_type(&mut self, ui: &mut egui::Ui) {
        ui.label("Paste what's in the JSON file:");
        ui_kit::edit_menu(
            ui.add(
                egui::TextEdit::multiline(&mut self.pasted)
                    .hint_text("{\"installed\":{\"client_id\": …")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY)
                    .code_editor(),
            ),
            false,
        );
        if ui
            .add_enabled(!self.pasted.trim().is_empty(), egui::Button::new("Use this"))
            .clicked()
        {
            match config::parse_client_json(&self.pasted) {
                Ok(client) => self.accept(client, "pasted text".into()),
                Err(e) => self.error = Some(format!("{e:#}")),
            }
        }
        ui.add_space(6.0);
        ui.label("…or copy the Client ID and secret from the key's page:");
        egui::Grid::new("manual").num_columns(2).show(ui, |ui| {
            ui.label("Client ID");
            ui_kit::edit_menu(ui.add(egui::TextEdit::singleline(&mut self.client_id).hint_text("…apps.googleusercontent.com")), false);
            ui.end_row();
            ui.label("Client secret");
            ui_kit::edit_menu(ui.add(egui::TextEdit::singleline(&mut self.client_secret).password(true).hint_text("GOCSPX-…")), true);
            ui.end_row();
        });
        let filled = !self.client_id.trim().is_empty() && !self.client_secret.trim().is_empty();
        if ui.add_enabled(filled, egui::Button::new("Use these")).clicked() {
            let client = GoogleConfig {
                client_id: self.client_id.clone(),
                client_secret: self.client_secret.clone(),
            };
            match config::validate(client) {
                Ok(client) => self.accept(client, "the values you entered".into()),
                Err(e) => self.error = Some(format!("{e:#}")),
            }
        }
    }

    fn connect(&mut self, ui: &mut egui::Ui, client: GoogleConfig, source: &str) -> Option<Action> {
        ui_kit::header(ui, ic::ICON_ROCKET_LAUNCH, "All set!", "");
        ui_kit::status(ui, Status::Ok, &format!("Got your app key from **{source}**."));
        ui.add_space(8.0);
        ui_kit::rich(
            ui,
            "Last step: sign in with your Google account and allow access to Google Drive.",
        );
        ui.add_space(8.0);
        ui_kit::rich(
            ui,
            "Google will say the app **isn't verified**. That's expected, it's your own app: \
             click **Advanced**, then **Go to Ithildin** (or the app name you gave it).",
        );
        ui.add_space(20.0);
        let mut action = None;
        if ui_kit::primary_button(ui, "Sign in with Google").clicked() {
            action = Some(Action::Connect(client));
        }
        let back = if self.existing { Page::Existing } else { Page::AppKey };
        if let Some(a) = self.nav(ui, back, None, "") {
            action = Some(a);
        }
        action
    }

    /// Back / Cancel on the left, Next on the right.
    fn nav(&mut self, ui: &mut egui::Ui, back: Page, next: Option<Page>, next_label: &str) -> Option<Action> {
        let mut action = None;
        ui.add_space(20.0);
        ui.separator();
        ui.horizontal(|ui| {
            if ui.button(ui_kit::labeled(ic::ICON_ARROW_BACK, "Back")).clicked() {
                self.error = None;
                self.page = back;
            }
            if self.can_cancel && ui.button("Cancel").clicked() {
                action = Some(Action::Cancel);
            }
            if let Some(next) = next {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button((egui::RichText::new(next_label), ic::ICON_ARROW_FORWARD.rich_text().size(17.0))).clicked() {
                        self.error = None;
                        self.page = next;
                    }
                });
            }
        });
        action
    }

    fn watch_downloads(&mut self, ctx: &egui::Context) {
        if self.last_scan.is_none_or(|t| t.elapsed() >= RESCAN_EVERY) {
            self.last_scan = Some(Instant::now());
            self.detected = config::find_downloaded_client();
            // A fresh, valid download while creating a new key: move on without
            // asking. (On the "existing key" page old files are expected, so
            // the user confirms instead.)
            if matches!(self.page, Page::AppKey)
                && let Some(d) = &self.detected
                && d.modified >= self.started
                && let Ok(client) = &d.parsed
            {
                let (client, name) = (client.clone(), file_name(d));
                self.accept(client, name);
            }
        }
        ctx.request_repaint_after(RESCAN_EVERY);
    }
}

fn file_name(d: &DownloadedClient) -> String {
    d.path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

pub fn open_url(url: &str) {
    let _ = open::that_detached(url);
}

fn ago(t: SystemTime) -> String {
    let secs = SystemTime::now().duration_since(t).unwrap_or_default().as_secs();
    match secs {
        0..60 => "just now".into(),
        60..3600 => plural(secs / 60, "minute"),
        3600..86400 => plural(secs / 3600, "hour"),
        _ => plural(secs / 86400, "day"),
    }
}

fn plural(n: u64, unit: &str) -> String {
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> GoogleConfig {
        GoogleConfig { client_id: "1-a.apps.googleusercontent.com".into(), client_secret: "s".into() }
    }

    #[test]
    fn existing_route_has_short_progress_bar() {
        let mut setup = Setup::new(None, false);
        setup.existing = true;
        setup.page = Page::Existing;
        assert_eq!(setup.steps(), (EXISTING_STEPS, 1));
        setup.accept(client(), "x.json".into());
        assert_eq!(setup.steps(), (EXISTING_STEPS, 2));
    }

    #[test]
    fn new_route_has_full_progress_bar() {
        let mut setup = Setup::new(None, false);
        setup.page = Page::AppKey;
        assert_eq!(setup.steps(), (NEW_STEPS, 3));
        setup.accept(client(), "x.json".into());
        assert_eq!(setup.steps(), (NEW_STEPS, 4));
    }
}

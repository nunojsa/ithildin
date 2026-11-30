//! Copying secrets to the clipboard, marked so that clipboard managers don't
//! keep them in their history.
//!
//! Uses arboard's `exclude_from_history`: on Linux (X11 and Wayland) that is
//! the `x-kde-passwordManagerHint: secret` type, the most widely followed
//! convention (Klipper, CopyQ and others; KeePassXC sets it too). If arboard
//! can't reach the clipboard, egui's clipboard is used, without the mark.

use eframe::egui;

pub struct SecretClipboard {
    /// Kept for the app's lifetime: on Linux the copied value is served by
    /// this process and would vanish with the handle.
    inner: Option<arboard::Clipboard>,
}

impl SecretClipboard {
    pub fn new() -> Self {
        Self { inner: arboard::Clipboard::new().ok() }
    }

    pub fn copy(&mut self, ctx: &egui::Context, value: String) {
        if let Some(clipboard) = &mut self.inner
            && set_secret(clipboard, value.clone()).is_ok()
        {
            return;
        }
        ctx.copy_text(value);
    }

    pub fn clear(&mut self, ctx: &egui::Context) {
        if let Some(clipboard) = &mut self.inner
            && clipboard.clear().is_ok()
        {
            return;
        }
        ctx.copy_text(String::new());
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn set_secret(clipboard: &mut arboard::Clipboard, text: String) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    clipboard.set().exclude_from_history().text(text)
}

#[cfg(not(all(unix, not(target_os = "macos"))))]
fn set_secret(clipboard: &mut arboard::Clipboard, text: String) -> Result<(), arboard::Error> {
    clipboard.set_text(text)
}

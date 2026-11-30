//! Notices when the screen gets locked or the computer goes to sleep, so the
//! open database can be locked too.
//!
//! Listens on D-Bus for `org.freedesktop.ScreenSaver.ActiveChanged(true)`
//! (session bus; KDE, GNOME and others) and
//! `org.freedesktop.login1.Manager.PrepareForSleep(true)` (system bus).
//! Without D-Bus nothing happens; the inactivity timer still works.

use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};

/// Calls `on_lock` (from a background thread) for every lock / sleep.
pub fn watch(on_lock: impl Fn() + Send + Clone + 'static) {
    let screen = on_lock.clone();
    std::thread::spawn(move || listen(Connection::session, "org.freedesktop.ScreenSaver", "ActiveChanged", screen));
    std::thread::spawn(move || listen(Connection::system, "org.freedesktop.login1.Manager", "PrepareForSleep", on_lock));
}

fn listen(connect: fn() -> zbus::Result<Connection>, interface: &'static str, member: &'static str, on_lock: impl Fn()) {
    let run = || -> zbus::Result<()> {
        let conn = connect()?;
        let rule = MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(interface)?
            .member(member)?
            .build();
        for msg in MessageIterator::for_match_rule(rule, &conn, None)?.flatten() {
            if msg.body().deserialize::<bool>() == Ok(true) {
                on_lock();
            }
        }
        Ok(())
    };
    if let Err(e) = run() {
        eprintln!("ithildin: can't watch {interface}.{member} ({e}); locking only after inactivity");
    }
}

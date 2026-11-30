mod app;
mod auth;
mod clipboard;
mod config;
mod datepick;
mod dbsettings;
mod drive;
mod editor;
mod fuzzy;
mod genui;
mod hint;
mod home;
mod icons;
mod keyform;
mod lockwatch;
mod newdb;
mod ops;
mod passgen;
mod picker;
mod setup;
mod source;
mod store;
mod sync;
mod templates;
mod ui_kit;
mod vault;

use eframe::egui;

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--check") {
        std::process::exit(check(&args[2..]));
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Ithildin")
            // Wayland app id, lets KDE match a .desktop file / window rules.
            .with_app_id(config::APP_ID)
            .with_inner_size([1100.0, 720.0])
            // Used on X11; on Wayland the icon comes from the .desktop file
            // (see scripts/install-desktop.sh).
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/icons/ithildin-256.png"))
                    .expect("bundled icon is a valid PNG"),
            ),
        ..Default::default()
    };
    let result = eframe::run_native(
        "Ithildin",
        options,
        Box::new(|cc| Ok(Box::new(app::App::new(cc)))),
    );
    app::delete_open_copies();
    result
}

/// `ithildin --check FILE [--key-file KEYFILE]`
///
/// Open a database, save it as KDBX 4.1 in memory, read it back and report
/// anything that didn't survive. Never writes anything; prints no secrets.
fn check(args: &[String]) -> i32 {
    let mut file = None;
    let mut key_file = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--key-file" => key_file = it.next().map(std::path::PathBuf::from),
            other => file = Some(std::path::PathBuf::from(other)),
        }
    }
    let Some(file) = file else {
        eprintln!("usage: ithildin --check FILE [--key-file KEYFILE]");
        return 2;
    };
    let result = (|| -> anyhow::Result<Vec<String>> {
        let bytes = std::fs::read(&file)?;
        let mut password = rpassword::prompt_password("Master password: ")?;
        let key = sync::make_key(&password, key_file.as_deref());
        zeroize::Zeroize::zeroize(&mut password);
        let key = key?;
        let db = sync::decrypt(&bytes, &key)?;
        println!(
            "Opened {} ({}): {} groups, {} entries, {} attachments",
            file.display(),
            sync::version_name(&db),
            db.num_groups(),
            db.num_entries(),
            db.num_attachments()
        );
        println!("Saving as KDBX 4.1 in memory and reading it back…");
        sync::roundtrip_differences(&db, &key)
    })();
    match result {
        Ok(diffs) if diffs.is_empty() => {
            println!("OK: everything survived the round trip.");
            0
        }
        Ok(diffs) => {
            println!("{} difference(s):", diffs.len());
            for d in diffs {
                println!("  - {d}");
            }
            1
        }
        Err(e) => {
            eprintln!("error: {}", hint::Hint::from_error(&e).message);
            2
        }
    }
}

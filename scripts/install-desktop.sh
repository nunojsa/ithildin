#!/bin/sh
# Install the desktop entry and icons for the current user.
#
# On Wayland the window icon comes from the .desktop file whose name matches
# the window's app id ("io.github.nunojsa.Ithildin"); applications can't set
# it themselves.
#
# Usage: scripts/install-desktop.sh [path/to/ithildin]
# Undo:  scripts/install-desktop.sh --uninstall
set -eu

app_id=io.github.nunojsa.Ithildin
root=$(cd "$(dirname "$0")/.." && pwd)
data=${XDG_DATA_HOME:-$HOME/.local/share}
apps=$data/applications
icons=$data/icons/hicolor

if [ "${1:-}" = "--uninstall" ]; then
    rm -f "$apps/$app_id.desktop"
    rm -f "$icons"/*/apps/$app_id.png "$icons"/scalable/apps/$app_id.svg
else
    exe=${1:-}
    if [ -z "$exe" ]; then
        for candidate in "$root/target/release/ithildin" "$root/target/debug/ithildin"; do
            [ -x "$candidate" ] && exe=$candidate && break
        done
    fi
    [ -n "$exe" ] || { echo "build Ithildin first (cargo build --release)" >&2; exit 1; }

    for png in "$root"/assets/icons/ithildin-*.png; do
        size=$(basename "$png" .png | sed 's/.*-//')
        install -Dm644 "$png" "$icons/${size}x${size}/apps/$app_id.png"
    done
    # PNGs only: KDE draws SVG icons with Qt's renderer, which ignores the
    # glow filters, so the icon would look different from the PNGs.
    rm -f "$icons/scalable/apps/$app_id.svg"
    mkdir -p "$apps"
    sed "s|@EXEC@|$exe|" "$root/assets/$app_id.desktop" > "$apps/$app_id.desktop"
    echo "installed: $apps/$app_id.desktop (Exec=$exe)"
fi

# Refresh caches so KDE/GNOME pick the change up without logging out.
command -v update-desktop-database >/dev/null && update-desktop-database -q "$apps" || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "$icons" 2>/dev/null || true
command -v kbuildsycoca6 >/dev/null && kbuildsycoca6 --noincremental >/dev/null 2>&1 || true

#!/usr/bin/env bash
# Copies the widget into place and links the porty script into ~/.local/bin.
# Not kpackagetool6 -u: with Plasma running it drops the widget from the system tray.
set -euo pipefail
repo=$(cd "$(dirname "$0")" && pwd)
target="${XDG_DATA_HOME:-$HOME/.local/share}/plasma/plasmoids/io.github.bumprdlik.portwatch"
mkdir -p "$target" "$HOME/.local/bin"
rsync -a --delete "$repo/package/" "$target/"
ln -sfn "$repo/porty" "$HOME/.local/bin/porty"
echo "Installed. Right-click a panel → Add or Manage Widgets → \"Port Watch\"."
echo "After an update: systemctl --user restart plasma-plasmashell"

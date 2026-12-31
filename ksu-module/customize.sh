#!/system/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# KernelSU / SukiSU Ultra module installer script.
# Deliberately installs NO service.sh / post-fs-data.sh auto-write scripts.

SKIPUNZIP=0

ui_print "- Installing OnePlus Pad 2 Pro Dual-Slot OTA & Re-hook module"
if [ ! -f "$MODPATH/bin/erhai-rehook" ]; then
    ui_print "! Warning: bin/erhai-rehook ARM64 static binary not bundled yet."
    ui_print "  Build via: cd ksu-module/rust && cargo build --release --target aarch64-unknown-linux-musl"
else
    chmod 0755 "$MODPATH/bin/erhai-rehook"
fi
chmod 0755 "$MODPATH/action.sh"
ui_print "- Installed. Use KernelSU Manager Action button for manual OTA Prepare / Re-hook."

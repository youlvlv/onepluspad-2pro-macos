#!/system/bin/sh
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Manual interactive entry point for KernelSU / SukiSU Ultra.
# NEVER auto-runs on boot (no service.sh). All disk writes require explicit user invocation.
#
# Modes (pass via ERHAI_ACTION env var or interactive default):
#   status       - Show active slot, Virtual A/B snapshot status, boot_{slot} state, and ESP ota-state
#   ota-prepare  - Restore pure stock boot_{slot} (and stock abl_{slot} if C16 abl was flashed) before OTA
#   rehook       - (Default) Verify snapshot merge == none & slot-successful == yes, back up stock slot,
#                  inject Stage 0 + UEFI from macos_esp, verify SHA-256 readback, mark GPT slot successful
#   downgrade-abl - Independent manual opt-in: ARB-verify and flash C16 abl.img (DISABLED by default)

set -eu

MODDIR="${0%/*}"
BIN="$MODDIR/bin/erhai-rehook"
ESP_MNT="/dev/erhai_esp_mnt_$$"
ESP_DEV="/dev/block/by-name/macos_esp"
BOOT_A_DEV="/dev/block/by-name/boot_a"
GPT_DEV=""
ACTION="${ERHAI_ACTION:-rehook}"

log() { echo "[erhai-ota] $*"; }
die() { echo "[erhai-ota] ERROR: $*" >&2; exit 1; }

cleanup() {
    if mountpoint -q "$ESP_MNT" 2>/dev/null; then
        sync || true
        umount "$ESP_MNT" 2>/dev/null || true
    fi
    rmdir "$ESP_MNT" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

[ -x "$BIN" ] || die "Missing executable $BIN"
[ "$(id -u)" = "0" ] || die "Must run as root inside KernelSU / SukiSU Ultra"

detect_slot() {
    suffix="$(getprop ro.boot.slot_suffix 2>/dev/null || true)"
    case "$suffix" in
        _a) echo "a" ;;
        _b) echo "b" ;;
        *)  die "Unable to determine active slot from ro.boot.slot_suffix='$suffix'" ;;
    esac
}

resolve_gpt_dev() {
    real="$(readlink -f "$BOOT_A_DEV" 2>/dev/null || true)"
    [ -n "$real" ] || die "Cannot resolve $BOOT_A_DEV"
    # Strip trailing partition digits (e.g. /dev/block/sde12 -> /dev/block/sde)
    echo "$real" | sed 's/[0-9]*$//'
}

mount_esp() {
    mode="${1:-ro}"
    [ -e "$ESP_DEV" ] || die "macos_esp partition not found at $ESP_DEV"
    mkdir -p "$ESP_MNT"
    mount -t vfat -o "$mode,nosuid,nodev,noexec" "$ESP_DEV" "$ESP_MNT" \
        || die "Failed to mount $ESP_DEV ($mode)"
}

check_snapshot_merged() {
    misc_dev="/dev/block/by-name/misc"
    [ -e "$misc_dev" ] || die "misc partition not found at $misc_dev"
    misc_st="$("$BIN" snapshot-status --misc-dev "$misc_dev" --slot "$SLOT")"
    log "Virtual A/B misc status: $misc_st"
    if [ "$misc_st" != "none" ]; then
        die "Virtual A/B snapshot merge is not finished (misc status=$misc_st)! Wait for merge to finish before re-hooking."
    fi
    if command -v snapshotctl >/dev/null 2>&1; then
        snap_out="$(snapshotctl dump 2>&1 || true)"
        update_line="$(echo "$snap_out" | grep -i '^Update state:' | head -n1 || true)"
        if [ -n "$update_line" ]; then
            log "snapshotctl: $update_line"
            if ! echo "$update_line" | grep -qi 'Update state: none'; then
                die "Virtual A/B snapshot merge is not finished ($update_line)! Wait for merge to finish before re-hooking."
            fi
        fi
    fi
    slot_st="$("$BIN" slot-status --gpt-dev "$GPT_DEV")"
    log "GPT slot-status: $slot_st"
    if ! echo "$slot_st" | grep -q 'successful=yes'; then
        die "Active slot is NOT marked successful yet ($slot_st). Wait for Android boot completion."
    fi
}

SLOT="$(detect_slot)"
GPT_DEV="$(resolve_gpt_dev)"
BOOT_DEV="/dev/block/by-name/boot_${SLOT}"
INIT_BOOT_DEV="/dev/block/by-name/init_boot_${SLOT}"
VENDOR_BOOT_DEV="/dev/block/by-name/vendor_boot_${SLOT}"
ABL_DEV="/dev/block/by-name/abl_${SLOT}"

log "Active slot: $SLOT (GPT disk: $GPT_DEV), action: $ACTION"

case "$ACTION" in
    status)
        mount_esp ro
        log "GPT active slot check: $("$BIN" detect-slot --gpt-dev "$GPT_DEV")"
        log "boot_${SLOT} stock check:"
        "$BIN" verify-stock --boot "$BOOT_DEV" || true
        if [ -f "$ESP_MNT/EFI/erhai-installer/ota-state.toml" ]; then
            log "ota-state.toml:"
            cat "$ESP_MNT/EFI/erhai-installer/ota-state.toml"
        else
            log "ota-state.toml: (absent -> idle)"
        fi
        ;;

    ota-prepare)
        mount_esp rw
        BACKUP_DIR="$ESP_MNT/EFI/erhai-installer/backup/slot-${SLOT}"
        STOCK_BOOT="$BACKUP_DIR/boot_${SLOT}.img"
        STOCK_ABL="$BACKUP_DIR/abl_${SLOT}.img"
        # Fall back to legacy installer single-slot backup layout on slot A if slot-a/ not yet populated.
        if [ ! -f "$STOCK_BOOT" ] && [ "$SLOT" = "a" ] && [ -f "$ESP_MNT/EFI/erhai-installer/backup/android/boot_a.img" ]; then
            STOCK_BOOT="$ESP_MNT/EFI/erhai-installer/backup/android/boot_a.img"
        fi
        if [ ! -f "$STOCK_ABL" ] && [ -f "$ESP_MNT/EFI/erhai-installer/backup/bootloader/abl_${SLOT}.img" ]; then
            STOCK_ABL="$ESP_MNT/EFI/erhai-installer/backup/bootloader/abl_${SLOT}.img"
        fi
        [ -f "$STOCK_BOOT" ] || die "Missing stock backup $STOCK_BOOT"
        "$BIN" verify-stock --boot "$STOCK_BOOT" || die "Backup $STOCK_BOOT is not pure stock Android v4"
        log "Restoring pure stock boot_${SLOT} from ESP backup..."
        "$BIN" write-verified --image "$STOCK_BOOT" --target "$BOOT_DEV"
        if grep -q 'abl_modified = true' "$ESP_MNT/EFI/erhai-installer/ota-state.toml" 2>/dev/null; then
            [ -f "$STOCK_ABL" ] || die "abl_modified=true but missing stock backup $STOCK_ABL"
            log "Restoring stock abl_${SLOT} from ESP backup..."
            "$BIN" write-verified --image "$STOCK_ABL" --target "$ABL_DEV"
        fi
        mkdir -p "$ESP_MNT/EFI/erhai-installer"
        cat > "$ESP_MNT/EFI/erhai-installer/ota-state.toml" <<EOF
# SPDX-License-Identifier: BSD-2-Clause-Patent
schema = 1
state = "ota_pending"
prev_slot = "${SLOT}"
active_slot = "${SLOT}"
abl_modified = false
EOF
        sync
        log "OTA prepare complete for slot ${SLOT}. You may now install the ColorOS system update."
        log "REMINDER: Before tapping Reboot in System Update, open KernelSU Manager -> Install to Inactive Slot (After OTA)!"
        ;;

    rehook)
        check_snapshot_merged
        # Redline #1: when active slot is B, ensure boot_a still has a valid AVB footer.
        if [ "$SLOT" = "b" ]; then
            "$BIN" verify-avb --boot "$BOOT_A_DEV" \
                || die "boot_a lacks a valid AVB footer; aborting to preserve fastboot boot recovery"
        fi
        # Redline #3: verify current boot_{slot} is pure stock Android v4 without Stage 0 magic.
        "$BIN" verify-stock --boot "$BOOT_DEV" \
            || die "boot_${SLOT} is already hooked or not a pure stock Android v4 image"

        mount_esp rw
        if [ -f "$ESP_MNT/EFI/erhai-installer/stage0" ] && [ -f "$ESP_MNT/EFI/erhai-installer/uefi_esp" ]; then
            STAGE0_BIN="$ESP_MNT/EFI/erhai-installer/stage0"
            UEFI_IMG="$ESP_MNT/EFI/erhai-installer/uefi_esp"
        else
            PAYLOAD_DIR="$ESP_MNT/EFI/erhai-installer/payload"
            STAGE0_BIN="$PAYLOAD_DIR/stage0.bin"
            UEFI_IMG="$PAYLOAD_DIR/uefi-esp.img"
        fi
        [ -f "$STAGE0_BIN" ] || die "Missing $STAGE0_BIN on macos_esp"
        [ -f "$UEFI_IMG" ] || die "Missing $UEFI_IMG on macos_esp"

        BACKUP_DIR="$ESP_MNT/EFI/erhai-installer/backup/slot-${SLOT}"
        mkdir -p "$BACKUP_DIR"
        log "Backing up stock partitions for slot ${SLOT} to ESP..."
        dd if="$BOOT_DEV" of="$BACKUP_DIR/boot_${SLOT}.img" bs=4096 status=none
        [ -e "$INIT_BOOT_DEV" ] && dd if="$INIT_BOOT_DEV" of="$BACKUP_DIR/init_boot_${SLOT}.img" bs=4096 status=none
        [ -e "$VENDOR_BOOT_DEV" ] && dd if="$VENDOR_BOOT_DEV" of="$BACKUP_DIR/vendor_boot_${SLOT}.img" bs=4096 status=none
        [ -e "$ABL_DEV" ] && dd if="$ABL_DEV" of="$BACKUP_DIR/abl_${SLOT}.img" bs=4096 status=none
        sync

        PART_BYTES="$(wc -c < "$BACKUP_DIR/boot_${SLOT}.img")"
        WORK_OUT="/dev/erhai_boot_${SLOT}_hooked_$$.img"
        log "Injecting Stage 0 + UEFI into boot_${SLOT} (${PART_BYTES} bytes)..."
        "$BIN" inject \
            --stock-boot "$BACKUP_DIR/boot_${SLOT}.img" \
            --stage0 "$STAGE0_BIN" \
            --uefi "$UEFI_IMG" \
            --slot "$SLOT" \
            --expected-size "$PART_BYTES" \
            --manifest "$BACKUP_DIR/manifest.json" \
            -o "$WORK_OUT"

        log "Writing hooked image to $BOOT_DEV with SHA-256 readback..."
        "$BIN" write-verified --image "$WORK_OUT" --target "$BOOT_DEV"
        rm -f "$WORK_OUT"

        log "Marking boot_${SLOT} successful in both GPT copies..."
        "$BIN" mark-slot --gpt-dev "$GPT_DEV" --slot "$SLOT"

        UNIXNU_TOML="$ESP_MNT/EFI/UniXNU/unixnu.toml"
        if [ -f "$UNIXNU_TOML" ]; then
            if grep -q '^[[:space:]]*android_slot[[:space:]]*=' "$UNIXNU_TOML"; then
                sed -i "s/^[[:space:]]*android_slot[[:space:]]*=.*/android_slot = \"${SLOT}\"/" "$UNIXNU_TOML"
            else
                awk -v slot="$SLOT" '/^\[boot\]/{print; print "android_slot = \"" slot "\""; next} {print}' "$UNIXNU_TOML" > "${UNIXNU_TOML}.tmp" \
                    && mv "${UNIXNU_TOML}.tmp" "$UNIXNU_TOML"
            fi
        fi

        cat > "$ESP_MNT/EFI/erhai-installer/ota-state.toml" <<EOF
# SPDX-License-Identifier: BSD-2-Clause-Patent
schema = 1
state = "idle"
prev_slot = ""
active_slot = "${SLOT}"
abl_modified = false
EOF
        sync
        log "Re-hook complete for slot ${SLOT}! Reboot to restore the UniXNU boot menu."
        ;;

    downgrade-abl)
        # Redline #6: strictly manual opt-in; never auto-invoked; enforces ARB rollback version match.
        C16_ABL="${ERHAI_C16_ABL:-}"
        [ -n "$C16_ABL" ] && [ -f "$C16_ABL" ] || die "Set ERHAI_C16_ABL=/path/to/c16_abl.img to use downgrade-abl"
        [ "${ERHAI_CONFIRM_ABL_DOWNGRADE:-0}" = "1" ] \
            || die "Set ERHAI_CONFIRM_ABL_DOWNGRADE=1 to explicitly confirm manual abl downgrade risk"
        mount_esp rw
        BACKUP_DIR="$ESP_MNT/EFI/erhai-installer/backup/slot-${SLOT}"
        mkdir -p "$BACKUP_DIR"
        STOCK_ABL="$BACKUP_DIR/abl_${SLOT}.img"
        if [ ! -f "$STOCK_ABL" ]; then
            dd if="$ABL_DEV" of="$STOCK_ABL" bs=4096 status=none
            sync
        fi
        log "Checking ELF/MBN ARB rollback version between stock abl_${SLOT} and $C16_ABL..."
        "$BIN" check-arb --stock-abl "$STOCK_ABL" --target-abl "$C16_ABL"
        log "ARB check passed. Flashing $C16_ABL to $ABL_DEV with SHA-256 readback..."
        "$BIN" write-verified --image "$C16_ABL" --target "$ABL_DEV"
        cat > "$ESP_MNT/EFI/erhai-installer/ota-state.toml" <<EOF
# SPDX-License-Identifier: BSD-2-Clause-Patent
schema = 1
state = "idle"
prev_slot = ""
active_slot = "${SLOT}"
abl_modified = true
EOF
        sync
        log "C16 abl flashed to abl_${SLOT}. Original abl preserved at $STOCK_ABL."
        ;;

    *)
        die "Unknown ERHAI_ACTION='$ACTION' (expected: status, ota-prepare, rehook, downgrade-abl)"
        ;;
esac

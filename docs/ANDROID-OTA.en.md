<!-- SPDX-License-Identifier: BSD-2-Clause-Patent -->
# Android (ColorOS / OxygenOS) System Update Guide

This project supports Virtual A/B Android (ColorOS 15/16/17 and OxygenOS) system updates on OnePlus Pad 2 Pro (OPD2413), OPPO Pad 4 Pro (OPD2409), and OnePlus Pad 3 (OPD2415) without modifying stock ABL or disturbing macOS / Ubuntu partitions and user data. Two complementary paths are provided:

1. **Path A (Rootless fallback via host + `installer.img`)**: `tools/installer/main.py` provides `android-ota-prepare` and `android-rehook` workflows with symmetric A/B slot support, snapshot merge gating, Stage 0 injection, and dual-copy GPT slot marking.
2. **KernelSU / SukiSU Ultra On-Device Module (`ksu-module/`)**: For rooted devices, performs OTA preparation, on-device Re-hook, and ARB-guarded `abl` management directly on Android via `action.sh` and the static ARM64 binary `erhai-rehook` without a computer or Fastboot.

## Safety Invariants

All host scripts and `erhai-rehook` enforce six hard checks:

1. **Never erase `boot_a`**: Even when slot B is active, `boot_a` always keeps a valid AVB footer so `fastboot boot installer.img` recovery remains functional.
2. **Virtual A/B merge gate**: Re-hook and GPT edits abort unless `snapshot-update-status == none` (`snapshotctl dump` reports `Update state: none`) and active `slot-successful == yes`.
3. **Anti-nesting guard**: `boot-hook.py` (by default) and `erhai-rehook` reject any input image that already contains `STAGE0-META-V1` or is not a pure stock Android boot v4 image.
4. **Never pre-mark inactive slot**: `ota-prepare` leaves the inactive slot's GPT attributes untouched so ABL's automatic rollback remains intact.
5. **Hard-invariant multi-OS LBA bounds**: Verifies `macos_esp`, `macos_nvram`, `macos`, `linux_rootfs`, and `linux_data` start/end LBAs have not shifted.
6. **Opt-in, ARB-checked `abl` downgrade**: Disabled by default; compares ELF32/ELF64 MBN v6/v7 or X.509 `SW_ID` rollback versions and fails closed on mismatch or parse failure.

## ESP Layout

- `EFI/erhai-installer/backup/slot-a/`: pure stock `boot_a.img`, `init_boot_a.img`, `vendor_boot_a.img`, `abl_a.img`, and `manifest.json`
- `EFI/erhai-installer/backup/slot-b/`: pure stock `boot_b.img`, `init_boot_b.img`, `vendor_boot_b.img`, `abl_b.img`, and `manifest.json`
- `EFI/erhai-installer/ota-state.toml`: OTA state machine (`idle` / `ota_pending` / `rehook_done`, `prev_slot`, `active_slot`, `abl_modified`)
- `EFI/UniXNU/unixnu.toml`: `[boot].android_slot = "a" | "b"` (reported by `boot-switch status`)

## Path A: Rootless Host Workflow

1. **Before OTA (required for incremental OTAs)**:
   ```sh
   python3 tools/installer/main.py android-ota-prepare --serial <SERIAL> --installer-image installer.img --execute
   ```
2. **After OTA & Virtual A/B merge completes**:
   Boot into Bootloader Fastboot and run:
   ```sh
   python3 tools/installer/main.py android-rehook --serial <SERIAL> --bundle <BUNDLE_DIR> --execute
   ```

## KernelSU / SukiSU Ultra On-Device Module

### Build & Package

```sh
rustup target add aarch64-unknown-linux-musl
cd ksu-module/rust
RUSTFLAGS="-C linker=rust-lld -C target-feature=+crt-static" \
  cargo build --release --target aarch64-unknown-linux-musl
mkdir -p ../bin && cp target/aarch64-unknown-linux-musl/release/erhai-rehook ../bin/
cd .. && zip -r ../erhai_ota_rehook.zip module.prop customize.sh action.sh bin/erhai-rehook
```

Install `erhai_ota_rehook.zip` in KernelSU / SukiSU Ultra Manager (strictly manual; no `service.sh` auto-writes on boot).

### Daily OTA Loop (Symmetric A ↔ B)

1. **Prepare**: Run `ERHAI_ACTION=ota-prepare sh /data/adb/modules/erhai_ota_rehook/action.sh` to restore pure stock `boot_{slot}`.
2. **Install OTA & keep Root**: Install the update in System Update. When prompted to **Reboot**, **do not tap Reboot yet** — open KernelSU Manager → **Install to Inactive Slot (After OTA)**, then reboot.
3. **Wait for merge**: Boot into the updated Android slot and wait until `snapshotctl dump` shows `Update state: none`.
4. **On-device Re-hook**: Trigger the module Action button (or run `ERHAI_ACTION=rehook sh /data/adb/modules/erhai_ota_rehook/action.sh`) and reboot to restore the UniXNU menu.

### Optional ColorOS 17 `abl` Downgrade (Manual Opt-in)

```sh
ERHAI_ACTION=downgrade-abl \
ERHAI_C16_ABL=/path/to/c16_abl.img \
ERHAI_CONFIRM_ABL_DOWNGRADE=1 \
sh /data/adb/modules/erhai_ota_rehook/action.sh
```

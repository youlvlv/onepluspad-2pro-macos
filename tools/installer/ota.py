# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Dual-slot Android OTA state machine, ESP backup layout, and safety gates.

ESP directory layout under macos_esp:
  EFI/erhai-installer/backup/slot-a/{boot_a.img,init_boot_a.img,vendor_boot_a.img,abl_a.img,manifest.json}
  EFI/erhai-installer/backup/slot-b/{boot_b.img,init_boot_b.img,vendor_boot_b.img,abl_b.img,manifest.json}
  EFI/erhai-installer/ota-state.toml
"""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile
import tomllib

from layout import (
    HARD_INVARIANT_PARTITIONS,
    VALID_SLOTS,
    need,
    slot_backup_parts,
    verify_hard_invariants,
)

REPO = Path(__file__).resolve().parents[2]
HOOK_TOOL = REPO / 'tools/boot-hook.py'
ESP_BACKUP_ROOT = 'EFI/erhai-installer/backup'
OTA_STATE_REL = 'EFI/erhai-installer/ota-state.toml'
OTA_STATES = ('idle', 'ota_pending', 'rehook_done')


def sha256_file(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def slot_backup_dir(esp_root, slot):
    need(slot in VALID_SLOTS, f'Unsupported slot {slot!r}; expected one of {", ".join(VALID_SLOTS)}')
    return Path(esp_root) / ESP_BACKUP_ROOT / f'slot-{slot}'


def ota_state_path(esp_root):
    return Path(esp_root) / OTA_STATE_REL


def default_ota_state():
    return {
        'schema': 1,
        'state': 'idle',
        'prev_slot': '',
        'active_slot': 'a',
        'abl_modified': False,
        'boot_sha256': '',
        'abl_sha256': '',
        'updated_at': '',
    }


def read_ota_state(esp_root):
    path = ota_state_path(esp_root)
    if not path.is_file():
        return default_ota_state()
    raw = tomllib.loads(path.read_text(encoding='utf-8'))
    state = default_ota_state()
    state.update(raw)
    need(state['state'] in OTA_STATES, f'Invalid ota-state.toml state: {state["state"]!r}')
    if state['prev_slot']:
        need(state['prev_slot'] in VALID_SLOTS, f'Invalid prev_slot in ota-state.toml: {state["prev_slot"]!r}')
    if state['active_slot']:
        need(state['active_slot'] in VALID_SLOTS, f'Invalid active_slot in ota-state.toml: {state["active_slot"]!r}')
    return state


def _toml_str(val):
    escaped = str(val).replace('\\', '\\\\').replace('"', '\\"')
    return f'"{escaped}"'


def write_ota_state(esp_root, state):
    need(state.get('state') in OTA_STATES, f'Invalid OTA state: {state.get("state")!r}')
    merged = default_ota_state()
    merged.update(state)
    merged['updated_at'] = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    lines = [
        '# SPDX-License-Identifier: BSD-2-Clause-Patent',
        f'schema = {int(merged["schema"])}',
        f'state = {_toml_str(merged["state"])}',
        f'prev_slot = {_toml_str(merged["prev_slot"])}',
        f'active_slot = {_toml_str(merged["active_slot"])}',
        f'abl_modified = {"true" if merged["abl_modified"] else "false"}',
        f'boot_sha256 = {_toml_str(merged["boot_sha256"])}',
        f'abl_sha256 = {_toml_str(merged["abl_sha256"])}',
        f'updated_at = {_toml_str(merged["updated_at"])}',
        '',
    ]
    text = '\n'.join(lines)
    tomllib.loads(text)
    target = ota_state_path(esp_root)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.ota-state.', dir=target.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise
    return merged


def verify_ota_gates(snapshot_status, slot_successful, active_slot):
    """Safety Redline #2: refuse re-hook or GPT slot edits until Virtual A/B snapshot merge finishes
    and the active slot is marked successful."""
    need(active_slot in VALID_SLOTS, f'Unsupported active slot {active_slot!r}')
    norm_snap = (snapshot_status or '').strip().lower()
    norm_succ = (slot_successful or '').strip().lower()
    need(norm_snap == 'none',
         f'Virtual A/B snapshot merge is not finished (snapshot-update-status={snapshot_status!r}); '
         'boot into Android and wait until merge completes before running android-rehook')
    need(norm_succ in ('yes', 'true', '1'),
         f'Active slot {active_slot} is not marked successful (slot-successful:{active_slot}={slot_successful!r}); '
         'boot into Android to complete first-boot self-check before running android-rehook')


def verify_boot_a_preserved(boot_a_bytes):
    """Safety Redline #1: boot_a must always retain a valid AVB footer so ABL allows `fastboot boot installer.img`
    even when the active slot is B."""
    hook = runpy.run_path(str(HOOK_TOOL))
    avb = hook['parse_avb_footer'](boot_a_bytes)
    need(avb is not None,
         'boot_a lacks a valid AVB footer; refusing operation to protect fastboot boot recovery channel')
    return avb


def verify_pure_stock_boot(boot_bytes):
    """Safety Redline #3: verify input boot_{slot} is a pure stock Android boot v4 image with no Stage 0 magic."""
    hook = runpy.run_path(str(HOOK_TOOL))
    return hook['read_android_v4'](boot_bytes, allow_hooked=False)


def save_slot_backup(esp_root, slot, part_sources, *, verify_pure_boot=True):
    """Copy stock partitions for SLOT into EFI/erhai-installer/backup/slot-{slot}/ and write manifest.json."""
    need(slot in VALID_SLOTS, f'Unsupported slot {slot!r}')
    dst_dir = slot_backup_dir(esp_root, slot)
    dst_dir.mkdir(parents=True, exist_ok=True)
    expected_parts = slot_backup_parts(slot)
    boot_name = f'boot_{slot}'
    need(boot_name in part_sources, f'Missing required {boot_name} for slot-{slot} backup')

    if verify_pure_boot:
        verify_pure_stock_boot(Path(part_sources[boot_name]).read_bytes())

    files = {}
    for name in expected_parts:
        if name not in part_sources:
            continue
        src = Path(part_sources[name])
        need(src.is_file(), f'Missing source image for {name}: {src}')
        dst = dst_dir / f'{name}.img'
        shutil.copyfile(src, dst)
        files[name] = {
            'filename': dst.name,
            'bytes': dst.stat().st_size,
            'sha256': sha256_file(dst),
        }

    manifest = {
        'schema': 1,
        'slot': slot,
        'created_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'files': files,
    }
    manifest_path = dst_dir / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    return manifest


def verify_slot_backup(esp_root, slot, *, require_abl=False):
    """Verify integrity of EFI/erhai-installer/backup/slot-{slot}/ against its manifest.json."""
    dst_dir = slot_backup_dir(esp_root, slot)
    manifest_path = dst_dir / 'manifest.json'
    need(manifest_path.is_file(), f'Missing slot-{slot} backup manifest: {manifest_path}')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    need(manifest.get('slot') == slot, f'Backup manifest slot mismatch: expected {slot!r}, got {manifest.get("slot")!r}')
    files = manifest.get('files')
    need(isinstance(files, dict) and f'boot_{slot}' in files, f'Backup manifest for slot-{slot} is missing boot_{slot}')
    if require_abl:
        need(f'abl_{slot}' in files, f'Backup manifest for slot-{slot} is missing abl_{slot}')

    resolved = {}
    for name, rec in files.items():
        path = dst_dir / rec['filename']
        need(path.is_file(), f'Missing backup file {path}')
        need(path.stat().st_size == rec['bytes'], f'Size mismatch for {path}')
        need(sha256_file(path) == rec['sha256'], f'SHA-256 mismatch for {path}')
        resolved[name] = path
    return manifest, resolved


def extract_hard_invariant_lbas(table):
    """Snapshot LBA bounds of all hard-invariant multi-OS partitions present in TABLE."""
    return {
        p.name: {'number': p.number, 'first': p.first, 'last': p.last, 'kind': p.kind}
        for p in table.parts
        if p.name in HARD_INVARIANT_PARTITIONS
    }


def check_hard_invariant_lbas(before_table, after_table):
    """Safety Redline #5: abort if any macos_esp / macos_nvram / macos / linux_* partition shifted."""
    verify_hard_invariants(before_table, after_table)

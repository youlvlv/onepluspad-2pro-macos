#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Unit tests for Phase 3 dual-slot board config, ESP OTA state machine, and safety redlines."""
from dataclasses import replace
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'tools/installer'))
sys.path.insert(0, str(REPO / 'boot/menu'))

import config as menu_config  # noqa: E402
import layout  # noqa: E402
import ota  # noqa: E402
import slots  # noqa: E402

AVBTOOL = REPO / 'tools/build-support/avbtool.py'
HOOK = runpy.run_path(str(REPO / 'tools/boot-hook.py'))
PAGE = 4096


def make_arm64_kernel(file_bytes=64 * 1024, image_bytes=128 * 1024):
    buf = bytearray((i * 131 + 17) & 0xFF for i in range(file_bytes))
    struct.pack_into('<IIQQQ', buf, 0, 0xFA405A4D, 0x14000010, 0, image_bytes, 0x0A)
    buf[0:2] = b'MZ'
    buf[56:60] = b'ARMd'
    return bytes(buf)


def make_stock_v4_sealed(path, capacity=0x1000000):
    kern = make_arm64_kernel()
    hdr = bytearray(1584)
    hdr[:8] = b'ANDROID!'
    struct.pack_into('<4I', hdr, 8, len(kern), 0, 0x1E0001A7, 1584)
    struct.pack_into('<I', hdr, 40, 4)
    raw = bytes(hdr) + bytes(PAGE - len(hdr)) + kern + bytes((-len(kern)) % PAGE)
    path.write_bytes(raw)
    subprocess.run([
        sys.executable, str(AVBTOOL), 'add_hash_footer',
        '--image', str(path),
        '--partition_name', 'boot',
        '--partition_size', str(capacity),
        '--algorithm', 'NONE',
        '--hash_algorithm', 'sha256',
        '--salt', '0123456789abcdef' * 4,
    ], check=True, capture_output=True, text=True)
    return path


def make_table(with_linux=True):
    parts = [
        layout.Partition(p['number'], p['first'], p['last'], p['name'], p['type'], '')
        for p in layout.protected(layout.DEFAULT_MODEL)
    ]
    last = layout.CFG['last_usable_lba']
    parts.append(layout.Partition(15, parts[-1].last + 1, last, 'userdata', layout.ANDROID, ''))
    base = layout.Table(layout.CFG['disk_sectors'], last, 'DISK-GUID', parts)
    return layout.plan(base, 'android-linux-macos' if with_linux else 'android-macos', 0)


class Phase3OtaTests(unittest.TestCase):
    def test_board_dual_slot_templates(self):
        self.assertEqual(layout.slot_triplet('a'), ('boot_a', 'init_boot_a', 'vendor_boot_a'))
        self.assertEqual(layout.slot_triplet('b'), ('boot_b', 'init_boot_b', 'vendor_boot_b'))
        self.assertEqual(layout.slot_backup_parts('b'), ('boot_b', 'init_boot_b', 'vendor_boot_b', 'abl_b'))
        self.assertIn('macos_esp', layout.HARD_INVARIANT_PARTITIONS)
        self.assertIn('macos', layout.HARD_INVARIANT_PARTITIONS)
        self.assertIn('abl_b', layout.OTA_MUTABLE_PARTITIONS)
        with self.assertRaises(ValueError):
            layout.slot_triplet('c')

    def test_hard_invariant_lba_protection(self):
        before = make_table(with_linux=True)
        ota.check_hard_invariant_lbas(before, before)

        # Shifting macos_esp by 1 sector must immediately raise.
        shifted_parts = [
            replace(p, first=p.first + 1, last=p.last + 1) if p.name == 'macos_esp' else p
            for p in before.parts
        ]
        after = replace(before, parts=shifted_parts)
        with self.assertRaisesRegex(ValueError, 'Hard-invariant partition macos_esp shifted'):
            ota.check_hard_invariant_lbas(before, after)

        # Dropping linux_rootfs must raise.
        dropped = replace(before, parts=[p for p in before.parts if p.name != 'linux_rootfs'])
        with self.assertRaisesRegex(ValueError, 'Hard-invariant partition set changed'):
            ota.check_hard_invariant_lbas(before, dropped)

    def test_ota_gates_block_unmerged_or_unsuccessful(self):
        ota.verify_ota_gates('none', 'yes', 'b')
        ota.verify_ota_gates('none', 'yes', 'a')
        for snap in ('merging', 'snapshotted', 'unknown', ''):
            with self.assertRaisesRegex(ValueError, 'snapshot merge'):
                ota.verify_ota_gates(snap, 'yes', 'b')
        for succ in ('no', 'false', '0', ''):
            with self.assertRaisesRegex(ValueError, 'not marked successful'):
                ota.verify_ota_gates('none', succ, 'b')

    def test_snapshot_status_decoding(self):
        misc = bytearray(64 * 1024)
        self.assertEqual(slots.snapshot_status(misc, 'a'), 'none')
        # MERGING (status=3) from source slot 0 (a) while active is b -> 'merging'
        struct.pack_into('<BIBB', misc, 32 << 10, 2, 0x56740AB0, slots.MERGING, 0)
        self.assertEqual(slots.snapshot_status(misc, 'b'), 'merging')
        # SNAPSHOTTED (status=2) from source slot 0 (a) while active is b -> 'snapshotted'
        struct.pack_into('<BIBB', misc, 32 << 10, 2, 0x56740AB0, slots.SNAPSHOTTED, 0)
        self.assertEqual(slots.snapshot_status(misc, 'b'), 'snapshotted')
        # SNAPSHOTTED from source slot 0 (a) when active rolled back to a -> 'none'
        self.assertEqual(slots.snapshot_status(misc, 'a'), 'none')

    def test_boot_a_avb_preservation_and_dual_slot_esp_backups(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            esp = root / 'esp'
            esp.mkdir()

            boot_a = make_stock_v4_sealed(root / 'boot_a.img')
            boot_b = make_stock_v4_sealed(root / 'boot_b.img')
            init_b = root / 'init_boot_b.img'
            vendor_b = root / 'vendor_boot_b.img'
            abl_b = root / 'abl_b.img'
            init_b.write_bytes(b'INIT' * 1024)
            vendor_b.write_bytes(b'VEND' * 1024)
            abl_b.write_bytes(b'\x7fELF' + b'\0' * 4092)

            # Redline #1: valid boot_a passes, zeroed boot_a fails.
            ota.verify_boot_a_preserved(boot_a.read_bytes())
            with self.assertRaisesRegex(ValueError, 'boot_a lacks a valid AVB footer'):
                ota.verify_boot_a_preserved(bytes(4096))

            # Save slot-a and slot-b backups independently.
            ota.save_slot_backup(esp, 'a', {'boot_a': boot_a})
            ota.save_slot_backup(esp, 'b', {
                'boot_b': boot_b, 'init_boot_b': init_b, 'vendor_boot_b': vendor_b, 'abl_b': abl_b,
            })
            manifest_b, resolved_b = ota.verify_slot_backup(esp, 'b', require_abl=True)
            self.assertEqual(manifest_b['slot'], 'b')
            self.assertEqual(set(resolved_b), {'boot_b', 'init_boot_b', 'vendor_boot_b', 'abl_b'})

            # Tampering with a backup file must be caught.
            (ota.slot_backup_dir(esp, 'b') / 'abl_b.img').write_bytes(b'\x7fELF' + b'\xff' * 4092)
            with self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                ota.verify_slot_backup(esp, 'b', require_abl=True)

            # Rejecting hooked boot image on backup (Redline #3).
            bad_boot = root / 'hooked_fake.img'
            raw = bytearray(boot_b.read_bytes())
            raw[PAGE + 128:PAGE + 144] = HOOK['STAGE0_META_MAGIC']
            bad_boot.write_bytes(raw)
            with self.assertRaises(ValueError):
                ota.save_slot_backup(esp, 'b', {'boot_b': bad_boot})

    def test_ota_state_toml_and_unixnu_android_slot(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp)
            self.assertEqual(ota.read_ota_state(esp)['state'], 'idle')
            ota.write_ota_state(esp, {
                'state': 'ota_pending',
                'prev_slot': 'a',
                'active_slot': 'a',
                'abl_modified': True,
                'boot_sha256': 'a' * 64,
                'abl_sha256': 'b' * 64,
            })
            loaded = ota.read_ota_state(esp)
            self.assertEqual(loaded['state'], 'ota_pending')
            self.assertEqual(loaded['prev_slot'], 'a')
            self.assertTrue(loaded['abl_modified'])

        toml = menu_config.generate_unixnu_toml(('macos', 'android'), title='OnePlus Pad 2 Pro')
        self.assertEqual(menu_config.parse_unixnu_toml(toml)['android_slot'], 'a')
        toml_b = menu_config.set_android_slot(toml, 'b')
        self.assertEqual(menu_config.parse_unixnu_toml(toml_b)['android_slot'], 'b')
        toml_a = menu_config.set_android_slot(toml_b, 'a')
        self.assertEqual(menu_config.parse_unixnu_toml(toml_a)['android_slot'], 'a')

    def test_installer_dynamic_active_slot_b(self):
        import main as installer_main

        class DummyArgs:
            action = 'update'
            serial = 'TEST1234'
            bundle = None
            work = Path('/tmp/erhai-test-work')
            erase_android = False
            execute = False
            installer_image = None
            fastboot = 'fastboot'

        app = installer_main.Installer(DummyArgs(), fastboot=object(), serial=object())
        app.active_slot = 'b'
        self.assertEqual(app.boot_part, 'boot_b')
        self.assertEqual(app.vendor_boot_part, 'vendor_boot_b')
        self.assertEqual(app.active_triplet, ('boot_b', 'init_boot_b', 'vendor_boot_b'))

        # On active slot B with Android on B, check_slot passes.
        app.android = 'b'
        app.check_slot(android=True, keep=False)

        # On active slot B with Android on A (mismatch), check_slot refuses.
        app.android = 'a'
        with self.assertRaisesRegex(ValueError, 'Android is in slot A, while slot B is active'):
            app.check_slot(android=True, keep=False)

        # On active slot B with updating status, check_slot refuses.
        app.android = 'updating'
        with self.assertRaisesRegex(ValueError, 'has not finished a system update'):
            app.check_slot(android=True, keep=False)


if __name__ == '__main__':
    unittest.main()

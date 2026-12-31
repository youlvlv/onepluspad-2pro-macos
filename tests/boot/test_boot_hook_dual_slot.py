#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Host unit tests for Phase 2 boot-hook.py anti-nesting, --slot, --expected-size, and --manifest."""
import json
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
HOOK_TOOL = REPO / 'tools/boot-hook.py'
AVBTOOL = REPO / 'tools/build-support/avbtool.py'
HOOK = runpy.run_path(str(HOOK_TOOL))
PAGE = 4096

STAGE0_TOML_STANZA = """
[boot.stage0]
mailbox_base = 0x9cb00000
sdam_ppid = 0x071
sdam_offset = 0x50
sdam_stage_offset = 0x70
sdam_of_suffix = "pmic@0/nvram@7100"
sdam_header_offset = 0x44
sdam_header_value = 0x04
kernel_load = 0xa8000000
initrd_top = 0xb7fff000
dtb_window = 0x201000
boot_bytes = 0x1000000
charger_bootargs = ["oplusboot.mode=charger", "androidboot.mode=charger"]
recovery_bootargs = ["oplusboot.mode=recovery", "androidboot.mode=recovery"]
"""


def pad(data, alignment=PAGE):
    return data + bytes((-len(data)) % alignment)


def make_stage0_template():
    code = b'\x1f\x20\x03\xd5' * 16  # 64 bytes of NOPs (16-byte aligned)
    return code + HOOK['STAGE0_META_MAGIC'] + bytes(HOOK['STAGE0_META_BYTES'] - 16 + HOOK['STAGE0_STACK_BYTES'])


def make_arm64_kernel(file_bytes=128 * 1024, image_bytes=192 * 1024, code1=0x14000010):
    buf = bytearray((i * 131 + 17) & 0xFF for i in range(file_bytes))
    struct.pack_into('<IIQQQ', buf, 0, 0xFA405A4D, code1, 0, image_bytes, 0x0A)
    buf[0:2] = b'MZ'
    buf[56:60] = b'ARMd'
    return bytes(buf)


def make_bootshim(size=96 * 1024):
    buf = bytearray((i * 73 + 9) & 0xFF for i in range(size))
    struct.pack_into('<IIQQQ', buf, 0, 0x14000010, 0, 0, size, 0x08)
    buf[56:60] = b'ARMd'
    return bytes(buf)


def make_android_v4(kernel, ramdisk=b'', sig_bytes=0):
    hdr = bytearray(1584)
    hdr[:8] = b'ANDROID!'
    struct.pack_into('<4I', hdr, 8, len(kernel), len(ramdisk), 0x1E0001A7, 1584)
    struct.pack_into('<I', hdr, 40, 4)
    struct.pack_into('<I', hdr, 1580, sig_bytes)
    out = bytes(hdr) + bytes(PAGE - len(hdr))
    for section in (kernel, ramdisk, bytes(range(256)) * (sig_bytes // 256)):
        if section:
            out += pad(section)
    return out


def seal_with_avb(raw_img, path, capacity=0x1000000, rollback=7, props=None):
    path.write_bytes(raw_img)
    cmd = [
        sys.executable, str(AVBTOOL), 'add_hash_footer',
        '--image', str(path),
        '--partition_name', 'boot',
        '--partition_size', str(capacity),
        '--algorithm', 'NONE',
        '--hash_algorithm', 'sha256',
        '--salt', '0123456789abcdef' * 4,
        '--rollback_index', str(rollback),
    ]
    for k, v in sorted((props or {}).items()):
        cmd.extend(['--prop', f'{k}:{v}'])
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return path.read_bytes()


class BootHookDualSlotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='boot-hook-dual.')
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        base_board = (REPO / 'boards/erhai/board.toml').read_text(encoding='utf-8')
        base_board = re.sub(r'(?ms)^\[boot\.stage0\]\n.*?(?=^\[|\Z)', '', base_board).rstrip() + '\n'
        self.board_path = self.work / 'board.toml'
        self.board_path.write_text(base_board + STAGE0_TOML_STANZA, encoding='utf-8')
        shutil.copyfile(REPO / 'boards/erhai/gop.toml', self.work / 'gop.toml')
        self.stage0_path = self.work / 'stage0.bin'
        self.stage0_path.write_bytes(make_stage0_template())
        self.uefi_path = self.work / 'uefi.bin'
        self.uefi_path.write_bytes(make_bootshim())

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(HOOK_TOOL), '--stage0', str(self.stage0_path),
             '--board', str(self.board_path), '--uefi', str(self.uefi_path), *args],
            capture_output=True, text=True,
        )

    def test_pure_stock_succeeds_and_nested_is_rejected(self):
        stock = self.work / 'boot_b.img'
        seal_with_avb(make_android_v4(make_arm64_kernel()), stock, capacity=0x1000000)
        out = self.work / 'hooked_b.img'
        manifest = self.work / 'manifest.json'

        res = self.run_cli('--android', str(stock), '--slot', 'b', '--expected-size', str(0x1000000),
                           '--manifest', str(manifest), '-o', str(out))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(out.stat().st_size, 0x1000000)
        avb = HOOK['parse_avb_footer'](out.read_bytes())
        self.assertIsNotNone(avb)
        self.assertEqual(avb['partition_size'], 0x1000000)

        meta = json.loads(manifest.read_text(encoding='utf-8'))
        self.assertEqual(meta['slot'], 'b')
        self.assertEqual(meta['partition'], 'boot_b')
        self.assertEqual(meta['orig_sha256'], HOOK['sha256_hex'](stock.read_bytes()))
        self.assertEqual(meta['output_sha256'], HOOK['sha256_hex'](out.read_bytes()))

        # Second injection on already-hooked image MUST be rejected by default.
        nested = self.work / 'nested.img'
        res2 = self.run_cli('--android', str(out), '--slot', 'b', '-o', str(nested))
        self.assertNotEqual(res2.returncode, 0)
        self.assertIn('refusing nested Stage 0 injection', res2.stderr)
        self.assertFalse(nested.exists())

        # With --allow-rehook it cleanly unhooks and produces byte-identical output.
        rehooked = self.work / 'rehooked.img'
        res3 = self.run_cli('--android', str(out), '--slot', 'b', '--allow-rehook', '-o', str(rehooked))
        self.assertEqual(res3.returncode, 0, res3.stderr)
        self.assertEqual(rehooked.read_bytes(), out.read_bytes())

    def test_expected_size_validation(self):
        stock = self.work / 'boot_a.img'
        seal_with_avb(make_android_v4(make_arm64_kernel()), stock, capacity=0x1000000)

        bad_align = self.run_cli('--android', str(stock), '--expected-size', str(0x1000001),
                                 '-o', str(self.work / 'bad1.img'))
        self.assertNotEqual(bad_align.returncode, 0)
        self.assertIn('multiple of 4096', bad_align.stderr)

        bad_over = self.run_cli('--android', str(stock), '--expected-size', str(0x2000000),
                                '-o', str(self.work / 'bad2.img'))
        self.assertNotEqual(bad_over.returncode, 0)
        self.assertIn('exceeds board boot_bytes', bad_over.stderr)


if __name__ == '__main__':
    unittest.main()

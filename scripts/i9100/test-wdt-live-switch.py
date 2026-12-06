#!/usr/bin/env python3
"""Offline unit tests for the default-OFF --wdt-live switch (Wave 31A-2).

Pure offline host/cross-compiler checks only: no device contact, no flashing,
and no persistent artifacts written under out/.
"""
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PACKAGE_SCRIPT = REPO / 'scripts/i9100/package-oneshot.py'
RELINK_SCRIPT = REPO / 'scripts/i9100/relink-loader.py'
LOAD_KERNEL_CMD = REPO / 'arch/arm/.load-kernel.o.cmd'
XNU_BOOT_LINE_LENGTH = 2048
CMDLINE_GUARD_MARGIN = 128
CMDLINE_SAFE_MAX_BYTES = XNU_BOOT_LINE_LENGTH - CMDLINE_GUARD_MARGIN - 1


def build_load_kernel_cmd(out_obj: Path, extra_defines: list[str]) -> list[str]:
    raw = LOAD_KERNEL_CMD.read_text().splitlines()[0].split(':=', 1)[1]
    cmd = shlex.split(raw)
    cmd = [a for a in cmd if not a.startswith('-Wp,-MD,') and not a.startswith('-DVER_TAG=')]
    cmd = [
        re.sub(
            r'/mnt/d/Desktop/Git/ios-samsung-i9100/_worktrees/charge-usb-fix/uniloader-S2I9100(?=/|$)',
            str(REPO),
            a,
        )
        for a in cmd
    ]
    cmd[cmd.index('-o') + 1] = str(out_obj)
    cmd.append('-DVER_TAG="offline-test"')
    cmd.extend(extra_defines)
    return cmd


def extract_effective_cmdline(obj_bytes: bytes) -> bytes:
    marker = b'-v keepsyms=1 '
    idx = obj_bytes.find(marker)
    if idx < 0:
        raise AssertionError('Could not locate effective cmdline string in compiled object')
    end = obj_bytes.index(b'\x00', idx)
    return obj_bytes[idx:end]


class TestWdtLiveSwitch(unittest.TestCase):
    def test_01_default_off_cmdline_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-default.o'
            cmd = build_load_kernel_cmd(
                out_obj,
                ['-DI9100_CONTROL_BUILD=1', '-DI9100_CONTROL_TAG="0123456789abcdef"'],
            )
            res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            self.assertIn(b'i9100control=1', cmdline)
            self.assertNotIn(b'i9100wdtlive=1', cmdline)

    def test_02_wdt_live_enabled_injects_bootarg(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-wdt-live.o'
            cmd = build_load_kernel_cmd(
                out_obj,
                [
                    '-DI9100_CONTROL_BUILD=1',
                    '-DI9100_CONTROL_TAG="0123456789abcdef"',
                    '-DI9100_WDT_LIVE_BUILD=1',
                ],
            )
            res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            self.assertIn(b'i9100wdtlive=1', cmdline)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_03_package_oneshot_wdt_live_requires_control(self):
        res = subprocess.run(
            [
                sys.executable,
                str(PACKAGE_SCRIPT),
                '--kernel', '/tmp/dummy-kernel',
                '--output', '/tmp/dummy-out',
                '--wdt-live',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('--wdt-live requires --control', res.stderr)

    def test_04_relink_loader_wdt_live_requires_control(self):
        res = subprocess.run(
            [
                sys.executable,
                str(RELINK_SCRIPT),
                '--output', '/tmp/dummy-out',
                '--wdt-live',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('--wdt-live requires --control', res.stderr)

    def test_05_manifest_and_package_contract(self):
        pkg_src = PACKAGE_SCRIPT.read_text(encoding='utf-8')
        relink_src = RELINK_SCRIPT.read_text(encoding='utf-8')
        self.assertIn("parser.add_argument('--wdt-live', action='store_true'", pkg_src)
        self.assertIn("if args.wdt_live and b'i9100wdtlive\\0' not in raw_data:", pkg_src)
        self.assertIn("*(['--wdt-live'] if args.wdt_live else []),", pkg_src)
        self.assertIn("assert (b'i9100wdtlive=1' in data) == args.wdt_live", pkg_src)
        self.assertIn("'wdt_live': args.wdt_live,", pkg_src)
        self.assertIn("parser.add_argument('--wdt-live', action='store_true')", relink_src)
        self.assertIn("if args.wdt_live:\n                command.append('-DI9100_WDT_LIVE_BUILD=1')", relink_src)


if __name__ == '__main__':
    unittest.main(verbosity=2)

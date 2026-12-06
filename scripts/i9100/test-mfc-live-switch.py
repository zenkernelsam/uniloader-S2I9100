#!/usr/bin/env python3
"""Offline unit tests for the default-OFF --mfc-live switch (Wave 26B-2).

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
LOAD_KERNEL_C = REPO / 'arch/arm/load-kernel.c'
LOAD_KERNEL_CMD = REPO / 'arch/arm/.load-kernel.o.cmd'
XNU_BOOT_LINE_LENGTH = 2048
CMDLINE_GUARD_MARGIN = 128
CMDLINE_SAFE_MAX_BYTES = XNU_BOOT_LINE_LENGTH - CMDLINE_GUARD_MARGIN - 1  # 1919 bytes excl. NUL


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


class TestMfcLiveSwitch(unittest.TestCase):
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
            for forbidden in (
                b'i9100mfc=1',
                b'i9100audio=1',
                b'i9100sensors=1',
                b'i9100haptic=1',
                b'i9100als=1',
                b'i9100parent=1',
            ):
                self.assertNotIn(forbidden, cmdline)

    def test_02_mfc_live_enabled_injects_bootarg(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-mfc-live.o'
            cmd = build_load_kernel_cmd(
                out_obj,
                [
                    '-DI9100_CONTROL_BUILD=1',
                    '-DI9100_CONTROL_TAG="0123456789abcdef"',
                    '-DI9100_PARENT_BOOTSTRAP_BUILD=1',
                    '-DI9100_MFC_LIVE_BUILD=1',
                ],
            )
            res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            self.assertIn(b'i9100mfc=1', cmdline)
            self.assertIn(b'i9100parent=1', cmdline)
            self.assertIn(b'i9100gpio2shared=1', cmdline)
            self.assertIn(b'i9100gpio2single=1', cmdline)
            for forbidden in (b'i9100audio=1', b'i9100camera=1', b'i9100bt=1', b'i9100wifi=1'):
                self.assertNotIn(forbidden, cmdline)

    def test_03_package_oneshot_mfc_live_requires_control(self):
        res = subprocess.run(
            [
                sys.executable,
                str(PACKAGE_SCRIPT),
                '--kernel', '/tmp/dummy-kernel',
                '--output', '/tmp/dummy-out',
                '--mfc-live',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('--mfc-live requires --control', res.stderr)

    def test_04_package_oneshot_mfc_live_requires_parent_bootstrap(self):
        res = subprocess.run(
            [
                sys.executable,
                str(PACKAGE_SCRIPT),
                '--kernel', '/tmp/dummy-kernel',
                '--output', '/tmp/dummy-out',
                '--control',
                '--mfc-live',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('--mfc-live requires --parent-bootstrap', res.stderr)

    def test_05_package_oneshot_mfc_live_mutex_periph_diag_bind(self):
        res = subprocess.run(
            [
                sys.executable,
                str(PACKAGE_SCRIPT),
                '--kernel', '/tmp/dummy-kernel',
                '--output', '/tmp/dummy-out',
                '--control',
                '--parent-bootstrap',
                '--mfc-live',
                '--periph-diag-bind',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('--mfc-live and --periph-diag-bind are mutually exclusive', res.stderr)

    def test_06_relink_loader_mfc_live_guards(self):
        cases = [
            (
                ['--output', '/tmp/dummy-out', '--mfc-live'],
                '--mfc-live requires --control',
            ),
            (
                [
                    '--output', '/tmp/dummy-out',
                    '--control', '--control-tag', '0123456789abcdef',
                    '--mfc-live',
                ],
                '--mfc-live requires --parent-bootstrap',
            ),
            (
                [
                    '--output', '/tmp/dummy-out',
                    '--control', '--control-tag', '0123456789abcdef',
                    '--parent-bootstrap',
                    '--mfc-live',
                    '--periph-diag-bind',
                ],
                '--mfc-live and --periph-diag-bind are mutually exclusive',
            ),
        ]
        for argv, expected_err in cases:
            res = subprocess.run(
                [sys.executable, str(RELINK_SCRIPT), *argv],
                cwd=REPO,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, f'Expected failure for {argv}')
            self.assertIn(expected_err, res.stderr)

    def test_07_manifest_and_package_contract(self):
        pkg_src = PACKAGE_SCRIPT.read_text(encoding='utf-8')
        relink_src = RELINK_SCRIPT.read_text(encoding='utf-8')
        self.assertIn("parser.add_argument('--mfc-live', action='store_true'", pkg_src)
        self.assertIn("if args.mfc_live and b'i9100mfc\\0' not in raw_data:", pkg_src)
        self.assertIn("*(['--mfc-live'] if args.mfc_live else []),", pkg_src)
        self.assertIn("assert (b'i9100mfc=1' in data) == (args.periph_diag_bind or args.mfc_live)", pkg_src)
        self.assertIn("'mfc_live': args.mfc_live,", pkg_src)
        self.assertIn("parser.add_argument('--mfc-live', action='store_true')", relink_src)
        self.assertIn("if args.mfc_live:\n                command.append('-DI9100_MFC_LIVE_BUILD=1')", relink_src)

    def test_08_six_live_switches_cmdline_length_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-6live.o'
            cmd = build_load_kernel_cmd(
                out_obj,
                [
                    '-DI9100_CONTROL_BUILD=1',
                    '-DI9100_CONTROL_TAG="0123456789abcdef"',
                    '-DI9100_PARENT_BOOTSTRAP_BUILD=1',
                    '-DI9100_ALS_LIVE_BUILD=1',
                    '-DI9100_HAPTIC_LIVE_BUILD=1',
                    '-DI9100_SENSORS_LIVE_BUILD=1',
                    '-DI9100_AUDIO_LIVE_BUILD=1',
                    '-DI9100_MFC_LIVE_BUILD=1',
                ],
            )
            res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            for expected in (
                b'i9100control=1',
                b'_i9100build=0123456789abcdef',
                b'i9100gpio2shared=1',
                b'i9100gpio2single=1',
                b'i9100parent=1',
                b'i9100als=1',
                b'i9100sharedpower=1',
                b'i9100haptic=1',
                b'i9100sensors=1',
                b'i9100audio=1',
                b'i9100mfc=1',
            ):
                self.assertIn(expected, cmdline)
            cmdline_bytes_with_nul = len(cmdline) + 1
            self.assertLess(
                cmdline_bytes_with_nul + CMDLINE_GUARD_MARGIN,
                XNU_BOOT_LINE_LENGTH,
            )
            print(
                f'[6-LIVE-CMDLINE] len={len(cmdline)}B (with_nul={cmdline_bytes_with_nul}B, '
                f'guard_limit={CMDLINE_SAFE_MAX_BYTES}B, XNU_BOOT_LINE_LENGTH={XNU_BOOT_LINE_LENGTH}B, '
                f'headroom={CMDLINE_SAFE_MAX_BYTES - len(cmdline)}B)'
            )


if __name__ == '__main__':
    unittest.main(verbosity=2)

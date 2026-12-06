#!/usr/bin/env python3
"""Offline unit tests for Wave 37B-2 GPU Zero-Copy Phase G1 gate switches:
  - --mali-gl-shim (I9100_MALI_GL_SHIM_BUILD -> mali_gl_shim=1, default OFF)
  - --display-zc (I9100_DISPLAY_ZC_BUILD -> display_zc=1, default OFF)
  - default OFF zero-regression
  - orthogonal composition with --retina-720 and --mali-267
  - --control gate enforcement, kernel capability checks, and manifest recording

Pure offline host/cross-compiler checks only: no device contact, no flashing,
and no persistent artifacts written under out/.
"""
import argparse
import importlib.util
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LOAD_KERNEL_SRC = REPO / 'arch/arm/load-kernel.c'
PACKAGE_SCRIPT = REPO / 'scripts/i9100/package-oneshot.py'
RELINK_SCRIPT = REPO / 'scripts/i9100/relink-loader.py'
BUILD_SCRIPT = REPO / 'scripts/build-i9100.py'
LOAD_KERNEL_CMD = REPO / 'arch/arm/.load-kernel.o.cmd'
XNU_BOOT_LINE_LENGTH = 2048
CMDLINE_GUARD_MARGIN = 128


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


class TestWave37B2Switches(unittest.TestCase):
    def test_01_default_off_cmdline_zero_regression(self):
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
            self.assertNotIn(b'mali_gl_shim=1', cmdline)
            self.assertNotIn(b'display_zc=1', cmdline)
            self.assertNotIn(b'i9100uicanvas=720', cmdline)
            self.assertNotIn(b'i9100mali267=1', cmdline)

    def test_02_mali_gl_shim_bootarg_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-mali-gl-shim.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_MALI_GL_SHIM_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            self.assertIn(b'mali_gl_shim=1', cmdline)
            self.assertEqual(cmdline.count(b'mali_gl_shim=1'), 1)
            self.assertNotIn(b'display_zc=1', cmdline)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_03_display_zc_bootarg_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-display-zc.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_DISPLAY_ZC_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            self.assertIn(b'display_zc=1', cmdline)
            self.assertEqual(cmdline.count(b'display_zc=1'), 1)
            self.assertNotIn(b'mali_gl_shim=1', cmdline)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_04_orthogonal_combo_with_retina720_and_mali267(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-phase-g1-combo.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_MALI_GL_SHIM_BUILD=1',
                        '-DI9100_DISPLAY_ZC_BUILD=1',
                        '-DI9100_RETINA_720_BUILD=1',
                        '-DI9100_MALI_267_BUILD=1',
                        '-DI9100_MALI_V2_BUILD=1',
                        '-DI9100_SANDBOX_DEV_BUILD=1',
                        '-DI9100_CPU_1200_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            for token in (
                b'mali_gl_shim=1',
                b'display_zc=1',
                b'i9100uicanvas=720',
                b'i9100mali267=1',
                b'mali_v2=1',
                b'i9100sandboxdev=1',
                b'i9100cpu1200=1',
            ):
                self.assertIn(token, cmdline)
                self.assertEqual(cmdline.count(token), 1)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_05_package_oneshot_cli_control_gate(self):
        for flag in ('--mali-gl-shim', '--display-zc'):
            res = subprocess.run(
                [sys.executable, str(PACKAGE_SCRIPT), '--kernel', '/tmp/dummy', '--output', '/tmp/dummy-out', flag],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(f'{flag} requires --control', res.stderr)

    def test_06_relink_loader_cli_control_gate(self):
        for flag in ('--mali-gl-shim', '--display-zc'):
            res = subprocess.run(
                [sys.executable, str(RELINK_SCRIPT), '--output', '/tmp/dummy-out', flag],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(f'{flag} requires --control', res.stderr)

    def test_07_build_i9100_switch_resolution_and_orthogonal_combo(self):
        build_mod = load_module('build_i9100', BUILD_SCRIPT)

        class SilentParser(argparse.ArgumentParser):
            def error(self, message):
                raise ValueError(message)

        def ns(**kwargs):
            defaults = dict(
                extra_cmdline='',
                display_scale=None,
                canvas_320=False,
                retina_720=False,
                retina_640=False,
                mali_267=False,
                mali_gl_shim=False,
                display_zc=False,
            )
            defaults.update(kwargs)
            return argparse.Namespace(**defaults)

        p = SilentParser()
        self.assertEqual(build_mod.resolve_build_switches(ns(), p), (1, ''))
        self.assertEqual(build_mod.resolve_build_switches(ns(mali_gl_shim=True), p), (1, 'mali_gl_shim=1'))
        self.assertEqual(build_mod.resolve_build_switches(ns(display_zc=True), p), (1, 'display_zc=1'))
        self.assertEqual(
            build_mod.resolve_build_switches(
                ns(mali_gl_shim=True, display_zc=True, retina_720=True, mali_267=True),
                p,
            ),
            (2, 'i9100uicanvas=720 i9100mali267=1 mali_gl_shim=1 display_zc=1'),
        )
        self.assertEqual(
            build_mod.resolve_build_switches(
                ns(extra_cmdline='foo=1', mali_gl_shim=True, display_zc=True),
                p,
            ),
            (1, 'foo=1 mali_gl_shim=1 display_zc=1'),
        )

    def test_08_manifest_capability_and_passthrough_contracts(self):
        load_src = LOAD_KERNEL_SRC.read_text(encoding='utf-8')
        pkg_src = PACKAGE_SCRIPT.read_text(encoding='utf-8')
        relink_src = RELINK_SCRIPT.read_text(encoding='utf-8')
        build_src = BUILD_SCRIPT.read_text(encoding='utf-8')

        # Avoid duplicate I9100_DISPLAY_ZC_BUILD definitions in load-kernel.c
        self.assertEqual(load_src.count('#ifdef I9100_DISPLAY_ZC_BUILD'), 1)
        self.assertEqual(load_src.count('#ifdef I9100_MALI_GL_SHIM_BUILD'), 1)
        self.assertIn('#define I9100_MALI_GL_SHIM_CMDLINE " mali_gl_shim=1"', load_src)
        self.assertIn('#define I9100_DISPLAY_ZC_CMDLINE " display_zc=1"', load_src)

        # relink-loader.py macro passthrough
        self.assertIn("command.append('-DI9100_MALI_GL_SHIM_BUILD=1')", relink_src)
        self.assertIn("command.append('-DI9100_DISPLAY_ZC_BUILD=1')", relink_src)

        # package-oneshot.py capability checks, passthrough, zImage asserts, and manifest keys
        self.assertIn("if args.mali_gl_shim and b'mali_gl_shim\\0' not in raw_data:", pkg_src)
        self.assertIn("if args.display_zc and b'display_zc\\0' not in raw_data:", pkg_src)
        self.assertIn("*(['--mali-gl-shim'] if args.mali_gl_shim else []),", pkg_src)
        self.assertIn("*(['--display-zc'] if args.display_zc else []),", pkg_src)
        self.assertIn("assert (b'mali_gl_shim=1' in loader_cmdline.split()) == args.mali_gl_shim", pkg_src)
        self.assertNotIn("assert (b'mali_gl_shim=1' in data) == args.mali_gl_shim", pkg_src)
        self.assertIn("assert (b'display_zc=1' in data) == args.display_zc", pkg_src)
        self.assertIn("'mali_gl_shim': args.mali_gl_shim,", pkg_src)
        self.assertIn("'display_zc': args.display_zc,", pkg_src)

        # build-i9100.py CLI and manifest keys
        self.assertIn("parser.add_argument('--mali-gl-shim'", build_src)
        self.assertIn("parser.add_argument('--display-zc'", build_src)
        self.assertIn("'mali_gl_shim':args.mali_gl_shim", build_src)
        self.assertIn("'display_zc':args.display_zc", build_src)

    def test_09_mali_gl_shim_payload_log_literal_no_false_positive(self):
        """Wave 37D-2 regression: kernel payload containing log literal
        '(mali_gl_shim=1 -> ...)' must not trigger a false positive when
        --mali-gl-shim is OFF, while still strictly detecting it when ON."""
        pkg_mod = load_module('package_oneshot_wave37d2', PACKAGE_SCRIPT)
        kernel_payload = (
            b'\x00' * 128
            + b'mali: shim gate (mali_gl_shim=1 -> enabled)\x00'
            + b'mali_gl_shim=1\x00'
            + b'\xff' * 128
        )
        with tempfile.TemporaryDirectory() as tmp:
            # Stage A: --mali-gl-shim OFF (control + retina-720 + mali-267)
            obj_off = Path(tmp) / 'load-kernel-off.o'
            res_off = subprocess.run(
                build_load_kernel_cmd(
                    obj_off,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_RETINA_720_BUILD=1',
                        '-DI9100_MALI_267_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res_off.returncode, 0, res_off.stderr)
            header_off = obj_off.read_bytes()
            pad_off = (-len(header_off)) & 0xfff
            payload_offset_off = len(header_off) + pad_off
            fake_zimage_off = header_off + (b'\x00' * pad_off) + kernel_payload
            sym_off = {'__payload_start': 0x48000000 + payload_offset_off}

            # Confirm raw full-zImage scan would have false-positived
            self.assertIn(b'mali_gl_shim=1', fake_zimage_off)
            cmdline_off = pkg_mod.loader_boot_cmdline(fake_zimage_off, sym_off)
            self.assertNotIn(b'mali_gl_shim=1', cmdline_off.split())
            self.assertIn(b'i9100uicanvas=720', cmdline_off.split())
            self.assertIn(b'i9100mali267=1', cmdline_off.split())

            # Stage B: --mali-gl-shim ON
            obj_on = Path(tmp) / 'load-kernel-on.o'
            res_on = subprocess.run(
                build_load_kernel_cmd(
                    obj_on,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_RETINA_720_BUILD=1',
                        '-DI9100_MALI_267_BUILD=1',
                        '-DI9100_MALI_GL_SHIM_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res_on.returncode, 0, res_on.stderr)
            header_on = obj_on.read_bytes()
            pad_on = (-len(header_on)) & 0xfff
            payload_offset_on = len(header_on) + pad_on
            # Verify strict detection both with and without payload literal
            for payload in (kernel_payload, b'\x00' * 256):
                fake_zimage_on = header_on + (b'\x00' * pad_on) + payload
                sym_on = {'__payload_start': 0x48000000 + payload_offset_on}
                cmdline_on = pkg_mod.loader_boot_cmdline(fake_zimage_on, sym_on)
                self.assertIn(b'mali_gl_shim=1', cmdline_on.split())
                self.assertEqual(cmdline_on.split().count(b'mali_gl_shim=1'), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)

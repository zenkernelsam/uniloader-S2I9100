#!/usr/bin/env python3
"""Offline unit tests for Wave 36B-2 switches:
  - prepare-payloads.py --display-scale {1,2} (DT /chosen/display-scale uint32)
  - --retina-720 / --retina-640 (display-scale=2 + i9100uicanvas=720/640)
  - --mali-267 (i9100mali267=1, default OFF)
  - mutual exclusion with --canvas-320, --ui-canvas, and conflicting --display-scale

Pure offline host/cross-compiler checks only: no device contact, no flashing,
and no persistent artifacts written under out/.
"""
import argparse
import importlib.util
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PREPARE_SCRIPT = REPO / 'scripts/i9100/prepare-payloads.py'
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


def parse_dt_node(data: bytes, offset: int = 0):
    nprops, nchildren = struct.unpack_from('<II', data, offset)
    offset += 8
    props = {}
    for _ in range(nprops):
        raw_name = data[offset:offset + 32]
        name = raw_name.split(b'\x00', 1)[0].decode('ascii')
        length = struct.unpack_from('<I', data, offset + 32)[0]
        value = data[offset + 36:offset + 36 + length]
        padded = (length + 3) & ~3
        offset += 36 + padded
        props[name] = value
    children = []
    for _ in range(nchildren):
        child, offset = parse_dt_node(data, offset)
        children.append(child)
    return {'props': props, 'children': children}, offset


def find_dt_child(root: dict, child_name: str) -> dict:
    for child in root['children']:
        if child['props'].get('name') == child_name.encode('ascii') + b'\x00':
            return child
    raise AssertionError(f'Child node {child_name!r} not found in DeviceTree')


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


class TestWave36B2Switches(unittest.TestCase):
    def test_01_prepare_payloads_display_scale_dt_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            d_def = tmp_path / 'default'
            d_s1 = tmp_path / 'scale1'
            d_s2 = tmp_path / 'scale2'

            r_def = subprocess.run(
                [sys.executable, str(PREPARE_SCRIPT), str(d_def)],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(r_def.returncode, 0, r_def.stderr)
            self.assertIn('display-scale uint32=1', r_def.stdout)

            r_s1 = subprocess.run(
                [sys.executable, str(PREPARE_SCRIPT), '--display-scale', '1', str(d_s1)],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(r_s1.returncode, 0, r_s1.stderr)
            self.assertIn('display-scale uint32=1', r_s1.stdout)

            r_s2 = subprocess.run(
                [sys.executable, str(PREPARE_SCRIPT), '--display-scale', '2', str(d_s2)],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(r_s2.returncode, 0, r_s2.stderr)
            self.assertIn('display-scale uint32=2', r_s2.stdout)

            b_def = (d_def / 'dtb').read_bytes()
            b_s1 = (d_s1 / 'dtb').read_bytes()
            b_s2 = (d_s2 / 'dtb').read_bytes()

            self.assertEqual(b_def, b_s1)
            self.assertEqual(len(b_s1), len(b_s2))
            self.assertNotEqual(b_s1, b_s2)

            # Exactly 1 byte differs between scale=1 and scale=2 (little-endian uint32 LSB)
            diff_offsets = [i for i, (x, y) in enumerate(zip(b_s1, b_s2)) if x != y]
            self.assertEqual(len(diff_offsets), 1)
            self.assertEqual(b_s1[diff_offsets[0]], 1)
            self.assertEqual(b_s2[diff_offsets[0]], 2)

            # Structured DT parse verifies /chosen/display-scale exact 4-byte LE uint32
            root1, end1 = parse_dt_node(b_s1)
            self.assertEqual(end1, len(b_s1))
            chosen1 = find_dt_child(root1, 'chosen')
            self.assertEqual(chosen1['props']['display-scale'], struct.pack('<I', 1))
            self.assertEqual(chosen1['props']['display-rotation'], struct.pack('<I', 0))

            root2, end2 = parse_dt_node(b_s2)
            self.assertEqual(end2, len(b_s2))
            chosen2 = find_dt_child(root2, 'chosen')
            self.assertEqual(chosen2['props']['display-scale'], struct.pack('<I', 2))
            self.assertEqual(chosen2['props']['display-rotation'], struct.pack('<I', 0))

            # Reject invalid scale values via CLI and API
            r_bad = subprocess.run(
                [sys.executable, str(PREPARE_SCRIPT), '--display-scale', '3', str(tmp_path / 'bad')],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(r_bad.returncode, 0)
            payload_mod = load_module('prepare_payloads', PREPARE_SCRIPT)
            with self.assertRaises(ValueError):
                payload_mod.device_tree(display_scale=3)

    def test_02_default_off_cmdline_zero_regression(self):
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
            self.assertNotIn(b'i9100uicanvas=720', cmdline)
            self.assertNotIn(b'i9100uicanvas=640', cmdline)
            self.assertNotIn(b'i9100mali267=1', cmdline)

    def test_03_retina_720_and_640_bootargs(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj720 = Path(tmp) / 'load-kernel-retina720.o'
            res720 = subprocess.run(
                build_load_kernel_cmd(
                    obj720,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_RETINA_720_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res720.returncode, 0, res720.stderr)
            cmd720 = extract_effective_cmdline(obj720.read_bytes())
            self.assertIn(b'i9100uicanvas=720', cmd720)
            self.assertNotIn(b'i9100uicanvas=640', cmd720)
            self.assertNotIn(b'i9100canvas320=1', cmd720)
            self.assertNotIn(b'i9100mali267=1', cmd720)
            self.assertLess(len(cmd720) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

            obj640 = Path(tmp) / 'load-kernel-retina640.o'
            res640 = subprocess.run(
                build_load_kernel_cmd(
                    obj640,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_RETINA_640_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res640.returncode, 0, res640.stderr)
            cmd640 = extract_effective_cmdline(obj640.read_bytes())
            self.assertIn(b'i9100uicanvas=640', cmd640)
            self.assertNotIn(b'i9100uicanvas=720', cmd640)
            self.assertNotIn(b'i9100canvas320=1', cmd640)
            self.assertNotIn(b'i9100mali267=1', cmd640)
            self.assertLess(len(cmd640) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_04_mali_267_bootarg_and_combo(self):
        with tempfile.TemporaryDirectory() as tmp:
            obj_mali = Path(tmp) / 'load-kernel-mali267.o'
            res_mali = subprocess.run(
                build_load_kernel_cmd(
                    obj_mali,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_MALI_267_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res_mali.returncode, 0, res_mali.stderr)
            cmd_mali = extract_effective_cmdline(obj_mali.read_bytes())
            self.assertIn(b'i9100mali267=1', cmd_mali)
            self.assertNotIn(b'i9100uicanvas=720', cmd_mali)
            self.assertNotIn(b'i9100uicanvas=640', cmd_mali)

            obj_combo = Path(tmp) / 'load-kernel-retina720-mali267.o'
            res_combo = subprocess.run(
                build_load_kernel_cmd(
                    obj_combo,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_RETINA_720_BUILD=1',
                        '-DI9100_MALI_267_BUILD=1',
                        '-DI9100_SANDBOX_DEV_BUILD=1',
                        '-DI9100_CPU_1200_BUILD=1',
                        '-DI9100_L2_CACHE_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res_combo.returncode, 0, res_combo.stderr)
            cmd_combo = extract_effective_cmdline(obj_combo.read_bytes())
            self.assertIn(b'i9100uicanvas=720', cmd_combo)
            self.assertIn(b'i9100mali267=1', cmd_combo)
            self.assertIn(b'i9100sandboxdev=1', cmd_combo)
            self.assertLess(len(cmd_combo) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_05_load_kernel_compile_time_mutual_exclusion(self):
        conflict_pairs = [
            (['-DI9100_RETINA_720_BUILD=1', '-DI9100_RETINA_640_BUILD=1'], 'mutually exclusive'),
            (['-DI9100_RETINA_720_BUILD=1', '-DI9100_CANVAS_320_BUILD=1'], 'mutually exclusive'),
            (['-DI9100_RETINA_640_BUILD=1', '-DI9100_CANVAS_320_BUILD=1'], 'mutually exclusive'),
            (['-DI9100_RETINA_720_BUILD=1', '-DI9100_UI_CANVAS_BUILD=360'], 'mutually exclusive'),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (defs, expected_err) in enumerate(conflict_pairs):
                out_obj = Path(tmp) / f'conflict-{idx}.o'
                res = subprocess.run(
                    build_load_kernel_cmd(
                        out_obj,
                        ['-DI9100_CONTROL_BUILD=1', '-DI9100_CONTROL_TAG="0123456789abcdef"', *defs],
                    ),
                    cwd=REPO, capture_output=True, text=True,
                )
                self.assertNotEqual(res.returncode, 0, f'Expected compile failure for {defs}')
                self.assertIn(expected_err, res.stderr)

    def test_06_package_oneshot_cli_control_and_mutual_exclusion(self):
        for flag in ('--retina-720', '--retina-640', '--mali-267'):
            res = subprocess.run(
                [sys.executable, str(PACKAGE_SCRIPT), '--kernel', '/tmp/dummy', '--output', '/tmp/dummy-out', flag],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(f'{flag} requires --control', res.stderr)

        conflicts = [
            (['--retina-720', '--retina-640'], '--retina-720 and --retina-640 are mutually exclusive'),
            (['--retina-720', '--canvas-320'], '--retina-720 and --canvas-320 are mutually exclusive'),
            (['--retina-640', '--canvas-320'], '--retina-640 and --canvas-320 are mutually exclusive'),
            (['--retina-720', '--display-scale', '1'], 'conflict with --display-scale 1'),
            (['--retina-640', '--display-scale', '1'], 'conflict with --display-scale 1'),
        ]
        for extra_flags, expected in conflicts:
            res = subprocess.run(
                [
                    sys.executable, str(PACKAGE_SCRIPT),
                    '--kernel', '/tmp/dummy', '--output', '/tmp/dummy-out',
                    '--control', *extra_flags,
                ],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(expected, res.stderr)

    def test_07_relink_loader_cli_control_and_mutual_exclusion(self):
        for flag in ('--retina-720', '--retina-640', '--mali-267'):
            res = subprocess.run(
                [sys.executable, str(RELINK_SCRIPT), '--output', '/tmp/dummy-out', flag],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(f'{flag} requires --control', res.stderr)

        conflicts = [
            (['--retina-720', '--retina-640'], '--retina-720 and --retina-640 are mutually exclusive'),
            (['--retina-720', '--canvas-320'], '--retina-720 and --canvas-320 are mutually exclusive'),
            (['--retina-640', '--canvas-320'], '--retina-640 and --canvas-320 are mutually exclusive'),
            (['--retina-720', '--display-scale', '1'], 'conflict with --display-scale 1'),
            (['--retina-640', '--display-scale', '1'], 'conflict with --display-scale 1'),
        ]
        for extra_flags, expected in conflicts:
            res = subprocess.run(
                [
                    sys.executable, str(RELINK_SCRIPT),
                    '--output', '/tmp/dummy-out',
                    '--control', '--control-tag', '0123456789abcdef',
                    *extra_flags,
                ],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(expected, res.stderr)

    def test_08_build_i9100_switch_resolution_and_conflicts(self):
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
            )
            defaults.update(kwargs)
            return argparse.Namespace(**defaults)

        p = SilentParser()
        self.assertEqual(build_mod.resolve_build_switches(ns(), p), (1, ''))
        self.assertEqual(build_mod.resolve_build_switches(ns(display_scale=2), p), (2, ''))
        self.assertEqual(build_mod.resolve_build_switches(ns(retina_720=True), p), (2, 'i9100uicanvas=720'))
        self.assertEqual(build_mod.resolve_build_switches(ns(retina_640=True), p), (2, 'i9100uicanvas=640'))
        self.assertEqual(build_mod.resolve_build_switches(ns(retina_720=True, display_scale=2), p), (2, 'i9100uicanvas=720'))
        self.assertEqual(build_mod.resolve_build_switches(ns(mali_267=True), p), (1, 'i9100mali267=1'))
        self.assertEqual(
            build_mod.resolve_build_switches(ns(extra_cmdline='foo=1', retina_720=True, mali_267=True), p),
            (2, 'foo=1 i9100uicanvas=720 i9100mali267=1'),
        )

        for bad_kwargs in (
            dict(retina_720=True, retina_640=True),
            dict(retina_720=True, canvas_320=True),
            dict(retina_640=True, canvas_320=True),
            dict(retina_720=True, display_scale=1),
            dict(retina_640=True, display_scale=1),
        ):
            with self.assertRaises(ValueError):
                build_mod.resolve_build_switches(ns(**bad_kwargs), p)

    def test_09_manifest_and_packaging_contracts(self):
        pkg_src = PACKAGE_SCRIPT.read_text(encoding='utf-8')
        relink_src = RELINK_SCRIPT.read_text(encoding='utf-8')
        build_src = BUILD_SCRIPT.read_text(encoding='utf-8')

        self.assertIn("dt_bytes=dt_module.device_tree(display_scale=effective_display_scale)", pkg_src)
        self.assertIn("'display_scale': effective_display_scale,", pkg_src)
        self.assertIn("'retina_720': args.retina_720,", pkg_src)
        self.assertIn("'retina_640': args.retina_640,", pkg_src)
        self.assertIn("'mali_267': args.mali_267,", pkg_src)
        self.assertIn("assert (b'i9100uicanvas=720' in data) == args.retina_720", pkg_src)
        self.assertIn("assert (b'i9100uicanvas=640' in data) == args.retina_640", pkg_src)
        self.assertIn("assert (b'i9100mali267=1' in data) == args.mali_267", pkg_src)
        self.assertIn("payload_module.device_tree(display_scale=effective_display_scale)", relink_src)
        self.assertIn("'--display-scale', str(effective_display_scale)", build_src)
        self.assertIn("'display_scale':effective_display_scale", build_src)


if __name__ == '__main__':
    unittest.main(verbosity=2)

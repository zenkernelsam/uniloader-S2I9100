#!/usr/bin/env python3
"""Offline unit tests for Wave 38A-2 dual-core SMP bring-up gate switch:
  - --smp-stage {1,2,3,4} (I9100_SMP_STAGE_BUILD -> i9100smp=1 / i9100smp=2 / i9100smp=3 / i9100smp=4, default 0/OFF)
  - invalid non-zero I9100_SMP_STAGE_BUILD compile-time #error
  - default OFF zero-regression
  - orthogonal composition with --retina-720, --mali-267, --mali-gl-shim, --display-zc, and i9100nosound=1
  - --control gate enforcement, kernel capability check (b'i9100smp\\0'),
    loader_boot_cmdline() token verification, and manifest.json smp_stage contract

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


class TestWave38A2Switches(unittest.TestCase):
    def test_01_default_off_cmdline_zero_regression(self):
        with tempfile.TemporaryDirectory() as tmp:
            for label, extra in (
                ('unset', []),
                ('zero', ['-DI9100_SMP_STAGE_BUILD=0']),
            ):
                out_obj = Path(tmp) / f'load-kernel-default-{label}.o'
                cmd = build_load_kernel_cmd(
                    out_obj,
                    ['-DI9100_CONTROL_BUILD=1', '-DI9100_CONTROL_TAG="0123456789abcdef"', *extra],
                )
                res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                cmdline = extract_effective_cmdline(out_obj.read_bytes())
                tokens = cmdline.split()
                self.assertIn(b'i9100control=1', tokens)
                self.assertNotIn(b'i9100smp=1', tokens)
                self.assertNotIn(b'i9100smp=2', tokens)
                self.assertNotIn(b'i9100smp=3', tokens)
                self.assertNotIn(b'i9100smp=4', tokens)
                self.assertNotIn(b'i9100smp=', cmdline)
                self.assertNotIn(b'i9100uicanvas=720', tokens)
                self.assertNotIn(b'i9100mali267=1', tokens)

    def test_02_smp_stage_1_bootarg_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-smp-stage-1.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_SMP_STAGE_BUILD=1',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            tokens = cmdline.split()
            self.assertIn(b'i9100smp=1', tokens)
            self.assertEqual(tokens.count(b'i9100smp=1'), 1)
            self.assertNotIn(b'i9100smp=2', tokens)
            self.assertNotIn(b'i9100smp=3', tokens)
            self.assertNotIn(b'i9100smp=4', tokens)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_03_smp_stage_2_bootarg_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-smp-stage-2.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_SMP_STAGE_BUILD=2',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            tokens = cmdline.split()
            self.assertIn(b'i9100smp=2', tokens)
            self.assertEqual(tokens.count(b'i9100smp=2'), 1)
            self.assertNotIn(b'i9100smp=1', tokens)
            self.assertNotIn(b'i9100smp=3', tokens)
            self.assertNotIn(b'i9100smp=4', tokens)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_03b_smp_stage_3_bootarg_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-smp-stage-3.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_SMP_STAGE_BUILD=3',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            tokens = cmdline.split()
            self.assertIn(b'i9100smp=3', tokens)
            self.assertEqual(tokens.count(b'i9100smp=3'), 1)
            self.assertNotIn(b'i9100smp=1', tokens)
            self.assertNotIn(b'i9100smp=2', tokens)
            self.assertNotIn(b'i9100smp=4', tokens)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_03c_smp_stage_4_bootarg_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_obj = Path(tmp) / 'load-kernel-smp-stage-4.o'
            res = subprocess.run(
                build_load_kernel_cmd(
                    out_obj,
                    [
                        '-DI9100_CONTROL_BUILD=1',
                        '-DI9100_CONTROL_TAG="0123456789abcdef"',
                        '-DI9100_SMP_STAGE_BUILD=4',
                    ],
                ),
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            cmdline = extract_effective_cmdline(out_obj.read_bytes())
            tokens = cmdline.split()
            self.assertIn(b'i9100smp=4', tokens)
            self.assertEqual(tokens.count(b'i9100smp=4'), 1)
            self.assertNotIn(b'i9100smp=1', tokens)
            self.assertNotIn(b'i9100smp=2', tokens)
            self.assertNotIn(b'i9100smp=3', tokens)
            self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_04_invalid_smp_stage_compile_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            for bad_val in (5, -1):
                out_obj = Path(tmp) / f'load-kernel-smp-bad-{bad_val}.o'
                res = subprocess.run(
                    build_load_kernel_cmd(
                        out_obj,
                        [
                            '-DI9100_CONTROL_BUILD=1',
                            '-DI9100_CONTROL_TAG="0123456789abcdef"',
                            f'-DI9100_SMP_STAGE_BUILD={bad_val}',
                        ],
                    ),
                    cwd=REPO, capture_output=True, text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn('I9100_SMP_STAGE_BUILD', res.stderr)

    def test_05_orthogonal_combo_with_retina720_and_mali267(self):
        with tempfile.TemporaryDirectory() as tmp:
            for stage in (1, 2, 3, 4):
                out_obj = Path(tmp) / f'load-kernel-smp-{stage}-combo.o'
                res = subprocess.run(
                    build_load_kernel_cmd(
                        out_obj,
                        [
                            '-DI9100_CONTROL_BUILD=1',
                            '-DI9100_CONTROL_TAG="0123456789abcdef"',
                            f'-DI9100_SMP_STAGE_BUILD={stage}',
                            '-DI9100_RETINA_720_BUILD=1',
                            '-DI9100_MALI_267_BUILD=1',
                            '-DI9100_MALI_GL_SHIM_BUILD=1',
                            '-DI9100_DISPLAY_ZC_BUILD=1',
                            '-DI9100_SYSTEM_SOUNDS_UNAVAILABLE_BUILD=1',
                            '-DI9100_MALI_V2_BUILD=1',
                            '-DI9100_SANDBOX_DEV_BUILD=1',
                            '-DI9100_CPU_1200_BUILD=1',
                        ],
                    ),
                    cwd=REPO, capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                cmdline = extract_effective_cmdline(out_obj.read_bytes())
                tokens = cmdline.split()
                expected_smp = f'i9100smp={stage}'.encode()
                for token in (
                    expected_smp,
                    b'i9100uicanvas=720',
                    b'i9100mali267=1',
                    b'mali_gl_shim=1',
                    b'display_zc=1',
                    b'i9100nosound=1',
                    b'mali_v2=1',
                    b'i9100sandboxdev=1',
                    b'i9100cpu1200=1',
                ):
                    self.assertIn(token, tokens)
                    self.assertEqual(tokens.count(token), 1)
                for other in (1, 2, 3, 4):
                    if other != stage:
                        self.assertNotIn(f'i9100smp={other}'.encode(), tokens)
                self.assertLess(len(cmdline) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)

    def test_06_package_oneshot_cli_control_gate_and_choices(self):
        for stage in ('1', '2', '3', '4'):
            res = subprocess.run(
                [
                    sys.executable, str(PACKAGE_SCRIPT),
                    '--kernel', '/tmp/dummy', '--output', '/tmp/dummy-out',
                    '--smp-stage', stage,
                ],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('--smp-stage requires --control', res.stderr)
        for bad_stage in ('0', '5'):
            res = subprocess.run(
                [
                    sys.executable, str(PACKAGE_SCRIPT),
                    '--kernel', '/tmp/dummy', '--output', '/tmp/dummy-out',
                    '--control', '--smp-stage', bad_stage,
                ],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('invalid choice', res.stderr)

    def test_07_relink_loader_cli_control_gate_and_choices(self):
        for stage in ('1', '2', '3', '4'):
            res = subprocess.run(
                [
                    sys.executable, str(RELINK_SCRIPT),
                    '--output', '/tmp/dummy-out',
                    '--smp-stage', stage,
                ],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('--smp-stage requires --control', res.stderr)
        for bad_stage in ('0', '5'):
            res = subprocess.run(
                [
                    sys.executable, str(RELINK_SCRIPT),
                    '--output', '/tmp/dummy-out',
                    '--control', '--control-tag', '0123456789abcdef',
                    '--smp-stage', bad_stage,
                ],
                cwd=REPO, capture_output=True, text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn('invalid choice', res.stderr)

    def test_08_build_i9100_switch_resolution_and_orthogonal_combo(self):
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
                smp_stage=0,
            )
            defaults.update(kwargs)
            return argparse.Namespace(**defaults)

        p = SilentParser()
        self.assertEqual(build_mod.resolve_build_switches(ns(), p), (1, ''))
        self.assertEqual(build_mod.resolve_build_switches(ns(smp_stage=1), p), (1, 'i9100smp=1'))
        self.assertEqual(build_mod.resolve_build_switches(ns(smp_stage=2), p), (1, 'i9100smp=2'))
        self.assertEqual(build_mod.resolve_build_switches(ns(smp_stage=3), p), (1, 'i9100smp=3'))
        self.assertEqual(build_mod.resolve_build_switches(ns(smp_stage=4), p), (1, 'i9100smp=4'))
        self.assertEqual(
            build_mod.resolve_build_switches(
                ns(smp_stage=1, retina_720=True, mali_267=True),
                p,
            ),
            (2, 'i9100uicanvas=720 i9100mali267=1 i9100smp=1'),
        )
        self.assertEqual(
            build_mod.resolve_build_switches(
                ns(extra_cmdline='foo=1', smp_stage=3, retina_720=True, mali_267=True),
                p,
            ),
            (2, 'foo=1 i9100uicanvas=720 i9100mali267=1 i9100smp=3'),
        )
        self.assertEqual(
            build_mod.resolve_build_switches(
                ns(
                    extra_cmdline='i9100nosound=1',
                    smp_stage=4,
                    retina_720=True,
                    mali_267=True,
                    mali_gl_shim=True,
                    display_zc=True,
                ),
                p,
            ),
            (2, 'i9100nosound=1 i9100uicanvas=720 i9100mali267=1 mali_gl_shim=1 display_zc=1 i9100smp=4'),
        )
        with self.assertRaises(ValueError):
            build_mod.resolve_build_switches(ns(smp_stage=5), p)
        with self.assertRaises(ValueError):
            build_mod.resolve_build_switches(ns(smp_stage=-1), p)

    def test_09_manifest_capability_and_passthrough_contracts(self):
        load_src = LOAD_KERNEL_SRC.read_text(encoding='utf-8')
        pkg_src = PACKAGE_SCRIPT.read_text(encoding='utf-8')
        relink_src = RELINK_SCRIPT.read_text(encoding='utf-8')
        build_src = BUILD_SCRIPT.read_text(encoding='utf-8')

        # load-kernel.c macro contract
        self.assertIn('#ifndef I9100_SMP_STAGE_BUILD', load_src)
        self.assertIn('#define I9100_SMP_STAGE_CMDLINE " i9100smp=1"', load_src)
        self.assertIn('#define I9100_SMP_STAGE_CMDLINE " i9100smp=2"', load_src)
        self.assertIn('#define I9100_SMP_STAGE_CMDLINE " i9100smp=3"', load_src)
        self.assertIn('#define I9100_SMP_STAGE_CMDLINE " i9100smp=4"', load_src)
        self.assertIn('#error I9100_SMP_STAGE_BUILD must be 0, 1, 2, 3, or 4', load_src)

        # relink-loader.py macro passthrough
        self.assertIn("parser.add_argument('--smp-stage', type=int, choices=(1, 2, 3, 4), default=0)", relink_src)
        self.assertIn("command.append('-DI9100_SMP_STAGE_BUILD=' + str(args.smp_stage))", relink_src)

        # package-oneshot.py capability check, passthrough, loader_cmdline token assert, and manifest key
        self.assertIn("parser.add_argument('--smp-stage', type=int, choices=(1, 2, 3, 4), default=0,", pkg_src)
        self.assertIn("if args.smp_stage and b'i9100smp\\0' not in raw_data:", pkg_src)
        self.assertIn("*(['--smp-stage', str(args.smp_stage)] if args.smp_stage else []),", pkg_src)
        self.assertIn("assert (f'i9100smp={stage}'.encode() in loader_cmdline.split()) == (args.smp_stage == stage)", pkg_src)
        self.assertIn("'smp_stage': args.smp_stage,", pkg_src)

        # build-i9100.py CLI and manifest key
        self.assertIn("parser.add_argument('--smp-stage', type=int, choices=(1, 2, 3, 4), default=0,", build_src)
        self.assertIn("'smp_stage':args.smp_stage", build_src)

    def test_10_smp_stage_payload_log_literal_no_false_positive(self):
        """Kernel payload containing log literals 'i9100smp=1'..'i9100smp=4'
        must not trigger false positives when checking loader_boot_cmdline()."""
        pkg_mod = load_module('package_oneshot_wave38a2', PACKAGE_SCRIPT)
        kernel_payload = (
            b'\x00' * 128
            + b'smp: gate (i9100smp=1 -> probe, i9100smp=2 -> online)\x00'
            + b'i9100smp=1\x00i9100smp=2\x00i9100smp=3\x00i9100smp=4\x00'
            + b'\xff' * 128
        )
        with tempfile.TemporaryDirectory() as tmp:
            for stage in (0, 1, 2, 3, 4):
                out_obj = Path(tmp) / f'load-kernel-stage-{stage}.o'
                defines = [
                    '-DI9100_CONTROL_BUILD=1',
                    '-DI9100_CONTROL_TAG="0123456789abcdef"',
                    '-DI9100_RETINA_720_BUILD=1',
                    '-DI9100_MALI_267_BUILD=1',
                ]
                if stage:
                    defines.append(f'-DI9100_SMP_STAGE_BUILD={stage}')
                res = subprocess.run(
                    build_load_kernel_cmd(out_obj, defines),
                    cwd=REPO, capture_output=True, text=True,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                header = out_obj.read_bytes()
                pad = (-len(header)) & 0xfff
                payload_offset = len(header) + pad
                fake_zimage = header + (b'\x00' * pad) + kernel_payload
                sym = {'__payload_start': 0x48000000 + payload_offset}

                # Confirm raw full-zImage scan contains both literals
                self.assertIn(b'i9100smp=1', fake_zimage)
                self.assertIn(b'i9100smp=2', fake_zimage)
                self.assertIn(b'i9100smp=3', fake_zimage)
                self.assertIn(b'i9100smp=4', fake_zimage)

                tokens = pkg_mod.loader_boot_cmdline(fake_zimage, sym).split()
                self.assertIn(b'i9100uicanvas=720', tokens)
                self.assertIn(b'i9100mali267=1', tokens)
                for candidate in (1, 2, 3, 4):
                    expected_tok = f'i9100smp={candidate}'.encode()
                    self.assertEqual(expected_tok in tokens, stage == candidate)
                    if stage == candidate:
                        self.assertEqual(tokens.count(expected_tok), 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""Offline unit tests for default-OFF --setup-native-all and --fast-ui (Wave 27C-2).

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
CMDLINE_SAFE_MAX_BYTES = XNU_BOOT_LINE_LENGTH - CMDLINE_GUARD_MARGIN - 1  # 1919 bytes excl. NUL

FULL_FUNCTIONAL_AND_PERIPH_DEFINES = [
    '-DI9100_CONTROL_BUILD=1',
    '-DI9100_CONTROL_TAG="0123456789abcdef"',
    '-DI9100_LS_BOOTSTRAP_BUILD=1',
    '-DI9100_LS_UI_TIMEOUT_BUILD=1',
    '-DI9100_TCC_DEVELOPMENT_BUILD=1',
    '-DI9100_MDNS_DEVELOPMENT_BUILD=1',
    '-DI9100_ASSETS_DEVELOPMENT_BUILD=1',
    '-DI9100_PANIC_RECOVERY_BUILD=1',
    '-DI9100_IOS6_HID_BUILD=1',
    '-DI9100_AKS_DEVELOPMENT_BUILD=1',
    '-DI9100_SETUP_DEV_FINISH_BUILD=1',
    '-DI9100_AUDIO_PROPERTY_LOCK_BUILD=1',
    '-DI9100_LAUNCHD_LISTENER_GUARD_BUILD=1',
    '-DI9100_QUIET_CHARGE_BUILD=1',
    '-DI9100_HID_FIXED_CADENCE_BUILD=1',
    '-DI9100_UI_RETINA_ASSETS_BUILD=1',
    '-DI9100_SETUP_NATIVE_LAYOUT_BUILD=1',
    '-DI9100_UI_CANVAS_BUILD=360',
    '-DI9100_PANEL_SLEEP_BUILD=1',
    '-DI9100_MALI_V2_BUILD=1',
    '-DI9100_DISPLAY_ZC_BUILD=1',
    '-DI9100_PARENT_BOOTSTRAP_BUILD=1',
    '-DI9100_ALS_LIVE_BUILD=1',
    '-DI9100_HAPTIC_LIVE_BUILD=1',
    '-DI9100_SENSORS_LIVE_BUILD=1',
    '-DI9100_AUDIO_LIVE_BUILD=1',
    '-DI9100_MFC_LIVE_BUILD=1',
]

SIX_TRACE_DEFINES = [
    '-DI9100_XPC_DIAG_BUILD=1',
    '-DI9100_VA_FILE_EVENTS_BUILD=1',
    '-DI9100_HID_EXECUTION_TRACE_BUILD=1',
    '-DI9100_SLAB_PUBLICATION_TRACE_BUILD=1',
    '-DI9100_UI_EXECUTION_TRACE_BUILD=1',
    '-DI9100_CHARGE_DIAG_BUILD=1',
]

REQUIRED_KEPT_TOKENS = (
    b'-v',
    b'keepsyms=1',
    b'i9100uart=1',
    b'ios7lab_vmabi=0',
    b'init=/sbin/launchd',
    b'i9100control=1',
    b'_i9100build=0123456789abcdef',
    b'i9100lsbootstrap=1',
    b'i9100lsuitimeout=1',
    b'i9100tccdev=1',
    b'i9100mdnsdev=1',
    b'i9100assetsdev=1',
    b'i9100panicrecovery=1',
    b'i9100hidabi=6',
    b'i9100aksdev=1',
    b'i9100setupdevfinish=1',
    b'i9100audiolock=1',
    b'i9100launchdguard=1',
    b'i9100quietcharge=1',
    b'i9100hidcadence=1',
    b'i9100uiretina=1',
    b'i9100uicanvas=360',
    b'mali_v2=1',
    b'display_zc=1',
    b'i9100panelsleep=1',
    b'i9100gpio2shared=1',
    b'i9100gpio2single=1',
    b'i9100parent=1',
    b'i9100als=1',
    b'i9100sharedpower=1',
    b'i9100haptic=1',
    b'i9100sensors=1',
    b'i9100audio=1',
    b'i9100mfc=1',
)

SUPPRESSED_TRACE_TOKENS = (
    b'i9100xpcdiag=1',
    b'i9100vafileevents=1',
    b'i9100hidtrace=1',
    b'i9100slabtrace=1',
    b'i9100uitrace=1',
    b'i9100chargediag=1',
    b'kprintf=1',
)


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


def compile_and_extract_cmdline(extra_defines: list[str]) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        out_obj = Path(tmp) / 'load-kernel.o'
        cmd = build_load_kernel_cmd(out_obj, extra_defines)
        res = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        if res.returncode != 0:
            raise AssertionError(f'Compilation failed: {res.stderr}')
        obj_bytes = out_obj.read_bytes()
        marker = b'-v keepsyms=1 '
        idx = obj_bytes.find(marker)
        if idx < 0:
            raise AssertionError('Could not locate effective cmdline string in compiled object')
        end = obj_bytes.index(b'\x00', idx)
        return obj_bytes[idx:end]


class TestWave27Switches(unittest.TestCase):
    def test_01_default_off_baseline_unchanged(self):
        cmdline = compile_and_extract_cmdline(
            FULL_FUNCTIONAL_AND_PERIPH_DEFINES + SIX_TRACE_DEFINES
        )
        tokens = cmdline.split()
        self.assertIn(b'kprintf=1', tokens)
        self.assertIn(b'debug=0x14e', tokens)
        self.assertIn(b'i9100setupnative=1', tokens)
        self.assertNotIn(b'i9100setupnative=2', tokens)
        for tok in REQUIRED_KEPT_TOKENS:
            self.assertIn(tok, tokens, f'Missing kept token in baseline: {tok}')
        for tok in SUPPRESSED_TRACE_TOKENS:
            self.assertIn(tok, tokens, f'Missing trace token in baseline: {tok}')

    def test_02_setup_native_all_replaces_setupnative_1_with_2(self):
        cmdline = compile_and_extract_cmdline(
            FULL_FUNCTIONAL_AND_PERIPH_DEFINES
            + SIX_TRACE_DEFINES
            + ['-DI9100_SETUP_NATIVE_ALL_BUILD=1']
        )
        tokens = cmdline.split()
        self.assertIn(b'i9100setupnative=2', tokens)
        self.assertNotIn(b'i9100setupnative=1', tokens)
        self.assertIn(b'kprintf=1', tokens)
        self.assertIn(b'debug=0x14e', tokens)
        for tok in SUPPRESSED_TRACE_TOKENS:
            self.assertIn(tok, tokens)

        cmdline_bg = compile_and_extract_cmdline(
            FULL_FUNCTIONAL_AND_PERIPH_DEFINES
            + ['-DI9100_SETUP_NATIVE_ALL_BUILD=1', '-DI9100_SETUP_BACKGROUND_FIT_BUILD=1']
        )
        tokens_bg = cmdline_bg.split()
        self.assertIn(b'i9100setupnative=2', tokens_bg)
        self.assertIn(b'i9100setupbg=1', tokens_bg)
        self.assertNotIn(b'i9100setupnative=1', tokens_bg)

    def test_03_fast_ui_plus_setup_native_all_suppresses_traces_and_preserves_all_patches(self):
        baseline = compile_and_extract_cmdline(
            FULL_FUNCTIONAL_AND_PERIPH_DEFINES + SIX_TRACE_DEFINES
        )
        fast_all_with_traces_passed = compile_and_extract_cmdline(
            FULL_FUNCTIONAL_AND_PERIPH_DEFINES
            + SIX_TRACE_DEFINES
            + ['-DI9100_SETUP_NATIVE_ALL_BUILD=1', '-DI9100_FAST_UI_BUILD=1']
        )
        fast_all_clean = compile_and_extract_cmdline(
            FULL_FUNCTIONAL_AND_PERIPH_DEFINES
            + ['-DI9100_SETUP_NATIVE_ALL_BUILD=1', '-DI9100_FAST_UI_BUILD=1']
        )
        # Whether the caller kept the 6 trace flags on the CLI or omitted them,
        # --fast-ui must produce the exact same clean cmdline.
        self.assertEqual(fast_all_with_traces_passed, fast_all_clean)

        tokens = fast_all_clean.split()
        for suppressed in SUPPRESSED_TRACE_TOKENS:
            self.assertNotIn(suppressed, tokens, f'Trace token leaked under --fast-ui: {suppressed}')
        self.assertNotIn(b'debug=0x14e', tokens)
        self.assertIn(b'debug=0x146', tokens)
        self.assertIn(b'i9100setupnative=2', tokens)
        self.assertNotIn(b'i9100setupnative=1', tokens)
        for kept in REQUIRED_KEPT_TOKENS:
            self.assertIn(kept, tokens, f'Required functional/peripheral token dropped: {kept}')

        self.assertLess(len(fast_all_clean) + 1 + CMDLINE_GUARD_MARGIN, XNU_BOOT_LINE_LENGTH)
        self.assertLess(len(fast_all_clean), len(baseline))
        print(f'\n[BASELINE-CMDLINE] ({len(baseline)}B): {baseline.decode()}')
        print(f'[FAST-UI+NATIVE-ALL-CMDLINE] ({len(fast_all_clean)}B, '
              f'saved={len(baseline) - len(fast_all_clean)}B, '
              f'headroom={CMDLINE_SAFE_MAX_BYTES - len(fast_all_clean)}B): '
              f'{fast_all_clean.decode()}')

    def test_04_package_oneshot_guards(self):
        cases = [
            (
                ['--kernel', '/tmp/dummy', '--output', '/tmp/out', '--control', '--setup-native-all'],
                '--setup-native-all requires --setup-native-layout',
            ),
            (
                ['--kernel', '/tmp/dummy', '--output', '/tmp/out', '--fast-ui'],
                '--fast-ui requires --control',
            ),
            (
                [
                    '--kernel', '/tmp/dummy', '--output', '/tmp/out',
                    '--control', '--charge-diag', '--charge-probe', '--fast-ui',
                ],
                '--charge-probe and --fast-ui are mutually exclusive',
            ),
        ]
        for argv, expected_err in cases:
            res = subprocess.run(
                [sys.executable, str(PACKAGE_SCRIPT), *argv],
                cwd=REPO,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0, f'Expected failure for {argv}')
            self.assertIn(expected_err, res.stderr)

        # Verify --fast-ui allows functional flags without needing the 6 trace flags
        # (must pass all flag dependency checks and stop only at output-dir check).
        res = subprocess.run(
            [
                sys.executable, str(PACKAGE_SCRIPT),
                '--kernel', '/tmp/dummy', '--output', '/tmp/outside-out',
                '--control', '--fast-ui', '--ios6-hid',
                '--ls-bootstrap', '--ls-ui-timeout',
                '--tcc-development', '--mdns-development', '--assets-development',
                '--panic-recovery', '--aks-development', '--setup-dev-finish',
                '--audio-property-lock', '--launchd-listener-guard',
                '--quiet-charge-feedback', '--hid-fixed-cadence',
                '--ui-retina-assets', '--setup-native-layout', '--setup-native-all',
                '--ui-canvas', '360', '--mali-v2', '--display-zc', '--panel-sleep',
                '--parent-bootstrap', '--als-live', '--haptic-live',
                '--sensors-live', '--audio-live', '--mfc-live',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Use a new output directory inside loader out', res.stderr)

    def test_05_relink_loader_guards(self):
        cases = [
            (
                ['--output', '/tmp/out', '--control', '--control-tag', '0123456789abcdef', '--setup-native-all'],
                '--setup-native-all requires --setup-native-layout',
            ),
            (
                ['--output', '/tmp/out', '--fast-ui'],
                '--fast-ui requires --control',
            ),
            (
                [
                    '--output', '/tmp/out', '--control', '--control-tag', '0123456789abcdef',
                    '--charge-diag', '--charge-probe', '--fast-ui',
                ],
                '--charge-probe and --fast-ui are mutually exclusive',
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

        # Verify --fast-ui passes dependency guards in relink-loader.py too.
        res = subprocess.run(
            [
                sys.executable, str(RELINK_SCRIPT),
                '--output', '/tmp/outside-out',
                '--control', '--control-tag', '0123456789abcdef',
                '--fast-ui', '--ios6-hid',
                '--ls-ui-timeout', '--assets-development',
                '--audio-property-lock', '--launchd-listener-guard',
                '--quiet-charge-feedback', '--hid-fixed-cadence',
                '--ui-retina-assets', '--setup-native-layout', '--setup-native-all',
                '--ui-canvas', '360', '--panel-sleep',
            ],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Output must be inside the loader out directory', res.stderr)

    def test_06_manifest_and_contract_strings(self):
        pkg_src = PACKAGE_SCRIPT.read_text(encoding='utf-8')
        relink_src = RELINK_SCRIPT.read_text(encoding='utf-8')
        self.assertIn("'setup_native_all': args.setup_native_all,", pkg_src)
        self.assertIn("'fast_ui': args.fast_ui,", pkg_src)
        self.assertIn("*(['--setup-native-all'] if args.setup_native_all else []),", pkg_src)
        self.assertIn("*(['--fast-ui'] if args.fast_ui else []),", pkg_src)
        self.assertIn("assert (b'i9100setupnative=1' in data) == (args.setup_native_layout and not args.setup_native_all)", pkg_src)
        self.assertIn("assert (b'i9100setupnative=2' in data) == args.setup_native_all", pkg_src)
        self.assertIn("assert (b'kprintf=1' in data) == (not args.fast_ui)", pkg_src)
        self.assertIn("if args.setup_native_all:\n                command.append('-DI9100_SETUP_NATIVE_ALL_BUILD=1')", relink_src)
        self.assertIn("if args.fast_ui:\n                command.append('-DI9100_FAST_UI_BUILD=1')", relink_src)


if __name__ == '__main__':
    unittest.main(verbosity=2)

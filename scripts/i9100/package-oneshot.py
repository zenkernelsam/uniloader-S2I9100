#!/usr/bin/env python3
"""Build and verify an i9100 KERNEL-only candidate, without deleting old files."""
import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
from zoneinfo import ZoneInfo


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv, cwd, log):
    result = subprocess.run(list(map(str, argv)), cwd=cwd, text=True, capture_output=True)
    log.write_text(result.stdout + result.stderr)
    if result.returncode:
        print((result.stdout + result.stderr)[-3000:], file=sys.stderr)
        raise RuntimeError(f'Command failed; see {log}')


def extract_loader_cmdline(loader_bytes: bytes) -> bytes:
    marker = b'-v keepsyms=1 '
    idx = loader_bytes.find(marker)
    if idx < 0:
        raise AssertionError('Could not locate uniLoader effective cmdline in loader image')
    end = loader_bytes.index(b'\x00', idx)
    return loader_bytes[idx:end]


def loader_boot_cmdline(zimage_data: bytes, sym: dict[str, int]) -> bytes:
    """Return uniLoader's compiled cmdline from the pre-payload header,
    excluding embedded compressed kernel/DTB payloads after __payload_start."""
    payload_offset = sym['__payload_start'] - 0x48000000
    assert 0 < payload_offset <= len(zimage_data), f'Invalid __payload_start offset: {payload_offset}'
    return extract_loader_cmdline(zimage_data[:payload_offset])


def main():
    if os.environ.get('I9100_CPU_CAPPED') != '1':
        os.execvpe('taskset', ['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',
            sys.executable, __file__, *sys.argv[1:]], dict(os.environ, I9100_CPU_CAPPED='1'))
    loader = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--control', action='store_true', help='Enable serial maintenance resets')
    parser.add_argument('--ls-bootstrap', action='store_true', help='Bound the observed iOS6 LS/MI initialization cycle')
    parser.add_argument('--ls-ui-timeout',action='store_true',help='Development 5s receive timeout for the witnessed AppStore query')
    parser.add_argument('--audio-property-lock',action='store_true',help='Private mediaserverd correction for the witnessed property callback lock inversion')
    parser.add_argument('--launchd-listener-guard',action='store_true',help='Reject a NULL listener-port job using the newer launchd error return')
    parser.add_argument('--quiet-charge-feedback',action='store_true',help='Diagnostic: silence only SpringBoard charging feedback 1106')
    parser.add_argument('--hid-execution-trace',action='store_true',help='Observe actual Backboard callback/digitizer/GS execution')
    parser.add_argument('--hid-fixed-cadence',action='store_true',help='Restore the no-rate-control capability only for the verified S2 touch sender')
    parser.add_argument('--slab-publication-trace',action='store_true',help='Diagnostic: retain the original iOS6 slab header before list publication')
    parser.add_argument('--ui-execution-trace',action='store_true',help='Observe actual original Setup UIKit handlers without changing their results')
    parser.add_argument('--ui-retina-assets',action='store_true',help='Use original UIImage 2x shared-asset preference for the exact Setup Next image')
    parser.add_argument('--ui-keep-awake',action='store_true',help='Development: only Setup uses the original idleTimerDisabled API')
    parser.add_argument('--setup-native-layout',action='store_true',help='Platform preference: only UUID-matched iOS6 Setup launches with CLASSIC=0')
    parser.add_argument('--setup-native-all',action='store_true',help='Wave 27: opt-in i9100setupnative=2 unified full-viewport native layout across apps (requires --setup-native-layout; default off)')
    parser.add_argument('--fast-ui',action='store_true',help='Wave 27: opt-in smooth daily profile suppressing 6 high-frequency sync traces and kprintf=1 while preserving control and functional patches (default off)')
    parser.add_argument('--setup-background-fit',action='store_true',help='Fit only the original Setup Linen UIImageView through native view APIs')
    parser.add_argument('--ui-density',type=int,choices=(1333,1500),help='Default-off density qualification for original iOS6 BB/SB/Setup')
    parser.add_argument('--ui-density-metrics',action='store_true',help='Experimental original UIKit metrics publication calibration')
    parser.add_argument('--ui-canvas',type=int,choices=(360,),help='Integer 360x600 render canvas expanded to the physical 480x800 panel')
    parser.add_argument('--system-sounds-unavailable',action='store_true',help='Development: only SpringBoard system-sound status APIs return -1500 and playback is muted')
    parser.add_argument('--xpc-diag', action='store_true', help='Retain XPC boundary metadata in kernel RAM')
    parser.add_argument('--va-file-events',action='store_true',help='Observe original VirtualAudio locks through immutable decoded-file events')
    parser.add_argument('--charge-diag', action='store_true', help='Read fixed charger/gauge registers on the existing Power workloop')
    parser.add_argument('--panel-sleep',action='store_true',help='Qualify real LD9040 state before retained-gamma panel and scanout sleep')
    parser.add_argument('--charge-probe', action='store_true', help='One guarded 1-second charger-disable contrast on the Power owner')
    parser.add_argument('--standalone-charge', action='store_true', help='Keep the original charging picture and supervise U1 charging before XNU')
    parser.add_argument('--charge-usb-timeout',type=int,default=0,help='Diagnostic: checked-stop Download recovery after 120..600s of USB stall; normal charging default0')
    parser.add_argument('--charge-art',type=Path,help='Local extracted iOS6 battery sprite pack for standalone charging')
    parser.add_argument('--reboot-download-fallback', action='store_true',
                        help='Recover normal iOS reboot requests into Download after filesystem shutdown')
    parser.add_argument('--wdt-reboot-test',action='store_true',help='Opt-in hardware watchdog Download route test; ordinary reboot is unchanged by default')
    parser.add_argument('--tcc-development', action='store_true',
                        help='Explicit unconfined tccd initialization when no Sandbox policy exists')
    parser.add_argument('--mdns-development', action='store_true',
                        help='Explicit unconfined MDNS initialization when no Sandbox policy exists')
    parser.add_argument('--assets-development', action='store_true',
                        help='Explicit assetsd PhotoData write query compatibility without a Sandbox provider')
    parser.add_argument('--panic-recovery', action='store_true',
                        help='Retain panic log over USB then reset to Download after 180 seconds')
    parser.add_argument('--panic-test', action='store_true',
                        help='Explicit qualification-only controlled panic command')
    parser.add_argument('--home-test', action='store_true',help='One diagnostic Menu press/release after HID open')
    parser.add_argument('--ios6-hid', action='store_true',help='Use the verified iOS6 serialized input ABI')
    parser.add_argument('--input-test', action='store_true',help='Explicit bounded serial input tests; idle until requested')
    parser.add_argument('--aks-development', action='store_true',help='Explicit S2 no-passcode state; no secure keys')
    parser.add_argument('--setup-dev-finish',action='store_true',help='Only matched iOS6 Setup uses its native completion/notification path')
    parser.add_argument('--mali-v2', action='store_true',
                        help='Opt-in Mali-400 MP4 ABI v2 kernel boot-arg (mali_v2=1; default off)')
    parser.add_argument('--display-zc', action='store_true',
                        help='Opt-in display dual-fence zero-copy kernel boot-arg (display_zc=1; default off)')
    parser.add_argument('--periph-diag-bind', action='store_true',
                        help='Opt-in read-only peripheral stub diagnostic bind boot-args (8 peripherals =1; default off)')
    parser.add_argument('--parent-bootstrap', action='store_true',
                        help='Opt-in GPIO/parent bootstrap kernel boot-args (i9100gpio2shared=1 i9100gpio2single=1 i9100parent=1; default off)')
    parser.add_argument('--als-live', action='store_true',
                        help='Opt-in ALS live peripheral kernel boot-arg (i9100als=1; mutually exclusive with --periph-diag-bind; default off)')
    parser.add_argument('--haptic-live', action='store_true',
                        help='Opt-in haptic live peripheral kernel boot-args (i9100sharedpower=1 i9100haptic=1; mutually exclusive with --periph-diag-bind; default off)')
    parser.add_argument('--sensors-live', action='store_true',
                        help='Opt-in sensors live peripheral kernel boot-arg (i9100sensors=1; mutually exclusive with --periph-diag-bind; default off)')
    parser.add_argument('--audio-live', action='store_true',
                        help='Opt-in audio live peripheral kernel boot-arg (i9100audio=1; mutually exclusive with --periph-diag-bind; default off)')
    parser.add_argument('--mfc-live', action='store_true',
                        help='Opt-in MFC live peripheral kernel boot-arg (i9100mfc=1; requires --parent-bootstrap; mutually exclusive with --periph-diag-bind; default off)')
    parser.add_argument('--wdt-live', action='store_true',
                        help='Opt-in hardware watchdog live kernel boot-arg (i9100wdtlive=1; default off)')
    parser.add_argument('--cpu-1200', action='store_true',
                        help='Opt-in Exynos 4210 ARMCLK 1200 MHz kernel boot-arg (i9100cpu1200=1; default off)')
    parser.add_argument('--l2-cache', action='store_true',
                        help='Opt-in Exynos 4210 PL310 L2 cache kernel boot-arg (i9100l2cache=1; default off)')
    parser.add_argument('--sandbox-dev', action='store_true',
                        help='Opt-in system-wide Sandbox development allowlist kernel boot-arg (i9100sandboxdev=1; default off)')
    parser.add_argument('--canvas-320', action='store_true',
                        help='Opt-in 320x534 logical canvas and 4-byte _isClassic patch kernel boot-arg (i9100canvas320=1; default off)')
    parser.add_argument('--display-scale', type=int, choices=(1, 2), default=None,
                        help='Opt-in DeviceTree /chosen/display-scale uint32 value (1 or 2; default 1, auto 2 with --retina-720/--retina-640)')
    parser.add_argument('--retina-720', action='store_true',
                        help='Opt-in 720x1200 @2x Retina canvas (display-scale=2 + i9100uicanvas=720; mutually exclusive with --canvas-320/--retina-640/--ui-canvas; default off)')
    parser.add_argument('--retina-640', action='store_true',
                        help='Opt-in 640x1066 @2x Retina canvas (display-scale=2 + i9100uicanvas=640; mutually exclusive with --canvas-320/--retina-720/--ui-canvas; default off)')
    parser.add_argument('--mali-267', action='store_true',
                        help='Opt-in Mali-400 267 MHz clock gate kernel boot-arg (i9100mali267=1; default off)')
    parser.add_argument('--mali-gl-shim', action='store_true',
                        help='Opt-in Mali-400 GLES user-space shim Phase G1 kernel boot-arg (mali_gl_shim=1; default off)')
    parser.add_argument('--smp-stage', type=int, choices=(1, 2, 3, 4), default=0,
                        help='Opt-in Exynos 4210 dual-core SMP bring-up stage kernel boot-arg (i9100smp=1, i9100smp=2, i9100smp=3, or i9100smp=4; default 0/off)')
    parser.add_argument('--control-bootargs-only', action='store_true',
                        help='Diagnostic: control loader bootargs with a baseline kernel; no command capability claim')
    parser.add_argument('--emmc-root-profile',type=Path,help='Reviewed native eMMC boot contract; selects RO SYSTEM and mandatory DATAFS, default disabled')
    args = parser.parse_args()
    if args.va_file_events and (not args.control or not args.xpc_diag or not args.ios6_hid):
        parser.error('--va-file-events requires control, XPC diagnostics and iOS6')
    if args.charge_usb_timeout and (not args.standalone_charge or not 120<=args.charge_usb_timeout<=600):
        parser.error('--charge-usb-timeout requires standalone charging and 120..600 seconds')
    emmc_module=None;emmc_manifest=None;emmc_contract=None
    if args.emmc_root_profile:
        if not args.control or args.control_bootargs_only:
            parser.error('--emmc-root-profile requires actual control capability')
        emmc_spec=importlib.util.spec_from_file_location('emmc_boot_contract',Path(__file__).with_name('emmc-boot-contract.py'))
        emmc_module=importlib.util.module_from_spec(emmc_spec);emmc_spec.loader.exec_module(emmc_module)
        emmc_contract,emmc_manifest=emmc_module.read_prepared(args.emmc_root_profile,require_reviewed=True)
    if args.fast_ui and not args.control:
        parser.error('--fast-ui requires --control')
    if args.audio_property_lock and (not args.control or (not args.xpc_diag and not args.fast_ui) or not args.ios6_hid):
        parser.error('--audio-property-lock requires --control, --xpc-diag and --ios6-hid')
    if args.launchd_listener_guard and (not args.control or (not args.xpc_diag and not args.fast_ui) or not args.ios6_hid):
        parser.error('--launchd-listener-guard requires --control, --xpc-diag and --ios6-hid')
    if args.quiet_charge_feedback and (not args.control or (not args.xpc_diag and not args.fast_ui) or not args.ios6_hid):
        parser.error('--quiet-charge-feedback requires --control, --xpc-diag and --ios6-hid')
    if args.hid_execution_trace and (not args.control or not args.xpc_diag or not args.ios6_hid):
        parser.error('--hid-execution-trace requires --control, --xpc-diag and --ios6-hid')
    if args.hid_fixed_cadence and not args.hid_execution_trace and not (args.fast_ui and args.control and args.ios6_hid):
        parser.error('--hid-fixed-cadence requires --hid-execution-trace')
    if args.slab_publication_trace and (not args.control or not args.xpc_diag or not args.ios6_hid):
        parser.error('--slab-publication-trace requires --control, --xpc-diag and --ios6-hid')
    if args.ui_execution_trace and (not args.control or not args.xpc_diag or not args.ios6_hid):
        parser.error('--ui-execution-trace requires --control, --xpc-diag and --ios6-hid')
    if args.ui_retina_assets and not args.ui_execution_trace and not (args.fast_ui and args.control and args.ios6_hid):
        parser.error('--ui-retina-assets requires --ui-execution-trace')
    if args.ui_keep_awake and not args.ui_retina_assets:
        parser.error('--ui-keep-awake requires --ui-retina-assets')
    if args.setup_native_layout and not args.ui_retina_assets:
        parser.error('--setup-native-layout requires the verified --ui-retina-assets baseline')
    if args.setup_native_all and not args.setup_native_layout:
        parser.error('--setup-native-all requires --setup-native-layout')
    if args.setup_background_fit and not args.setup_native_layout:
        parser.error('--setup-background-fit requires --setup-native-layout')
    if args.ui_density and not args.setup_native_layout:
        parser.error('--ui-density requires --setup-native-layout')
    if args.ui_density_metrics and not args.ui_density:
        parser.error('--ui-density-metrics requires --ui-density')
    if args.ui_canvas and (not args.setup_native_layout or args.ui_density):
        parser.error('--ui-canvas requires native layout and the original integer display scale')
    if args.system_sounds_unavailable and (not args.control or (not args.xpc_diag and not args.fast_ui) or not args.ios6_hid):
        parser.error('--system-sounds-unavailable requires --control, --xpc-diag and --ios6-hid')
    if args.ls_ui_timeout and (not args.control or (not args.xpc_diag and not args.fast_ui)):
        parser.error('--ls-ui-timeout requires --control and --xpc-diag')
    if args.ls_bootstrap and not args.control:
        parser.error('--ls-bootstrap requires --control')
    if args.xpc_diag and not args.control:
        parser.error('--xpc-diag requires --control')
    if args.charge_diag and not args.control:
        parser.error('--charge-diag requires --control')
    if args.panel_sleep and (not args.control or (not args.charge_diag and not args.fast_ui)):
        parser.error('--panel-sleep requires control and retained charge diagnostics')
    if args.charge_probe and not args.charge_diag:
        parser.error('--charge-probe requires --charge-diag')
    if args.charge_probe and args.fast_ui:
        parser.error('--charge-probe and --fast-ui are mutually exclusive')
    if args.standalone_charge and not args.control:
        parser.error('--standalone-charge requires --control')
    if args.charge_art and not args.standalone_charge:
        parser.error('--charge-art requires the standalone charger')
    art_record=None
    if args.charge_art:
        args.charge_art=args.charge_art.resolve()
        if not args.charge_art.is_relative_to(loader.parent/'assets') or not args.charge_art.is_file():
            parser.error('Local artwork must stay inside project assets')
        art_bytes=args.charge_art.read_bytes()
        if len(art_bytes)<176 or len(art_bytes)>2*1024*1024 or struct.unpack_from('<4s7I',art_bytes)!=(b'I9B1',1,396,258,18,396*258*2,176,len(art_bytes)):
            parser.error('Exact qualified I9B1 artwork pack required')
        art_record=dict(path=str(args.charge_art.relative_to(loader.parent)),bytes=len(art_bytes),sha256=sha(args.charge_art))
    if args.reboot_download_fallback and not args.control:
        parser.error('--reboot-download-fallback requires --control')
    if args.wdt_reboot_test and (not args.reboot_download_fallback or args.control_bootargs_only):
        parser.error('--wdt-reboot-test requires real control and --reboot-download-fallback')
    if args.tcc_development and not args.control:
        parser.error('--tcc-development requires --control')
    if args.mdns_development and not args.control:
        parser.error('--mdns-development requires --control')
    if args.assets_development and (not args.control or (not args.xpc_diag and not args.fast_ui) or not args.ios6_hid):
        parser.error('--assets-development requires control, xpc diagnostics and iOS6')
    if args.panic_recovery and not args.control:
        parser.error('--panic-recovery requires --control')
    if args.panic_test and not args.panic_recovery:
        parser.error('--panic-test requires --panic-recovery')
    if args.home_test and (not args.control or not args.xpc_diag):
        parser.error('--home-test requires --control and --xpc-diag')
    if args.ios6_hid and not args.control:
        parser.error('--ios6-hid requires --control')
    if args.input_test and (not args.control or not args.xpc_diag or not args.ios6_hid):
        parser.error('--input-test requires --control, --xpc-diag and --ios6-hid')
    if args.input_test and args.home_test:
        parser.error('Use requested input tests or the automatic Home test, not both')
    if args.aks_development and not args.control:
        parser.error('--aks-development requires --control')
    if args.setup_dev_finish and (not args.control or not args.aks_development or not args.ios6_hid):
        parser.error('--setup-dev-finish requires control, iOS6 and explicit AKS development state')
    if args.mali_v2 and not args.control:
        parser.error('--mali-v2 requires --control')
    if args.display_zc and not args.control:
        parser.error('--display-zc requires --control')
    if args.periph_diag_bind and not args.control:
        parser.error('--periph-diag-bind requires --control')
    if args.parent_bootstrap and not args.control:
        parser.error('--parent-bootstrap requires --control')
    if args.als_live and not args.control:
        parser.error('--als-live requires --control')
    if args.als_live and args.periph_diag_bind:
        parser.error('--als-live and --periph-diag-bind are mutually exclusive')
    if args.haptic_live and not args.control:
        parser.error('--haptic-live requires --control')
    if args.haptic_live and args.periph_diag_bind:
        parser.error('--haptic-live and --periph-diag-bind are mutually exclusive')
    if args.sensors_live and not args.control:
        parser.error('--sensors-live requires --control')
    if args.sensors_live and args.periph_diag_bind:
        parser.error('--sensors-live and --periph-diag-bind are mutually exclusive')
    if args.audio_live and not args.control:
        parser.error('--audio-live requires --control')
    if args.audio_live and args.periph_diag_bind:
        parser.error('--audio-live and --periph-diag-bind are mutually exclusive')
    if args.mfc_live and not args.control:
        parser.error('--mfc-live requires --control')
    if args.mfc_live and not args.parent_bootstrap:
        parser.error('--mfc-live requires --parent-bootstrap')
    if args.mfc_live and args.periph_diag_bind:
        parser.error('--mfc-live and --periph-diag-bind are mutually exclusive')
    if args.wdt_live and not args.control:
        parser.error('--wdt-live requires --control')
    if args.cpu_1200 and not args.control:
        parser.error('--cpu-1200 requires --control')
    if args.l2_cache and not args.control:
        parser.error('--l2-cache requires --control')
    if args.sandbox_dev and not args.control:
        parser.error('--sandbox-dev requires --control')
    if args.canvas_320 and not args.control:
        parser.error('--canvas-320 requires --control')
    if args.retina_720 and not args.control:
        parser.error('--retina-720 requires --control')
    if args.retina_640 and not args.control:
        parser.error('--retina-640 requires --control')
    if args.mali_267 and not args.control:
        parser.error('--mali-267 requires --control')
    if args.mali_gl_shim and not args.control:
        parser.error('--mali-gl-shim requires --control')
    if args.smp_stage and not args.control:
        parser.error('--smp-stage requires --control')
    if args.retina_720 and args.retina_640:
        parser.error('--retina-720 and --retina-640 are mutually exclusive')
    if args.retina_720 and args.canvas_320:
        parser.error('--retina-720 and --canvas-320 are mutually exclusive')
    if args.retina_640 and args.canvas_320:
        parser.error('--retina-640 and --canvas-320 are mutually exclusive')
    if (args.retina_720 or args.retina_640) and args.ui_canvas:
        parser.error('--retina-720/--retina-640 and --ui-canvas are mutually exclusive')
    if (args.retina_720 or args.retina_640) and args.display_scale == 1:
        parser.error('--retina-720/--retina-640 conflict with --display-scale 1')
    effective_display_scale = 2 if (args.retina_720 or args.retina_640) else (
        args.display_scale if args.display_scale is not None else 1)
    if args.control_bootargs_only and not args.control:
        parser.error('--control-bootargs-only requires --control')
    output = args.output.resolve()
    kernel = args.kernel.resolve()
    if not output.is_relative_to(loader/'out') or output.exists():
        parser.error('Use a new output directory inside loader out')
    if not kernel.is_relative_to(loader.parent/'xnu-S2I9100'):
        parser.error('Kernel must come from the matching XNU repository')
    if not kernel.is_file() or not kernel.with_name('mach_kernel.sys').is_file():
        parser.error('Wait for the kernel link to finish before packaging')
    output.mkdir(parents=True)
    helpers = loader/'scripts/i9100'
    dt_spec=importlib.util.spec_from_file_location('i9100_dt',helpers/'prepare-payloads.py')
    dt_module=importlib.util.module_from_spec(dt_spec);dt_spec.loader.exec_module(dt_module)
    dt_blob=output/'dtb'
    dt_bytes=dt_module.device_tree(display_scale=effective_display_scale)
    if emmc_contract:dt_bytes=emmc_module.add_device_tree(dt_bytes,emmc_contract)
    dt_blob.write_bytes(dt_bytes)
    raw = output/'Image.raw'
    run([sys.executable, helpers/'mkraw.py', kernel, raw], loader, output/'mkraw.log')
    import lz4.block
    raw_data = raw.read_bytes()
    if emmc_contract:
        check_spec=importlib.util.spec_from_file_location('emmc_kernel_check',Path(__file__).with_name('check-emmc-kernel.py'))
        checker=importlib.util.module_from_spec(check_spec);check_spec.loader.exec_module(checker)
        kernel_check=checker.verify(kernel)
        (output/'internal-kernel-check.json').write_text(json.dumps(kernel_check,indent=2)+'\n',encoding='utf8')
    if args.audio_property_lock and b'i9100audiolock\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit audio property lock capability')
    if args.launchd_listener_guard and b'i9100launchdguard\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit launchd listener guard capability')
    if args.quiet_charge_feedback and b'i9100quietcharge\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit charging feedback diagnostic')
    if args.hid_execution_trace and not args.fast_ui and b'i9100hidtrace\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit HID execution diagnostic')
    if args.hid_fixed_cadence and b'i9100hidcadence\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit fixed-cadence capability restoration')
    if args.slab_publication_trace and not args.fast_ui and b'i9100slabtrace\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit slab publication diagnostic')
    if args.ui_execution_trace and not args.fast_ui and b'i9100uitrace\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Setup UIKit execution diagnostic')
    if args.ui_retina_assets and b'i9100uiretina'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Setup shared-asset preference')
    if args.ui_keep_awake and b'i9100uikeepawake'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Setup awake preference')
    if args.setup_native_layout and b'i9100setupnative'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the explicit native Setup launch preference')
    if args.setup_background_fit and b'i9100setupbg'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the explicit native Setup background preference')
    if args.ui_density and b'i9100uidensity'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the explicit native density capability')
    if args.ui_canvas and b'i9100uicanvas'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the explicit integer render canvas capability')
    if args.ui_density_metrics and b'i9100uidensitymetrics'+bytes([0]) not in raw_data:
        raise RuntimeError('Kernel lacks the experimental metric-publication capability')
    if args.system_sounds_unavailable and b'i9100nosound\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit system-sound unavailability capability')
    if args.va_file_events and not args.fast_ui and b'i9100vafileevents\0' not in raw_data:
        raise RuntimeError('Kernel lacks immutable VirtualAudio event capability')
    if args.reboot_download_fallback and b'i9100rebootdownload\0' not in raw_data:
        raise RuntimeError('Kernel lacks the i9100 PE reboot recovery capability')
    if args.wdt_reboot_test and b'i9100wdtreboottest\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit watchdog reboot-test capability')
    if args.tcc_development and b'i9100tccdev\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit tccd development capability')
    if args.mdns_development and b'i9100mdnsdev\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit MDNS development capability')
    if args.assets_development and b'i9100assetsdev\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit assetsd development capability')
    if args.panic_recovery and b'i9100panicrecovery\0' not in raw_data:
        raise RuntimeError('Kernel lacks the panic-to-Download capability')
    if args.home_test and b'i9100hometest\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Home test capability')
    if args.ios6_hid and b'i9100hidabi\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit iOS6 HID wire capability')
    if args.input_test and b'i9100inputtest\0' not in raw_data:
        raise RuntimeError('Kernel lacks the bounded input test mailbox')
    if args.ls_ui_timeout and b'i9100lsuitimeout\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit UI receive deadline')
    if args.aks_development and b'i9100aksdev\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit AKS development state')
    if args.setup_dev_finish and b'i9100setupdevfinish\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit native Setup completion capability')
    if args.panel_sleep and b'i9100panelsleep\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit panel sleep capability')
    if args.mali_v2 and b'mali_v2\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Mali-400 v2 boot-arg capability')
    if args.display_zc and b'display_zc\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit display zero-copy boot-arg capability')
    if args.parent_bootstrap and b'i9100parent\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit parent bootstrap boot-arg capability')
    if args.als_live and b'i9100als\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit ALS live boot-arg capability')
    if args.haptic_live and (b'i9100haptic\0' not in raw_data or b'i9100sharedpower\0' not in raw_data):
        raise RuntimeError('Kernel lacks the explicit haptic live boot-arg capability')
    if args.sensors_live and b'i9100sensors\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit sensors live boot-arg capability')
    if args.audio_live and b'i9100audio\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit audio live boot-arg capability')
    if args.mfc_live and b'i9100mfc\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit MFC live boot-arg capability')
    if args.wdt_live and b'i9100wdtlive\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit watchdog live boot-arg capability')
    if args.cpu_1200 and b'i9100cpu1200\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit CPU 1200 MHz boot-arg capability')
    if args.l2_cache and b'i9100l2cache\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit L2 cache boot-arg capability')
    if args.sandbox_dev and b'i9100sandboxdev\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Sandbox dev boot-arg capability')
    if args.canvas_320 and b'i9100canvas320\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit 320x534 canvas boot-arg capability')
    if (args.retina_720 or args.retina_640) and b'i9100uicanvas\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Retina render canvas capability')
    if args.mali_267 and b'i9100mali267\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Mali-400 267 MHz boot-arg capability')
    if args.mali_gl_shim and b'mali_gl_shim\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit Mali GL shim boot-arg capability')
    if args.smp_stage and b'i9100smp\0' not in raw_data:
        raise RuntimeError('Kernel lacks the explicit dual-core SMP stage boot-arg capability')
    blob = output/'Image.lz4'
    blob.write_bytes(lz4.block.compress(raw_data, store_size=False))
    assert lz4.block.decompress(blob.read_bytes(), uncompressed_size=len(raw_data)) == raw_data
    run(['gcc','-O1','-g','-fsanitize=address,undefined','-fno-sanitize-recover=all','-I'+str(loader/'include'),
        *(['-DCONFIG_SAMSUNG_I9100=1','-DI9100_STANDALONE_CHARGE_BUILD=1'] if args.standalone_charge else []),
        helpers/'test-lz4.c','-o',output/'test-lz4'], loader, output/'test-lz4-build.log')
    run([output/'test-lz4', blob, raw], loader, output/'test-lz4.log')
    build = output/'loader'
    charger_tag=None;charger_sources={}
    if args.standalone_charge:
        charger_sources['scripts/i9100/prepare-payloads.py']=sha(helpers/'prepare-payloads.py')
        for directory in ('arch','board','drivers','lib','include','main','soc'):
            for path in sorted((loader/directory).rglob('*')):
                if path.is_file() and path.suffix in ('.c','.h','.S','.s','.lds'):
                    charger_sources[str(path.relative_to(loader))]=sha(path)
        for name in ('.config','include/generated/autoconf.h'):
            path=loader/name
            if path.is_file():charger_sources[name]=sha(path)
        if art_record:charger_sources['../'+art_record['path']]=art_record['sha256']
        charger_identity=dict(schema=2,kernel_sha256=sha(kernel),sources=charger_sources,
            flags={key:(str(value) if isinstance(value,Path) else value) for key,value in vars(args).items() if key not in ('kernel','output')})
        charger_tag=hashlib.sha256(json.dumps(charger_identity,sort_keys=True,separators=(',',':')).encode()).hexdigest()[:16]
        (output/'charger-identity.json').write_text(json.dumps(dict(schema=2,tag=charger_tag,
            kernel_sha256=sha(kernel),sources=charger_sources,flags=charger_identity['flags']),indent=2)+'\n')
    run([sys.executable, helpers/'relink-loader.py', '--output', build,
        *(['--emmc-root-profile',args.emmc_root_profile] if emmc_contract else []),
        *(['--control', '--control-tag', sha(kernel)[:16]] if args.control else []),
        *(['--charger-tag',charger_tag] if charger_tag else []),
        *(['--ls-bootstrap'] if args.ls_bootstrap else []),
        *(['--ls-ui-timeout'] if args.ls_ui_timeout else []),
        *(['--audio-property-lock'] if args.audio_property_lock else []),
        *(['--launchd-listener-guard'] if args.launchd_listener_guard else []),
        *(['--quiet-charge-feedback'] if args.quiet_charge_feedback else []),
        *(['--hid-execution-trace'] if args.hid_execution_trace else []),
        *(['--hid-fixed-cadence'] if args.hid_fixed_cadence else []),
        *(['--slab-publication-trace'] if args.slab_publication_trace else []),
        *(['--ui-execution-trace'] if args.ui_execution_trace else []),
        *(['--ui-retina-assets'] if args.ui_retina_assets else []),
        *(['--ui-keep-awake'] if args.ui_keep_awake else []),
        *(['--setup-native-layout'] if args.setup_native_layout else []),
        *(['--setup-native-all'] if args.setup_native_all else []),
        *(['--fast-ui'] if args.fast_ui else []),
        *(['--setup-background-fit'] if args.setup_background_fit else []),
        *(['--ui-density',str(args.ui_density)] if args.ui_density else []),
        *(['--ui-density-metrics'] if args.ui_density_metrics else []),
        *(['--ui-canvas',str(args.ui_canvas)] if args.ui_canvas else []),
        *(['--system-sounds-unavailable'] if args.system_sounds_unavailable else []),
        *(['--xpc-diag'] if args.xpc_diag else []),
        *(['--va-file-events'] if args.va_file_events else []),
        *(['--charge-diag'] if args.charge_diag else []),
        *(['--panel-sleep'] if args.panel_sleep else []),
        *(['--charge-probe'] if args.charge_probe else []),
        *(['--standalone-charge'] if args.standalone_charge else []),
        *(['--charge-usb-timeout',str(args.charge_usb_timeout)] if args.charge_usb_timeout else []),
        *(['--charge-art',args.charge_art] if args.charge_art else []),
        *(['--reboot-download-fallback'] if args.reboot_download_fallback else []),
        *(['--wdt-reboot-test'] if args.wdt_reboot_test else []),
        *(['--tcc-development'] if args.tcc_development else []),
        *(['--mdns-development'] if args.mdns_development else []),
        *(['--assets-development'] if args.assets_development else []),
        *(['--panic-recovery'] if args.panic_recovery else []),
        *(['--panic-test'] if args.panic_test else []),
        *(['--home-test'] if args.home_test else []),
        *(['--ios6-hid'] if args.ios6_hid else []),
        *(['--input-test'] if args.input_test else []),
        *(['--aks-development'] if args.aks_development else []),
        *(['--setup-dev-finish'] if args.setup_dev_finish else []),
        *(['--mali-v2'] if args.mali_v2 else []),
        *(['--display-zc'] if args.display_zc else []),
        *(['--periph-diag-bind'] if args.periph_diag_bind else []),
        *(['--parent-bootstrap'] if args.parent_bootstrap else []),
        *(['--als-live'] if args.als_live else []),
        *(['--haptic-live'] if args.haptic_live else []),
        *(['--sensors-live'] if args.sensors_live else []),
        *(['--audio-live'] if args.audio_live else []),
        *(['--mfc-live'] if args.mfc_live else []),
        *(['--wdt-live'] if args.wdt_live else []),
        *(['--cpu-1200'] if args.cpu_1200 else []),
        *(['--l2-cache'] if args.l2_cache else []),
        *(['--sandbox-dev'] if args.sandbox_dev else []),
        *(['--canvas-320'] if args.canvas_320 else []),
        *(['--display-scale', str(effective_display_scale)] if effective_display_scale != 1 or args.display_scale is not None else []),
        *(['--retina-720'] if args.retina_720 else []),
        *(['--retina-640'] if args.retina_640 else []),
        *(['--mali-267'] if args.mali_267 else []),
        *(['--mali-gl-shim'] if args.mali_gl_shim else []),
        *(['--smp-stage', str(args.smp_stage)] if args.smp_stage else []),
        '--kernel-blob', blob, '--dtb-blob', dt_blob, 'arch/arm/start.S', 'arch/arm/load-kernel.c',
        'arch/arm/lz4dec.c', 'board/samsung/board-i9100.c',
        'drivers/samsung/dwc2cdc4210.c', 'lib/unic/string.c', 'main/main.c'], loader, output/'loader-build.log')
    shutil.copyfile(build/'zImage', output/'zImage')
    shutil.copyfile(kernel, output/'mach_kernel')
    shutil.copyfile(kernel.with_name('mach_kernel.sys'), output/'mach_kernel.sys')
    data = (output/'zImage').read_bytes()
    symbols = subprocess.check_output(['arm-none-eabi-nm','-n',str(build/'uniLoader.o')],text=True)
    (output/'loader-symbols.txt').write_text(symbols)
    sym = {row.split()[2]: int(row.split()[0],16) for row in symbols.splitlines()
        if len(row.split()) == 3 and row.split()[0][0] in '0123456789abcdef'}
    loader_cmdline = loader_boot_cmdline(data, sym)
    if charger_tag:
        assert b'I9CHC2 READY ' in data and (charger_tag+'\0').encode() in data
        assert ('I9CLK1 '+sha(kernel)[:16]+' '+charger_tag+'\0').encode() in data,'Clock record producer tag was not compiled into the actual board'
        assert all(sha(loader/name)==value for name,value in charger_sources.items()),'Charger source changed during packaging'
    assert struct.unpack_from('<I', data, 0x24)[0] == 0x016f2818
    assert struct.unpack_from('<I', data, 0x28)[0] == 0x40008000
    assert struct.unpack_from('<I', data, 0x2c)[0] == 0x40008000 + len(data)
    assert len(data) < 8*1024*1024
    assert dt_blob.read_bytes() in data
    assert (b'display-scale'.ljust(32, b'\0') + struct.pack('<II', 4, effective_display_scale)) in dt_blob.read_bytes()
    if emmc_contract:
        assert b' rd=i9100-system i9100emmcdata=1\0' in data and emmc_contract in data
    else:
        assert b' rd=i9100-system i9100emmcdata=1\0' not in data
    assert b'ios7lab_vmabi=0' in data
    if args.control:
        assert b'i9100control=1' in data
    if args.ls_bootstrap:
        assert b'i9100lsbootstrap=1' in data
    assert (b'i9100xpcdiag=1' in data) == (args.xpc_diag and not args.fast_ui)
    assert (b'i9100vafileevents=1' in data) == (args.va_file_events and not args.fast_ui)
    assert (b'i9100chargediag=1' in data) == (args.charge_diag and not args.fast_ui)
    assert (b'kprintf=1' in data) == (not args.fast_ui)
    if args.fast_ui:
        assert b'debug=0x146' in data and b'debug=0x14e' not in data
    if args.reboot_download_fallback:
        assert b'i9100rebootdownload=1' in data
    assert (b'i9100wdtreboottest=1' in data)==args.wdt_reboot_test
    if args.tcc_development:
        assert b'i9100tccdev=1' in data
    if args.mdns_development:
        assert b'i9100mdnsdev=1' in data
    assert (b'i9100assetsdev=1' in data)==args.assets_development
    if args.panic_recovery:
        assert b'i9100panicrecovery=1' in data
    if args.panic_test:
        assert b'i9100panictest=1' in data
    if args.home_test:
        assert b'i9100hometest=1' in data
    assert (b'i9100hidabi=6' in data) == args.ios6_hid
    assert (b'i9100inputtest=1' in data) == args.input_test
    assert (b'i9100aksdev=1' in data) == args.aks_development
    assert (b'i9100setupdevfinish=1' in data) == args.setup_dev_finish
    assert (b'i9100lsuitimeout=1' in data) == args.ls_ui_timeout
    assert (b'i9100audiolock=1' in data) == args.audio_property_lock
    assert (b'i9100launchdguard=1' in data) == args.launchd_listener_guard
    assert (b'i9100quietcharge=1' in data) == args.quiet_charge_feedback
    assert (b'i9100hidtrace=1' in data) == (args.hid_execution_trace and not args.fast_ui)
    assert (b'i9100hidcadence=1' in data) == args.hid_fixed_cadence
    assert (b'i9100slabtrace=1' in data) == (args.slab_publication_trace and not args.fast_ui)
    assert (b'i9100uitrace=1' in data) == (args.ui_execution_trace and not args.fast_ui)
    assert (b'i9100uiretina=1' in data) == args.ui_retina_assets
    assert (b'i9100uikeepawake=1' in data) == args.ui_keep_awake
    assert (b'i9100setupnative=1' in data) == (args.setup_native_layout and not args.setup_native_all)
    assert (b'i9100setupnative=2' in data) == args.setup_native_all
    assert (b'i9100setupbg=1' in data) == args.setup_background_fit
    for density in (1333,1500):
        assert (f'i9100uidensity={density}'.encode() in data) == (args.ui_density==density)
    assert (b'i9100uidensitymetrics=1' in data) == args.ui_density_metrics
    assert (b'i9100uicanvas=360' in data) == bool(args.ui_canvas)
    assert (b'i9100nosound=1' in data) == args.system_sounds_unavailable
    assert (b'i9100panelsleep=1' in data) == args.panel_sleep
    assert (b'mali_v2=1' in data) == args.mali_v2
    assert (b'display_zc=1' in data) == args.display_zc
    assert (b'i9100als=1' in data) == (args.periph_diag_bind or args.als_live)
    assert (b'i9100haptic=1' in data) == (args.periph_diag_bind or args.haptic_live)
    assert (b'i9100sharedpower=1' in data) == args.haptic_live
    assert (b'i9100sensors=1' in data) == (args.periph_diag_bind or args.sensors_live)
    assert (b'i9100audio=1' in data) == (args.periph_diag_bind or args.audio_live)
    assert (b'i9100mfc=1' in data) == (args.periph_diag_bind or args.mfc_live)
    assert (b'i9100wdtlive=1' in data) == args.wdt_live
    assert (b'i9100cpu1200=1' in data) == args.cpu_1200
    assert (b'i9100l2cache=1' in data) == args.l2_cache
    assert (b'i9100sandboxdev=1' in data) == args.sandbox_dev
    assert (b'i9100canvas320=1' in data) == args.canvas_320
    assert (b'i9100uicanvas=720' in data) == args.retina_720
    assert (b'i9100uicanvas=640' in data) == args.retina_640
    assert (b'i9100mali267=1' in data) == args.mali_267
    assert (b'mali_gl_shim=1' in loader_cmdline.split()) == args.mali_gl_shim
    for stage in (1, 2, 3, 4):
        assert (f'i9100smp={stage}'.encode() in loader_cmdline.split()) == (args.smp_stage == stage)
    for periph_arg in (b'i9100camera=1', b'i9100bt=1',
                       b'i9100wifi=1'):
        assert (periph_arg in data) == args.periph_diag_bind
    for parent_arg in (b'i9100gpio2shared=1', b'i9100gpio2single=1', b'i9100parent=1'):
        assert (parent_arg in data) == args.parent_bootstrap
    assert 'S2I9100-OS6'.encode('utf-16le') in data
    if args.standalone_charge:
        assert all(name in sym for name in ('i9100_boot_charge_service','i9100_boot_charge_stage','i9100_boot_charge_finish','i9100_boot_charge_failure'))
        for name,version in (('i9100_lpm_wake_route_version',2),('i9100_charge_usb_poll_version',1),('i9100_lpm_wait_policy_version',1),('i9100_lpm_wfi_enabled',1),('i9100_lpm_fastcharge_version',1)):
            assert name in sym,'Missing charger liveness version in actual image'
            at=sym[name]-0x48000000
            assert struct.unpack_from('<I',data,at)[0]==version,'Charger liveness version differs'
        for name,value in (('i9100_charge_usb_session_version',1),('i9100_charge_usb_timeout_seconds',args.charge_usb_timeout)):
            assert name in sym and struct.unpack_from('<I',data,sym[name]-0x48000000)[0]==value,'Actual charger session policy differs'
        assert b'I9LV1 ' in data,'Actual image lacks the bounded first-packet record'
        assert b'I9RT1 ' in data,'Actual image lacks the raw RTC read record'
        assert b'I9BS1 ' in data and b'I9BF1 ' in data,'Startup supervision/fault reporting missing from the actual loader'
    if art_record:
        embedded=data[sym['i9100_charge_art_start']-0x48000000:sym['i9100_charge_art_end']-0x48000000]
        assert embedded==art_bytes and sha(args.charge_art)==art_record['sha256'],'Embedded local artwork differs'
        assert b'I9CR1 ' in data and b'I9BT1 ' in data,'Charger render/start qualification records missing'
    packed_blob = data[sym['_kernel_start']-0x48000000:sym['_kernel_end']-0x48000000]
    assert packed_blob == blob.read_bytes()
    assert lz4.block.decompress(packed_blob, uncompressed_size=len(raw_data)) == raw_data
    raw_end = 0x40001000 + len(raw_data)
    dt_pa = raw_end + 0x1000000
    assert dt_pa + dt_blob.stat().st_size + 2112 < 0x43e00000
    assert raw_end < sym['__payload_start']
    spec = importlib.util.spec_from_file_location('identity', loader/'scripts/build-i9100.py')
    identity_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(identity_module)
    identity = identity_module.kernel_identity(output/'mach_kernel')
    assert identity == identity_module.kernel_identity(output/'mach_kernel.sys')
    archive = output/'i9100-ios6-kernel.tar'
    with tarfile.open(archive,'w',format=tarfile.USTAR_FORMAT) as tf:
        tf.add(output/'zImage',arcname='zImage')
    with tarfile.open(archive,'r') as tf:
        assert [m.name for m in tf.getmembers()] == ['zImage']
        assert tf.extractfile('zImage').read() == data
    names = ['zImage','i9100-ios6-kernel.tar','mach_kernel','mach_kernel.sys','Image.raw','Image.lz4']
    manifest = {
        'created': datetime.now(ZoneInfo('Asia/Shanghai')).isoformat(),
        'purpose': 'GT-I9100 KERNEL partition; iOS6 offline candidate, hardware unverified',
        'loader': identity_module.git_head(loader),
        'xnu': identity_module.git_head(loader.parent/'xnu-S2I9100'),
        'kernel': identity,
        'usb_serial': 'S2I9100-OS6',
        'serial_control': args.control and not args.control_bootargs_only,
        'ls_bootstrap': args.ls_bootstrap,
        'ls_ui_timeout_ms': 5000 if args.ls_ui_timeout else 0,
        'audio_property_lock': args.audio_property_lock,
        'launchd_listener_guard': args.launchd_listener_guard,
        'quiet_charge_feedback': args.quiet_charge_feedback,
        'hid_execution_trace': args.hid_execution_trace,
        'hid_fixed_cadence': args.hid_fixed_cadence,
        'slab_publication_trace': args.slab_publication_trace,
        'ui_execution_trace': args.ui_execution_trace,
        'ui_retina_assets': args.ui_retina_assets,
        'ui_keep_awake': args.ui_keep_awake,
        'setup_native_layout': args.setup_native_layout,
        'setup_native_all': args.setup_native_all,
        'fast_ui': args.fast_ui,
        'setup_background_fit': args.setup_background_fit,
        'ui_density': args.ui_density,
        'ui_density_metrics': args.ui_density_metrics,
        'ui_canvas': args.ui_canvas,
        'system_sounds_unavailable': args.system_sounds_unavailable,
        'xpc_diag': args.xpc_diag,
        'va_file_events': args.va_file_events,
        'charge_diag': args.charge_diag,
        'charge_stop_confirmation': b'_i9100_power_stop_uncertain\0' in raw_data,
        'charge_route_control_version': 1 if b'_i9100_power_muic_route_version\0' in raw_data else None,
        'low_battery_normal_halt': b'_i9100_low_battery_retreat_diag\0' in raw_data,
        'panel_sleep': args.panel_sleep,
        'standalone_panel_recovery': args.standalone_charge and args.panel_sleep and b'I9PR1 ' in data,
        'charge_probe': args.charge_probe,
        'standalone_charge': args.standalone_charge,
        'standalone_charge_art': art_record,
        'standalone_charge_continuous_fill_version': 1 if args.standalone_charge and b'i9100_charge_continuous_fill_version' in (output/'loader-symbols.txt').read_bytes() else None,
        'standalone_charge_transport': args.standalone_charge and b'I9UT1 ' in data,
        'standalone_charge_sense': args.standalone_charge and b'I9CS1 ' in data and b'I9RG1 ' in data,
        'standalone_charge_dirty_regions': args.standalone_charge and b'I9DR1 ' in data,
        'standalone_charge_single_owner': args.standalone_charge and b'I9PS1 ' in data,
        'standalone_charge_download_stop': args.standalone_charge and b'I9DS1 ' in data,
        'standalone_charge_boot_supervision': args.standalone_charge and b'I9BS1 ' in data,
        'standalone_charge_boot_fault_hold': args.standalone_charge and b'I9BF1 ' in data,
        'standalone_charge_handoff': args.standalone_charge and b'i9100-charge-handoff\0' in dt_blob.read_bytes(),
        'standalone_charge_deadline_adoption': args.standalone_charge and b'_i9100_charge_adopt_diag\0' in raw_data,
        'standalone_charge_shutdown_epoch': args.standalone_charge and b'I9CE1 ' in data and b'_i9100_charge_epoch_live\0' in raw_data,
        'standalone_charge_wake_route_version': 2 if args.standalone_charge else 0,
        'standalone_charge_wait_policy_version': 1 if args.standalone_charge else 0,
        'standalone_charge_wfi_enabled': bool(args.standalone_charge),
        'standalone_charge_endpoint_poll_version': 1 if args.standalone_charge else 0,
        'standalone_charge_session_version': 1 if args.standalone_charge else 0,
        'standalone_charge_clock_ring_version': 1 if args.standalone_charge and charger_tag else None,
        'standalone_charge_clock_fault_offsets': [0x500+n*0x100 for n in range(4)] if args.standalone_charge else None,
        'standalone_charge_clock_outcome_offsets': [0x580+n*0x100 for n in range(4)] if args.standalone_charge else None,
        'standalone_charge_clock_kernel_export': b'_i9100_previous_charge_clock_diag\0' in raw_data,
        'standalone_charge_usb_timeout_seconds': args.charge_usb_timeout,
        'standalone_charge_usb_trace_offsets': [0x300,0x400] if args.standalone_charge else None,
        'standalone_charge_first_packet_liveness': args.standalone_charge,
        'display_vsync_power': b'_i9100_display_vsync_power_diag\0' in raw_data,
        'standalone_charge_handoff_tree': {'bytes':dt_blob.stat().st_size,'sha256':sha(dt_blob)} if args.standalone_charge else None,
        'standalone_charge_control': args.standalone_charge and b'I9CHC2 READY ' in data,
        'standalone_charge_control_version': 2 if args.standalone_charge and b'I9CHC2 READY ' in data else None,
        'standalone_charge_control_tag': charger_tag,
        'reboot_download_fallback': args.reboot_download_fallback,
        'watchdog_reboot_test': args.wdt_reboot_test,
        'tcc_development_unconfined': args.tcc_development,
        'mdns_development_unconfined': args.mdns_development,
        'assets_development_photodata_query': args.assets_development,
        'panic_recovery_seconds': 180 if args.panic_recovery else None,
        'panic_test_command': args.panic_test,
        'home_test_command': args.home_test,
        'hid_wire_abi': 6 if args.ios6_hid else 7,
        'input_test_commands': args.input_test,
        'aks_development_state_only': args.aks_development,
        'setup_development_finish': args.setup_dev_finish,
        'mali_v2': args.mali_v2,
        'display_zc': args.display_zc,
        'periph_diag_bind': args.periph_diag_bind,
        'parent_bootstrap': args.parent_bootstrap,
        'als_live': args.als_live,
        'haptic_live': args.haptic_live,
        'sensors_live': args.sensors_live,
        'audio_live': args.audio_live,
        'mfc_live': args.mfc_live,
        'wdt_live': args.wdt_live,
        'cpu_1200': args.cpu_1200,
        'l2_cache': args.l2_cache,
        'sandbox_dev': args.sandbox_dev,
        'canvas_320': args.canvas_320,
        'display_scale': effective_display_scale,
        'retina_720': args.retina_720,
        'retina_640': args.retina_640,
        'mali_267': args.mali_267,
        'mali_gl_shim': args.mali_gl_shim,
        'smp_stage': args.smp_stage,
        'root_status_protocol': b'OK root=NO_ROOT' in raw_data,
        'internal_emmc_root':bool(emmc_contract),
        'internal_emmc_contract':{'profile_path':str(args.emmc_root_profile.resolve().relative_to(loader.parent)),
            'sha256':hashlib.sha256(emmc_contract).hexdigest(),'pair_manifest_sha256':emmc_manifest['record']['pair_manifest_sha256'],
            'runtime_hash_scope':'Current CID/GPT/PIT and stable HFS volume IDs; full image SHA is deployment evidence',
            'hardware_tested':False,'deployment_authorized':False} if emmc_contract else None,
        'diagnostic_control_bootargs_only': args.control_bootargs_only,
        'control_tag': sha(kernel)[:16] if args.control else None,
        'memory': {'load_pa':hex(0x40001000),'raw_end':hex(raw_end),
            'device_tree_pa':hex(dt_pa),'payload_staging_pa':hex(sym['__payload_start'])},
        'checks': ['zImage header/end/8MiB limit','exact embedded LZ4 block',
            'Python and production C decoder match raw Mach-O','ASan/UBSan malformed blocks',
            'iOS6 bootarg and distinct USB serial','tar contains exactly zImage'],
        'artifacts': {name:{'bytes':(output/name).stat().st_size,'sha256':sha(output/name)} for name in names}}
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({'result':'PASS package checks','output':str(output),
        'zImage_bytes':len(data),'tar_sha256':sha(archive),'kernel':identity},indent=2))


if __name__ == '__main__':
    main()

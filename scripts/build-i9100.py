#!/usr/bin/env python3
"""Build sibling XNU and uniLoader GT-I9100 sources into a raw zImage."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tarfile
import uuid


def run(*command, cwd):
    print('+', ' '.join(map(str, command)), flush=True)
    subprocess.run(list(map(str, command)), cwd=cwd, check=True)


def git_head(path):
    try:
        head = subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],stderr=subprocess.DEVNULL).decode().strip()
        dirty = bool(subprocess.check_output(['git','-C',str(path),'status','--porcelain']))
        return {'commit':head,'dirty':dirty}
    except subprocess.CalledProcessError:
        return {'commit':None,'dirty':True}


def kernel_identity(kernel):
    data = kernel.read_bytes()
    if struct.unpack_from('<I', data)[0] != 0xfeedface:
        raise ValueError('Expected 32-bit Mach-O kernel')
    result = {}
    cursor = 28
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, size = struct.unpack_from('<II', data, cursor)
        if size < 8 or cursor + size > len(data):
            raise ValueError('Invalid Mach-O load command')
        if command == 0x1b:
            result['uuid'] = str(uuid.UUID(bytes=data[cursor+8:cursor+24])).upper()
        if command == 5:
            result['entry_vm'] = hex(struct.unpack_from('<I', data, cursor+16+15*4)[0])
        cursor += size
    if set(result) != {'uuid', 'entry_vm'}:
        raise ValueError('Kernel has no UUID or LC_UNIXTHREAD entry')
    return result


def resolve_build_switches(args, parser):
    if args.retina_720 and args.retina_640:
        parser.error('--retina-720 and --retina-640 are mutually exclusive')
    if args.retina_720 and args.canvas_320:
        parser.error('--retina-720 and --canvas-320 are mutually exclusive')
    if args.retina_640 and args.canvas_320:
        parser.error('--retina-640 and --canvas-320 are mutually exclusive')
    if (args.retina_720 or args.retina_640) and args.display_scale == 1:
        parser.error('--retina-720/--retina-640 conflict with --display-scale 1')
    effective_display_scale = 2 if (args.retina_720 or args.retina_640) else (
        args.display_scale if args.display_scale is not None else 1)
    extra_tokens = [tok for tok in args.extra_cmdline.split() if tok]
    if args.canvas_320:
        extra_tokens.append('i9100canvas320=1')
    if args.retina_720:
        extra_tokens.append('i9100uicanvas=720')
    if args.retina_640:
        extra_tokens.append('i9100uicanvas=640')
    if args.mali_267:
        extra_tokens.append('i9100mali267=1')
    if getattr(args, 'mali_gl_shim', False):
        extra_tokens.append('mali_gl_shim=1')
    if getattr(args, 'display_zc', False):
        extra_tokens.append('display_zc=1')
    smp_stage = getattr(args, 'smp_stage', 0) or 0
    if smp_stage not in (0, 1, 2, 3, 4):
        parser.error('--smp-stage must be 1, 2, 3, or 4')
    if smp_stage:
        extra_tokens.append(f'i9100smp={smp_stage}')
    return effective_display_scale, ' '.join(extra_tokens)


def main():
    loader = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--xnu', type=Path, default=loader.parent/'xnu-S2I9100')
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--skip-kernel', action='store_true')
    parser.add_argument('--extra-cmdline', default='')
    parser.add_argument('--display-scale', type=int, choices=(1, 2), default=None,
                        help='DeviceTree /chosen/display-scale uint32 value (1 or 2; default 1, auto 2 with --retina-720/--retina-640)')
    parser.add_argument('--canvas-320', action='store_true', help='Append i9100canvas320=1 to boot-args (mutually exclusive with --retina-720/--retina-640)')
    parser.add_argument('--retina-720', action='store_true', help='Set display-scale=2 and append i9100uicanvas=720 to boot-args')
    parser.add_argument('--retina-640', action='store_true', help='Set display-scale=2 and append i9100uicanvas=640 to boot-args')
    parser.add_argument('--mali-267', action='store_true', help='Append i9100mali267=1 to boot-args (default off)')
    parser.add_argument('--mali-gl-shim', action='store_true', help='Append mali_gl_shim=1 to boot-args (default off)')
    parser.add_argument('--display-zc', action='store_true', help='Append display_zc=1 to boot-args (default off)')
    parser.add_argument('--smp-stage', type=int, choices=(1, 2, 3, 4), default=0,
                        help='Append i9100smp=1, i9100smp=2, i9100smp=3, or i9100smp=4 to boot-args (default 0/off)')
    parser.add_argument('--archives', action='store_true', help='Also create boot.img and Odin tar archives')
    args = parser.parse_args()
    effective_display_scale, effective_extra_cmdline = resolve_build_switches(args, parser)
    xnu = args.xnu.resolve()
    if args.jobs < 1 or not (xnu/'osfmk/arm/pmap.c').is_file():
        parser.error('Provide the XNU source directory and a positive job count')
    if any(c in args.extra_cmdline for c in '\n\r"\\') or not args.extra_cmdline.isascii():
        parser.error('Extra command line must be single-line ASCII without quotes or backslashes')
    if sys.platform not in ('darwin', 'linux'):
        parser.error('This build recipe supports macOS and Linux hosts')
    prefix = os.environ.get('I9100_CROSS_COMPILE','arm-none-eabi-')
    for tool in ('make', prefix+'gcc', prefix+'objcopy'):
        if not shutil.which(tool):
            parser.error(f'Required tool not found: {tool}')
    if not args.skip_kernel:
        run('make', '-C', xnu, 'TARGET_CONFIGS=RELEASE ARM EXYNOS4210_I9100', f'-j{args.jobs}', cwd=loader)
    kernel = xnu/'BUILD/obj/RELEASE_ARM_EXYNOS4210_I9100/mach_kernel'
    symbols = kernel.with_name('mach_kernel.sys')
    assym = kernel.parent/'osfmk/RELEASE/assym.s'
    for needed in (kernel, symbols, assym):
        if not needed.is_file():
            parser.error(f'Kernel or matching symbols missing: {needed}')
    identity = kernel_identity(kernel)
    if kernel_identity(symbols) != identity:
        parser.error('Kernel and unstripped symbols have different identities')
    helpers = loader/'scripts/i9100'
    run(sys.executable, helpers/'mkraw.py', kernel, loader/'blob/Image', cwd=loader)
    run(sys.executable, helpers/'prepare-payloads.py',
        '--display-scale', str(effective_display_scale), loader/'blob', cwd=loader)
    run('make', 'ARCH=arm', f'CROSS_COMPILE={prefix}', 'i9100_defconfig', cwd=loader)
    cfg = loader/'.config'
    if effective_extra_cmdline:
        lines = cfg.read_text().splitlines()
        lines = [line[:-1]+' '+effective_extra_cmdline+'"' if line.startswith('CONFIG_XNU_CMDLINE=') else line for line in lines]
        cfg.write_text('\n'.join(lines)+'\n')
    # start.S includes the blobs with .incbin; force their assembly after generation.
    (loader/'arch/arm/start.S').touch()
    run('make', 'ARCH=arm', f'CROSS_COMPILE={prefix}', f'-j{args.jobs}', cwd=loader)
    out = loader/'out'
    out.mkdir(exist_ok=True)
    shutil.copy2(loader/'uniLoader', out/'zImage')
    shutil.copy2(symbols, out/'mach_kernel.sys')
    shutil.copy2(assym, out/'assym.s')
    names = ['zImage', 'mach_kernel.sys', 'assym.s']
    if args.archives:
        run(sys.executable, helpers/'mkbootimg.py', out/'zImage', out/'boot.img', cwd=loader)
        for archive, image in [('zImage.tar','zImage'),('boot.tar','boot.img')]:
            with tarfile.open(out/archive, 'w', format=tarfile.USTAR_FORMAT) as tf:
                tf.add(out/image, arcname=image)
        names += ['boot.img', 'zImage.tar', 'boot.tar']
    manifest = {'xnu':git_head(xnu), 'uniloader':git_head(loader),
                'kernel':identity,'extra_cmdline':effective_extra_cmdline,
                'display_scale':effective_display_scale,'canvas_320':args.canvas_320,
                'retina_720':args.retina_720,'retina_640':args.retina_640,
                'mali_267':args.mali_267,'mali_gl_shim':args.mali_gl_shim,
                'display_zc':args.display_zc,'smp_stage':args.smp_stage,'artifacts':{}}
    for name in names:
        data = (out/name).read_bytes()
        manifest['artifacts'][name] = {'size':len(data),'sha256':hashlib.sha256(data).hexdigest()}
    for repo in (xnu, loader):
        source_manifest = repo/'SOURCE_MANIFEST.json'
        if source_manifest.is_file():
            manifest[repo.name]['source_manifest_sha256'] = hashlib.sha256(source_manifest.read_bytes()).hexdigest()
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(f'Raw image, matching symbols and manifest: {out}')


if __name__ == '__main__':
    main()

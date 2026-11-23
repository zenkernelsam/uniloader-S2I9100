#!/usr/bin/env python3
"""Read original Settings controllers and specifiers on one verified CDC owner.

No Objective-C calls or memory writes. Optional original UI input opens Settings
and its wallpaper row. Live ivar offsets account for superclass size changes.
"""
import argparse, importlib.util, json, struct, time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value

ui = module('preferences_owner', 'ui-session.py')
app = module('preferences_application', 'inspect-ui-app.py')
b = ui.b

def capture(session, kernel, symbols, output, layout):
    strings = module('preferences_cache_strings', 'inspect-ui-hierarchy.py')
    with strings.OriginalStrings() as cache:
        return _capture(session, kernel, symbols, output, layout, cache)

def _capture(session, kernel, symbols, output, layout, cache):
    before = output / 'application'; before.mkdir()
    state = app.capture(session, kernel, symbols, 'Preferences', layout, before, flags_only=True)
    task = int(state['task'], 16); mapva = int(state['map'], 16)
    user = kernel.user_pmap(int(state['pmap'], 16))
    original = module('preferences_original', 'objc-image.py').MachImage(
        b.o.ROOT/'research/ios6-settings-reference-20261121-1050/Preferences',
        '6e85e1695dae3b05af77dd6d68c08899')
    dyld_at, dyld_size = struct.unpack('<2I', kernel.read(task+0x210, 8))
    b.o.require(dyld_size >= 84, 'Truncated dyld metadata')
    dyld = struct.unpack('<21I', user.read(dyld_at,84))
    b.o.require(12 <= dyld[0] <= 15 and 0 < dyld[1] <= 512, 'Invalid original dyld image table')
    main_base = struct.unpack('<I', user.read(dyld[2],4))[0]
    mh = struct.unpack('<7I', user.read(main_base,28))
    b.o.require(mh[:2] == (0xfeedface,12) and 0 < mh[4] <= 128 and mh[5] <= 16384,
                'Original Settings header absent or unbounded')
    header = user.read(main_base,28+mh[5])
    at = 28; uuid = None
    for _ in range(struct.unpack_from('<I',header,16)[0]):
        b.o.require(at <= len(header)-8, 'Settings load commands outside header')
        command, size = struct.unpack_from('<2I',header,at)
        b.o.require(8 <= size <= len(header)-at, 'Unbounded Settings load command')
        if command == 27: uuid = header[at+8:at+24].hex()
        at += size
    b.o.require(uuid == original.uuid, 'Live Settings UUID differs from original reference')
    main_slide = main_base-original.base
    result = dict(tag=symbols.tag, pid=state['pid'], task=state['task'],
                  sequential=True, target_memory_writes=False, objects={}, classes={})
    def save(): (output / 'controllers.json').write_text(json.dumps(result, indent=2)+'\n')
    def read(address, size):
        b.o.require(4096 <= address <= 0x40000000-size and 0 < size <= 4096,
                    'Object outside bounded user space')
        return user.read(address, size)
    def word(address): return struct.unpack('<I', read(address, 4))[0]
    def text(address):
        try:
            return original.string(address-main_slide,limit=192) if address < 0x30000000 else cache.string(address-int(state['slide'],16))
        except ValueError: pass
        try:
            return read(address, min(192, 4096-(address & 4095))).split(b'\0')[0].decode('utf8', 'replace')
        except b.m.MappingError:
            # Only immutable names may use the UUID-checked original image.
            # Runtime offsets and object fields always come from live memory.
            return original.string(address-main_slide,limit=192)
    def classinfo(address):
        key = hex(address)
        if key in result['classes']: return result['classes'][key]
        data = word(address+16) & ~3
        ro = word(data+8) if word(data) & 0x80000000 else data
        header = struct.unpack('<10I', read(ro, 40))
        b.o.require(4 <= header[2] <= 4096, 'Unknown original instance size')
        fields = []; ivars = header[7]
        if ivars:
            step, count = struct.unpack('<2I', read(ivars, 8))
            b.o.require(step == 20 and count <= 96, 'Unknown runtime ivar list')
            rows = read(ivars+8, step*count) if count else b''
            for index in range(count):
                pointer, name, types, _, size = struct.unpack_from('<5I', rows, index*step)
                if not pointer: continue
                name = text(name)
                if name not in {'_controller','_window','_rootListController','_childViewControllers',
                                '_specifiers','_specifiersByID','_groups','_bundlesLoaded',
                                '_showingSetupController','_bundleControllers','_specifierID',
                                '_isLocked','_settingsWasResigned','_name','detailControllerClass',
                                '_controllerLoadAction','_properties','_parentController','_rootController',
                                '_rootViewController','_actionSheet','_alertView','cellType','target',
                                '_categoryController','_specifier','_lastMouseDownView','_navigationControllerFlags'}:
                    continue
                fields.append(dict(name=name, offset=word(pointer), size=size))
        value = dict(address=key, name=text(header[4]), size=header[2],
                     superclass=word(address+4), fields=fields)
        result['classes'][key] = value
        return value
    def objectinfo(address):
        key = hex(address)
        if key in result['objects']: return result['objects'][key]
        c = classinfo(word(address)); raw = read(address, c['size'])
        (output / f'object-{address:08x}.bin').write_bytes(raw)
        value = dict(address=key, name=c['name'], size=c['size'], fields={}, chain=[])
        result['objects'][key] = value
        for _ in range(16):
            value['chain'].append(c['name'])
            for field in c['fields']:
                at, size = field['offset'], field['size']
                if at+size <= len(raw) and 0 < size <= 8:
                    value['fields'][field['name']] = dict(field, value=int.from_bytes(raw[at:at+size], 'little'))
            if not c['superclass']: break
            c = classinfo(c['superclass'])
        else: raise ValueError('Runtime superclass depth exceeded')
        save(); return value
    def array(address):
        if not address: return []
        c = classinfo(word(address)); raw = read(address, 24)
        count = struct.unpack_from('<I', raw, 4)[0]
        b.o.require(count <= 64, 'Controller/specifier array exceeds bound')
        if c['name'] == '__NSArrayI':
            values = list(struct.unpack('<'+'I'*count, read(address+8, count*4))) if count else []
        elif c['name'] == '__NSArrayM':
            capacity, offset, _, pointer = struct.unpack_from('<4I', raw, 8)
            capacity >>= 2; offset >>= 2
            b.o.require(count <= capacity <= 256 and (offset < capacity or not count), 'Mutable array geometry changed')
            data = read(pointer, capacity*4) if count else b''
            values = [struct.unpack_from('<I', data, ((offset+i)%capacity)*4)[0] for i in range(count)]
        else: raise ValueError('Unsupported array '+c['name'])
        b.o.require(read(address,24) == raw, 'Array changed during capture')
        return values
    def field(obj, name): return obj['fields'].get(name, {}).get('value', 0)
    delegate = objectinfo(state['ivars']['_delegate']); result['delegate'] = delegate['address']
    b.o.require(delegate['name'] == 'PreferencesAppController', 'Wrong original Settings delegate')
    window = objectinfo(field(delegate, '_window')); result['window'] = window['address']
    last_hit = field(window,'_lastMouseDownView')
    if last_hit:
        result['last_hit_view'] = objectinfo(last_hit)['address']
    root = objectinfo(field(delegate, '_controller')); result['root_controller'] = root['address']
    nodes = [root]
    children = array(field(root, '_childViewControllers'))
    result['navigation_children'] = [hex(x) for x in children]
    for address in children: nodes.append(objectinfo(address))
    rootlist = field(root, '_rootListController')
    if rootlist and all(x['address'] != hex(rootlist) for x in nodes): nodes.append(objectinfo(rootlist))
    for node in nodes:
        specifiers = array(field(node, '_specifiers'))
        node['specifiers'] = []
        for address in specifiers:
            spec = objectinfo(address)
            if 'PSSpecifier' not in spec['chain']: raise ValueError('Non-specifier array member')
            name = field(spec, '_name')
            if name:
                raw = read(name, 64); (output/f'name-{address:08x}.bin').write_bytes(raw)
                # Retain bounded representation; do not guess CFString flags.
                spec['name_object'] = dict(address=hex(name), bytes=raw.hex())
                if b'Brightness & Wallpaper' in raw:
                    props = field(spec,'_properties')
                    data = read(props,128); (output/'wallpaper-properties.bin').write_bytes(data)
                    result['wallpaper_properties'] = dict(address=hex(props),bytes=data.hex())
            node['specifiers'].append(hex(address))
            save()
    _, after = session.command('ports Preferences'); (output/'ports-after.txt').write_bytes(after)
    b.o.require(app.identity(after) == (state['pid'], task) and kernel.u32(task+0x18) == mapva,
                'Settings replaced during capture')
    save(); return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--open-settings', '--open-wallpaper', dest='open_wallpaper', action='store_true')
    parser.add_argument('--row', choices=('wallpaper','general'), default='wallpaper')
    args = parser.parse_args()
    symbols = b.m.Symbols(b.o.confined(args.kernel, b.f.REPO/'out'))
    out = b.o.confined(args.output, b.f.REPO/'out'); b.o.require(not out.exists(), 'Fresh evidence required')
    layout = json.loads((b.o.ROOT/'research/ios6-alert-dismiss-20261117-0200/ui-runtime-layout.json').read_text())
    profile = json.loads((b.o.OUT/'inventory-20261106-211114-download-profile.json').read_text())
    with b.o.host_lock():
        device = b.o.cdc(b.o.Host().inventory())
        b.o.require(device and device['service'].lower() == 'usbser' and
                    b.o.normalize_location(device['location']) == profile['location'], 'Approved CDC absent')
        out.mkdir(parents=True)
        with (out/'events.jsonl').open('x', encoding='utf8') as events, (out/'received.bin').open('xb') as stream:
            def record(phase, **kw):
                row = dict(time=datetime.now(timezone.utc).isoformat(), phase=phase, **kw)
                events.write(json.dumps(row)+'\n'); events.flush()
                if phase in ('OPEN_OK','DTR_OK','DONE','STOP','CLOSED'): print(json.dumps(row), flush=True)
            transport = None
            try:
                transport = b.f.WinTransport(device['port'], record)
                session = ui.OwnerSession(transport, symbols.tag, record, stream, timeout=20,
                                          seconds=360, allow_input_test=args.open_wallpaper)
                session.handshake(); kernel = b.m.Kernel(session, symbols)
                answer, _ = session.command('panic-status')
                b.o.require(answer == 'OK panic=0 seconds=00000000', 'Panic active')
                if args.open_wallpaper:
                    if ui.wake_status(kernel, symbols)['blanked']:
                        ui.wake_swipe(session, kernel, symbols, dict(xy=[95,730,360,730], ms=600), record)
                    ui.input_task(session,kernel,symbols,dict(action='home',ms=200)); time.sleep(.8)
                    for xy in ([300,470],[220,480 if args.row=='general' else 600]):
                        ui.input_task(session,kernel,symbols,dict(action='tap',xy=xy,ms=200)); time.sleep(1)
                result = capture(session, kernel, symbols, out, layout)
                target = out/'frame'; target.mkdir()
                result['frame'] = b.frame.capture_frame(kernel,symbols,target,device,32768,record)
                (out/'controllers.json').write_text(json.dumps(result,indent=2)+'\n')
                record('DONE', pid=result['pid'], objects=len(result['objects']))
            except BaseException as error:
                record('STOP',error=str(error),retry=False); raise
            finally:
                if transport: transport.close(); record('CLOSED')

if __name__ == '__main__': main()

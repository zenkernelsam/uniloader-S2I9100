#!/usr/bin/env python3
"""Read original Settings controllers and specifiers on one verified CDC owner.

No Objective-C calls or memory writes. Optional original UI input opens Settings
and its wallpaper row. Live ivar offsets account for superclass size changes.
"""
import argparse, hashlib, importlib.util, json, struct, time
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

def decode_assets_queries(raw,first_failure,before,after,first_before=None,first_after=None):
    b.o.require(len(raw)==4*(4+16*80) and len(first_failure)==320,'Query snapshot size differs')
    version,capacity,stride,sequence=struct.unpack_from('<4I',raw)
    b.o.require((version,capacity,stride)==(1,16,80),'Unknown assets query schema')
    def row(data,offset=0):
        w=struct.unpack_from('<80I',data,offset)
        if not w[0]:return None
        b.o.require(w[10]==1 and w[5]==2 and not w[15]&~15,'Malformed assets query row')
        b.o.require(w[78]<=64 and w[79]<=128,'Query string copy bound differs')
        b.o.require(not w[15]&14 or w[15]&1,'Decoded query fields require copied ABI')
        b.o.require(not w[15]&1 or not w[11],'ABI success conflicts with copy error')
        b.o.require(not w[15]&2 or not w[12],'Operation success conflicts with copy error')
        b.o.require(not w[15]&4 or not w[13],'Path success conflicts with copy error')
        b.o.require(not w[15]&8 or not w[14],'Decision success conflicts with copy error')
        for mask,lo,hi,maximum,length_index in ((2,112,176,64,78),(4,176,304,128,79)):
            if w[15]&mask:
                copied=w[length_index];field=data[offset+lo:offset+hi]
                b.o.require(0<copied<=maximum and field[copied-1]==0 and b'\0' not in field[:copied-1],
                            'Query successful string length/terminator differs')
        names=('sequence','pid','idversion','task','thread','stage','error','result','pc','lr','version',
               'abi_copy_error','operation_copy_error','path_copy_error','decision_copy_error','validity')
        value=dict(zip(names,w[:16]))
        value['arguments_u64']=[w[16+n*2]|w[17+n*2]<<32 for n in range(6)]
        value['operation']=data[offset+112:offset+176].split(b'\0')[0].decode('utf8','replace') if w[15]&2 else None
        value['path']=data[offset+176:offset+304].split(b'\0')[0].decode('utf8','replace') if w[15]&4 else None
        value['decision']=w[76]|w[77]<<32 if w[15]&8 else None
        b.o.require(not w[6] or value['decision'] is None,'Failed query cannot publish a decision')
        return value
    rows=[]
    for n in range(16):
        value=row(raw,16+n*320)
        if value and max(1,sequence-15)<=value['sequence']<=sequence and ((value['sequence']-1)&15)==n:rows.append(value)
    failed=row(first_failure)
    if failed:
        b.o.require(failed['error'] and failed['operation']=='file-write-data' and
                    failed['path'] is not None,'First failure is not a complete failed write query')
    return dict(available=True,sequence_before=before,sequence=sequence,sequence_after=after,
                stable=before==sequence==after,rows=sorted(rows,key=lambda r:r['sequence']),
                first_failed_write=failed,
                first_failure_stable=(first_before is not None and first_after is not None and
                                      first_before==first_after==struct.unpack_from('<I',first_failure)[0]),
                limit='Original operation2 ABI/path/results, sequential bounded observations; no permission change')

def assets_snapshot(kernel,symbols,output,label):
    if '_i9100_assets_diag' not in symbols.values:return dict(available=False)
    address=symbols['_i9100_assets_diag'];before=kernel.u32(address+12)
    raw=kernel.read(address,(4+64*48)*4);after=kernel.u32(address+12)
    version,capacity,stride,sequence=struct.unpack_from('<4I',raw)
    b.o.require((version,capacity,stride)==(1,64,48),'Unknown assets observer schema')
    (output/(label+'.bin')).write_bytes(raw)
    def decode(data,offset=0):
        w=struct.unpack_from('<48I',data,offset)
        if not w[0]:return None
        b.o.require(w[15]==1 and w[6] in (1,2),'Unknown assets observation row')
        names=('sequence','pid','idversion','task','thread','syscall','stage','error','result','pc','lr','extra','child_pid','copy_error','argument_error','version')
        r=dict(zip(names,w[:16]))
        for name,start,length in (('name',64,16),('policy',80,32),('path_or_stderr',112,80)):
            r[name]=data[offset+start:offset+start+length].split(b'\0')[0].decode('utf8','replace')
        return r
    rows=[]
    for index in range(64):
        r=decode(raw,16+index*192)
        if r and max(1,sequence-63)<=r['sequence']<=sequence and ((r['sequence']-1)&63)==index:rows.append(r)
    failure=kernel.read(symbols['_i9100_assets_first_failure'],192)
    (output/(label+'-first-failure.bin')).write_bytes(failure)
    result=dict(available=True,sequence_before=before,sequence=sequence,sequence_after=after,
                stable=before==sequence==after,rows=sorted(rows,key=lambda r:r['sequence']),first_failure=decode(failure))
    if '_i9100_assets_query_diag' in symbols.values:
        qa=symbols['_i9100_assets_query_diag'];qb=kernel.u32(qa+12)
        query=kernel.read(qa,4*(4+16*80));qe=kernel.u32(qa+12)
        fa=symbols['_i9100_assets_query_first_failure'];fb=kernel.u32(fa)
        failed=kernel.read(fa,320);fe=kernel.u32(fa)
        (output/(label+'-queries.bin')).write_bytes(query)
        (output/(label+'-query-first-failure.bin')).write_bytes(failed)
        result['sandbox_queries']=decode_assets_queries(query,failed,qb,qe,fb,fe)
    if '_i9100_assets_abort_diag' in symbols.values:
        at=symbols['_i9100_assets_abort_diag'];first=kernel.u32(at+4)
        data=kernel.read(at,(4+17+256)*4)
        trace=kernel.read(symbols['_i9100_assets_abort_trace'],116)
        last=kernel.u32(at+4);head=struct.unpack_from('<4I',data)
        b.o.require(head[0]==1 and head[1] in (0,1) and head[3] in (0,1024),'Unknown assets abort schema')
        (output/(label+'-abort.bin')).write_bytes(data)
        (output/(label+'-abort-trace.bin')).write_bytes(trace)
        w=struct.unpack('<29I',trace);b.o.require(w[6]<=16,'Abort frame count outside bound')
        result['abort']=dict(published=head[1],stable=first==head[1]==last,
            copy_error=head[2],stack_bytes=head[3],pid=w[0],task=hex(w[1]),pc=hex(w[2]),lr=hex(w[3]),
            sp=hex(w[4]),fp=hex(w[5]),frame_error=w[7],frames=[hex(x) for x in w[8:8+w[6]]],
            registers=dict(zip([f'r{i}' for i in range(13)]+['sp','lr','pc','cpsr'],
                [hex(x) for x in struct.unpack_from('<17I',data,16)])))
    if '_i9100_assets_exception_diag' in symbols.values:
        at=symbols['_i9100_assets_exception_diag'];first=kernel.u32(at+4)
        data=kernel.read(at,240*4);last=kernel.u32(at+4);w=struct.unpack('<240I',data)
        b.o.require(w[0]==1 and w[1] in (0,1) and w[8]<=254 and w[9]<=510,'Unknown assets exception snapshot')
        (output/(label+'-exception.bin')).write_bytes(data)
        def text(offset,n,encoding):
            raw=data[offset*4:offset*4+n]
            return raw.decode('utf-8' if encoding==1 else 'utf-16le','replace') if n and encoding in (1,2) else None
        result['exception']=dict(published=w[1],stable=first==w[1]==last,stage_error=w[2],
            wrapper=hex(w[3]),adjusted=hex(w[4]),object=hex(w[5]),name_pointer=hex(w[6]),reason_pointer=hex(w[7]),
            name_error=w[12],reason_error=w[13],name=text(48,w[8],w[10]),reason=text(112,w[9],w[11]),
            objc_frame=hex(w[15]))
    (output/(label+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    return result

def verify_home_tile(frame,reference,symbols,output,reference_build=None,frame_dir=None,require_match=True):
    reference=b.o.confined(reference,b.f.REPO/'out')
    old=json.loads(reference.read_text())
    b.o.require(old['tag']==(reference_build or symbols.tag) and frame['tag']==symbols.tag,'Home reference BUILD differs')
    for item in (old,frame):
        b.o.require((item['width'],item['height'],item['stride'],item['format'])==
                    (480,800,1920,'BGRX32'),'Home tile geometry differs')
    before=(reference.parent/'framebuffer.bin').read_bytes()
    frame_dir=frame_dir or output/'home-frame'
    current=(frame_dir/'framebuffer.bin').read_bytes()
    b.o.require(hashlib.sha256(before).hexdigest()==old['raw_sha256'] and
                hashlib.sha256(current).hexdigest()==frame['raw_sha256'],'Home frame bytes changed')
    def tile(raw):
        return b''.join(raw[y*1920+x*4:y*1920+x*4+3] for y in range(446,500) for x in range(273,327))
    a,c=tile(before),tile(current)
    b.o.require(len(set(a))>=8,'Blank/uniform home reference cannot authorize input')
    result=dict(reference=str(reference),rectangle=[273,446,54,54],
                reference_build=old['tag'],current_build=symbols.tag,visual_only=True,
                reference_sha256=hashlib.sha256(a).hexdigest(),
                current_sha256=hashlib.sha256(c).hexdigest(),matched=a==c)
    (output/'gear-proof.json').write_text(json.dumps(result,indent=2)+'\n')
    (frame_dir/'gear-proof.json').write_text(json.dumps(result,indent=2)+'\n')
    if require_match:b.o.require(result['matched'],'Settings gear tile not at expected location; no app tap sent')
    return result

def wait_application_ready(session,kernel,symbols,layout,output,record):
    deadline = time.monotonic()+60
    for index in range(16):
        b.o.require(time.monotonic() < deadline,'Settings launch deadline expired; row input not sent')
        probe = output/f'launch-{index:02d}'; probe.mkdir()
        try:
            state = app.capture(session,kernel,symbols,'Preferences',layout,probe,flags_only=True)
        except ValueError as error:
            if str(error) not in ('Process missing','UIApplication absent'): raise
            state = None
        ready = bool(state and state['ivars']['_delegate'] >= 4096 and
                     state['flags']['calledNonSuspendedLaunchDelegate'] and
                     not state['flags']['systemIsAnimatingApplicationLifecycleEvent'] and
                     not state['flags']['isSuspended'] and
                     not state['flags']['isSuspendedUnderLock'] and
                     not state['flags']['blockInteractionEvents'])
        b.o.require(time.monotonic() < deadline,'Settings launch deadline expired; row input not sent')
        record('APPLICATION_READY',ready=ready,pid=state['pid'] if state else None)
        if ready: return state
        b.o.require(time.monotonic()+2 < deadline,'Settings launch never became ready; row input not sent')
        time.sleep(2)
    raise TimeoutError('Settings launch probe budget exhausted; row input not sent')

def file_snapshot(kernel, symbols, output, label):
    address = symbols['_i9100_ls_file_diag']
    first = kernel.u32(address)
    raw = kernel.read(address, (1+64*112)*4)
    last = kernel.u32(address)
    (output/(label+'.bin')).write_bytes(raw)
    sequence = struct.unpack_from('<I',raw)[0]; rows = []
    for index in range(64):
        offset = 4+index*448; row = struct.unpack_from('<112I',raw,offset)
        if not row[0] or not max(1,sequence-63) <= row[0] <= sequence: continue
        rows.append(dict(sequence=row[0],pid=row[1],thread=hex(row[2]),syscall=row[3],
                         error=row[4],result=row[5],fd=row[6],flags=hex(row[7]),
                         bytes=row[9],pc=hex(row[12]),lr=hex(row[13]),
                         path=raw[offset+64:offset+256].split(b'\0')[0].decode('utf8','replace'),
                         path2=raw[offset+256:offset+448].split(b'\0')[0].decode('utf8','replace')))
    result = dict(sequence_before=first,sequence=sequence,sequence_after=last,
                  stable=first==sequence==last,rows=sorted(rows,key=lambda x:x['sequence']))
    (output/(label+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    return result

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
    # UIApplicationMain can use a UIApplication subclass without a separate
    # delegate. Retain that actual instance even before setDelegate:self.
    delegate_address = state['ivars']['_delegate'] or int(state['application'],16)
    delegate = objectinfo(delegate_address); result['delegate'] = delegate['address']
    result['delegate_was_nil'] = state['ivars']['_delegate'] == 0
    b.o.require(delegate['name'] == 'PreferencesAppController', 'Wrong original Settings delegate')
    if not field(delegate,'_window') or not field(delegate,'_controller'):
        result['mode'] = 'Settings subclass has not installed its window/controller'
        save(); return result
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
    route=parser.add_mutually_exclusive_group()
    route.add_argument('--from-home',action='store_true',help='Operator has verified the first icon page; do not send Home again')
    route.add_argument('--home-first',action='store_true',help='Operator has verified an app/Spotlight page requiring one Home transition')
    route.add_argument('--previous-page',action='store_true',help='Operator verified the second icon page; swipe right once')
    route.add_argument('--next-page',action='store_true',help='Operator verified Spotlight; swipe left once toward the first icon page')
    parser.add_argument('--gear-reference',type=Path,help='Verified same-BUILD first-page frame result.json')
    parser.add_argument('--gear-reference-build',help='Explicit older BUILD for pixel-only template; never used for memory decoding')
    parser.add_argument('--sleep-wake',action='store_true',help='Qualify one sleep/wake transition before opening the UI')
    parser.add_argument('--wait-home',type=int,choices=range(0,181),default=0,
        help='Bounded frame readiness polling; no application tap until the actual icon is visible')
    parser.add_argument('--row', choices=('wallpaper','general'), default='wallpaper')
    parser.add_argument('--files', action='store_true', help='Retain file observer before and immediately after UI input')
    parser.add_argument('--frame-only',action='store_true',help='Capture UI promptly without the long controller/specifier walk')
    parser.add_argument('--main-stack',action='store_true',help='Retain the current Preferences main-thread stack immediately after input')
    parser.add_argument('--assets',action='store_true',help='Save the scoped assetsd/launcher observer before and after input')
    args = parser.parse_args()
    if args.open_wallpaper and not (args.from_home or args.home_first or args.previous_page or args.next_page):
        parser.error('Verify current page and select --from-home, --home-first or --previous-page before UI input')
    if args.open_wallpaper and not args.gear_reference:
        parser.error('UI input requires --gear-reference for the actual Settings icon')
    if args.gear_reference_build and (len(args.gear_reference_build)!=16 or any(c not in '0123456789abcdef' for c in args.gear_reference_build)):
        parser.error('Explicit visual reference build must be 16 lowercase hex')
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
                                          seconds=600 if args.wait_home else 360, allow_input_test=args.open_wallpaper)
                session.handshake(); kernel = b.m.Kernel(session, symbols)
                answer, _ = session.command('panic-status')
                b.o.require(answer == 'OK panic=0 seconds=00000000', 'Panic active')
                if args.files: file_snapshot(kernel,symbols,out,'files-before')
                if args.assets: assets_snapshot(kernel,symbols,out,'assets-before')
                if args.open_wallpaper:
                    if args.sleep_wake and not ui.wake_status(kernel,symbols)['blanked']:
                        ui.input_task(session,kernel,symbols,dict(action='power',ms=200))
                        b.o.require(ui.wake_status(kernel,symbols)['blanked']==1,'Sleep transition absent; no UI input')
                    did_wake=False
                    if ui.wake_status(kernel, symbols)['blanked']:
                        ui.wake_swipe(session, kernel, symbols, dict(xy=[95,730,360,730], ms=600), record)
                        did_wake=True
                    if args.home_first:
                        ui.input_task(session,kernel,symbols,dict(action='home',ms=200)); time.sleep(3)
                    elif args.previous_page:
                        ui.input_task(session,kernel,symbols,dict(action='swipe',xy=[70,300,420,300],ms=600)); time.sleep(1)
                    elif args.next_page:
                        ui.input_task(session,kernel,symbols,dict(action='swipe',xy=[420,300,70,300],ms=600)); time.sleep(1)
                    end=time.monotonic()+args.wait_home
                    for index in range(7):
                        frame_dir=out/('home-frame' if index==0 else f'home-frame-{index:02d}');frame_dir.mkdir()
                        home=b.frame.capture_frame(kernel,symbols,frame_dir,device,32768,record)
                        if args.wait_home:b.o.require(time.monotonic()<end,'Home readiness deadline expired; no app tap sent')
                        proof=verify_home_tile(home,args.gear_reference,symbols,out,args.gear_reference_build,
                            frame_dir,require_match=not args.wait_home)
                        record('HOME_READY',matched=proof['matched'],attempt=index)
                        if proof['matched']:break
                        b.o.require(time.monotonic()+2<end,'Home readiness deadline expired; no app tap sent')
                        if not did_wake and ui.wake_status(kernel,symbols)['blanked']:
                            ui.wake_swipe(session,kernel,symbols,dict(xy=[95,730,360,730],ms=600),record)
                            did_wake=True
                        time.sleep(2)
                    else:raise TimeoutError('Home readiness probe limit exhausted; no app tap sent')
                    ui.input_task(session,kernel,symbols,dict(action='tap',xy=[300,470],ms=200))
                    # A queued tap does not mean the cold app is interactive.
                    # Observe successful startup before sending the next tap.
                    wait_application_ready(session,kernel,symbols,layout,out,record)
                    ui.input_task(session,kernel,symbols,dict(action='tap',
                        xy=[220,480 if args.row=='general' else 600],ms=200)); time.sleep(1)
                if args.files: file_snapshot(kernel,symbols,out,'files-after')
                if args.assets: assets_snapshot(kernel,symbols,out,'assets-after')
                if args.main_stack:
                    stack=b.stack.capture_process(session,kernel,'Preferences',out,b.m,True,1,True)
                    (out/'stacks.json').write_text(json.dumps(dict(tag=symbols.tag,processes=[stack]),indent=2)+'\n')
                if args.frame_only:
                    result=dict(tag=symbols.tag,pid=None,mode='Frame and optional file observer; no controller walk',objects={})
                else:
                    result = capture(session, kernel, symbols, out, layout)
                target = out/'frame'; target.mkdir()
                result['frame'] = b.frame.capture_frame(kernel,symbols,target,device,32768,record)
                if args.assets: result['assets_final']=assets_snapshot(kernel,symbols,out,'assets-final')
                (out/'controllers.json').write_text(json.dumps(result,indent=2)+'\n')
                record('DONE', pid=result['pid'], objects=len(result['objects']))
            except BaseException as error:
                record('STOP',error=str(error),retry=False); raise
            finally:
                if transport: transport.close(); record('CLOSED')

if __name__ == '__main__': main()

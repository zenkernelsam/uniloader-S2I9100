#!/usr/bin/env python3
"""Read the current SpringBoard lock objects on one verified handle.

The singleton instruction and runtime class/ivar metadata are validated before
member reads. This saves sequential evidence, never calls an Objective-C method
or changes device memory. Process replacement ends the collection.
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
import math
from pathlib import Path
import re
import struct

HERE=Path(__file__).resolve().parent
def module(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

def main():
    boot=module('lock_boot','capture-boot-snapshot.py');f,m,o=boot.f,boot.m,boot.o
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=o.confined(args.output,f.REPO/'out')
    o.require(not out.exists(),'Fresh evidence directory required')
    symbols=m.Symbols(o.confined(args.kernel,f.REPO/'out'))
    profile=json.loads((o.OUT/'inventory-20261106-211114-download-profile.json').read_text())
    with o.host_lock():
        device=o.cdc(o.Host().inventory())
        o.require(device and device['service'].lower()=='usbser' and
                  o.normalize_location(device['location'])==profile['location'],'Approved CDC absent')
        out.mkdir(parents=True)
        with (out/'events.jsonl').open('x',encoding='utf-8') as events:
            def record(phase,**fields):
                row=dict(time=datetime.now(timezone.utc).isoformat(),phase=phase,**fields)
                events.write(json.dumps(row)+'\n');events.flush()
                if phase in ('OPEN_OK','DTR_OK','OBJECT_SAVED','CLOSED','STOP','DONE'):print(json.dumps(row),flush=True)
            result=dict(tag=symbols.tag,snapshot='sequential runtime object reads; not atomic',objects={},identity_stable=False)
            def save(): (out/'results.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
            try:
                with boot.open_session(device,symbols.tag,out,record,180) as session:
                    answer,_=session.command('panic-status')
                    o.require(answer=='OK panic=0 seconds=00000000','Panic active')
                    _,before=session.command('threads SpringBoard');(out/'threads-before.txt').write_bytes(before)
                    identity=re.search(rb'proc\s+(\d+)\s+',before);threads=re.findall(rb'\bthr=(0x[0-9a-f]+)',before)
                    o.require(identity and threads,'SpringBoard absent')
                    pid=int(identity[1]);kernel=m.Kernel(session,symbols)
                    task=kernel.u32(int(threads[0],16)+0x3a0)
                    user=kernel.user_pmap(kernel.u32(kernel.u32(task+0x18)+0x2c))
                    pages={}
                    def read(at,size):
                        o.require(4096<=at<at+size<=0x40000000 and 0<size<=8192,'Bounded user object required')
                        data=bytearray()
                        while size:
                            page=at&~4095;offset=at&4095;n=min(size,4096-offset)
                            if page not in pages:
                                pages[page]=user.read(page,4096)
                                (out/f'user-{page:08x}.bin').write_bytes(pages[page])
                            data.extend(pages[page][offset:offset+n]);at+=n;size-=n
                        return bytes(data)
                    def word(at):return struct.unpack('<I',read(at,4))[0]
                    def string(at):return read(at,min(160,4096-(at&4095))).split(b'\0')[0].decode('utf-8','replace')
                    dyld_at,dyld_size=struct.unpack('<2I',kernel.read(task+0x210,8))
                    info=struct.unpack('<21I',read(dyld_at,84))
                    o.require(info[0]>=12 and 0<info[1]<=512,'ARM dyld metadata changed')
                    main_base=word(info[2]);o.require(word(main_base)==0xfeedface,'Main image not Mach-O')
                    slide=main_base-4096;code=read(0x3c690+slide,12)
                    # Exact singleton getter: movw3400/movt23/add PC/ldr+4.
                    o.require(code==bytes.fromhex('43f20040c0f2230078444068'),'Singleton getter changed')
                    global_at=0x26faa0+slide;controller=word(global_at)
                    result.update(pid=pid,task=hex(task),main_base=hex(main_base),slide=hex(slide),global_address=hex(global_at))
                    save()
                    def object_fields(label,address):
                        raw=read(address,256);(out/(label+'.bin')).write_bytes(raw)
                        isa=struct.unpack_from('<I',raw)[0];class_bytes=read(isa,32);data=struct.unpack_from('<I',class_bytes,16)[0]&~3
                        # objc class_rw_t has a ro pointer at +8 after runtime
                        # realization; static class_ro_t has flags without bit31.
                        flags=word(data);ro=word(data+8) if flags&0x80000000 else data
                        robytes=read(ro,40);name=string(struct.unpack_from('<I',robytes,16)[0])
                        ivars=struct.unpack_from('<I',robytes,28)[0];fields={}
                        if ivars:
                            entsize,count=struct.unpack('<2I',read(ivars,8))
                            o.require(entsize==20 and count<=96,'Runtime ivar list geometry changed')
                            rows=read(ivars+8,count*entsize)
                            for n in range(count):
                                offsetptr,nameptr,_,_,size=struct.unpack_from('<5I',rows,n*20)
                                offset=word(offsetptr);key=string(nameptr)
                                if offset+max(size,1)<=256:
                                    value=read(address+offset,min(max(size,1),8))
                                    fields[key]=dict(offset=offset,size=size,hex=value.hex(),word=int.from_bytes(value,'little'))
                        value=dict(address=hex(address),isa=hex(isa),class_name=name,ro=hex(ro),fields=fields)
                        result['objects'][label]=value;save();record('OBJECT_SAVED',label=label,address=hex(address),class_name=name)
                        return value,raw
                    def view_geometry(label,address):
                        value=result['objects'].get(label)
                        if value is None:value,_=object_fields(label,address)
                        current_class=int(value['isa'],16);layer_offset=None;chain=[]
                        for depth in range(16):
                            data=word(current_class+16)&~3
                            ro=word(data+8) if word(data)&0x80000000 else data
                            name=string(word(ro+16));chain.append(name)
                            ivars=word(ro+28)
                            if name=='UIView' and ivars:
                                stride,count=struct.unpack('<2I',read(ivars,8))
                                o.require(stride==20 and count<=96,'UIView ivar metadata changed')
                                fields=read(ivars+8,count*stride)
                                for index in range(count):
                                    offsetptr,nameptr,_,_,size=struct.unpack_from('<5I',fields,index*stride)
                                    if string(nameptr)=='_layer':
                                        o.require(size==4,'UIView layer pointer size changed')
                                        layer_offset=word(offsetptr)
                            current_class=word(current_class+4)
                            if not current_class:break
                        else:raise ValueError('View superclass cycle/depth')
                        value['class_chain']=chain
                        o.require(layer_offset is not None and 0<layer_offset<=252,
                                  'Original UIView layer ivar absent')
                        layer=word(address+layer_offset)
                        o.require(layer>=4096 and not layer&3,'Invalid view layer')
                        layer_header=read(layer,32)
                        internal=struct.unpack_from('<I',layer_header,12)[0]
                        o.require(internal>=4096 and not internal&3,'Invalid layer internals')
                        native=read(internal,128)
                        (out/(label+'-layer.bin')).write_bytes(native)
                        geometry=struct.unpack_from('<6d',native,32)
                        o.require(all(math.isfinite(number) and abs(number)<=1e7 for number in geometry),
                                  'Nonfinite lock layer geometry')
                        value['layer']=dict(address=hex(layer),internal=hex(internal),
                            parent=hex(struct.unpack_from('<I',native,8)[0]),
                            position=list(geometry[:2]),bounds=list(geometry[2:]),
                            limit='Raw local position and bounds; global transforms and hit testing unverified')
                        save()
                    ctl,_=object_fields('controller',controller)
                    o.require(ctl['class_name']=='SBAwayController','Wrong singleton class')
                    view=ctl['fields'].get('_awayView',{}).get('word',0)
                    o.require(view>=4096,'Away view absent')
                    value,_=object_fields('away-view',view)
                    lockbar=value['fields'].get('_lockBar',{}).get('word',0)
                    o.require(lockbar>=4096,'Lock bar absent')
                    bar,raw=object_fields('lockbar',lockbar)
                    # Inherited member offsets may be fixed up by Objective-C.
                    # Read the actual superclass ro/ivar list separately.
                    superclass=word(int(bar['isa'],16)+4)
                    data=word(superclass+16)&~3;ro=word(data+8) if word(data)&0x80000000 else data
                    ivars=word(ro+28);entsize,count=struct.unpack('<2I',read(ivars,8))
                    o.require(entsize==20 and count<=64,'Lockbar superclass ivars changed')
                    rows=read(ivars+8,count*20);fields={}
                    for n in range(count):
                        offsetptr,nameptr,_,_,size=struct.unpack_from('<5I',rows,n*20)
                        offset=word(offsetptr);name=string(nameptr)
                        if offset+max(size,1)<=256:fields[name]=dict(offset=offset,word=int.from_bytes(read(lockbar+offset,min(max(size,1),8)),'little'))
                    bar['superclass_name']=string(word(ro+16));bar['inherited_fields']=fields;save()
                    knob=fields.get('_knobView',{}).get('word',0)
                    if knob>=4096:object_fields('knob',knob)
                    view_geometry('away-view',view)
                    view_geometry('lockbar',lockbar)
                    if knob>=4096:view_geometry('knob',knob)
                    camera=bar['fields'].get('_cameraGrabber',{}).get('word',0)
                    if camera>=4096:view_geometry('camera',camera)
                    for field in ('_wellView','_label','_labelView'):
                        pointer=fields.get(field,{}).get('word',0)
                        if pointer>=4096:view_geometry(field.lstrip('_'),pointer)
                    _,after=session.command('threads SpringBoard');(out/'threads-after.txt').write_bytes(after)
                    current=re.search(rb'proc\s+(\d+)\s+',after);after_threads=re.findall(rb'\bthr=(0x[0-9a-f]+)',after)
                    result['identity_stable']=bool(current and int(current[1])==pid and after_threads and
                        kernel.u32(int(after_threads[0],16)+0x3a0)==task);save()
                    o.require(result['identity_stable'],'SpringBoard changed during capture; saved original bytes')
                record('DONE',pid=pid)
            except BaseException as error:save();record('STOP',error=str(error),retry=False);raise

if __name__=='__main__':main()

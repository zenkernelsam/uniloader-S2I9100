#!/usr/bin/env python3
"""Read saved user registers and frame chains from the live kernel page tables.

ARM member offsets are from the matching trap.o DWARF: thread.machine=0x228,
thread.task=0x3a0, thread.thread_id=0x4c8, thread.kernel_stack=0x44,
machine.uss=4, machine.cthread_self=0x170, task.map=0x18, vm_map.pmap=0x2c.
"""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import struct


def module(name, path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result


def audiocontrol_snapshot(user, slide, mapping_error):
    # Original 10B329 CMSessionCreate loads this queue slot. The matching
    # libdispatch writes the head at +0x2c and tail at +0x28.
    if slide & 4095 or not 0 <= slide <= 0x40000000 - 0x39494dd4:
        raise mapping_error('Unexpected AudioControl cache slide')
    queue, = struct.unpack('<I', user.read(0x39494dd0 + slide, 4))
    if queue & 3 or not 4096 <= queue <= 0x3fffffb8:
        raise mapping_error('AudioControl queue pointer out of bounds')
    header = user.read(queue, 72)
    if header[56:69] != b'AudioControl\0':
        raise mapping_error('AudioControl queue label does not match')
    return queue, header


def dispatch_queue_slot(kernel, user, thread, mapping_error):
    # Both original dispatch_get_current_queue resolver targets read the
    # current queue from +0x50 of TPIDRURO with its low two bits cleared.
    tls, = struct.unpack('<Q', kernel.read(thread + 0x398, 8))
    tls &= ~3
    if not 4096 <= tls <= 0x3fffffac:
        raise mapping_error('Saved thread TLS pointer out of bounds')
    return struct.unpack('<I', user.read(tls + 0x50, 4))[0]


def capture_process(session,kernel,name,out,m,dyld_info=False,thread_limit=None,kernel_context=False,audiocontrol=False):
    _,data=session.command('threads '+name)
    (out/(name+'-threads.txt')).write_bytes(data)
    text=data.decode()
    proc=dict(process=name,threads=[])
    identity=re.search(r'proc\s+(\d+)\s+',text)
    if identity:proc['pid']=int(identity[1])
    current=None
    for line in text.splitlines():
        if ' thr=' in line:
            fields=dict(re.findall(r'([a-z0-9]+)=(0x[0-9a-f]+|[0-9a-f]+)',line))
            current=dict(thread=int(fields['thr'],16),bsd=line.strip())
            proc['threads'].append(current)
        elif ' pc=' in line and current is not None:
            current['wait']=line.strip()
    if not proc['threads']:
        return proc
    if thread_limit is not None:
        proc['observed_thread_count'] = len(proc['threads'])
        proc['thread_limit'] = thread_limit
        proc['threads'] = proc['threads'][:thread_limit]
    task=kernel.u32(proc['threads'][0]['thread']+0x3a0)
    mapva=kernel.u32(task+0x18);pmapva=kernel.u32(mapva+0x2c)
    proc.update(task=hex(task),map=hex(mapva),pmap=hex(pmapva))
    user=kernel.user_pmap(pmapva)
    pages={}
    def user_read(va,n):
        result=bytearray()
        while n:
            page=va&~4095;offset=va&4095;take=min(n,4096-offset)
            if page not in pages:
                pages[page]=user.read(page,4096)
                (out/f'{name}-user-{page:08x}.bin').write_bytes(pages[page])
            result.extend(pages[page][offset:offset+take]);va+=take;n-=take
        return bytes(result)
    if dyld_info:
        try:
            # ARM task offsets are from the matching trap.o DWARF.
            # mach_vm_address_t/size_t are 32-bit in this build.
            address,size=struct.unpack('<2I',kernel.read(task+0x210,8))
            if not 0<address<0x40000000 or not 12<=size<=4096:
                raise m.MappingError('Invalid live dyld header range')
            raw=user_read(address,min(size,84))
            (out/(name+'-dyld-info.bin')).write_bytes(raw)
            words=struct.unpack('<'+str(len(raw)//4)+'I',raw)
            proc['dyld_info']=dict(address=hex(address),size=size,
                version=words[0],image_count=words[1],image_array=hex(words[2]),
                words=[hex(value) for value in words])
            if words[0]>=12 and len(words)>=21:
                proc['dyld_info']['cache_slide']=hex(words[20])
                print(name,'CACHE_SLIDE',hex(words[20]),flush=True)
            if 0<words[1]<=4096 and 4096<=words[2]<=0x3ffffff4:
                first=user_read(words[2],12)
                (out/(name+'-dyld-first-image.bin')).write_bytes(first)
                image,path,mtime=struct.unpack('<3I',first)
                if 4096<=image<=0x3ffff000 and not image&4095:
                    header=user_read(image,4096)
                    if struct.unpack_from('<2I',header)==(0xfeedface,12):
                        (out/(name+'-main-header.bin')).write_bytes(header)
                        proc['dyld_info']['main_image']=dict(address=hex(image),path_address=hex(path),mtime=mtime)
        except (m.MappingError,struct.error) as exc:
            proc['dyld_info_error']=str(exc)
    queue_snapshot = None
    if audiocontrol:
        saved_slide = proc.get('dyld_info', {}).get('cache_slide')
        if saved_slide is None:
            raise m.MappingError('No valid shared-cache slide for AudioControl')
        slide = int(saved_slide, 16)
        queue_snapshot = audiocontrol_snapshot(user, slide, m.MappingError)
    for thread in proc['threads']:
        try:
            if kernel.u32(thread['thread']+0x3a0)!=task:
                raise m.MappingError('Thread no longer belongs to the captured task')
            tid=struct.unpack('<Q',kernel.read(thread['thread']+0x4c8,8))[0]
            thread.update(tid_low=tid&0xffffffff,tid_high=tid>>32,thread_identity_stable=False)
            if kernel_context:
                base=kernel.u32(thread['thread']+0x44)
                evidence=dict(stack_base=hex(base),available=False,frames=[]);thread['kernel_context']=evidence
                if not base:
                    # A blocked continuation gives its stack back. Its old
                    # machine.kstackptr may now describe another thread.
                    evidence['reason']='No attached kernel stack; continuation state is unavailable'
                else:
                    kss=kernel.u32(thread['thread']+0x228);evidence['address']=hex(kss)
                    if not 0x80000000<=base<=kss<=base+0x3fbc:
                        evidence['reason']='Saved kernel state lies outside the attached stack'
                    else:
                        kregs=struct.unpack('<17I',kernel.read(kss,68))
                        evidence.update(available=True,words=[hex(v) for v in kregs])
                        kfp=kregs[7];seen_kernel=set()
                        while base<=kfp<=base+0x3ff8 and kfp not in seen_kernel and not kfp&3 and len(seen_kernel)<20:
                            seen_kernel.add(kfp)
                            previous,return_address=struct.unpack('<2I',kernel.read(kfp,8))
                            evidence['frames'].append(dict(fp=hex(kfp),previous=hex(previous),lr=hex(return_address)))
                            if previous<=kfp:break
                            kfp=previous
                        if base<=kregs[13]<=base+0x3f00:
                            raw=kernel.read(kregs[13],256)
                            (out/f'{name}-kernel-stack-{thread["thread"]:08x}.bin').write_bytes(raw)
                            evidence['stack_words']=[hex(v) for v in struct.unpack('<64I',raw)]
            uss=kernel.u32(thread['thread']+0x22c)
            regs=struct.unpack('<17I',kernel.read(uss,68))
            if queue_snapshot:
                try:
                    queue_slot = dispatch_queue_slot(kernel,user,thread['thread'],m.MappingError)
                    if regs != struct.unpack('<17I',kernel.read(uss,68)):
                        raise m.MappingError('Saved registers advanced during the queue read')
                    thread['dispatch_queue_slot'] = hex(queue_slot)
                except m.MappingError as exc:
                    thread['dispatch_queue_error'] = str(exc)
            thread.update(uss=hex(uss),registers={**{f'r{i}':hex(regs[i]) for i in range(13)},
                             'sp':hex(regs[13]),'lr':hex(regs[14]),'pc':hex(regs[15]),'cpsr':hex(regs[16])})
            sp=regs[13];fp=regs[7];frames=[];seen=set()
            while fp not in seen and len(frames)<14 and sp<=fp<sp+0x20000 and not fp&3:
                seen.add(fp)
                previous,lr=struct.unpack('<2I',user_read(fp,8))
                frames.append(dict(fp=hex(fp),previous=hex(previous),lr=hex(lr)))
                if previous<=fp:break
                fp=previous
            thread['frames']=frames
            stack=user_read(sp,min(256,4096-(sp&4095)))
            thread['stack_words']=[hex(x) for x in struct.unpack('<'+str(len(stack)//4)+'I',stack)]
            # For mutex/condition waits preserve the live argument's
            # user words; they are evidence, not an owner inference.
            if regs[12] in (301,305) and 0x1000<=regs[0]<0xc0000000:
                try:thread['sync_argument']=[hex(x) for x in struct.unpack('<16I',user_read(regs[0],64))]
                except m.MappingError as exc:thread['sync_argument_error']=str(exc)
            thread['thread_identity_stable']=bool(kernel.u32(thread['thread']+0x3a0)==task and
                struct.unpack('<Q',kernel.read(thread['thread']+0x4c8,8))[0]==tid)
            if not thread['thread_identity_stable']:raise m.MappingError('Thread identity changed during its saved-state reads')
            print(name,hex(thread['thread']),hex(regs[15]),'r12='+hex(regs[12]),
                  'frames='+','.join(x['lr'] for x in frames),flush=True)
        except (m.MappingError,struct.error) as exc:
            thread['error']=str(exc);print(name,hex(thread['thread']),'unavailable',str(exc),flush=True)
    if queue_snapshot:
        queue, header = queue_snapshot
        ending = audiocontrol_snapshot(user, slide, m.MappingError)
        tail, head = struct.unpack_from('<2I',header,0x28)
        proc['audiocontrol'] = dict(queue=hex(queue), head=hex(head), tail=hex(tail),
            header_hex=header.hex(), ending_queue=hex(ending[0]), ending_header_hex=ending[1].hex(),
            queue_stable_at_endpoints=(queue_snapshot==ending),
            threads=[thread['tid_low']+(thread['tid_high']<<32) for thread in proc['threads']
                     if thread.get('thread_identity_stable') and thread.get('dispatch_queue_slot')==hex(queue)],
            scope='Sequential saved TLS and register reads; no scheduler state is modified')
    return proc


def main():
    here=Path(__file__).resolve().parent
    boot=module('stacks_boot',here/'capture-boot-snapshot.py')
    f,m,odin=boot.f,boot.m,boot.o
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--kernel',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--process',action='append',required=True)
    p.add_argument('--dyld-info',action='store_true',
                   help='Retain the live ARM dyld header and current shared-cache slide')
    p.add_argument('--kernel-context',action='store_true',help='Retain saved kernel registers and bounded own kernel frame links')
    p.add_argument('--audiocontrol',action='store_true',help='Retain the original iOS6 mediaserverd AudioControl queue and saved per-thread queue slots')
    p.add_argument('--thread-limit',type=int,choices=range(1,65),
                   help='Read only the first N raw snapshot threads; retain the observed total')
    p.add_argument('--budget-seconds',type=int,choices=(120,180,300,600),default=300)
    a=p.parse_args();symbols=m.Symbols(a.kernel)
    if a.audiocontrol and a.process!=['mediaserverd']:
        p.error('--audiocontrol requires --process mediaserverd')
    for name in a.process:f.validate_command('threads '+name)
    out=a.output.resolve()
    if not out.is_relative_to(f.REPO/'out') or out.exists():p.error('Fresh directory in repository out required')
    with odin.host_lock():
        device=odin.cdc(odin.Host().inventory())
        if device is None or device['service'].lower()!='usbser':raise RuntimeError('No approved live CDC device')
        profile=json.loads((odin.OUT/'inventory-20261106-211114-download-profile.json').read_text(encoding='utf-8'))
        if odin.normalize_location(device['location'])!=profile['location']:raise RuntimeError('Wrong USB topology')
        out.mkdir(parents=True)
        with (out/'events.jsonl').open('x') as events:
            def record(phase,**fields):
                row=dict(time=datetime.now(timezone.utc).isoformat(),phase=phase,**fields)
                events.write(json.dumps(row)+'\n');events.flush()
                if phase in ('OPEN_OK','DTR_OK','PROCESS_SAVED','PANIC_TRANSITION_SAVED','CLOSED','STOP','DONE'):print(json.dumps(row),flush=True)
            try:
                with boot.open_session(device,symbols.tag,out,record,a.budget_seconds) as session:
                    answer,_=session.command('panic-status')
                    if answer!='OK panic=0 seconds=00000000':
                        boot.retain_current_panic(session,out,record);raise RuntimeError('Active panic retained; no stack reads')
                    kernel=m.Kernel(session,symbols);results=[]
                    def save():
                        (out/'stacks.json').write_text(json.dumps(dict(tag=symbols.tag,processes=results),indent=2)+'\n')
                    for name in a.process:
                        proc=capture_process(session,kernel,name,out,m,a.dyld_info or a.audiocontrol,
                                             a.thread_limit,a.kernel_context,a.audiocontrol)
                        results.append(proc);save()
                        _,after=session.command('threads '+name)
                        (out/(name+'-threads-after.txt')).write_bytes(after)
                        found=re.search(rb'proc\s+(\d+)\s+',after)
                        threads=re.findall(rb'\bthr=(0x[0-9a-f]+)',after)
                        proc['identity_stable']=bool(found and threads and int(found[1])==proc.get('pid') and
                            hex(kernel.u32(int(threads[0],16)+0x3a0))==proc.get('task'))
                        save()
                        if not proc['identity_stable']:raise RuntimeError(name+' changed during capture; original saved, no retry')
                        record('PROCESS_SAVED',process=name,pid=proc['pid'],task=proc['task'])
                    answer,_=session.command('panic-status')
                    if answer!='OK panic=0 seconds=00000000':
                        boot.retain_current_panic(session,out,record);raise RuntimeError('Panic after stack capture retained')
                record('DONE',processes=len(results))
            except BaseException as exc:
                record('STOP',error=str(exc),retry=False);raise


if __name__=='__main__':main()

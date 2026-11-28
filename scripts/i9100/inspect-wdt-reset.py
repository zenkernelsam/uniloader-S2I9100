#!/usr/bin/env python3
"""Read reset qualification on an existing verified owner; never open a port."""
import hashlib
import json
import struct
from datetime import datetime,timezone

def require(ok,message):
    if not ok:raise ValueError(message)

def previous(raw):
    require(len(raw)==64,'Exact previous-boot ABI required')
    words=struct.unpack('<16I',raw)
    require(words[:3]==(0x42503949,1,64) and words[3]<=7,'Invalid previous-boot publication')
    stage=words[4]&0xffff;reason=words[5]
    route='unrelated-or-unavailable'
    if words[3]&1 and words[4]&0xffff0000==0x77660000:
        if stage==0x0d70 and reason==0x574454ff:route='entered-not-qualified'
        elif stage==0x0d71 and reason==0x57445400:route='watchdog-armed-qualified'
        elif stage==0x0d72 and 1<=reason-0x57445400<=7:route='software-fallback-arm-rejected'
        elif stage==0x0d73 and reason in (0x57445481,0x57445482,0x57445483):route='software-fallback-after-arm'
    return dict(valid_mask=words[3],inform6=hex(words[4]),inform7=hex(words[5]),route=route,
        stage=stage,raw_sha256=hashlib.sha256(raw).hexdigest(),hardware_reset_verified=False,
        limit='Retained PMU marker must be paired with the exact candidate and actual Download timeline')

def current(raw):
    require(len(raw)==32,'Exact WDT diagnostic ABI required')
    words=struct.unpack('<8I',raw)
    require(words[0]==1 and all(n<=1 for n in words[1:4]),'Invalid WDT diagnostic state')
    require(words[4] in (*range(8),0x81,0x82,0x83) and words[5]<=6400 and words[6]<=6401 and words[7]<=1048576,
        'Unknown WDT readback or progression result')
    if not words[3]:require(not any(words[4:]),'Unattempted watchdog cannot contain an arm result')
    return dict(version=words[0],enabled=words[1],mapped=words[2],attempted=words[3],result=words[4],
        first_count=words[5],last_count=words[6],polls=words[7],raw_sha256=hashlib.sha256(raw).hexdigest())

def capture(kernel,symbols,target):
    require(not target.exists(),'Fresh WDT evidence directory required');target.mkdir()
    result=dict(time=datetime.now(timezone.utc).isoformat(),tag=symbols.tag,hardware_reset_verified=False)
    require('_i9100_previous_boot' in symbols.values,'Kernel cannot export retained previous-boot evidence')
    raw=kernel.read(symbols['_i9100_previous_boot'],64)
    (target/'previous-boot.bin').write_bytes(raw)
    try:result['previous']=previous(raw)
    except ValueError as error:
        result['previous']=dict(available=False,error=str(error),raw_sha256=hashlib.sha256(raw).hexdigest(),
            hardware_reset_verified=False)
    if '_i9100_wdt_reboot_diag' in symbols.values:
        address=symbols['_i9100_wdt_reboot_diag']
        before=kernel.read(address,32);(target/'current.bin').write_bytes(before)
        after=kernel.read(address,32);(target/'current-after.bin').write_bytes(after)
        require(before==after,'WDT producer changed; no retry')
        result['current']=dict(available=True,stable=True,**current(before))
    else:result['current']=dict(available=False,reason='This kernel has no watchdog route-test capability')
    (target/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    return result

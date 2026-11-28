#!/usr/bin/env python3
"""Read/decode the bounded kernel boot copy, never the excluded physical page."""
from datetime import datetime,timezone
import hashlib,json,re,struct
from pathlib import Path

MAGIC=0x52433949
RECORD_BYTES=128
COPY_BYTES=1040
HEAD=('magic','version','bytes','flags','sequence','fault','phase','policy_polls')
TAIL=('last_low','last_high','observed_low','observed_high','delay_us','clock_reads','same_reads',
      'sample_valid','sample_enabled','stop_uncertain','stop_attempted','stop_result',
      'revision','boot_mode','fault_checksum','checksum')
FAULTS={1:'incoherent',2:'backwards',3:'range',4:'stopped',5:'delay-work-budget',6:'argument'}
def require(ok,message):
    if not ok:raise ValueError(message)
def fnv(raw):
    value=2166136261
    for byte in raw:value=((value^byte)*16777619)&0xffffffff
    return value
def decode_record(raw,slot=None,outcome=None,expected=None):
    require(len(raw)==RECORD_BYTES,'Exact 128-byte clock record required')
    h=struct.unpack_from('<8I',raw);row=dict(zip(HEAD,h));row.update(zip(TAIL,struct.unpack_from('<16I',raw,64)))
    require(h[:3]==(MAGIC,1,128) and row['sequence']>0,'Clock record header differs')
    require(row['checksum']==fnv(raw[:-4]),'Clock record checksum differs')
    flags=row['flags'];require(not flags&~0x303,'Unknown clock record flags')
    actual_slot=(flags>>8)&3;actual_outcome=bool(flags&2)
    require(slot is None or actual_slot==slot,'Clock record belongs to another ring slot')
    require(outcome is None or actual_outcome==bool(outcome),'Clock fault/outcome kind differs')
    require(row['fault'] in FAULTS and row['phase']<=9,'Clock failure context differs')
    require(all(row[key] in (0,1) for key in ('sample_valid','sample_enabled','stop_uncertain','stop_attempted')) and row['stop_result']<=2,'Clock record boolean state differs')
    require(row['revision']<=15 or row['revision']==0xffffffff,'Clock revision differs')
    if actual_outcome:
        require(row['stop_attempted']==1 and row['stop_result'] in (1,2) and row['stop_uncertain']==int(row['stop_result']==2),'Unverified clock stop outcome')
    else:require(not row['stop_attempted'] and not row['stop_result'] and not row['fault_checksum'],'Fault record cannot grant a stop result')
    tag_bytes=(raw[32:48],raw[48:64]);tags=[value.decode('ascii','replace') for value in tag_bytes]
    source_known=bool(flags&1)
    if source_known:require(all(re.fullmatch('[0-9a-f]{16}',tag) and tag!='0'*16 for tag in tags),'Qualified source tag differs')
    if expected is not None:require(len(expected)==2 and all(re.fullmatch('[0-9a-f]{16}',value) for value in expected),'Exact expected source tags required')
    row.update(valid=True,slot=actual_slot,outcome=actual_outcome,source_known=source_known,
        kernel_tag=tags[0],charger_tag=tags[1],source_matches=None if expected is None else source_known and tuple(tags)==tuple(expected),
        fault_name=FAULTS[row['fault']],last_ticks=(row['last_high']<<32)|row['last_low'],
        observed_ticks=(row['observed_high']<<32)|row['observed_low'],raw_sha256=hashlib.sha256(raw).hexdigest(),
        limit='Retained historical loader snapshot. Counter/receipt time is not wall time, current charging or physical recovery proof.')
    return row
def paired(fault_raw,outcome_raw):
    a=decode_record(fault_raw);b=decode_record(outcome_raw)
    if a['outcome'] or not b['outcome'] or a['sequence']!=b['sequence'] or b['fault_checksum']!=a['checksum']:return False
    words=list(struct.unpack('<32I',fault_raw));other=list(struct.unpack('<32I',outcome_raw))
    words[3]|=2;words[25:28]=other[25:28];words[30]=words[31]
    words[31]=fnv(struct.pack('<32I',*words)[:-4])
    return struct.pack('<32I',*words)==outcome_raw
def decode_copy(raw,expected=None):
    require(len(raw)==COPY_BYTES,'Exact 1040-byte clock boot copy required')
    version,done,mapped,stable=struct.unpack_from('<4I',raw)
    require((version,done)==(1,1) and mapped in (0,1) and stable<=255 and (mapped or not stable),'Unknown/incomplete clock boot copy')
    require(mapped or not any(raw[16:]),'Unmapped clock copy cannot contain sampled RAM')
    records=[]
    for slot in range(4):
        pair_records={}
        for kind,name in enumerate(('fault','outcome')):
            index=slot*2+kind;record=raw[16+index*128:16+(index+1)*128]
            try:
                row=decode_record(record,slot,kind,expected)
                require(bool(stable&(1<<index)),'Clock boot copy was not stable/valid')
                row['stable_boot_copy']=True
            except ValueError as error:row=dict(valid=False,error=str(error),raw_sha256=hashlib.sha256(record).hexdigest())
            pair_records[name]=row
        matched=False
        if pair_records['fault'].get('valid') and pair_records['outcome'].get('valid'):
            matched=paired(raw[16+slot*256:16+slot*256+128],raw[16+slot*256+128:16+(slot+1)*256])
        pair_records.update(slot=slot,paired_outcome=matched,
            stop_result={1:'confirmed-off',2:'unknown-stop'}[pair_records['outcome']['stop_result']] if matched else 'not-paired')
        records.append(pair_records)
    return dict(available=bool(mapped),stable_mask=stable,records=records,
        limit='Boot-time BSS copy of at most four retained fault pairs; may belong to older source/boot. No physical RAM read or charge-current claim.')
def capture(kernel,symbols,target,expected=None):
    target=Path(target);require(not target.exists(),'Fresh clock evidence required');target.mkdir()
    symbol='_i9100_previous_charge_clock_diag'
    if symbol not in symbols.values:
        result=dict(available=False,records=[],reason='This verified kernel lacks the clock boot-copy export')
    else:
        raw=kernel.read(symbols[symbol],COPY_BYTES)
        (target/'boot-copy.bin').write_bytes(raw)
        result=decode_copy(raw,expected)
        for slot in range(4):
            for kind,name in enumerate(('fault','outcome')):
                index=slot*2+kind;(target/f'{slot}-{name}.bin').write_bytes(raw[16+index*128:16+(index+1)*128])
        result['raw_sha256']=hashlib.sha256(raw).hexdigest()
    result.update(time=datetime.now(timezone.utc).isoformat(),reader_kernel_tag=symbols.tag,expected_source=expected)
    (target/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');return result
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description='Offline clock record decode; no device opener')
    p.add_argument('file',type=Path);p.add_argument('--kernel-tag');p.add_argument('--charger-tag');args=p.parse_args()
    require(bool(args.kernel_tag)==bool(args.charger_tag),'Provide both source tags or neither')
    expected=(args.kernel_tag,args.charger_tag) if args.kernel_tag else None
    raw=args.file.read_bytes();print(json.dumps(decode_copy(raw,expected) if len(raw)==COPY_BYTES else decode_record(raw,expected=expected),indent=2))

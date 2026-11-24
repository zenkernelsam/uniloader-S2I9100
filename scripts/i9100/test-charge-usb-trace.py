#!/usr/bin/env python3
"""Verify actual trace retention/decoding with an existing-owner stand-in."""
import importlib.util,json,struct
from pathlib import Path
from datetime import datetime
HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('usb_trace_test',HERE/'inspect-charge-usb.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
repo=HERE.parents[1];out=repo/'out'/('charge-usb-trace-check-'+datetime.now().strftime('%Y%m%d-%H%M%S'));out.mkdir()
actual=repo/'out/automation/control-20261124-rtc-reset-init'
actual_kernel=(actual/'mach_kernel').read_bytes()
import hashlib
tag=hashlib.sha256(actual_kernel).hexdigest()[:16];loader='fedcba9876543210';source=m.fingerprint(tag,loader)
package=out/'package';package.mkdir();(package/'manifest.json').write_text(json.dumps(dict(control_tag=tag,standalone_charge_control_tag=loader)))
(package/'mach_kernel').write_bytes(actual_kernel)
def record(fault=0,proof=0,matched=True):
    words=[0]*32;words[:8]=[m.MAGIC,1,128,7,24000000,0,3 if fault else 2,proof]
    words[8]=100;words[27]=fault;words[29]=source if matched else source^1
    raw=struct.pack('<32I',*words);words[-1]=m.fnv(raw[:-4]);return struct.pack('<32I',*words)
cases=[]
for case in ('healthy','failed-stop','old-source','bad-crc','missing','partial-read'):
    raw=record(1,0x201 if case=='failed-stop' else 0x101,case!='old-source')
    if case=='bad-crc':raw=raw[:-1]+bytes([raw[-1]^1])
    if case=='missing':raw=bytes(128)
    if case=='partial-read':raw=raw[:-1]
    stopped=False
    try:parsed=m.decode(raw,source)
    except ValueError:stopped=True
    assert stopped==(case in ('bad-crc','missing','partial-read'))
    if not stopped:
        assert parsed['source_matches']==(case!='old-source')
        assert parsed['stop_result']==('failed-stop' if case=='failed-stop' else 'confirmed-off')
    cases.append(dict(case=case,rejected=stopped,hardware=False))

class Session:
    def command(self,verb):
        raise AssertionError(f'Legacy BUILD issued an unsafe trace read: {verb}')

result=m.capture(Session(),out/'unsupported-build',tag,package)
assert result['available'] is False and result['records']=={}
assert json.loads((out/'unsupported-build/result.json').read_text())==result
memory_spec=importlib.util.spec_from_file_location('trace_test_memory',HERE/'live-memory.py')
memory=importlib.util.module_from_spec(memory_spec);memory_spec.loader.exec_module(memory)
actual_symbols=memory.Symbols(actual/'mach_kernel')
original_symbols=memory.Symbols
class NewSymbols:
    def __init__(self,path):
        assert Path(path)==actual/'mach_kernel'
        self.tag=actual_symbols.tag
        self.values={'_i9100_previous_charge_usb_diag':0x81234560}
    def __getitem__(self,name):return self.values[name]
class BootCopy:
    def __init__(self,raw):self.raw=raw;self.reads=[]
    def read(self,va,size):
        assert (va,size)==(0x81234560,272)
        self.reads.append((va,size));return self.raw
# capture imports the real memory module afresh; inject only its Symbols
# construction. Kernel reads still use an existing owner stand-in.
original_factory=importlib.util.module_from_spec
def module_factory(spec):
    value=original_factory(spec)
    if spec.name=='charge_trace_memory':
        original_exec=spec.loader.exec_module
        def load(v):
            original_exec(v);v.Symbols=NewSymbols
        spec.loader.exec_module=load
    return value
importlib.util.module_from_spec=module_factory
try:
    for case in ('valid','bad-crc','unstable','unmapped','partial'):
        first=record(0,0);second=record(1,0x201)
        if case=='bad-crc':first=first[:-1]+bytes([first[-1]^1])
        mapped=int(case!='unmapped');stable=0 if not mapped else 2 if case=='unstable' else 3
        raw=struct.pack('<4I',1,1,mapped,stable)+first+second
        if case=='unmapped':raw=struct.pack('<4I',1,1,0,0)+bytes(256)
        if case=='partial':raw=raw[:-1]
        reader=BootCopy(raw);failed=False
        try:result=m.capture(Session(),out/('new-'+case),actual_symbols.tag,actual,reader)
        except ValueError:failed=True
        assert failed==(case=='partial')
        assert len(reader.reads)==1
        if not failed:
            assert result['available']==bool(mapped)
            assert ('valid' not in result['records']['live'])==(case=='valid')
            if case=='valid':
                assert result['records']['live']['source_matches'] is False
                assert result['records']['fault']['stop_result']=='failed-stop'
        cases.append(dict(case='boot-copy-'+case,rejected=failed,hardware=False))
finally:importlib.util.module_from_spec=original_factory
(out/'result.json').write_text(json.dumps(dict(result='PASS',hardware=False,cases=cases),indent=2)+'\n')
print('PASS boot-copy decoding, exact one-read/no-retry, old-source preservation and legacy zero-read')
print('EVIDENCE',out)

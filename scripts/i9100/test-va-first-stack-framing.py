#!/usr/bin/env python3
"""Feed actual production-C first-stack bytes to the host decoder."""
import argparse,importlib.util,json,struct
from pathlib import Path
here=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('va_stack_observation',here/'inspect-mdns.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
p=argparse.ArgumentParser();p.add_argument('--fixture',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
a=p.parse_args();out=a.output;assert not out.exists();out.mkdir()
raw=a.fixture.read_bytes();assert len(raw)==(16+72+12*136)*4
class Symbols:
 values={'_i9100_va_first_stack':0x8000}
 def __getitem__(self,k):return self.values[k]
class Kernel:
 def __init__(self,b):self.b=b
 def read(self,at,n):assert 0x8000<=at and at+n<=0x8000+len(self.b);return self.b[at-0x8000:at-0x8000+n]
r=m.capture_ui_observations(Kernel(raw),Symbols(),out)
v=r['virtualaudio_first_stack']
assert v['frames']==24 and v['slots']==12
assert v['native_stacks'][0]['fp']==0x70200 and v['native_stacks'][0]['start']==0x70080
assert bytes.fromhex(v['native_stacks'][0]['raw_hex'])==b'\xa5'*512
for i,(offset,value) in enumerate(((0,2),(4,2),(13*4,25),(14*4,13),(88*4+7*4,2),(88*4+5*4,513))):
 bad=bytearray(raw);struct.pack_into('<I',bad,offset,value);target=out/f'bad-{i}';target.mkdir()
 try:m.capture_ui_observations(Kernel(bad),Symbols(),target)
 except ValueError:continue
 raise AssertionError('Malformed first-stack accepted')
(out/'result.json').write_text(json.dumps(dict(result='PASS',fixture=str(a.fixture),
 decoded=v,malformed_rejected=6,hardware=False),indent=2)+'\n')
print('PASS actual C fixture to host decoder, invalid versions/counts/slots rejected')

#!/usr/bin/env python3
"""Actual C event bytes through the production host observer."""
import argparse,contextlib,importlib.util,io,json,struct
from pathlib import Path
here=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('va_events_observer',here/'inspect-mdns.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
p=argparse.ArgumentParser();p.add_argument('--fixture',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
a=p.parse_args();out=a.output;assert not out.exists();out.mkdir()
install=(a.fixture/'install.bin').read_bytes();events=(a.fixture/'events.bin').read_bytes()
class Symbols:
 values={'_i9100_va_events_install':0x8000,'_i9100_va_lock_events':0x10000}
 def __getitem__(self,k):return self.values[k]
class Kernel:
 def __init__(self,b):self.b=b
 def read(self,at,n):
  if at==0x8000:assert n==64;return install
  assert at==0x10000 and n==len(self.b);return self.b
with contextlib.redirect_stdout(io.StringIO()):
 result=m.capture_ui_observations(Kernel(events),Symbols(),out)
row=result['virtualaudio_lock_events']['rows'][0]
assert row['phase']==1 and row['pthread']==0x8888 and row['frames']==1 and row['object']==0x1636b04
third=(a.fixture/'events-trylock.bin').read_bytes()
target=out/'trylock';target.mkdir()
with contextlib.redirect_stdout(io.StringIO()):
 decoded=m.capture_ui_observations(Kernel(third),Symbols(),target)
row=decoded['virtualaudio_lock_events']['rows'][1]
assert row['phase']==3 and row['pthread']==0xaaaa and row['object']==0x1636b04
install=(a.fixture/'file-install.bin').read_bytes()
target=out/'file-backed';target.mkdir()
with contextlib.redirect_stdout(io.StringIO()):
 decoded=m.capture_ui_observations(Kernel(third),Symbols(),target)
assert decoded['virtualaudio_events_install']['file_backed']==1
for n,(offset,value) in enumerate(((0,65),(16,2),(20,6),(16+14*4,17),(16+15*4,2))):
 bad=bytearray(events);struct.pack_into('<I',bad,offset,value);target=out/f'bad-{n}';target.mkdir()
 try:
  with contextlib.redirect_stdout(io.StringIO()):m.capture_ui_observations(Kernel(bad),Symbols(),target)
 except ValueError:continue
 raise AssertionError('Malformed event accepted')
(out/'result.json').write_text(json.dumps(dict(result='PASS',hardware=False,decoded=result,rejected=5),indent=2)+'\n')
print('PASS production C event fixture -> host and malformed event refusals')

#!/usr/bin/env python3
"""Production-C map bytes through the exact host observer."""
import argparse,contextlib,importlib.util,io,json,struct
from pathlib import Path
here=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('va_map_observer',here/'inspect-mdns.py')
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
p=argparse.ArgumentParser();p.add_argument('--fixture',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
a=p.parse_args();out=a.output;assert not out.exists();out.mkdir();raw=a.fixture.read_bytes()
class Symbols:
 values={'_i9100_va_map_observation':0x8000}
 def __getitem__(self,k):return self.values[k]
class Kernel:
 def __init__(self,b):self.b=b
 def read(self,at,n):assert at==0x8000 and n==len(self.b);return self.b
with contextlib.redirect_stdout(io.StringIO()):
 r=m.capture_ui_observations(Kernel(raw),Symbols(),out)
rows=r['virtualaudio_map_observation']['rows']
assert len(rows)==8 and rows[0]['threads']==10 and rows[1]['threads']==1
for n,(offset,value) in enumerate(((0,2),(4,9),(8,17),(12,9),(16,2),(16+15*4,2))):
 bad=bytearray(raw);struct.pack_into('<I',bad,offset,value);target=out/f'bad-{n}';target.mkdir()
 try:
  with contextlib.redirect_stdout(io.StringIO()):m.capture_ui_observations(Kernel(bad),Symbols(),target)
 except ValueError:continue
 raise AssertionError('Bad map schema accepted')
(out/'result.json').write_text(json.dumps(dict(result='PASS',hardware=False,decoded=r,rejected=6),indent=2)+'\n')
print('PASS production C mmap fixture -> host, malformed schema rejected')

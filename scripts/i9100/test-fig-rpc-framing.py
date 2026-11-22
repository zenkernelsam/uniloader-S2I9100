#!/usr/bin/env python3
"""Decode production Fig RPC fixture and reject corrupt identity/size fields."""
import argparse
import contextlib
from copy import deepcopy
from datetime import datetime
import importlib.util
import io
import json
from pathlib import Path
import struct

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--fixture',type=Path,required=True)
p.add_argument('--wait-observation',type=Path,help='Retained real Fig and semaphore observation')
args=p.parse_args()
spec=importlib.util.spec_from_file_location('fig_parser',Path(__file__).with_name('inspect-mdns.py'))
parser=importlib.util.module_from_spec(spec);spec.loader.exec_module(parser)
repo=Path(__file__).resolve().parents[2];out=repo/'out'/('fig-rpc-framing-'+datetime.now().strftime('%Y%m%d-%H%M%S'));out.mkdir()
class Symbols:
    values={'_i9100_fig_rpc_diag':0x1000,'_i9100_fig_rpc_capacity':0x2000}
    def __getitem__(self,key):return self.values[key]
class Memory:
    def __init__(self,data,capacity):self.data=data;self.capacity=capacity
    def read(self,address,size):
        if address==0x2000:assert size==4;return struct.pack('<I',self.capacity)
        assert address==0x1000 and size==len(self.data);return self.data
def decode(label,data,capacity=128,legacy=False):
    target=out/label;target.mkdir()
    symbols=Symbols()
    if legacy:symbols.values={'_i9100_fig_rpc_diag':0x1000}
    with contextlib.redirect_stdout(io.StringIO()):
        return parser.capture_ui_observations(Memory(data,capacity),symbols,target)['fig_rpc']
raw=args.fixture.read_bytes();result=decode('production',raw);rows=result['rows']
assert result['count']==8 and len(rows)==8
assert rows[0]['id']==9393 and rows[0]['header'][5]=='0x24b1'
assert rows[1]['receive_result']==0x10004003 and rows[1]['request_token']==2
assert rows[3]['user_bytes_observed'] and rows[3]['stage']==6
assert rows[5]['stage']==6 and rows[5]['result']==14 and not rows[5]['user_bytes_observed']
assert rows[6]['completion_result']==0x1000400f and rows[7]['role']==2
assert result['capacity']==128
old=decode('legacy',raw[:(1+64*56)*4],legacy=True);assert old['capacity']==64 and old['count']==8
try:decode('unknown-capacity',raw,129);raise AssertionError('Unbounded Fig capacity accepted')
except ValueError:pass
for label,word,value in [('capacity',0,129),('sequence',1,2),('version',2,2),('stage',3,7),('role',7,0),('id',8,9394),('size',9,129),('captured',10,23),('completion',16,2)]:
    changed=bytearray(raw);struct.pack_into('<I',changed,word*4,value)
    try:decode(label,bytes(changed));raise AssertionError('Malformed Fig history accepted: '+label)
    except ValueError:pass
assert '_i9100_signal_exit' in parser.ABORT_SYMBOLS and '_i9100_springboard_kill_payload' in parser.ABORT_SYMBOLS
if args.wait_observation:
    observed=json.loads(args.wait_observation.read_text(encoding='utf-8'))['diagnostics']
    paired=parser.correlate_media_rpc_wait(observed)
    assert paired and (paired['request_sequence'],paired['server_receive_sequence'],paired['server_delivery_sequence'])==(57,58,59)
    assert paired['server_pid']==33 and paired['server_tid_low']==244 and paired['semaphore_stages']==[1,2,8]
    for key,index,field,value in (
        ('fig_rpc',56,'receive_result',0),
        ('fig_rpc',57,'raw_hex','00'),
        ('fig_rpc',58,'sender_pid',14),
        ('fig_rpc',58,'result',14),
        ('fig_rpc',58,'thread',1),
        ('media_semaphore',0,'current_task',1),
    ):
        changed=deepcopy(observed)
        changed[key]['rows'][index][field]=value
        assert parser.correlate_media_rpc_wait(changed) is None
    ambiguous=deepcopy(observed)
    records=ambiguous['fig_rpc']['rows']
    records.insert(56,dict(records[56],sequence=56))
    assert parser.correlate_media_rpc_wait(ambiguous) is None
    print('PASS real Fig-to-semaphore correlation and ambiguous or unrelated wait rejection')
print('PASS production Fig RPC bytes/timeout/read-error and corrupt identity/schema rejection; no phone')
print('EVIDENCE',out)

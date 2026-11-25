#!/usr/bin/env python3
"""One bounded read-only owner for VA map/install/event records and power."""
import argparse,importlib.util,json,struct
from datetime import datetime,timezone
from pathlib import Path
here=Path(__file__).resolve().parent
s=importlib.util.spec_from_file_location('va_checkpoint_boot',here/'capture-boot-snapshot.py')
b=importlib.util.module_from_spec(s);s.loader.exec_module(b)
def capture(session,kernel,symbols,out):
 selected={'_i9100_va_map_observation','_i9100_va_events_install','_i9100_va_lock_events','_i9100_va_file_events_diag'}
 observations=b.observations.capture_ui_observations(kernel,b.observations.ObservationSymbols(symbols,selected),out)
 power={}
 for key in ('valid','percent','mv','connected','charging','temp','reason'):
  power[key]=struct.unpack('<i' if key in ('temp','reason') else '<I',kernel.read(symbols['_i9100_power_'+key],4))[0]
 return dict(tag=symbols.tag,observations=observations,power=power,
  limit='Selected original VA tables and sequential power; no process/map walk or device writes')
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();sy=b.m.Symbols(b.o.confined(a.kernel,b.f.REPO/'out'))
 out=b.o.confined(a.output,b.f.REPO/'out');b.o.require(not out.exists(),'Fresh output required')
 profile=json.loads((b.o.OUT/'inventory-20261106-211114-download-profile.json').read_text(encoding='utf8'))
 with b.o.host_lock():
  device=b.o.cdc(b.o.Host().inventory())
  b.o.require(device and b.o.normalize_location(device['location'])==profile['location'],'Approved current CDC absent')
  out.mkdir()
  with (out/'events.jsonl').open('x',encoding='utf8') as ev:
   def record(phase,**kw):
    row=dict(time=datetime.now(timezone.utc).isoformat(),phase=phase,**kw);ev.write(json.dumps(row)+'\n');ev.flush()
    if phase in ('OPEN_OK','DTR_OK','CLOSED','STOP','DONE'):print(json.dumps(row),flush=True)
   try:
    with b.open_session(device,sy.tag,out,record,120) as session:
     answer,_=session.command('panic-status')
     b.o.require(answer=='OK panic=0 seconds=00000000','Panic active; no VA queries')
     result=capture(session,b.m.Kernel(session,sy),sy,out)
     (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');record('DONE',power=result['power'])
   except BaseException as e:record('STOP',error=str(e),retry=False);raise
if __name__=='__main__':main()

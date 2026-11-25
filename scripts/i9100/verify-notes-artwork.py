#!/usr/bin/env python3
"""One BUILD-qualified owner: wake, verify Notes tile, open and inspect Notes."""
import argparse,hashlib,importlib.util,json,time
from datetime import datetime,timezone
from pathlib import Path
HERE=Path(__file__).resolve().parent
def module(name,file):
 s=importlib.util.spec_from_file_location(name,HERE/file)
 m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
ui=module('verify_notes_owner','ui-session.py');b=ui.b
notes=module('verify_notes_layout','inspect-notes-layout.py')

def capture_termination(kernel,symbols,out):
 result={}
 if '_i9100_notes_kill_payload' in symbols.values:
  import struct
  raw=kernel.read(symbols['_i9100_notes_kill_payload'],768)
  (out/'notes-kill-payload.bin').write_bytes(raw)
  w=struct.unpack('<192I',raw)
  if w[0]:
   b.o.require(w[0]==1 and w[7]<=16 and w[11]<=512 and w[13]==1 and w[14]==9 and w[15]==3,
               'Unknown Notes CoreMedia kill payload')
   item=dict(zip('sequence pid task pc lr sp fp count stack_error object copy_error bytes slide version signal role'.split(),w[:16]))
   item['frames']=[dict(fp=w[16+n*3],previous=w[17+n*3],lr=w[18+n*3]) for n in range(w[7])]
   item['object_hex']=raw[256:256+w[11]].hex()
   item['limit']='Original first CoreMedia self-kill object storage; not assumed CFString encoding'
   result['first_coremedia_kill']=item
 for name,capacity,stride in (('signal',16,16),('exit',8,12)):
  key='_i9100_notes_signal_diag' if name=='signal' else '_i9100_notes_exit_diag'
  if key not in symbols.values:continue
  raw=kernel.read(symbols[key],(1+capacity*stride)*4)
  (out/('notes-'+name+'.bin')).write_bytes(raw)
  words=__import__('struct').unpack('<'+'I'*(1+capacity*stride),raw)
  b.o.require(words[0]<=capacity,'Invalid Notes termination capacity')
  rows=[]
  for n in range(words[0]):
   row=words[1+n*stride:1+(n+1)*stride]
   if row[-1]!=1:rows.append(dict(published=False,raw=list(row)));continue
   if name=='signal':
    fields='pid signal source_pid source_pc source_lr kernel_caller irq flavor'.split()
    item=dict(zip(fields,row[:8]))
    item.update(source_name=raw[(1+n*stride+8)*4:(1+n*stride+12)*4].split(b'\0')[0].decode('ascii','replace'),
                target_task=hex(row[12]),idversion=row[13],published=True)
   else:
    fields='pid idversion target_task wait_status own_context exception code subcode csflags free_pages reserved published'.split()
    item=dict(zip(fields,row));item['signal']=row[3]&127
   rows.append(item)
  result[name]=dict(count=words[0],rows=rows)
 (out/'notes-termination.json').write_text(json.dumps(result,indent=2)+'\n')
 return result

def wait_notes_ready(session,kernel,symbols,layout,out,record):
 deadline=time.monotonic()+60
 for n in range(16):
  target=out/f'launch-{n:02d}';target.mkdir()
  try:
   state=notes.app.capture(session,kernel,symbols,'MobileNotes',layout,target,flags_only=True)
  except ValueError as error:
   if str(error) not in ('Process missing','UIApplication absent'):raise
   state=None
  ready=bool(state and state['flags']['calledNonSuspendedLaunchDelegate'] and
    not any(state['flags'][key] for key in ('isSuspended','isSuspendedUnderLock',
      'systemIsAnimatingApplicationLifecycleEvent','blockInteractionEvents')))
  record('NOTES_READY',ready=ready,pid=state['pid'] if state else None)
  if ready:return state
  b.o.require(time.monotonic()+2<deadline,'Notes launch deadline exhausted; no tap resend')
  time.sleep(2)
 raise TimeoutError('Notes launch observation budget exhausted; no tap resend')

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--kernel',type=Path,required=True)
 p.add_argument('--output',type=Path,required=True)
 p.add_argument('--home-reference',type=Path,required=True)
 p.add_argument('--inspect-existing',action='store_true',
                help='Observe the already launched Notes process; no icon tap')
 p.add_argument('--open-editor',action='store_true',
                help='Test the observed Notes Add button; do not type text')
 p.add_argument('--screen-only',action='store_true',
                help='Wake and capture current scanout without walking changing view objects')
 p.add_argument('--termination-only',action='store_true',
                help='Read retained Notes termination records without launching or waking an app')
 a=p.parse_args();out=b.o.confined(a.output,b.f.REPO/'out')
 symbols=b.m.Symbols(b.o.confined(a.kernel,b.f.REPO/'out'))
 reference=b.o.confined(a.home_reference,b.f.REPO/'out')
 old=json.loads(reference.read_text(encoding='utf8'))
 oldbytes=(reference.parent/'framebuffer.bin').read_bytes()
 b.o.require(hashlib.sha256(oldbytes).hexdigest()==old['raw_sha256'] and
  (old['width'],old['height'],old['stride'],old['format'])==(480,800,1920,'BGRX32'),
  'Qualified visual reference required')
 def tile(raw):
  return b''.join(raw[y*1920+393*4:y*1920+447*4][:54*4]
                  for y in range(173,227))
 expected=tile(oldbytes)
 b.o.require(len(set(expected))>=8,'Uniform Notes reference rejected')
 b.o.require(not out.exists(),'Fresh verification output required')
 layout=json.loads((b.o.ROOT/'research/ios6-alert-dismiss-20261117-0200/ui-runtime-layout.json').read_text())
 profile=json.loads((b.o.OUT/'inventory-20261106-211114-download-profile.json').read_text())
 with b.o.host_lock():
  device=b.o.cdc(b.o.Host().inventory())
  b.o.require(device and b.o.normalize_location(device['location'])==profile['location'],
              'Approved OS6 device missing')
  out.mkdir()
  with (out/'events.jsonl').open('x',encoding='utf8') as events,(out/'received.bin').open('xb') as captured:
   def record(phase,**fields):
    row=dict(time=datetime.now(timezone.utc).isoformat(),phase=phase,**fields)
    events.write(json.dumps(row)+'\n');events.flush()
    if phase in ('OPEN_OK','DTR_OK','HOME_VERIFIED','APP_VERIFIED','DONE','STOP','CLOSED'):
     print(json.dumps(row),flush=True)
   transport=None
   try:
    transport=b.f.WinTransport(device['port'],record)
    session=ui.OwnerSession(transport,symbols.tag,record,captured,timeout=20,
                            seconds=300,allow_input_test=True)
    session.handshake();kernel=b.m.Kernel(session,symbols)
    before=ui.status(session,kernel,symbols)
    (out/'before.json').write_text(json.dumps(before,indent=2)+'\n')
    if a.termination_only:
     b.o.require(not a.open_editor,'Termination capture cannot send Add input')
     result=capture_termination(kernel,symbols,out)
     (out/'result.json').write_text(json.dumps(dict(tag=symbols.tag,termination=result,status=before),indent=2)+'\n')
     record('DONE',power=before['power'])
     return
    if before['wake']['blanked'] and not a.open_editor:
     ui.wake_swipe(session,kernel,symbols,dict(xy=[95,730,360,730],ms=600),record)
    if a.screen_only:
     b.o.require(not a.open_editor,'Screen-only capture cannot send Add input')
     target=out/'frame';target.mkdir()
     frame=b.frame.capture_frame(kernel,symbols,target,device,32768,record)
     after=ui.status(session,kernel,symbols)
     (out/'result.json').write_text(json.dumps(dict(tag=symbols.tag,frame=frame,status=after,
       limit='Current scanout after bounded wake; no application object or editor success inferred'),indent=2)+'\n')
     record('DONE',power=after['power'])
     return
    if a.open_editor:
     b.o.require(a.inspect_existing,'Editor test requires observed existing Notes')
     source=out/'before-notes';source.mkdir()
     prior=notes.capture(session,kernel,symbols,layout,source)
     controller=next(o for o in prior['objects'].values() if o['class_name']=='NotesListController')
     item=prior['objects'][hex(controller['fields']['_addButton']['value'])]
     view=prior['objects'][hex(item['fields']['_view']['value'])]
     b.o.require(view['class_name']=='UINavigationButton' and
       tuple(view['layer']['position'])==(338.5,22.) and tuple(view['layer']['bounds'])==(0.,0.,33.,30.),
       'Observed Add button geometry changed; no input')
     if ui.wake_status(kernel,symbols)['blanked']:
      ui.wake_swipe(session,kernel,symbols,dict(xy=[95,730,360,730],ms=600),record)
     ready_dir=out/'before-add-ready';ready_dir.mkdir()
     ready=wait_notes_ready(session,kernel,symbols,layout,ready_dir,record)
     b.o.require((ready['pid'],ready['task'])==(prior['pid'],prior['task']),
                 'Notes replaced before Add input; no tap')
     b.o.require(ui.wake_status(kernel,symbols)['blanked']==0,'Display slept before Add input')
     record('ADD_INPUT_READY',pid=ready['pid'],suspended=False)
     ui.input_task(session,kernel,symbols,dict(action='tap',xy=[450,55],ms=200))
     keyboard_dir=out/'keyboard';keyboard_dir.mkdir()
     notes.capture_keyboard(kernel,ready,keyboard_dir)
     # Capture the observable result before walking transient editor layers.
     target=out/'frame';target.mkdir()
     frame=b.frame.capture_frame(kernel,symbols,target,device,32768,record)
     termination=capture_termination(kernel,symbols,out)
     appdir=out/'editor-application';appdir.mkdir()
     editor=notes.app.capture(session,kernel,symbols,'MobileNotes',layout,appdir,flags_only=True,geometry=True)
     power=ui.status(session,kernel,symbols)
     (out/'result.json').write_text(json.dumps(dict(tag=symbols.tag,frame=frame,
       application=editor,termination=termination,status=power,
       limit='Observed Add input and subsequent scanout/lifecycle; no typed text or editor success inferred'),indent=2)+'\n')
     record('DONE',power=power['power'])
     return
    elif not a.inspect_existing:
     home=out/'home';home.mkdir()
     frame=b.frame.capture_frame(kernel,symbols,home,device,32768,record)
     current=(home/'framebuffer.bin').read_bytes()
     b.o.require(tile(current)==expected,'Current Notes tile differs; app input canceled')
     # A complete scanout can outlast the normal 8-second lock screen
     # timer. Wake on a newly observed sleep after the tile was verified;
     # no app tap has been sent, so this is not a tap retry.
     if ui.wake_status(kernel,symbols)['blanked']:
      ui.wake_swipe(session,kernel,symbols,dict(xy=[95,730,360,730],ms=600),record)
     b.o.require(ui.wake_status(kernel,symbols)['blanked']==0,
                 'Display slept before app input; no tap')
     record('HOME_VERIFIED',reference_build=old['tag'],current_build=symbols.tag)
     ui.input_task(session,kernel,symbols,dict(action='tap',xy=[420,210],ms=200))
    wait_notes_ready(session,kernel,symbols,layout,out,record)
    target=out/'notes';target.mkdir()
    result=notes.capture(session,kernel,symbols,layout,target)
    b.o.require(result['application']['flags']['isClassic']==0 and
                result['application']['main_screen']['bounds']==[0.,0.,360.,600.],
                'Notes native launch geometry missing')
    b.o.require(result.get('background_installation',{}).get('artwork_verified') is True,
                'Actual artwork trampoline missing')
    b.o.require(result.get('shared_artwork',{}).get('preferred_scale')==1,
                'Original artwork preference was not set to index1')
    record('APP_VERIFIED',pid=result['pid'],artwork_index=1)
    target=out/'frame';target.mkdir()
    frame=b.frame.capture_frame(kernel,symbols,target,device,32768,record)
    power=ui.status(session,kernel,symbols)
    (out/'result.json').write_text(json.dumps(dict(tag=symbols.tag,
      application=result['application'],artwork=result['shared_artwork'],
      installation=result['background_installation'],frame=frame,status=power,
      limit='UI geometry, actual installation and loader preferences verified; button appearance and editing must be inspected'),indent=2)+'\n')
    record('DONE',power=power['power'])
   except BaseException as error:record('STOP',error=str(error),retry=False);raise
   finally:
    if transport:transport.close()
    record('CLOSED')
if __name__=='__main__':main()

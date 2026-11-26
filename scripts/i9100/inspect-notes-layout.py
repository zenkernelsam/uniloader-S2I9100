#!/usr/bin/env python3
"""Bounded original Notes object graph on an existing verified serial owner."""
import importlib.util,json,math,re,struct,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
def module(name,file):
 spec=importlib.util.spec_from_file_location(name,HERE/file)
 value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
app=module('notes_application','inspect-ui-app.py')
b=app.b

def capture_keyboard(kernel,state,out):
 """Read fixed original keyboard objects before long framebuffer transfers."""
 task=int(state['task'],16);user=kernel.user_pmap(int(state['pmap'],16))
 slide=int(state['slide'],16);result=dict(pid=state['pid'],task=state['task'],
  slide=hex(slide),objects={},limit='Sequential original singleton/layer reads; no setter or width success inferred')
 def word(at):return struct.unpack('<I',user.read(at,4))[0]
 def save():(out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
 if '_i9100_notes_keyboard_width_diag' in kernel.symbols.values:
  raw=kernel.read(kernel.symbols['_i9100_notes_keyboard_width_diag'],48)
  (out/'installation.bin').write_bytes(raw);w=struct.unpack('<12I',raw)
  b.o.require(w[0]==1 and w[1] in (1,2,3),'Unknown keyboard width installation')
  result['installation']=dict(zip('version state pid task idversion slide reason index vm_error installed restore_error touched'.split(),w))
  b.o.require(w[2]==state['pid'] and w[3]==task and w[5]==slide,'Keyboard installation belongs to another Notes')
  save()
 if '_i9100_notes_keyboard_transform_diag' in kernel.symbols.values:
  raw=kernel.read(kernel.symbols['_i9100_notes_keyboard_transform_diag'],48)
  (out/'transform-installation.bin').write_bytes(raw);w=struct.unpack('<12I',raw)
  b.o.require(w[0]==1 and w[1] in (1,2,3),'Unknown keyboard transform installation')
  result['transform_installation']=dict(zip('version state pid task idversion slide reason vm_error code installed restore_error touched'.split(),w))
  b.o.require(w[2]==state['pid'] and w[3]==task and w[5]==slide,'Keyboard transform belongs to another Notes')
  save()
 if '_i9100_notes_keyboard_shape_diag' in kernel.symbols.values:
  raw=kernel.read(kernel.symbols['_i9100_notes_keyboard_shape_diag'],48)
  (out/'shape-installation.bin').write_bytes(raw);w=struct.unpack('<12I',raw)
  b.o.require(w[0] in (1,2) and w[1] in (1,2,3),'Unknown keyboard shape installation')
  result['shape_installation']=dict(zip('version state pid task idversion slide reason vm_error code installed restore_error touched'.split(),w))
  b.o.require(w[2]==state['pid'] and w[3]==task and w[5]==slide,'Shape installation belongs to another Notes')
  if w[0]==2 and '_i9100_notes_shape_events' in kernel.symbols.values:
   raw=kernel.read(kernel.symbols['_i9100_notes_shape_events'],264)
   (out/'shape-events.bin').write_bytes(raw)
   result['shape_events']={}
   for role,constructor in enumerate(('initWithCoder','initWithGeometry')):
    events={}
    for phase,label in enumerate(('before','scaled','rejected')):
     version,count,pointer,*rectangles=struct.unpack_from('<3I8f',raw,(role*3+phase)*44)
     if version!=w[4] or not count:continue
     finite=[value if math.isfinite(value) else None for value in rectangles]
     events[label]=dict(count=count,widest_sample=hex(pointer),frame=finite[:4],padded_frame=finite[4:])
    result['shape_events'][constructor]=events
  save()
 def view(label,pointer,expected_base=None,implementation=False):
  if not pointer:result['objects'][label]=dict(address=None);save();return
  b.o.require(4096<=pointer<=0x3ffffe80 and not pointer&3,'Invalid keyboard object')
  isa=word(pointer);chain=[];cls=isa
  for _ in range(12):
   b.o.require(4096<=cls<=0x3ffffff0 and not cls&3,'Invalid keyboard class')
   chain.append(cls)
   if cls==0x397e7a18+slide:break  # original UIView
   cls=word(cls+4)
   if not cls:break
  b.o.require(expected_base is None or expected_base+slide in chain,'Unexpected keyboard class')
  row=dict(address=hex(pointer),isa=hex(isa),class_chain=[hex(x) for x in chain])
  result['objects'][label]=row;save()
  if implementation:
   raw=user.read(pointer,144);(out/(label+'.bin')).write_bytes(raw)
   row.update(layout=hex(struct.unpack_from('<I',raw,140)[0]),
    geometry_delegate=hex(struct.unpack_from('<I',raw,132)[0]));save()
  if 0x397e7a18+slide in chain:
   layer=word(pointer+4)
   if layer:
    internal=word(layer+12)
    if internal:
     raw=user.read(internal,128);(out/(label+'-layer.bin')).write_bytes(raw)
     values=struct.unpack_from('<6d',raw,32)
     b.o.require(all(math.isfinite(x) and abs(x)<=1e7 for x in values),'Invalid keyboard geometry')
     row['layer']=dict(position=list(values[:2]),bounds=list(values[2:]));save()
 # Input enqueue completion precedes UIKit's lazy keyboard construction.
 # Observe the original implementation singleton for a bounded interval;
 # never resend Add or interpret an absent early object as a zero-size view.
 deadline=time.monotonic()+8
 while not word(0x3981f558+slide):
  b.o.require(time.monotonic()<deadline,'Keyboard construction not observed')
  time.sleep(.2)
 for label,getter,slot,expected,base in (
  ('keyboard',0x32f44be0,0x3981f568,'4af67c10c0f28d60784400687047',0x397e7a18),
  ('implementation',0x32f4954c,0x3981f558,'46f20000c0f28d60784400687047',0x397e7a18),
  ('peripheral',0x32f36ec8,0x39821494,'90b54af2bc5401afc0f28e647c442068',None)):
  b.o.require(user.read(getter+slide,len(bytes.fromhex(expected)))==bytes.fromhex(expected),
              'Original keyboard getter changed')
  view(label,word(slot+slide),base,implementation=label=='implementation')
 result['dynamic_width_flag']=user.read(0x3981f54c+slide,1)[0];save()
 impl=result['objects']['implementation']
 if impl.get('layout'):view('layout',int(impl['layout'],16),0x397e7a18)
 peripheral=result['objects']['peripheral']
 if peripheral.get('address'):
  raw=user.read(int(peripheral['address'],16),12)
  view('host_view',struct.unpack_from('<I',raw,4)[0],0x397e7a18)
  view('automatic_keyboard',struct.unpack_from('<I',raw,8)[0],0x397e7a18)
 b.o.require(kernel.u32(task+0x18)==int(state['map'],16),'Keyboard task map changed')
 save();return result

def capture(session,kernel,symbols,layout,out):
 """No opener, writes, ObjC invocation or retry; malformed graph stops."""
 target=out/'application';target.mkdir()
 state=app.capture(session,kernel,symbols,'MobileNotes',layout,target,flags_only=True,geometry=True)
 original=module('notes_original','objc-image.py').MachImage(
  b.o.ROOT/'research/ios6-app-display-code-20261123/MobileNotes','c3520e7c487336219b0c78ced268185d')
 task=int(state['task'],16);mapva=int(state['map'],16);user=kernel.user_pmap(int(state['pmap'],16))
 info=struct.unpack('<21I',user.read(struct.unpack('<I',kernel.read(task+0x210,4))[0],84))
 mainbase=struct.unpack('<I',user.read(info[2],4))[0]
 header=user.read(mainbase,28)
 count,bytes_=struct.unpack_from('<2I',header,16)
 b.o.require(header[:8]==bytes.fromhex('cefaedfe0c000000') and count<=128 and bytes_<=16384,'Unknown Notes Mach-O')
 header=user.read(mainbase,28+bytes_);pos=28;uuid=None
 for _ in range(count):
  command,size=struct.unpack_from('<2I',header,pos)
  b.o.require(size>=8 and pos+size<=len(header),'Notes load commands outside header')
  if command==27:uuid=header[pos+8:pos+24].hex()
  pos+=size
 b.o.require(uuid==original.uuid,'Live Notes UUID differs')
 main_slide=mainbase-original.base;cache_slide=int(state['slide'],16)
 pages={};classes={};objects={};pending=[int(state['application'],16)];seen=set()
 result=dict(tag=symbols.tag,pid=state['pid'],task=state['task'],uuid=uuid,
  main_slide=hex(main_slide),cache_slide=hex(cache_slide),application=state,
  classes=classes,objects=objects,identity_stable=False,
  limit='Sequential read-only bounded graph and raw layer doubles; no setters or atomic UI claim')
 # Original UIImageTableArtwork.sharedInstance reads the singleton at
 # 3981f510+12. The superclass fields are verified from the matching cache.
 getter=user.read(0x32f4db9c+cache_slide,14)
 b.o.require(getter==bytes.fromhex('41f66810c0f28d607844c0687047'),
             'Original artwork singleton getter differs')
 artwork_pointer=struct.unpack('<I',user.read(0x3981f51c+cache_slide,4))[0]
 if artwork_pointer:
  artwork=user.read(artwork_pointer,64)
  (out/'shared-artwork.bin').write_bytes(artwork)
  b.o.require(struct.unpack_from('<I',artwork)[0]==0x397e88b4+cache_slide,
              'Original UIImageTableArtwork instance differs')
  result['shared_artwork']=dict(address=hex(artwork_pointer),
   images=hex(struct.unpack_from('<I',artwork,48)[0]),
   files=hex(struct.unpack_from('<I',artwork,52)[0]),
   preferred_scale=struct.unpack_from('<i',artwork,56)[0],
   preferred_device=struct.unpack_from('<i',artwork,60)[0],
   high_resolution_flag=user.read(0x3981f500+cache_slide,1)[0],
   limit='Read-only loader preference; does not prove a specific image loaded')
  files=struct.unpack_from('<I',artwork,52)[0]
  if files:
   slots=user.read(files,16);(out/'shared-artwork-files.bin').write_bytes(slots)
   entries=[]
   for pointer in struct.unpack('<4I',slots):
    if not pointer:break
    raw_file=user.read(pointer,20)
    (out/f'artwork-file-{pointer:08x}.bin').write_bytes(raw_file)
    isa,scale,device,data,length=struct.unpack('<5I',raw_file)
    b.o.require(isa==0x397eeb4c+cache_slide and length<=64*1024*1024,
                'Original artwork file metadata differs')
    entries.append(dict(address=hex(pointer),scale_index=scale,device=device,
       data=hex(data),length=length))
   else:raise ValueError('Artwork file list exceeds four-slot diagnostic bound')
   result['shared_artwork']['file_entries']=entries
 else:result['shared_artwork']=dict(address=None,initialized=False)
 if '_i9100_notes_background_diag' in symbols.values:
  raw=kernel.read(symbols['_i9100_notes_background_diag'],80)
  (out/'background-installation.bin').write_bytes(raw)
  w=struct.unpack('<20I',raw)
  b.o.require(w[0] in (1,2) and w[1]<=3,'Unknown Notes background installation schema')
  result['background_installation']=dict(zip(
   ('version','state','pid','task','idversion','header','cache_slide','site','error_stage',
    'kernel_error','trampoline','installed','rollback_error'),w[:13]))
  if w[1]==2:
   b.o.require(w[2]==state['pid'] and w[3]==task and w[5]==mainbase and w[11]==1,
               'Installed Notes background belongs to another process')
   branch=user.read(w[7],8);code=user.read(w[10],64)
   (out/'background-site.bin').write_bytes(branch);(out/'background-code.bin').write_bytes(code)
   b.o.require(struct.unpack('<2I',branch)==(0xf002f8df,w[10]+1),'Actual Notes drawing branch differs')
   result['background_installation']['branch_verified']=True
   if w[0]==2:
    b.o.require(w[15]==1 and w[13]==0x32f85e94+cache_slide and w[14]==w[10]+64,
                'Notes artwork installation differs')
    art_branch=user.read(w[13],8);art_code=user.read(w[14],104)
    (out/'artwork-site.bin').write_bytes(art_branch);(out/'artwork-code.bin').write_bytes(art_code)
    b.o.require(struct.unpack('<2I',art_branch)==(0xf000f8df,w[14]+1),
                'Actual Notes artwork branch differs')
    result['background_installation'].update(artwork_site=hex(w[13]),
        artwork_trampoline=hex(w[14]),artwork_verified=True)
 def save():(out/'result.json').write_text(json.dumps(result,indent=2)+'\n')
 def read(address,size):
  b.o.require(4096<=address<address+size<=0x40000000 and 0<size<=4096,'Bounded user object required')
  raw=bytearray()
  while size:
   page=address&~4095;offset=address&4095;n=min(size,4096-offset)
   if page not in pages:
    b.o.require(len(pages)<160,'Notes page budget exhausted')
    pages[page]=user.read(page,4096);(out/f'page-{page:08x}.bin').write_bytes(pages[page])
   raw.extend(pages[page][offset:offset+n]);address+=n;size-=n
  return bytes(raw)
 def word(address):return struct.unpack('<I',read(address,4))[0]
 with module('notes_strings','inspect-ui-hierarchy.py').OriginalStrings() as cache:
  def text(address):
   try:
    if address<0x30000000:return original.string(address-main_slide,192)
    return cache.string(address-cache_slide)
   except ValueError:return read(address,min(192,4096-(address&4095))).split(b'\0')[0].decode('utf8','replace')
  def classinfo(address):
   key=hex(address)
   if key in classes:return classes[key]
   b.o.require(len(classes)<48,'Notes class budget exhausted')
   data=word(address+16)&~3;ro=word(data+8) if word(data)&0x80000000 else data
   h=struct.unpack('<10I',read(ro,40))
   b.o.require(4<=h[2]<=4096,'Unbounded class instance')
   fields=[]
   if h[7]:
    step,n=struct.unpack('<2I',read(h[7],8));b.o.require(step==20 and n<=128,'Unknown Notes ivar list')
    raw=read(h[7]+8,n*20) if n else b''
    for i in range(n):
     off,name,types,alignment,size=struct.unpack_from('<5I',raw,i*20)
     if off:fields.append(dict(name=text(name),type=text(types),offset=word(off),size=size))
   c=dict(address=key,name=text(h[4]),size=h[2],superclass=word(address+4),fields=fields)
   classes[key]=c;return c
  def array(address):
   c=classinfo(word(address))
   if c['name'] not in ('__NSArrayI','__NSArrayM'):return None
   h=read(address,24);count=struct.unpack_from('<I',h,4)[0]
   b.o.require(count<=24,'Notes array bound exceeded')
   if c['name']=='__NSArrayI':
    values=list(struct.unpack('<'+'I'*count,read(address+8,count*4))) if count else []
   elif c['name']=='__NSArrayM':
    capacity,offset=struct.unpack_from('<2I',h,8);capacity>>=2;offset>>=2
    pointer=struct.unpack_from('<I',h,20)[0]
    b.o.require(count<=capacity<=64 and (not count or offset<capacity),'Unknown Notes array geometry')
    raw=read(pointer,capacity*4) if capacity else b''
    values=[struct.unpack_from('<I',raw,((offset+i)%capacity)*4)[0] for i in range(count)]
   else:return None
   return values
  keyboard={}
  for label,getter,slot,expected in (
   ('keyboard',0x32f44be0,0x3981f568,'4af67c10c0f28d60784400687047'),
   ('implementation',0x32f4954c,0x3981f558,'46f20000c0f28d60784400687047'),
   ('peripheral',0x32f36ec8,0x39821494,'90b54af2bc5401afc0f28e647c442068')):
   b.o.require(user.read(getter+cache_slide,len(bytes.fromhex(expected)))==bytes.fromhex(expected),
               'Original keyboard singleton getter differs: '+label)
   pointer=word(slot+cache_slide)
   keyboard[label]=hex(pointer)
   if pointer:pending.append(pointer)
  result['keyboard_singletons']=keyboard
  result['keyboard_dynamic_width_flag']=read(0x3981f54c+cache_slide,1)[0]
  while pending:
   address=pending.pop(0)
   if not address or address in seen:continue
   b.o.require(len(seen)<40,'Notes object budget exhausted');seen.add(address)
   c=classinfo(word(address));raw=read(address,c['size']);(out/f'object-{address:08x}.bin').write_bytes(raw)
   fields={};chain=[];cur=c
   for _ in range(16):
    chain.append(cur['name'])
    for f in cur['fields']:
     at,size=f['offset'],f['size']
     if 0<size<=64 and at+size<=len(raw):
      value=raw[at:at+size];fields[f['name']]=dict(f,hex=value.hex(),value=int.from_bytes(value,'little') if size<=4 else None)
    if not cur['superclass']:break
    cur=classinfo(cur['superclass'])
   else:raise ValueError('Notes superclass cycle/depth')
   obj=dict(address=hex(address),class_name=c['name'],chain=chain,fields=fields)
   objects[hex(address)]=obj
   if 'UIView' in chain and '_layer' in fields:
    layer=fields['_layer']['value']
    if layer:
     layer_raw=read(layer,32);internal=struct.unpack_from('<I',layer_raw,12)[0]
     if internal:
      native=read(internal,128);(out/f'layer-{internal:08x}.bin').write_bytes(native)
      pos=struct.unpack_from('<2d',native,32);bounds=struct.unpack_from('<4d',native,48)
      b.o.require(all(math.isfinite(x) and abs(x)<=1e7 for x in (*pos,*bounds)),'Nonfinite layer geometry')
      obj['layer']=dict(address=hex(layer),internal=hex(internal),
       parent=hex(struct.unpack_from('<I',native,8)[0]),position=pos,bounds=bounds,
       raw_sha256=__import__('hashlib').sha256(native).hexdigest())
   for name,f in fields.items():
    pointer=f['value']
    if f['size']!=4 or not f['type'].startswith('@') or not pointer:continue
    if name not in ('_delegate','_window','_navigationController','_navController','_rootViewController',
      '_view','_navigationBar','_toolbar','_tableView','_contentView','_navigationTransitionView',
      '_transitionView','_viewControllers','_childViewControllers','_subviewCache','_noteListController',
      '_listController','_rootController','_controller','_addButton','_cancelButton',
      '_navigationItem','_leftViews','_rightViews','_titleView','_customView',
      '_leftBarButtonItem','_rightBarButtonItem','_leftBarButtonItems','_rightBarButtonItems',
      '_automaticKeyboard','_hostView','m_layout','m_geometryDelegate','_keyplaneView',
      '_backgroundView','_keyboard'):continue
    b.o.require(4096<=pointer<=0x3fffffff and not pointer&3,'Invalid Notes child pointer')
    values=array(pointer)
    if values is not None:obj.setdefault('arrays',{})[name]=[hex(x) for x in values];pending.extend(values)
    else:pending.append(pointer)
   save()
 _,after=session.command('ports MobileNotes');(out/'ports-after.txt').write_bytes(after)
 b.o.require(app.identity(after)==(state['pid'],task) and kernel.u32(task+0x18)==mapva,'Notes identity changed')
 result['identity_stable']=True;save();return result

#!/usr/bin/env python3
"""Extract only original Settings metadata and code from the retained HFS image.

No mount, firmware download or device access. The original catalog/xattr/fork
hashes are checked against the retained split audit before decompression.
"""
import argparse,hashlib,importlib.util,json,os,plistlib,struct,sys,zlib
from pathlib import Path

HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[2]
def module(name,file):
    s=importlib.util.spec_from_file_location(name,HERE/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
audit=module('settings_hfs','audit-ios6-volume-split.py')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def fork_read(image,mapping):
    size=mapping['logical_bytes'];result=bytearray()
    if size>8*1024*1024:raise ValueError('Original fork exceeds extraction bound')
    for extent in mapping['extents']:
        n=min(size,len_range:=extent['blocks']*image.bs)
        if n:result.extend(image.read(extent['block']*image.bs,n));size-=n
        if not size:break
    if size:raise ValueError('Fork truncated')
    return bytes(result)
def decode(attr,resource):
    if len(attr)<16 or attr[:4]!=b'fpmc':raise ValueError('Unknown compressed-file metadata')
    kind,size=struct.unpack_from('<IQ',attr,4)
    if not 0<size<=8*1024*1024:raise ValueError('Bounded original file required')
    if kind==3:
        payload=attr[16:]
        raw=payload[1:] if payload[:1]==b'\xff' else zlib.decompress(payload)
    elif kind==4:
        if len(resource)<16:raise ValueError('Truncated resource header')
        offset=struct.unpack_from('>I',resource)[0];body=offset+4
        if not 16<=offset<=len(resource)-12:raise ValueError('Invalid resource data offset')
        chunks=(size+65535)//65536
        if body+8+chunks*8>len(resource):raise ValueError('Truncated type4 size table')
        data_start=struct.unpack_from('<I',resource,body+4)[0];cursor=body+data_start
        raw=bytearray()
        for n in range(chunks):
            compressed=struct.unpack_from('<I',resource,body+8+n*8)[0]
            if not 0<compressed<=131072 or cursor+compressed>len(resource):raise ValueError('Invalid type4 chunk')
            block=resource[cursor:cursor+compressed];cursor+=compressed
            output=block[1:] if block[:1]==b'\xff' else zlib.decompress(block)
            if len(output)!=min(65536,size-n*65536):raise ValueError('Uncompressed chunk length differs')
            raw.extend(output)
        raw=bytes(raw)
    else:raise ValueError('Unsupported compression type')
    if len(raw)!=size:raise ValueError('Original file size differs')
    return raw
def main():
    if os.environ.get('I9100_CPU_CAPPED')!='1':
        os.execvpe('taskset',['taskset','-c','0-13','nice','-n10','ionice','-c2','-n7',
            sys.executable,'-B',*sys.argv],dict(os.environ,I9100_CPU_CAPPED='1'))
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    out=a.output.resolve()
    if not out.is_relative_to(ROOT/'research') or out.exists():raise ValueError('Fresh research output required')
    original=ROOT/'uniloader-S2I9100/out/ios6-volume-split-audit-20261120-015900-947013/split-audit.json'
    record=json.loads(original.read_text());by_id={x['cnid']:x for x in record['catalog']}
    selected={x['cnid']:x for x in record['catalog'] if x['path'] in (
        '/Applications/Preferences.app/Preferences','/Applications/Preferences.app/Info.plist')}
    if len(selected)!=2:raise ValueError('Original Settings files missing')
    image=audit.HFS(ROOT/'assets/releases/ios6-sd-20261106/ROOTFS.HFS')
    data={}
    try:
        for node,index,raw in image.leaves(352):
            end=struct.unpack_from('>H',raw)[0]+2;fid,start,n=struct.unpack_from('>IIH',raw,4)
            if fid not in selected or raw[14:end].decode('utf-16be')!='com.apple.decmpfs':continue
            x=next(x for x in selected[fid]['attributes'] if x['name']=='com.apple.decmpfs')
            if sha(raw)!=x['sha256'] or struct.unpack_from('>I',raw,end)[0]!=16:raise ValueError('Original xattr differs')
            size=struct.unpack_from('>I',raw,end+12)[0];attr=raw[end+16:end+16+size]
            if sha(attr)!=x['value_sha256']:raise ValueError('Compression value changed')
            resource=fork_read(image,selected[fid]['resource_fork'])
            data[fid]=dict(raw=decode(attr,resource),attr=attr,resource=resource,source=selected[fid])
    finally:image.close()
    if len(data)!=2:raise ValueError('Incomplete original extraction')
    out.mkdir();rows=[]
    for fid,item in data.items():
        name=item['source']['name'];(out/name).write_bytes(item['raw'])
        (out/(name+'.decmpfs.bin')).write_bytes(item['attr'])
        if item['resource']:(out/(name+'.resource.bin')).write_bytes(item['resource'])
        rows.append(dict(path=item['source']['path'],cnid=fid,bytes=len(item['raw']),
            sha256=sha(item['raw']),xattr_sha256=sha(item['attr']),resource_sha256=sha(item['resource'])))
    plist=plistlib.loads((out/'Info.plist').read_bytes());code=(out/'Preferences').read_bytes()
    at=28;uuid=None;minimum=[];segments=[]
    for n in range(struct.unpack_from('<I',code,16)[0]):
        cmd,size=struct.unpack_from('<II',code,at)
        if not 8<=size<=len(code)-at:raise ValueError('Mach-O commands corrupt')
        if cmd==27:uuid=code[at+8:at+24].hex()
        if cmd==1:segments.append(dict(name=code[at+8:at+24].rstrip(b'\0').decode(),vmaddr=hex(struct.unpack_from('<I',code,at+24)[0])))
        if cmd==37:minimum.append(hex(struct.unpack_from('<I',code,at+8)[0]))
        at+=size
    summary=dict(result='PASS',hardware=False,source_image=str(image.path.relative_to(ROOT)),
        source_header_sha256=sha(image.header),original_split_sha256=sha(original.read_bytes()),
        files=rows,executable_uuid=uuid,segments=segments,min_version=minimum,
        plist={key:plist.get(key) for key in ('CFBundleExecutable','CFBundleIdentifier','UIDeviceFamily',
            'UISupportedInterfaceOrientations','UIRequiresFullScreen','UIStatusBarStyle','MinimumOSVersion')},
        limitation='Offline original bundle only. Current runtime CLASSIC environment/window geometry still unobserved.')
    (out/'metadata.json').write_text(json.dumps(summary,indent=2)+'\n',encoding='utf8')
    print(json.dumps(summary,indent=2))
if __name__=='__main__':main()

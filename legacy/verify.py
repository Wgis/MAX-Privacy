#!/usr/bin/env python3
"""Independent byte-level check of a generated unsigned APK against its JSON patch ledger."""
import argparse,hashlib,json,struct,zipfile,zlib
from pathlib import Path
from patch import BASE_SHA,sha,manifest_permissions,REMOVE_PERMISSIONS,Dex

def main():
 p=argparse.ArgumentParser();p.add_argument('original',type=Path);p.add_argument('unsigned',type=Path);p.add_argument('ledger',type=Path);a=p.parse_args();r=json.loads(a.ledger.read_text());assert sha(a.original.read_bytes())==r['input_sha256']==BASE_SHA;assert sha(a.unsigned.read_bytes())==r['output_sha256']
 changed=[]
 with zipfile.ZipFile(a.original) as orig,zipfile.ZipFile(a.unsigned) as mod:
  assert orig.testzip() is None and mod.testzip() is None;assert set(orig.namelist())==set(mod.namelist());assert len(set(mod.namelist()))==len(mod.namelist());
  for n in orig.namelist():
   x=orig.read(n);y=mod.read(n)
   if x==y:continue
   changed.append(n)
   if n.endswith('.dex'):
    expected=bytearray(x);d=Dex(x);post=Dex(y);assert d.code==post.code
    for entry in r['patches']:
     if entry['dex']!=n:continue
     offset=int(entry['offset'],16);assert offset==d.code[tuple(entry['method'])][0]+16;old=bytes.fromhex(entry['old']);new=bytes.fromhex(entry['new']);assert len(old)==len(new);assert expected[offset:offset+len(old)]==old;expected[offset:offset+len(new)]=new;assert y[offset:offset+len(new)]==new
    expected[12:32]=hashlib.sha1(expected[32:]).digest();struct.pack_into('<I',expected,8,zlib.adler32(expected[12:]));assert expected==y
   elif n=='AndroidManifest.xml':
    exp,_,removed=manifest_permissions(x,REMOVE_PERMISSIONS);assert y==exp and set(removed)==set(r['removed_permissions'])
   else:raise ValueError('unexpected changed member '+n)
  assert set(changed)=={p['dex'] for p in r['patches']} | ({'AndroidManifest.xml'} if r['removed_permissions'] else set())
  print('PASS:',len(r['patches']),'method patches;',len(r['removed_permissions']),'permissions removed;',len(orig.namelist()),'ZIP entries; changed:',', '.join(changed));print('Runtime, Android verifier and signature NOT tested.')
if __name__=='__main__':main()

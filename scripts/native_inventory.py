#!/usr/bin/env python3
"""Read-only ELF import and printable indicator inventory; no native execution.

Dynamic symbol tables (.dynsym/.dynstr) are parsed directly from the ELF image
in pure Python — no external readelf/NDK tooling is required on the runner.
"""
import argparse, pathlib, re, struct, sys, tempfile, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,write
WATCH=re.compile(r'^(?:socket|connect|send|sendto|sendmsg|recv|recvfrom|recvmsg|getaddrinfo|dlopen|dlsym|android_dlopen_ext|execve|system|popen|fork|ptrace|open|openat|fopen|readlink|ioctl|__system_property_get|__system_property_find|__android_log_write|__android_log_print)$')
IND=re.compile(rb'(?i)https?://|/proc/|/sys/|telemetry|analytics|apptracer|mytracker|trace-flow|logcat|magisk|\bfrida\b|hprof|advertising.?id')
def elf_undefined_symbols(data):
 """Names of undefined (imported) dynamic symbols of a 64-bit ELF image."""
 if data[:4]!=b'\x7fELF':raise ValueError('not an ELF image')
 if data[4]!=2:raise ValueError('only ELF64 is supported')
 e_shoff,=struct.unpack_from('<Q',data,0x28)
 e_shentsize,e_shnum=struct.unpack_from('<HH',data,0x3a)
 sections=[]
 for i in range(e_shnum):
  name,typ,flags,addr,offset,size,link,info,align,entsize=struct.unpack_from('<IIQQQQIIQQ',data,e_shoff+i*e_shentsize)
  sections.append({'type':typ,'offset':offset,'size':size,'link':link,'entsize':entsize})
 syms=next((s for s in sections if s['type']==11),None)  # SHT_DYNSYM
 if syms is None:return set()
 strs=sections[syms['link']]
 names=data[strs['offset']:strs['offset']+strs['size']]
 entsize=syms['entsize'] or 24
 imports=set()
 for off in range(syms['offset'],syms['offset']+syms['size'],entsize):
  st_name,st_info,st_other,st_shndx,st_value,st_size=struct.unpack_from('<IBBHQQ',data,off)
  if st_shndx!=0:continue  # defined, not an import
  end=names.find(b'\x00',st_name)
  if end<=st_name:continue
  imports.add(names[st_name:end].decode('ascii','replace'))
 return imports
def scan(apk):
 out=[]
 with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as td:
  for n in z.namelist():
   if not re.fullmatch(r'lib/arm64-v8a/[^/]+\.so',n):continue
   d=z.read(n);p=pathlib.Path(td)/'sample.so';p.write_bytes(d)
   imports=elf_undefined_symbols(d)
   matches=[]
   for m in re.finditer(rb'[\x20-\x7e]{5,}',d):
    if IND.search(m.group()):matches.append({'offset':hex(m.start()),'text':m.group()[:400].decode('ascii')})
   out.append({'file':n,'bytes':len(d),'import_count':len(imports),'watched_imports':sorted(s for s in imports if WATCH.fullmatch(s)),'indicators':matches})
 return {'apk_sha256':digest(apk),'architecture':'arm64-v8a','libraries':out,'limitations':'Imported functions and printable strings only. Does not resolve stripped symbols, indirect calls, runtime or native data flow. No malware or telemetry conclusions from imports alone.'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();r=scan(a.apk);write(a.out,r);print(len(r['libraries']),'native libraries')
if __name__=='__main__':main()

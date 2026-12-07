#!/usr/bin/env python3
"""Read-only ELF import and printable indicator inventory; no native execution."""
import argparse, pathlib, sys, re, zipfile, subprocess, tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,write
WATCH=re.compile(r'^(?:socket|connect|send|sendto|sendmsg|recv|recvfrom|recvmsg|getaddrinfo|dlopen|dlsym|android_dlopen_ext|execve|system|popen|fork|ptrace|open|openat|fopen|readlink|ioctl|__system_property_get|__system_property_find|__android_log_write|__android_log_print)$')
IND=re.compile(rb'(?i)https?://|/proc/|/sys/|telemetry|analytics|apptracer|mytracker|trace-flow|logcat|magisk|\bfrida\b|hprof|advertising.?id')
def scan(apk,readelf):
 out=[]
 with zipfile.ZipFile(apk) as z, tempfile.TemporaryDirectory() as td:
  for n in z.namelist():
   if not re.fullmatch(r'lib/arm64-v8a/[^/]+\.so',n):continue
   d=z.read(n);p=pathlib.Path(td)/'sample.so';p.write_bytes(d)
   res=subprocess.run([readelf,'--dyn-syms','--wide',str(p)],capture_output=True,text=True,check=True).stdout
   imports=set()
   for line in res.splitlines():
    m=re.search(r'\bUND\s+(\S+)',line)
    if m:imports.add(m[1].split('@')[0])
   matches=[]
   for m in re.finditer(rb'[\x20-\x7e]{5,}',d):
    if IND.search(m.group()):matches.append({'offset':hex(m.start()),'text':m.group()[:400].decode('ascii')})
   out.append({'file':n,'bytes':len(d),'import_count':len(imports),'watched_imports':sorted(s for s in imports if WATCH.fullmatch(s)),'indicators':matches})
 return {'apk_sha256':digest(apk),'architecture':'arm64-v8a','libraries':out,'limitations':'Imported functions and printable strings only. Does not resolve stripped symbols, indirect calls, runtime or native data flow. No malware or telemetry conclusions from imports alone.'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--readelf',default='readelf');a=p.parse_args();r=scan(a.apk,a.readelf);write(a.out,r);print(len(r['libraries']),'native libraries')
if __name__=='__main__':main()

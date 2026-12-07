#!/usr/bin/env python3
"""Read-only inventory of DEX telemetry-related strings and references; not a data-flow proof."""
import argparse, pathlib, sys, zipfile, re
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import *
p=argparse.ArgumentParser();p.add_argument('apk',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--compare',type=pathlib.Path);a=p.parse_args()
pattern=re.compile(r'(?i)https?://|mytracker|apptracer|telemetry|analytics|onelog|heap.?dump|\.hprof|logcat|clientstats|reachability|installed_apps|perf[_-](?:metric|snapshot|trace)|send_custom_event|advertising.?id|device.?fingerprint|install.?referrer')
findings=[];api=[]
watch={('Landroid/os/Debug;','dumpHprofData'),('Landroid/content/pm/PackageManager;','getInstalledPackages'),('Landroid/content/ClipboardManager;','getPrimaryClip'),('Landroid/location/LocationManager;','getLastKnownLocation'),('Landroid/provider/Settings$Secure;','getString'),('Ljava/lang/Runtime;','exec'),('Ljava/lang/ProcessBuilder;','start'),('Landroid/webkit/WebView;','addJavascriptInterface')}
with zipfile.ZipFile(a.apk) as z:
 for n,x in dexes(z):
  hits={i:s for i,s in enumerate(x.strings) if len(s)<=300 and pattern.search(s)};methods={i:m for i,m in enumerate(x.methods) if m[:2] in watch}
  for m,(o,_) in x.code.items():
   for pos,w in x.insns(o):
    op=core.u16(x.d,pos)&255
    if op in (0x1a,0x1b):
     i=core.u16(x.d,pos+2) if op==0x1a else core.u32(x.d,pos+2)
     if i in hits:findings.append({'dex':n,'method':list(m),'string':hits[i]})
    elif 0x6e<=op<=0x72 or 0x74<=op<=0x78:
     i=core.u16(x.d,pos+2)
     if i in methods:api.append({'dex':n,'method':list(m),'api':list(methods[i])})
result={'sha256':digest(a.apk),'strings':sorted({x['string'] for x in findings}),'references':findings,'api_references':api,'limitations':'Indicators only. No runtime, native or data-flow proof.'}
if a.compare:
 prev=read(a.compare);result['new_strings']=sorted(set(result['strings'])-set(prev['strings']));result['removed_strings']=sorted(set(prev['strings'])-set(result['strings']))
write(a.out,result);print(len(findings),'string references;',len(api),'API references')

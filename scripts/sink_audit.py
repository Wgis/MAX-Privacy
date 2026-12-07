#!/usr/bin/env python3
"""Read-only evidence: matched strings, invoking instructions and dispatch shapes.
Not a reachability or taint proof. Never emits patch bindings.
"""
import argparse, pathlib, sys, re, zipfile, struct, collections
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,dexes,digest,write,version
PATTERNS={
 'calls':r'vchat\.clientStats|CallAnalyticsUploader|CallAnalyticsDbHelper|calls-sdk-internal-analytics',
 'notifications':r'notifications_tracker_messages|fcm_notifications_analytics|call_notifications_analytics|socket_drop_analytics_sent|analytics_status',
 'performance':r'perf[_-](?:snapshots|metrics|trace|current|old)|perf-registrar-config',
 'heap':r'\.hprof|heap_dumps',
 'network':r'HOST_REACHABILITY|GET_HOST_REACHABILITY',
}
RX={k:re.compile(v,re.I) for k,v in PATTERNS.items()}
def instructions(x,o):
 for p,w in x.insns(o):
  op=core.u16(x.d,p)&255
  if op in (0x1a,0x1b):
   idx=core.u16(x.d,p+2) if op==0x1a else core.u32(x.d,p+2)
   yield p,'string',x.strings[idx]
  elif 0x6e<=op<=0x72 or 0x74<=op<=0x78:
   yield p,'invoke',x.methods[core.u16(x.d,p+2)]
  elif op in (0x2b,0x2c):
   q=p+2*struct.unpack_from('<i',x.d,p+2)[0]
   yield p,'switch',core.u16(x.d,q+2)
  elif 0x52<=op<=0x58:
   yield p,'iget',x.fields[core.u16(x.d,p+2)]
def scan(apk,reference):
 ver=version(reference); tracked={tuple(b['method']):id for id,b in ver['bindings'].items()}; hits=[]; direct=collections.defaultdict(list); known={}; counts=collections.Counter(); all_methods=0
 with zipfile.ZipFile(apk) as z:
  for n,x in dexes(z):
   for m,(o,acc) in x.code.items():
    all_methods+=1; ins=list(instructions(x,o)); groups=set(); matches=[]
    for p,k,val in ins:
     if k=='string':
      for label,rx in RX.items():
       if rx.search(val): groups.add(label); matches.append({'category':label,'offset':hex(p),'value':val[:1000]})
     elif k=='invoke':direct[val].append((n,m,hex(p)))
    if groups or m in tracked:
     item={'dex':n,'method':m,'code_offset':hex(o),'instruction_units':core.u32(x.d,o+12),'try_count':core.u16(x.d,o+6),'matches':matches,'switch_sizes':[v for _,k,v in ins if k=='switch'],'calls':[{'offset':hex(p),'target':v} for p,k,v in ins if k=='invoke']}
     if groups: hits.append(item);counts.update(groups)
     if m in tracked:known[tracked[m]]=item
 for item in hits+list(known.values()):item['direct_callers']=[{'dex':n,'method':m,'offset':p} for n,m,p in direct[tuple(item['method'])]]
 return {'apk_sha256':digest(apk),'reference':reference,'methods_scanned':all_methods,'category_method_counts':dict(counts),'findings':hits,'reference_targets_present':known,'limitations':'Direct DEX invokes only; reflection, native code, interface dispatch and runtime not resolved. A switch may represent coroutine state or unrelated merged behavior. Strings do not prove transmission.'}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--reference',required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();r=scan(a.apk,a.reference);write(a.out,r);print(r['methods_scanned'],r['category_method_counts'])
if __name__=='__main__':main()

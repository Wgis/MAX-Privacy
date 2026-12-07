#!/usr/bin/env python3
"""Read-only inventory of selected telemetry strings and exact method references."""
import argparse, csv, re, zipfile
from collections import Counter
from pathlib import Path
from patch import Dex,RULES,u16,u32
PAT=re.compile(r'(?i)^(?:HOST_REACHABILITY|GET_HOST_REACHABILITY|installed_apps|vchat\.clientStats|.*(?:api/crash/upload|send_custom_event_batch|tracker-api\.vk-analytics\.ru|sdk-api\.apptracer\.ru|uvapi\.okcdn\.ru|stats-dg\.rustore\.ru).*|analytics-enabled|mytracker-enabled|rustore-host-analytics|tracer-oom-dump-version|perf-registrar-config|android-use-logcat-logger|user-debug-report|calls-sdk-internal-analytics\.db|perf_snapshots|oneme_heap_dump\.hprof|dump\.hprof|fcm_notifications_analytics|call_notifications_analytics|notifications_tracker_messages|vkcm_sdk_client_no_master_host_found)$')
def scan(apk,out):
    wanted={tuple(r['method']) for r in RULES}; count=Counter(); hits=[]; refs=[]
    with zipfile.ZipFile(apk) as z:
        for name in z.namelist():
            if not re.fullmatch(r'classes\d*\.dex',name):continue
            x=Dex(z.read(name));d=x.d;st={i for i,s in enumerate(x.strings) if PAT.fullmatch(s) and len(s)<250}; mt={i for i,m in enumerate(x.methods) if m in wanted or m[:2] in [('Landroid/os/Debug;','dumpHprofData'),('Landroid/content/pm/PackageManager;','getInstalledPackages'),('Landroid/provider/Settings$Secure;','getString'),('Lcom/google/android/gms/ads/identifier/AdvertisingIdClient;','getAdvertisingIdInfo')]}
            for m,(o,a) in x.code.items():
                for p,w in x.insns(o):
                    op=u16(d,p)&255
                    if op in (0x1a,0x1b):
                        i=u16(d,p+2) if op==0x1a else u32(d,p+2)
                        if i in st:hits.append([name,*m,hex(o),hex(p),x.strings[i]])
                    elif 0x6e<=op<=0x72 or 0x74<=op<=0x78:
                        i=u16(d,p+2)
                        if i in mt:
                            target=x.methods[i]; count[target]+=1;refs.append([name,*m,hex(p),*target])
    out.mkdir(parents=True,exist_ok=True)
    for fname,header,rows in [('telemetry_string_xrefs.tsv',['dex','class','method','prototype','code_offset','instruction','string'],hits),('selected_callers.tsv',['dex','caller_class','caller_method','caller_prototype','instruction','callee_class','callee_method','callee_prototype'],refs),('selected_call_counts.tsv',['class','method','prototype','static_invoke_count'],[(*k,v) for k,v in sorted(count.items())])]:
        with (out/fname).open('w',encoding='utf8',newline='') as f:w=csv.writer(f,delimiter='\t');w.writerow(header);w.writerows(rows)
    print(len(hits),'string refs;',len(refs),'selected invoke refs')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('apk',type=Path);p.add_argument('out',type=Path);a=p.parse_args();scan(a.apk,a.out)

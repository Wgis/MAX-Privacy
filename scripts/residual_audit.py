#!/usr/bin/env python3
"""Read-only comparison of known sensitive references and entry stubs.
Does not infer whole-program reachability, data flows, or runtime behavior.
"""
import argparse, collections, pathlib, re, struct, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,dexes,digest,version,verify,write,require
from scripts.sink_audit import RX

# Sensitive APIs can be normal application functionality. Classification is a review queue.
API_GROUPS={
 'location': r'^Landroid/location/.*;->(?:getLastKnownLocation|requestLocationUpdates|getCurrentLocation|getLatitude|getLongitude)\(',
 'contacts_or_content':r'^Landroid/content/ContentResolver;->(?:query|openInputStream|openFileDescriptor)\(',
 'clipboard':r'^Landroid/content/ClipboardManager;->(?:getPrimaryClip|addPrimaryClipChangedListener)\(',
 'audio':r'^Landroid/media/(?:AudioRecord|MediaRecorder);->(?:start|startRecording|read)\(',
 'camera':r'^Landroid/hardware/(?:Camera|camera2/CameraManager);->(?:open|openCamera|startPreview)\(',
 'screen':r'^Landroid/media/projection/.*;->(?:getMediaProjection|createVirtualDisplay)\(',
 'identifiers':r'^Landroid/(?:provider/Settings\$Secure;->getString|telephony/TelephonyManager;->(?:getDeviceId|getImei|getSubscriberId|getSimSerialNumber))\(',
 'package_inventory':r'^Landroid/content/pm/PackageManager;->(?:getInstalledPackages|getInstalledApplications|queryIntentActivities)\(',
 'diagnostics':r'^Landroid/os/Debug;->(?:dumpHprofData|startMethodTracing|startMethodTracingSampling)\(',
 'process_execution':r'^Ljava/lang/(?:Runtime;->exec|ProcessBuilder;->start)\(',
 'dynamic_loading':r'^L(?:dalvik/system/(?:DexClassLoader|InMemoryDexClassLoader);-><init>|java/lang/System;->(?:load|loadLibrary))\(',
 'webview':r'^Landroid/(?:webkit/WebView;->(?:addJavascriptInterface|setWebContentsDebuggingEnabled)|webkit/SslErrorHandler;->proceed)\(',
 'installer':r'^Landroid/content/pm/PackageInstaller\$Session;->(?:commit|requestUserPreapproval)\(',
 'network':r'^Landroid/net/(?:ConnectivityManager;->(?:getAllNetworks|bindProcessToNetwork)|Network;->(?:bindSocket|openConnection))\(',
}
APIS={k:re.compile(v) for k,v in API_GROUPS.items()}
STRINGS={**RX,'external_analytics':re.compile(r'tracker-api\.vk-analytics\.ru|sdk-api\.apptracer\.ru|uvapi\.okcdn\.ru|stats-dg\.rustore\.ru|send_custom_event_batch',re.I)}
RETURNS={0x0e,0x0f,0x10,0x11}
# Only recognized, straight-line entry sequences. A protected throwing opcode could branch to a catch.
PURE={0x00,0x12,0x13,0x14,0x15,0x16,0x17,0x18,0x19}
ALLOWED=PURE|RETURNS|{0x1a,0x1b,0x62,0x22,0x70,0x6e,0x0c}

def entry_status(x,m):
    o,_=x.code[m]; ops=[]; throwing_units=[]
    size=core.u32(x.d,o+12); start=o+16; q=start+2*size+2*(size%2)
    protected=[struct.unpack_from('<IHH',x.d,q+8*i)[:2] for i in range(core.u16(x.d,o+6))]
    for p,w in x.insns(o):
        op=core.u16(x.d,p)&255;ops.append(op)
        if op not in ALLOWED or len(ops)>8:return {'status':'unresolved','ops':ops}
        if op not in PURE|RETURNS|{0x0c}:throwing_units.append((p-start)//2)
        if op in RETURNS:
            if any(t<=k<t+l for k in throwing_units for t,l in protected):return {'status':'exception_path_unresolved','ops':ops,'protected_ranges':protected}
            return {'status':'entry_returns','ops':ops,'return_offset':p,'protected_ranges':protected}
    return {'status':'unresolved','ops':ops}

def scan(apk,targets):
    counts=collections.Counter(); rows=[]; entries={}; methods=0
    with zipfile.ZipFile(apk) as z:
        for n,x in dexes(z):
            watched={i:[k for k,rx in STRINGS.items() if rx.search(s)] for i,s in enumerate(x.strings) if len(s)<=4000}
            watched={i:v for i,v in watched.items() if v}
            apis={}
            for i,(c,m,pr) in enumerate(x.methods):
                s=c+'->'+m+pr; labels=[k for k,rx in APIS.items() if rx.search(s)]
                if labels:apis[i]=labels
            for m,(o,_) in x.code.items():
                methods+=1; key=(n,m); pid=targets.get(key); entry=entry_status(x,m) if pid else None
                if pid:entries[pid]={'dex':n,'method':m,**entry}
                for p,w in x.insns(o):
                    op=core.u16(x.d,p)&255; groups=[]; value=None; kind=None
                    if op in (0x1a,0x1b):
                        i=core.u16(x.d,p+2) if op==0x1a else core.u32(x.d,p+2);groups=watched.get(i,[])
                        if groups:value=x.strings[i];kind='literal'
                    elif 0x6e<=op<=0x72 or 0x74<=op<=0x78:
                        i=core.u16(x.d,p+2);groups=apis.get(i,[])
                        if groups:value='->'.join(x.methods[i][:2])+x.methods[i][2];kind='invoke'
                    if not groups:continue
                    state='not_analyzed_for_reachability'
                    if entry and entry['status']=='entry_returns' and p>entry['return_offset']:state='after_entry_return'
                    elif entry and entry['status']!='entry_returns':state='patched_entry_unresolved'
                    for g in groups:
                        counts[g,state]+=1;rows.append({'category':g,'state':state,'kind':kind,'dex':n,'method':m,'offset':hex(p),'value':value[:500],'rule':pid})
    return {'sha256':digest(apk),'methods':methods,'entries':entries,'counts':{g:{s:v for (k,s),v in counts.items() if k==g} for g in sorted({k for k,s in counts})},'references':rows}

def compare(src,modified,v,profile,ledger,spoof_report=None,rebrand_report=None):
    verify(src,modified,v,profile,ledger,spoof_report,rebrand_report)
    ver=version(v); targets={(b['dex'],tuple(b['method'])):i for i in ver['profiles'][profile] for b in [ver['bindings'][i]]}
    original=scan(src,{});candidate=scan(modified,targets)
    def key(r):return (r['dex'],tuple(r['method']),r['offset'],r['category'],r['kind'],r['value'])
    after={key(r) for r in candidate['references']};removed=[r for r in original['references'] if key(r) not in after]
    return {'version':v,'profile':profile,'original':original,'candidate':candidate,'references_no_longer_present':removed,'limitations':['Reference inventory, not data-flow or malware verdict.','after_entry_return only proves no normal fallthrough from the recognized entry stub, not global absence or ART validity.','Other methods may be unreachable, functional, or invoked via reflection/JNI. Not analyzed for reachability does not mean active telemetry.','No network interception, no authorization or anti-fraud modifications, no runtime test.']}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('original',type=pathlib.Path);p.add_argument('candidate',type=pathlib.Path);p.add_argument('--version',required=True);p.add_argument('--profile',choices=['daily','research'],required=True);p.add_argument('--ledger',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--spoof-report',type=pathlib.Path);p.add_argument('--rebrand-report',type=pathlib.Path);a=p.parse_args();require(not a.out.exists(),'output exists');r=compare(a.original,a.candidate,a.version,a.profile,a.ledger,a.spoof_report,a.rebrand_report);write(a.out,r);print('Compared',r['candidate']['methods'],'methods;',len(r['candidate']['references']),'candidate references')
if __name__=='__main__':main()

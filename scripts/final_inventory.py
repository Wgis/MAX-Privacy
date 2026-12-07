#!/usr/bin/env python3
"""Bounded read-only scan of direct DEX references. No runtime or reachability claims."""
import argparse,collections,json,pathlib,re,sys,zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,dexes,digest,version,write
from scripts.sink_audit import instructions
PATTERNS={
 'mytracker_api':r'^Lcom/my/tracker/.*;->(?:init\w*|start\w*|track\w*|handleDeeplink|flush|setCustomUserId\w*)\(',
 'heap_dump':r'^Landroid/os/Debug;->dumpHprofData\(',
 'tls_proceed':r'^Landroid/webkit/SslErrorHandler;->proceed\(',
 'dynamic_code':r'^L(?:dalvik/system/(?:DexClassLoader|InMemoryDexClassLoader|DexFile)|java/lang/System);->(?:<init>|load|loadLibrary|loadDex)\(',
 'ipc_identity':r'^Landroid/os/Binder;->(?:getCallingUid|getCallingPid|clearCallingIdentity)\(',
 'cellular_routing':r'^Landroid/net/(?:Network|ConnectivityManager);->(?:getSocketFactory|bindSocket|bindProcessToNetwork|requestNetwork|openConnection)\(',
 'package_install':r'^Landroid/content/pm/PackageInstaller(?:\$Session)?;->(?:createSession|commit|requestUserPreapproval)\(',
 'cct_producer':r'^Locl;->a\(',
 'call_rpc':r'^L(?:Ljo1|jo1|vw8);-><init>\(',
 'device_id_provider':r'^Lbo6;->b\(\)Ljava/lang/String;',
 'process_start':r'^Ljava/lang/(?:Runtime|ProcessBuilder);->(?:exec|start)\(',
 'uri_grants':r'^Landroid/(?:content/Context|app/Activity);->(?:grantUriPermission|revokeUriPermission)\(',
 'webview_bridge':r'^Landroid/webkit/WebView;->(?:addJavascriptInterface|setWebContentsDebuggingEnabled)\(',
}
RX={k:re.compile(v) for k,v in PATTERNS.items()}
STR=re.compile(r'^(?:GDT_CLIENT_METRICS|FCM_CLIENT_EVENT_LOGGING|FIREBASE_ML_SDK|WebAppVerifyMobileId|vchat\.clientStats|vchat\.getLogUploadUrl|log\.externalLog(?:\.upload)?|HOST_REACHABILITY|GET_HOST_REACHABILITY|tracer_is_disabled|analytics-enabled|mytracker-enabled|dps|web_app:ssl_check)$')
def scan(apk,ref):
 v=version(ref); rules={(b['dex'],tuple(b['method'])):k for k,b in v['bindings'].items()}; counts=collections.Counter(); sites=collections.defaultdict(list); literals=collections.defaultdict(list); inspected=0; invokes=0
 with zipfile.ZipFile(apk) as z:
  for n,x in dexes(z):
   for m,(o,a) in x.code.items():
    inspected+=1
    for p,k,val in instructions(x,o):
     if k=='invoke':
      invokes+=1;t=val[0]+'->'+val[1]+val[2]
      for label,r in RX.items():
       if r.search(t):
        sites[label].append({'dex':n,'caller':m,'offset':hex(p),'target':val,'caller_rule':rules.get((n,m)),'target_rule':next((r for (dn,dm),r in rules.items() if dm==val),None)})
     elif k=='string' and STR.fullmatch(val):literals[val].append({'dex':n,'method':m,'offset':hex(p),'rule':rules.get((n,m))})
 return {'sha256':digest(apk),'methods':inspected,'direct_invokes':invokes,'api_sites':dict(sites),'literal_sites':dict(literals),'limitations':'Direct instructions only. Caller/target rule means descriptor match, not a proof of runtime reachability or suppression.'}
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--reference',default='26.43.0');p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();r=scan(a.apk,a.reference);write(a.out,r);print(r['methods'],r['direct_invokes'],{k:len(v) for k,v in r['api_sites'].items()})

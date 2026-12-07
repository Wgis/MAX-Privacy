#!/usr/bin/env python3
"""Create a review-only lockfile from explicitly selected targets; never install it."""
import argparse, pathlib, sys, zipfile, subprocess, re
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import *
p=argparse.ArgumentParser();p.add_argument('apk',type=pathlib.Path);p.add_argument('--reference',required=True);p.add_argument('--version',required=True);p.add_argument('--version-code',type=int,required=True);p.add_argument('--mapping',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--apksigner',required=True);p.add_argument('--aapt2',required=True);a=p.parse_args()
require(re.fullmatch(r'\d+(?:\.\d+)+',a.version) and a.version_code>0,'bad version');require(not a.out.exists() and a.out.parent.resolve()!=(ROOT/'versions').resolve(),'output must be a new draft outside versions/')
ref=version(a.reference);rules=catalog();spec=read(a.mapping);profiles=spec['profiles'];mapping=spec['bindings'];ids=set(profiles['daily'])|set(profiles['research']);require(set(profiles)=={'daily','research'} and set(profiles['daily'])<=set(profiles['research']) and ids==set(mapping) and ids<=rules.keys(),'mapping/profile mismatch')
require(all(rules[id]['status']=='static_only' for id in profiles['daily']),'experimental rule in daily profile')
for k,v in profiles.items():require(len(v)==len(set(v)) and v,'duplicate or empty profile')
# Full cryptographic verification and signer pin; package/version checked separately.
subprocess.run([sys.executable,str(ROOT/'scripts/check_source.py'),str(a.apk),'--reference',a.reference,'--allow-new','--apksigner',a.apksigner],check=True)
badging=subprocess.run([a.aapt2,'dump','badging',str(a.apk)],capture_output=True,text=True,check=True).stdout
require(re.search(r"^package: name='ru\.oneme\.app' versionCode='"+str(a.version_code)+r"' versionName='"+re.escape(a.version)+r"'",badging,re.M),'package/version metadata mismatch')
with zipfile.ZipFile(a.apk) as z:
 xs=dict(dexes(z));bindings={};targets=set()
 for id,b in mapping.items():
  require(id in rules and set(b)<= {'dex','method','symbols'} and {'dex','method'}<=set(b),'unexpected mapping fields');n=b['dex'];m=tuple(b['method']);require(n in xs and m in xs[n].code and (n,m) not in targets,'missing or duplicate target');targets.add((n,m));x=xs[n];mode=rules[id]['mode'];pos,old,new=x.stub(m,mode,b.get('symbols'))
  bindings[id]={'dex':n,'method':list(m),'mode':mode,'old':old.hex(),'new':new.hex(),'body_sha256':core.sha(body(x,m)),'fingerprint':fingerprint(x,m),'symbols':b.get('symbols',{})}
 draft={'version':a.version,'version_code':a.version_code,'apk_sha256':digest(a.apk),'signer_sha256':ref['signer_sha256'],'manifest_sha256':core.sha(z.read('AndroidManifest.xml')),'dex_sha256':{n:core.sha(x.d) for n,x in xs.items()},'profiles':profiles,'bindings':bindings,'status':'review_required'}
 write(a.out,draft);print('DRAFT only: review every target and side effect before committing a lockfile.')

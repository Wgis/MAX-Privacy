#!/usr/bin/env python3
import argparse, pathlib, sys, subprocess, re
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,digest,require
p=argparse.ArgumentParser();p.add_argument('apk',type=pathlib.Path);p.add_argument('--reference',required=True);p.add_argument('--apksigner',required=True);p.add_argument('--allow-new',action='store_true');a=p.parse_args();v=version(a.reference)
r=subprocess.run([a.apksigner,'verify','--verbose','--print-certs',str(a.apk)],capture_output=True,text=True)
if r.returncode!=0:
    print(r.stdout);print(r.stderr,file=sys.stderr);sys.exit(r.returncode)
certs=re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F:]+)\s*$',r.stdout,re.M);require([x.replace(':','').lower() for x in certs]==[v['signer_sha256']],'unexpected signer')
h=digest(a.apk);require(a.allow_new or h==v['apk_sha256'],'unapproved source hash');print(h)

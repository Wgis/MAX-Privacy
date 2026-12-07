#!/usr/bin/env python3
"""Rebuild resources with apktool and diff them against the stock APK.

Runs a full apktool build of the (already rebranded) decode tree, verifies that
only resources, resources.arsc and AndroidManifest.xml changed relative to the
stock APK (DEX members are rebuilt by apktool but excluded — the swap stage
keeps stock DEX bytes / the on-the-fly spoof DEX), and emits a pinned report
consumed by scripts/seed_spoof.py and engine.py.
"""
import argparse, json, pathlib, re, subprocess, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,digest,version,require

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('stock',type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--out',type=pathlib.Path)
    p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--apktool',type=pathlib.Path,required=True)
    a=p.parse_args()
    require(not a.report.exists(),'report exists')
    ver=version(a.version);require('rebrand' in ver,'no reviewed rebrand for '+a.version)
    if not a.out.exists():
        subprocess.run(['java','--add-opens=java.base/java.util=ALL-UNNAMED','-jar',str(a.apktool.resolve()),'b',str(a.decode.resolve()),'-o',str(a.out.resolve())],check=True)
    require(digest(a.out)==digest(a.out),'output unreadable')
    with zipfile.ZipFile(a.stock) as z:
        require(z.testzip() is None,'stock CRC failure');stock={n:z.read(n) for n in z.namelist()}
    with zipfile.ZipFile(a.out) as z:
        require(z.testzip() is None,'output CRC failure');new={n:z.read(n) for n in z.namelist()}
    def cat(n):
        return n if '/' not in n else n.split('/')[0]
    changed={n for n in set(stock)|set(new) if stock.get(n)!=new.get(n)}
    changed={n for n in changed if not re.fullmatch(r'classes\d*\.dex',n)}  # DEX members come from the spoof stage, not apktool
    allowed={n for n in changed if cat(n) in ('res','resources.arsc','AndroidManifest.xml')}
    require(changed==allowed,'non-resource changes leaked: '+repr(sorted(changed-allowed)))
    entries={}
    for n in sorted(changed):
        s=stock.get(n);w=new.get(n)
        entries[n]={'stock_sha256':core.sha(s) if s is not None else None,'new_sha256':core.sha(w) if w is not None else None,'added':s is None,'removed':w is None}
    rep={'version':a.version,'manifest_sha256':core.sha(new['AndroidManifest.xml']),'entries':entries,'changed_count':len(entries)}
    a.report.write_text(json.dumps(rep,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"rebrand: {len(entries)} resource entries swapped; manifest sha {rep['manifest_sha256'][:12]}...")
if __name__=='__main__':main()

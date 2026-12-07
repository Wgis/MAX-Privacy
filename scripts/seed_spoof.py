#!/usr/bin/env python3
"""Apply the reviewed seed spoof: replace one DEX member with the pinned build.

The spoofed DEX (seed-spoof/<version>/classes.dex, sha256 pinned in the version
JSON) carries a Java replacement of the native integrity-seed method. Every
other ZIP member is copied byte-for-byte; the replaced member keeps the stock
compression. Deterministic for a fixed input and pinned DEX.
"""
import argparse, pathlib, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,digest,version,require

def spoof(src,out,v):
    ver=version(v); require('seed_spoof' in ver,'no reviewed seed spoof for '+v)
    s=ver['seed_spoof']; target=s['dex']
    require(digest(src)==ver['apk_sha256'],'unapproved APK hash; run inspect instead')
    dex_path=pathlib.Path(__file__).resolve().parents[1]/'seed-spoof'/v/'classes.dex'
    require(dex_path.exists(),'missing pinned spoof DEX '+str(dex_path))
    require(core.sha(dex_path.read_bytes())==s['classes_dex_sha256'],'spoof DEX hash mismatch')
    require(dex_path.read_bytes()[:4]==b'dex\n' and core.u32(dex_path.read_bytes(),32)==len(dex_path.read_bytes()),'spoof DEX unsupported')
    new=dex_path.read_bytes()
    with zipfile.ZipFile(src) as z:
        require(z.testzip() is None,'ZIP CRC failure')
        names=z.namelist(); require(target in names,'target DEX missing')
        require(len(names)==len(set(names)),'duplicate ZIP entries')
        with zipfile.ZipFile(out,'w') as w:
            for i in z.infolist():
                data=new if i.filename==target else z.read(i.filename)
                w.writestr(i,data,i.compress_type)
    with zipfile.ZipFile(src) as a,zipfile.ZipFile(out) as z:
        require(z.testzip() is None,'output CRC failure')
        require(set(z.namelist())==set(names),'entry set changed')
        changed=[n for n in names if a.read(n)!=z.read(n)]
        require(changed==[target],'unexpected change: '+repr(changed))
        require(core.sha(z.read(target))==s['classes_dex_sha256'],'output DEX mismatch')
        require(core.sha(z.read(target))==s['classes_dex_sha256'],'output DEX mismatch')
    return {'input_sha256':digest(src),'output_sha256':digest(out),'version':v,'spoofed_dex':target,'spoofed_dex_sha256':s['classes_dex_sha256'],'stock_dex_sha256':s['stock_classes_dex_sha256']}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=pathlib.Path);p.add_argument('output',type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--report',type=pathlib.Path)
    a=p.parse_args();require(not a.output.exists(),'output exists')
    r=spoof(a.input,a.output,a.version)
    if a.report:pathlib.Path(a.report).write_text(__import__('json').dumps(r,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"PASS: spoofed {r['spoofed_dex']} ({r['stock_dex_sha256'][:12]}... -> {r['spoofed_dex_sha256'][:12]}...); all other entries byte-identical")

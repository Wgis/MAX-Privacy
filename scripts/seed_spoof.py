#!/usr/bin/env python3
"""Apply the seed spoof: replace one DEX member with the on-the-fly build.

The spoofed DEX (built by scripts/build_spoof_dex.py from the smali template
with constants derived from this very stock APK) replaces exactly one ZIP
member; every other member is copied byte-for-byte and the stock compression
is kept. The build report carries the exact DEX hash and the re-derived
binding overrides consumed by engine.py --spoof-report.
"""
import argparse, json, pathlib, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,digest,version,require

def spoof(src,out,v,dex_path,report_path):
    ver=version(v); require('seed_spoof' in ver,'no reviewed seed spoof for '+v)
    s=ver['seed_spoof']; target=s['dex']
    require(digest(src)==ver['apk_sha256'],'unapproved APK hash; run inspect instead')
    rep=json.loads(pathlib.Path(report_path).read_text(encoding='utf-8'))
    require(rep['version']==v and rep['dex']==target,'spoof report mismatch')
    require(rep['stock_dex_sha256']==s['stock_classes_dex_sha256'],'stock DEX pin mismatch')
    new=pathlib.Path(dex_path).read_bytes()
    require(core.sha(new)==rep['dex_sha256'],'spoof DEX hash mismatch')
    require(new[:4]==b'dex\n' and core.u32(new,32)==len(new),'spoof DEX unsupported')
    with zipfile.ZipFile(src) as z:
        require(z.testzip() is None,'ZIP CRC failure')
        require(core.sha(z.read(target))==rep['stock_dex_sha256'],'stock DEX mismatch')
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
        require(core.sha(z.read(target))==rep['dex_sha256'],'output DEX mismatch')
    return {'input_sha256':digest(src),'output_sha256':digest(out),'version':v,'spoofed_dex':target,'spoofed_dex_sha256':rep['dex_sha256'],'stock_dex_sha256':rep['stock_dex_sha256'],'spoof_report_sha256':core.sha(pathlib.Path(report_path).read_bytes())}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=pathlib.Path);p.add_argument('output',type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--dex',type=pathlib.Path,required=True)
    p.add_argument('--spoof-report',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path)
    a=p.parse_args();require(not a.output.exists(),'output exists')
    r=spoof(a.input,a.output,a.version,a.dex,a.spoof_report)
    if a.report:pathlib.Path(a.report).write_text(json.dumps(r,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"PASS: spoofed {r['spoofed_dex']} ({r['stock_dex_sha256'][:12]}... -> {r['spoofed_dex_sha256'][:12]}...); all other entries byte-identical")

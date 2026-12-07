#!/usr/bin/env python3
"""Apply the reviewed seed spoof and (optionally) the rebrand resource swap.

The spoofed DEX (built by scripts/build_spoof_dex.py) replaces exactly one ZIP
member. With --rebrand-report/--rebrand-apk, the pinned resource entries from
scripts/rebrand_build.py are swapped from the rebrand-built APK (added and
removed members allowed). Every other member is copied byte-for-byte with
stock compression. All replacements are hash-pinned against the stock APK.
"""
import argparse, json, pathlib, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,digest,version,require

def spoof(src,out,v,dex_path,report_path,rebrand_path=None,rebrand_apk=None):
    ver=version(v); require('seed_spoof' in ver,'no reviewed seed spoof for '+v)
    s=ver['seed_spoof']; target=s['dex']
    require(digest(src)==ver['apk_sha256'],'unapproved APK hash; run inspect instead')
    rep=json.loads(pathlib.Path(report_path).read_text(encoding='utf-8'))
    require(rep['version']==v and rep['dex']==target,'spoof report mismatch')
    require(rep['stock_dex_sha256']==s['stock_classes_dex_sha256'],'stock DEX pin mismatch')
    # all rebuilt dex members are swapped, not only the spoof one (about/rebrand edits may live in other dexes)
    require(set(rep['dexes'])<=set(ver['dex_sha256']),'spoof report dex set mismatch')
    dex_dir=pathlib.Path(dex_path).parent
    dex_bytes={}
    for n,e in rep['dexes'].items():
        data=pathlib.Path(dex_path).read_bytes() if n==target else (dex_dir/n).read_bytes()
        require(core.sha(data)==e['sha256'],'built DEX hash mismatch '+n)
        require(data[:4]==b'dex\n' and core.u32(data,32)==len(data),'built DEX unsupported '+n)
        dex_bytes[n]=data
    new=dex_bytes[target]
    entries={}
    manifest_new=None
    if rebrand_path is not None:
        require(rebrand_apk is not None,'--rebrand-apk required with --rebrand-report')
        require('rebrand' in ver,'version has no reviewed rebrand')
        rb=json.loads(pathlib.Path(rebrand_path).read_text(encoding='utf-8'))
        require(rb['version']==v,'rebrand report mismatch')
        entries=rb['entries']
        with zipfile.ZipFile(rebrand_apk) as rz:
            for n,e in entries.items():
                if e['removed']:continue
                require(n in rz.namelist(),'rebrand member missing from rebrand APK '+n)
                require(core.sha(rz.read(n))==e['new_sha256'],'rebrand APK pin mismatch '+n)
            require(core.sha(rz.read('AndroidManifest.xml'))==rb['manifest_sha256'],'rebrand manifest pin mismatch')
            manifest_new=rb['manifest_sha256']
    with zipfile.ZipFile(src) as z:
        require(z.testzip() is None,'ZIP CRC failure')
        names=z.namelist(); require(target in names,'target DEX missing')
        require(len(names)==len(set(names)),'duplicate ZIP entries')
        for n,e in rep['dexes'].items():
            require(n in names,'dex member missing '+n)
            require(core.sha(z.read(n))==ver['dex_sha256'][n],'stock DEX pin mismatch '+n)
        for n,e in entries.items():
            st=z.read(n) if n in names else None
            require((core.sha(st) if st is not None else None)==e['stock_sha256'],'stock resource pin mismatch '+n)
        stock_manifest=core.sha(z.read('AndroidManifest.xml'))
        with zipfile.ZipFile(rebrand_apk,'r') if rebrand_apk else zipfile.ZipFile(src,'r') as rz:
            def copy_rebrand(name):
                # fixed timestamp: apktool bakes per-runner file mtimes into ZipInfo, breaking byte determinism
                j=rz.getinfo(name);zi=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));zi.compress_type=j.compress_type;zi.external_attr=j.external_attr
                w.writestr(zi,rz.read(name))
            with zipfile.ZipFile(out,'w') as w:
                for i in z.infolist():
                    if i.filename in dex_bytes:data=dex_bytes[i.filename]
                    elif i.filename in entries and entries[i.filename]['removed']:continue
                    elif i.filename in entries:copy_rebrand(i.filename);continue
                    else:data=z.read(i.filename)
                    w.writestr(i,data,i.compress_type)
                if rebrand_apk:
                    for n,e in entries.items():
                        if e['removed'] or n in names:continue
                        copy_rebrand(n)
    with zipfile.ZipFile(src) as a,zipfile.ZipFile(out) as z:
        require(z.testzip() is None,'output CRC failure')
        expected=set(names)-{k for k,e in entries.items() if e['removed']}|{k for k,e in entries.items() if not e['removed']}
        require(set(z.namelist())==expected,'entry set mismatch')
        removed_set={k for k,e in entries.items() if e['removed']}
        changed={n for n in set(names)-removed_set if a.read(n)!=z.read(n)}|removed_set
        # incremental builds reuse stock bytes for untouched DEX trees, so only DEX members
        # whose bytes actually differ count as changes; the exact change set is still pinned
        dex_changed={n for n in rep['dexes'] if a.read(n)!=z.read(n)}
        require(changed==dex_changed|{k for k,e in entries.items() if not e['added']},'unexpected change set: '+repr(changed-(dex_changed|{k for k,e in entries.items() if not e['added']})))
        for n,data in dex_bytes.items():require(core.sha(z.read(n))==rep['dexes'][n]['sha256'],'output DEX mismatch '+n)
        if rebrand_path:require(core.sha(z.read('AndroidManifest.xml'))==manifest_new,'output manifest mismatch')
    return {'input_sha256':digest(src),'output_sha256':digest(out),'version':v,'spoofed_dex':target,'spoofed_dex_sha256':rep['dex_sha256'],'stock_dex_sha256':rep['stock_dex_sha256'],'spoof_report_sha256':core.sha(pathlib.Path(report_path).read_bytes()),'rebrand_report_sha256':core.sha(pathlib.Path(rebrand_path).read_bytes()) if rebrand_path else None,'rebrand_entries':len(entries),'stock_manifest_sha256':stock_manifest,'manifest_sha256':manifest_new}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=pathlib.Path);p.add_argument('output',type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--dex',type=pathlib.Path,required=True)
    p.add_argument('--spoof-report',type=pathlib.Path,required=True);p.add_argument('--rebrand-report',type=pathlib.Path)
    p.add_argument('--rebrand-apk',type=pathlib.Path)
    p.add_argument('--report',type=pathlib.Path)
    a=p.parse_args();require(not a.output.exists(),'output exists')
    r=spoof(a.input,a.output,a.version,a.dex,a.spoof_report,a.rebrand_report,a.rebrand_apk)
    if a.report:pathlib.Path(a.report).write_text(json.dumps(r,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"PASS: spoofed {r['spoofed_dex']} + {r['rebrand_entries']} rebrand entries; everything else byte-identical")

#!/usr/bin/env python3
"""Build the seed-spoof DEX on the fly from a stock apktool decode.

Injects constants derived from the stock APK (scripts/seed_constants.py) into
the smali template, assembles classes.dex with the pinned apktool build, and
re-derives exact binding overrides (old/new stub bytes, body and fingerprint
hashes) for every reviewed rule bound to the spoofed DEX. The overrides never
change reviewed methods, modes or profiles — only re-encoded bytes.
"""
import argparse, json, os, pathlib, re, subprocess, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,digest,version,require,body,fingerprint,catalog

LABELS={}

def inject(template_path,constants):
    t=pathlib.Path(template_path).read_text(encoding='utf-8')
    def repl(m):
        key=m.group(1)
        require(key in constants,'missing constant '+key)
        b=bytes.fromhex(constants[key]);require(len(b)==32,'constant must be 32 bytes '+key)
        return m.group(0).replace('@CONST:%s@'%key,'\n'.join('        '+str(x-256 if x>127 else x)+'t' for x in b))
    out,cnt=re.subn(r':(d_sig|d_dex|d_so_\w+)\n    \.array-data 1\n@CONST:\w+@\n    \.end array-data\n',repl,t)
    require(cnt==6,'template injection mismatch: %d'%cnt)
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('constants',type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--dex',type=pathlib.Path,required=True)
    p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--apktool',type=pathlib.Path,required=True)
    a=p.parse_args()
    require(not a.dex.exists() and not a.report.exists(),'output exists')
    ver=version(a.version);require('seed_spoof' in ver,'no reviewed seed spoof for '+a.version)
    s=ver['seed_spoof'];cls=s['class'];root=pathlib.Path(__file__).resolve().parents[1]
    template=root/s['template']
    constants=json.loads(a.constants.read_text(encoding='utf-8'))
    dirs=[d for d in a.decode.glob('smali*') if (d/(cls[1:-1]+'.smali')).exists()]
    require(len(dirs)==1,'target class not found uniquely in '+str(a.decode))
    target_dir=dirs[0]
    (target_dir/(cls[1:-1]+'.smali')).write_text(inject(template,constants),encoding='utf-8')
    urls=[]
    for u in ver.get('update',[]):
        f=a.decode/u['file'];require(f.exists(),'update target missing '+u['file'])
        t=f.read_text(encoding='utf-8');c=t.count(u['old'])
        require(c==1,'update source not unique (%d) in %s: %s'%(c,u['file'],u['old']))
        require(u['new'] not in t,'update target already present '+u['new'])
        f.write_text(t.replace(u['old'],u['new']),encoding='utf-8')
        urls.append({'file':u['file'],'old':u['old'],'new':u['new'],'purpose':u['purpose']})
    api=int(re.search(r'minSdkVersion: "?(\d+)',(a.decode/'apktool.yml').read_text(encoding='utf-8')).group(1))
    tools=root/'tools';require((tools/'BuildSpoofDex.java').exists(),'missing tools/BuildSpoofDex.java')
    if not (tools/'BuildSpoofDex.class').exists():
        subprocess.run(['javac','-cp',str(a.apktool.resolve()),str(tools/'BuildSpoofDex.java')],check=True)
    cp=str(tools)+os.pathsep+str(a.apktool.resolve())
    # assemble every smali dir: about/rebrand edits may touch any dex, not only the spoof one
    dexes={}
    for d in sorted(a.decode.glob('smali*')):
        member='classes.dex' if d.name=='smali' else d.name.replace('smali_classes','classes')+'.dex'
        subprocess.run(['java','--add-opens=java.base/java.util=ALL-UNNAMED','-cp',cp,'BuildSpoofDex',str(a.decode.resolve()),d.name,str(api),member],cwd=str(tools),check=True)
        built=a.decode/member;data=built.read_bytes();built.unlink()
        require(data[:4]==b'dex\n' and core.u32(data,32)==len(data),'built DEX unsupported '+member)
        dexes[member]=data
    d=dexes[s['dex']];a.dex.write_bytes(d)
    for n,data in dexes.items():
        if n!=s['dex']:(a.dex.parent/n).write_bytes(data)
    x=core.Dex(d);require(cls in {m[0] for m in x.code},'spoofed class missing from built DEX')
    xd={n:core.Dex(data) for n,data in dexes.items()}
    overrides={};rules=catalog()
    for id,b in ver['bindings'].items():
        n=b['dex'];require(n in xd,'binding dex not assembled '+id)
        m=tuple(b['method']);require(m in xd[n].code,'binding target missing after rebuild '+id)
        pos,old_b,new_b=xd[n].stub(m,b['mode'],b.get('symbols'))
        overrides[id]={'old':old_b.hex(),'new':new_b.hex(),'body_sha256':core.sha(body(xd[n],m)),'fingerprint':fingerprint(xd[n],m),'dex':n}
    rep={'version':a.version,'constants':constants,'update_urls':urls,'dex':s['dex'],'dex_sha256':core.sha(d),'stock_dex_sha256':s['stock_classes_dex_sha256'],'dexes':{n:{'sha256':core.sha(data)} for n,data in dexes.items()},'binding_overrides':overrides}
    a.report.write_text(json.dumps(rep,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print('built', ', '.join(f"{n} {core.sha(data)[:12]}" for n,data in dexes.items()), f"; {len(overrides)} binding overrides")
if __name__=='__main__':main()

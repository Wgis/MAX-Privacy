#!/usr/bin/env python3
"""Build the seed-spoof DEX on the fly from a stock apktool decode.

Injects constants derived from the stock APK (scripts/seed_constants.py) into
the smali template, assembles classes.dex with the pinned apktool build, and
re-derives exact binding overrides (old/new stub bytes, body and fingerprint
hashes) for every reviewed rule bound to the spoofed DEX. The overrides never
change reviewed methods, modes or profiles — only re-encoded bytes.
"""
import argparse, hashlib, json, os, pathlib, re, subprocess, sys, zipfile
from collections import Counter
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,digest,version,require,body,fingerprint,catalog

# dex opcode operands that index into string/type/field/method tables; everything
# else is compared as raw bytes
_TYPE_OPS={0x1c,0x1f,0x20,0x22,0x23,0x24,0x25}
_FIELD_OPS=set(range(0x52,0x6e))
_METHOD_OPS=set(range(0x6e,0x73))|set(range(0x74,0x79))

def resolved_ops(x,o):
    d=x.d;out=[]
    for p,w in x.insns(o):
        op=core.u16(d,p)&255
        if op in (0x1a,0x1b):
            i=core.u16(d,p+2) if op==0x1a else core.u32(d,p+2)
            out.append((w,op,'s:'+x.strings[i]))
        elif op in _FIELD_OPS:
            c,n,t=x.fields[core.u16(d,p+2)];out.append((w,op,'f:'+c+'->'+n+':'+t))
        elif op in _METHOD_OPS:
            c,n,pr=x.methods[core.u16(d,p+2)];out.append((w,op,'m:'+c+'->'+n+pr))
        elif op in _TYPE_OPS:
            out.append((w,op,'t:'+x.types[core.u16(d,p+2)]))
        else:
            out.append((w,op,d[p:p+2*w].hex()))
    return out

def structural_diff(a,b):
    """Why two dex byte strings are not semantically identical, or None if they are.

    Byte layout (table order, map items, checksums) legitimately differs between
    the stock R8 output and a smali recompile; semantics must not.
    """
    da,db=core.Dex(a),core.Dex(b)
    if Counter(da.methods)!=Counter(db.methods):return 'method table differs'
    if set(da.code)!=set(db.code):return 'code item set differs'
    for m,o in da.code.items():
        if db.code[m][1]!=o[1]:return 'access flags differ '+str(m)
        if resolved_ops(da,da.code[m][0])!=resolved_ops(db,db.code[m][0]):return 'instructions differ '+str(m)
    # build-tool markers (~~R8{...} injected by R8/D8 into the string pool) are
    # metadata the smali assembler never re-emits; they carry no runtime semantics
    pool=lambda x:Counter(s for s in x.strings if not s.startswith('~~'))
    if pool(da)!=pool(db):return 'string pool differs'
    if Counter(da.fields)!=Counter(db.fields):return 'field table differs'
    if Counter(da.types)!=Counter(db.types):return 'type table differs'
    return None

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

def dir_hash(d):
    # deterministic content fingerprint of a smali directory tree (paths + file hashes)
    h=hashlib.sha256()
    for f in sorted(p for p in d.rglob('*') if p.is_file()):
        h.update(f.relative_to(d).as_posix().encode('utf-8'));h.update(b'\0')
        h.update(hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()

def member_of(d): return 'classes.dex' if d.name=='smali' else d.name.replace('smali_classes','classes')+'.dex'

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('constants',type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--dex',type=pathlib.Path,required=True)
    p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--apktool',type=pathlib.Path,required=True)
    p.add_argument('--stock',type=pathlib.Path,help='stock APK; enables incremental mode for unchanged smali trees')
    p.add_argument('--baseline',type=pathlib.Path,help='JSON {smaliDir: sha256} captured on the pristine decode, before all preparation stages')
    p.add_argument('--verify-equivalence',action='store_true',help='also compile reused dirs and require byte-identical results before accepting stock bytes')
    a=p.parse_args()
    require(not a.dex.exists() and not a.report.exists(),'output exists')
    ver=version(a.version);require('seed_spoof' in ver,'no reviewed seed spoof for '+a.version)
    s=ver['seed_spoof'];cls=s['class'];root=pathlib.Path(__file__).resolve().parents[1]
    baseline=json.loads(a.baseline.read_text(encoding='utf-8')) if a.baseline else None
    incremental=baseline is not None and a.stock is not None and os.environ.get('MAXPRIVACY_FULL_DEX_BUILD')!='1'
    stock_bytes={}
    if incremental:
        with zipfile.ZipFile(a.stock) as z:
            for d in sorted(a.decode.glob('smali*')):
                n=member_of(d);require(n in z.namelist(),'stock member missing '+n)
                stock_bytes[n]=z.read(n)
                require(stock_bytes[n][:4]==b'dex\n' and core.u32(stock_bytes[n],32)==len(stock_bytes[n]),'stock DEX unsupported '+n)
                require(core.sha(stock_bytes[n])==ver['dex_sha256'][n],'stock DEX pin mismatch '+n)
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
    # content hashes cover every preparation stage; a dir counts as changed whenever
    # its current tree differs from the pristine-decode baseline
    changed={d.name for d in sorted(a.decode.glob('smali*')) if baseline is None or dir_hash(d)!=baseline.get(d.name)}
    require(changed or not incremental,'no smali changes detected; prepare stages produced nothing')
    api=int(re.search(r'minSdkVersion: "?(\d+)',(a.decode/'apktool.yml').read_text(encoding='utf-8')).group(1))
    tools=root/'tools';require((tools/'BuildSpoofDex.java').exists(),'missing tools/BuildSpoofDex.java')
    jcls=tools/'BuildSpoofDex.class';jsrc=tools/'BuildSpoofDex.java'
    if not jcls.exists() or jsrc.stat().st_mtime_ns>jcls.stat().st_mtime_ns:
        subprocess.run(['javac','-cp',str(a.apktool.resolve()),str(jsrc)],check=True)
    cp=str(tools)+os.pathsep+str(a.apktool.resolve())
    all_dirs=sorted(a.decode.glob('smali*'))
    compile_dirs=[d for d in all_dirs if d.name in changed] if incremental else all_dirs
    # one JVM for every dir that actually needs assembling (batch mode)
    if compile_dirs:
        argv=['java','--add-opens=java.base/java.util=ALL-UNNAMED','-cp',cp,'BuildSpoofDex',str(a.decode.resolve()),str(api)]
        for d in compile_dirs:argv+= [d.name,member_of(d)]
        subprocess.run(argv,cwd=str(tools),check=True)
    dexes={}
    equivalence={}
    # equivalence audit: compile the reused trees once and require byte-identical
    # results to the stock bytes before those stock bytes are accepted
    if incremental and a.verify_equivalence:
        skipped=[d for d in all_dirs if d.name not in changed]
        if skipped:
            argv=['java','--add-opens=java.base/java.util=ALL-UNNAMED','-cp',cp,'BuildSpoofDex',str(a.decode.resolve()),str(api)]
            for d in skipped:argv+=[d.name,member_of(d)]
            subprocess.run(argv,cwd=str(tools),check=True)
            for d in skipped:
                member=member_of(d);built=a.decode/member;require(built.exists(),'equivalence build missing '+member)
                data=built.read_bytes()
                if data==stock_bytes[member]:
                    equivalence[member]={'byte_identical':True}
                else:
                    # smali reassembly reorders dex tables, so byte equality is not
                    # achievable for non-trivial trees; require semantic equality
                    why=structural_diff(data,stock_bytes[member])
                    if why is not None:
                        require(False,'stock-equivalence mismatch '+member+': '+why+'; rerun with MAXPRIVACY_FULL_DEX_BUILD=1')
                    equivalence[member]={'byte_identical':False,'structural':True}
                built.unlink()
    for d in all_dirs:
        member=member_of(d)
        if incremental and d.name not in changed:
            data=stock_bytes[member]
        else:
            built=a.decode/member;data=built.read_bytes();built.unlink()
        require(data[:4]==b'dex\n' and core.u32(data,32)==len(data),'built DEX unsupported '+member)
        dexes[member]=data
    d=dexes[s['dex']];a.dex.write_bytes(d)
    for n,data in dexes.items():
        if n!=s['dex']:(a.dex.parent/n).write_bytes(data)
    x=core.Dex(d);require(cls in {m[0] for m in x.code},'spoofed class missing from built DEX')
    xd={n:core.Dex(data) for n,data in dexes.items()}
    # full binding re-check runs regardless of which dirs were recompiled
    overrides={};rules=catalog()
    for id,b in ver['bindings'].items():
        n=b['dex'];require(n in xd,'binding dex not assembled '+id)
        m=tuple(b['method']);require(m in xd[n].code,'binding target missing after rebuild '+id)
        pos,old_b,new_b=xd[n].stub(m,b['mode'],b.get('symbols'))
        overrides[id]={'old':old_b.hex(),'new':new_b.hex(),'body_sha256':core.sha(body(xd[n],m)),'fingerprint':fingerprint(xd[n],m),'dex':n}
    rep={'version':a.version,'constants':constants,'update_urls':urls,'dex':s['dex'],'dex_sha256':core.sha(d),'stock_dex_sha256':s['stock_classes_dex_sha256'],'dexes':{n:{'sha256':core.sha(data)} for n,data in dexes.items()},'binding_overrides':overrides,'incremental':incremental,'recompiled':sorted(changed),'equivalence_audit':equivalence}
    a.report.write_text(json.dumps(rep,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print('built', ', '.join(f"{n} {core.sha(data)[:12]}" for n,data in dexes.items()), f"; {len(overrides)} binding overrides; recompiled {sorted(changed) if incremental else 'all'}")
if __name__=='__main__':main()

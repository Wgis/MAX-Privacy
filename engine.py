#!/usr/bin/env python3
"""Versioned patch catalog, locked bindings, migration candidates and verification."""
import argparse, hashlib, json, pathlib, re, zipfile, struct, zlib
from collections import defaultdict, Counter
from dataclasses import dataclass
import patch as core
ROOT=pathlib.Path(__file__).resolve().parent
if not __debug__: raise RuntimeError('Do not use python -O')
def require(ok,msg):
    if not ok: raise ValueError(msg)
def read(p): return json.loads(pathlib.Path(p).read_text(encoding='utf-8'))
def write(p,x): pathlib.Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf-8')
def digest(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def version(v):
    require(re.fullmatch(r'\d+(?:\.\d+)+',v),'invalid version')
    x=read(ROOT/'versions'/f'{v}.json');require(x['version']==v,'version mismatch');return x
def catalog():
    out={}
    for p in sorted((ROOT/'patches').glob('*.json')):
        for r in read(p):
            require(r['id'] not in out,'duplicate rule');out[r['id']]=r
    return out
def dexes(z):
    require(len(z.namelist())==len(set(z.namelist())),'duplicate ZIP entries')
    for n in z.namelist():
        if re.fullmatch(r'classes\d*\.dex',n):
            d=z.read(n);require(d[:4]==b'dex\n' and core.u32(d,32)==len(d),'unsupported DEX')
            require(hashlib.sha1(d[32:]).digest()==d[12:32] and zlib.adler32(d[12:])==core.u32(d,8),'DEX integrity')
            yield n,core.Dex(d)
def body(x,m):
    o,_=x.code[m];return x.d[o:o+16+2*core.u32(x.d,o+12)]
@dataclass(frozen=True)
class BuildContext:
    """Immutable configuration handed down the pipeline instead of module globals."""
    ver:dict
    selected:tuple
    base_sha:str

def fingerprint(x,m):
    o,_=x.code[m];ops=[];anchors=set()
    for p,w in x.insns(o):
        op=core.u16(x.d,p)&255;ops.append(op)
        if op in (0x1a,0x1b):
            s=x.strings[core.u16(x.d,p+2) if op==0x1a else core.u32(x.d,p+2)]
            if 5<=len(s)<=200:anchors.add('s:'+s)
        elif 0x6e<=op<=0x72 or 0x74<=op<=0x78:
            c,n,proto=x.methods[core.u16(x.d,p+2)]
            if c.startswith(('Landroid/','Ljava/','Ljavax/','Lcom/my/tracker/','Lru/ok/tracer/','Lru/rustore/')):anchors.add('m:'+c+'->'+n+proto)
    return {'opcode_hash':core.sha(bytes(ops)),'count':len(ops),'anchors':sorted(anchors),'return':m[2].split(')')[1]}
def configure(src,v,p,spoof_report=None,rebrand_report=None):
    ver=version(v); require(ver['status'] in ('static_only','reviewed'),'version has not been reviewed'); rules=catalog();ids=ver['profiles'][p]
    if spoof_report is not None:
        require('seed_spoof' in ver,'version has no reviewed seed spoof');s=ver['seed_spoof']
        rep=read(spoof_report);require(rep['version']==v and rep['dex']==s['dex'] and rep['stock_dex_sha256']==s['stock_classes_dex_sha256'],'spoof report mismatch')
        require(set(rep['dexes'])<=set(ver['dex_sha256']),'spoof report dex set mismatch')
        ov=rep['binding_overrides']
        require(set(ov)==set(ver['bindings']),'spoof overrides must cover every reviewed rule')
        for i,o in ov.items():
            b=ver['bindings'][i];require(set(o)<={'old','new','body_sha256','fingerprint','dex'},'unexpected override fields '+i)
            require(o.get('dex')==b['dex'] and rules[i]['mode']==b['mode'],'override dex/mode mismatch '+i)
        # rebuilt dex hashes from the spoof report override the stock pins
        ver={**ver,'dex_sha256':{**ver['dex_sha256'],**{n:e['sha256'] for n,e in rep['dexes'].items()}},'bindings':{**ver['bindings'],**{i:{**b,**ov[i]} for i,b in ver['bindings'].items() if i in ov}}}
        if rebrand_report is not None:
            require('rebrand' in ver,'version has no reviewed rebrand');rb=read(rebrand_report)
            require(rb['version']==v and rb['manifest_sha256'] and rep['dex_sha256'],'rebrand report mismatch')
            ver={**ver,'manifest_sha256':rb['manifest_sha256']}
    else:
        require(rebrand_report is None,'rebrand report requires a spoof report')
        require(digest(src)==ver['apk_sha256'],'unapproved APK hash; run inspect instead')
    require(p!='daily' or all(rules.get(id,{}).get('status')=='static_only' for id in ids),'experimental rule in daily profile')
    require(ids and len(ids)==len(set(ids)) and set(ids)<=rules.keys() and set(ids)<=ver['bindings'].keys(),'invalid profile')
    selected=[];seen=set()
    with zipfile.ZipFile(src) as z:
        require(z.testzip() is None,'ZIP CRC failure');require(core.sha(z.read('AndroidManifest.xml'))==ver['manifest_sha256'],'manifest mismatch')
        require(set(ver['dex_sha256'])=={n for n in z.namelist() if re.fullmatch(r'classes\d*\.dex',n)},'DEX member set mismatch')
        for n,x in dexes(z):
            require(ver['dex_sha256'].get(n)==core.sha(x.d),'DEX hash mismatch'); aliases=Counter(o for o,_ in x.code.values())
            for id in ids:
                b=ver['bindings'][id];r=rules[id]
                if b['dex']!=n:continue
                m=tuple(b['method']);require(m in x.code and id not in seen,'missing or duplicate method '+id)
                require(aliases[x.code[m][0]]==1,'shared code item '+id)
                require(core.sha(body(x,m))==b['body_sha256'],'method body changed '+id)
                require(r['mode']==b['mode'],'patch mode changed '+id)
                pos,old,new=x.stub(m,r['mode'],b.get('symbols'));require(old.hex()==b['old'] and new.hex()==b['new'],'stub changed '+id)
                require(not any(tuple(q['method'])==m for q in selected),'duplicate target')
                seen.add(id);selected.append({'id':id,'method':list(m),'mode':r['mode'],'reason':r['purpose'],'profile':'base','symbols':b.get('symbols',{})})
    require(seen==set(ids),'unresolved rules')
    return BuildContext(ver,tuple(selected),digest(src) if spoof_report is not None else ver['apk_sha256'])

def build(src,out,v,p,ledger,spoof_report=None,rebrand_report=None):
    require(len({x.resolve() for x in (src,out,ledger)})==3 and not out.exists() and not ledger.exists(),'output collision')
    ctx=configure(src,v,p,spoof_report,rebrand_report);tmp=out.with_name(out.name+'.tmp');r=ledger.with_name(ledger.name+'.tmp');require(not tmp.exists() and not r.exists(),'stale temp files')
    try:
        core.patch(src,tmp,'base',r,rules=list(ctx.selected),base_sha=ctx.base_sha);j=read(r);j.update(version=v,profile=p,seed_spoofed=spoof_report is not None,rebranded=rebrand_report is not None,runtime_tested=False);write(r,j)
        verify(src,tmp,v,p,r,spoof_report,rebrand_report,ctx);tmp.rename(out);r.rename(ledger)
    finally:
        for f in (tmp,r):
            if f.exists():f.unlink()

def verify(src,out,v,p,ledger,spoof_report=None,rebrand_report=None,ctx=None):
    ctx=ctx if ctx is not None else configure(src,v,p,spoof_report,rebrand_report)
    ver=ctx.ver;j=read(ledger);require(j['version']==v and j['profile']==p and j['input_sha256']==digest(src) and j['output_sha256']==digest(out),'ledger header')
    rules={r['id']:r for r in ctx.selected};require(Counter(q['id'] for q in j['patches'])==Counter(rules.keys()),'ledger rules mismatch');require(j['removed_permissions']==[],'manifest changes forbidden');require(all(q['dex']==ver['bindings'][q['id']]['dex'] for q in j['patches']),'ledger DEX mismatch')
    with zipfile.ZipFile(src) as a,zipfile.ZipFile(out) as b:
        require(b.testzip() is None and len(b.namelist())==len(set(b.namelist())),'output integrity')
        sig=re.compile(r'META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))',re.I)
        require(set(b.namelist())=={n for n in a.namelist() if not sig.fullmatch(n)},'entry mismatch')
        for n in b.namelist():
            require(a.getinfo(n).compress_type==b.getinfo(n).compress_type,'compression changed '+n)
            x=a.read(n);y=b.read(n);expected=bytearray(x)
            entries=[q for q in j['patches'] if q['dex']==n]
            if entries:d=core.Dex(x)
            for q in entries:
                bind=ver['bindings'][q['id']];r=rules[q['id']];require(bind['dex']==n and q['method']==bind['method'] and q['mode']==bind['mode'],'ledger target mismatch')
                pos,old,new=d.stub(tuple(r['method']),r['mode'],bind.get('symbols'));require(q['offset']==hex(pos) and q['old']==old.hex() and q['new']==new.hex(),'ledger bytes mismatch')
                require(expected[pos:pos+len(old)]==old,'overlap');expected[pos:pos+len(new)]=new
            if entries:expected[12:32]=hashlib.sha1(expected[32:]).digest();struct.pack_into('<I',expected,8,zlib.adler32(expected[12:]))
            require(bytes(expected)==y,'unexpected change '+n)
            if entries:
                from scripts.bytecode_audit import check_method
                patched=core.Dex(y)
                for q in entries:
                    require(not check_method(patched,tuple(q['method'])),'invalid patched instruction structure '+q['id'])
    print(f'PASS: {len(rules)} exact rules; manifest unchanged; runtime untested')

def inspect(src,v,out):
    ver=version(v); candidates=defaultdict(list); byret=defaultdict(list)
    for id,b in ver['bindings'].items():byret[b['fingerprint']['return']].append((id,b))
    with zipfile.ZipFile(src) as z:
        for n,x in dexes(z):
            for m,(o,_) in x.code.items():
                opts=byret.get(m[2].split(')')[1],[]);size=core.u32(x.d,o+12)
                opts=[(id,b) for id,b in opts if tuple(b['method'])==m or b['fingerprint']['count']<=size<=5*b['fingerprint']['count']]
                if not opts:continue
                f=fingerprint(x,m);s=set(f['anchors'])
                for id,b in opts:
                    old=b['fingerprint'];t=set(old['anchors']);common=s&t;sim=len(common)/len(s|t) if s|t else 0;exact=tuple(b['method'])==m;shape=old['opcode_hash']==f['opcode_hash']
                    if exact or (shape and common) or (len(common)>=2 and sim>=.55):candidates[id].append({'dex':n,'method':list(m),'body_sha256':core.sha(body(x,m)),'exact_descriptor':exact,'opcode_match':shape,'anchor_similarity':round(sim,3),'shared_anchors':sorted(common),'score':round(4*exact+3*shape+sim,3)})
    write(out,{'input_sha256':digest(src),'reference':v,'automatic_application':False,'rules':{id:{'count':len(candidates[id]),'status':'review_required' if candidates[id] else 'unresolved','candidates':sorted(candidates[id],key=lambda q:-q['score'])[:10]} for id in ver['bindings']}});print('Migration candidates only:',out)

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('build','verify'):
        s=sub.add_parser(cmd);s.add_argument('input',type=pathlib.Path);s.add_argument('output',type=pathlib.Path);s.add_argument('--version',required=True);s.add_argument('--profile',choices=['daily','research'],default='daily');s.add_argument('--ledger',type=pathlib.Path,required=True);s.add_argument('--spoof-report',type=pathlib.Path,help='spoof build report (scripts/build_spoof_dex.py); input is the seed-spoofed APK');s.add_argument('--rebrand-report',type=pathlib.Path,help='rebrand report (scripts/rebrand_build.py); overrides the manifest pin')
    a=p.parse_args()
    if a.cmd=='inspect':inspect(a.input,a.reference,a.out)
    else:globals()[a.cmd](a.input,a.output,a.version,a.profile,a.ledger,getattr(a,'spoof_report',None),getattr(a,'rebrand_report',None))
if __name__=='__main__':main()

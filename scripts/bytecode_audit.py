#!/usr/bin/env python3
"""Check instruction adjacency and boundaries in every selected patched method.
Not an implementation of the ART type verifier.
"""
import argparse, pathlib, sys, zipfile, struct
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,dexes,digest,version,write,require
RESULT={0x0a,0x0b,0x0c}
PRODUCER={0x24,0x25,*range(0x6e,0x73),*range(0x74,0x79),0xfa,0xfb,0xfc,0xfd}

def check_method(x,m):
    o,_=x.code[m];start=o+16;size=core.u32(x.d,o+12)
    ins=list(x.insns(o));bounds={(p-start)//2 for p,w in ins}|{size};errors=[];prev=None
    for p,w in ins:
        op=core.u16(x.d,p)&255
        if op in RESULT and prev not in PRODUCER:errors.append({'offset':hex(p),'issue':'orphan_move_result'})
        if op in RESULT and prev in (0x24,0x25) and op!=0x0c:errors.append({'offset':hex(p),'issue':'wrong_array_result_type'})
        prev=op
    for t in sorted(x.targets(o)-bounds):errors.append({'target':t,'issue':'target_not_instruction_boundary'})
    return errors

def scan(apk,v,profile):
    ver=version(v); selected={i:ver['bindings'][i] for i in ver['profiles'][profile]}; rows=[]
    with zipfile.ZipFile(apk) as z:
        for n,x in dexes(z):
            for i,b in selected.items():
                if b['dex']!=n:continue
                m=tuple(b['method']);require(m in x.code,'missing target '+i)
                rows.append({'rule':i,'dex':n,'method':m,'errors':check_method(x,m)})
    require(len(rows)==len(selected),'missing selected methods')
    return {'sha256':digest(apk),'version':v,'profile':profile,'methods_checked':len(rows),'error_count':sum(len(r['errors']) for r in rows),'methods':rows,'limitations':'Selected methods only; adjacency and encoded target boundaries, not register typing, exception semantics or ART verification.'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--version',required=True);p.add_argument('--profile',choices=['daily','research'],required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();require(not a.out.exists(),'report exists');r=scan(a.apk,a.version,a.profile);write(a.out,r);print(r['methods_checked'],'methods;',r['error_count'],'issues');sys.exit(bool(r['error_count']))

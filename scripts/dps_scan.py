#!/usr/bin/env python3
"""Read-only scanner for the DPS XOR decoder family; no code execution or network.
Only immediate const-string -> invoke-static with matching register is accepted.
The decoder opcode fingerprint is a family signature, not proof for future builds.
"""
import argparse, pathlib, sys, re, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,dexes,digest,write
DECODER_HASH='6b097b64431085f5ad039a4694618c3f5030ad82d5cb8a900a93e9bc2b424c20'

def decode(s):
    if len(s)<10 or len(s)%2 or not re.fullmatch(r'[0-9a-fA-F]+',s): return None
    b=bytes.fromhex(s)
    try: return bytes(v^b[3-i%4] for i,v in enumerate(b[4:])).decode('utf-8')
    except UnicodeDecodeError: return None

def scan(apk):
    matches=[]; refs=[]; url_candidates=[]
    with zipfile.ZipFile(apk) as z:
        xs=list(dexes(z)); targets=set()
        for n,x in xs:
            for m,(o,_) in x.code.items():
                if m[2]!='(Ljava/lang/String;)Ljava/lang/String;':continue
                if core.sha(bytes(core.u16(x.d,p)&255 for p,w in x.insns(o)))==DECODER_HASH:
                    targets.add(m);matches.append({'dex':n,'method':list(m),'offset':hex(o)})
        for n,x in xs:
            for m,(o,_) in x.code.items():
                prev=None; literals=[]; has_decoder=False
                for p,w in x.insns(o):
                    word=core.u16(x.d,p);op=word&255
                    if op in (0x71,0x77) and prev is not None and x.methods[core.u16(x.d,p+2)] in targets:
                        has_decoder=True
                        reg=core.u16(x.d,p+4)
                        count=word>>12 if op==0x71 else word>>8
                        if count==1 and (reg&15 if op==0x71 else reg)==prev[0]:
                            s=decode(prev[1]);
                            if s is not None:
                                refs.append({'dex':n,'method':list(m),'offset':hex(p),'decoded':s})
                    prev=(word>>8,x.strings[core.u16(x.d,p+2) if op==0x1a else core.u32(x.d,p+2)]) if op in (0x1a,0x1b) else None
                    if prev is not None and len(prev[1])<=1024:
                        literals.append((p,prev[1]))
                if has_decoder:
                    for pos,raw in literals:
                        value=decode(raw)
                        if value and re.fullmatch(r'https?://[A-Za-z0-9._:/?&=\-%]+',value):
                            url_candidates.append({'dex':n,'method':list(m),'offset':hex(pos),'decoded':value,'confidence':'literal in decoder-calling method; flow not verified'})
    return {'sha256':digest(apk),'decoder_candidates':matches,'references':refs,'url_candidates':url_candidates,'urls':sorted({r['decoded'] for r in refs if r['decoded'].startswith(('https://','http://'))}),'limitations':'Exact opcode family only; adjacent literals only; no runtime or data flow proof. Zero matches is unresolved, not absence.'}

def main():
    p=argparse.ArgumentParser();p.add_argument('apk',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();r=scan(a.apk);write(a.out,r);print(len(r['decoder_candidates']),'decoder candidates;',len(r['references']),'decoded references; manual review required')
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Low-level DEX and APK primitives. Use engine.py, not this module."""
import argparse, csv, hashlib, json, pathlib, re, struct, zipfile, zlib
from collections import defaultdict
ROOT=pathlib.Path(__file__).resolve().parent

def sha(b): return hashlib.sha256(b).hexdigest()
def u16(d,o): return struct.unpack_from('<H',d,o)[0]
def u32(d,o): return struct.unpack_from('<I',d,o)[0]
def leb(d,o):
    n=0;s=0
    while True:
        b=d[o];o+=1;n|=(b&127)<<s;s+=7
        if b<128:return n,o
        if s>35:raise ValueError('bad ULEB128')
def sleb(d,o):
    n=0;s=0
    while True:
        b=d[o];o+=1;n|=(b&127)<<s;s+=7
        if b<128:return (n-(1<<s) if b&64 else n),o
        if s>35:raise ValueError('bad SLEB128')

def width(d,p):
    w=u16(d,p); op=w&255
    if op==0 and w>>8:
        if w==0x100:return 4+2*u16(d,p+2)
        if w==0x200:return 2+4*u16(d,p+2)
        if w==0x300:return 4+(u16(d,p+2)*u32(d,p+4)+1)//2
        raise ValueError(f'unknown payload {w:x}')
    if op in (0x03,0x06,0x09,0x14,0x17,0x1b,0x24,0x25,0x26,0x2a,0x2b,0x2c,0xfc,0xfd) or 0x6e<=op<=0x72 or 0x74<=op<=0x78:return 3
    if op in (0xfa,0xfb):return 4
    if op==0x18:return 5
    if op in (0x02,0x05,0x08,0x13,0x15,0x16,0x19,0x1a,0x1c,0x1f,0x20,0x22,0x23,0x29,0xfe,0xff) or 0x2d<=op<=0x3d or 0x44<=op<=0x6d or 0x90<=op<=0xaf or 0xd0<=op<=0xe2:return 2
    return 1

class Dex:
    def __init__(self,d):
        self.d=d; self.strings=[];self.code={};self.methods=[]
        n,o=struct.unpack_from('<II',d,56)
        for i in range(n):
            q=u32(d,o+i*4);_,q=leb(d,q);self.strings.append(d[q:d.index(b'\0',q)].decode('utf8','replace'))
        n,o=struct.unpack_from('<II',d,64);self.types=[self.strings[u32(d,o+4*i)] for i in range(n)]
        n,o=struct.unpack_from('<II',d,80);self.fields=[(self.types[c],self.strings[s],self.types[t]) for c,t,s in struct.iter_unpack('<HHI',d[o:o+n*8])]
        _,po=struct.unpack_from('<II',d,72);n,mo=struct.unpack_from('<II',d,88)
        for c,pr,s in struct.iter_unpack('<HHI',d[mo:mo+n*8]):
            _,rt,pa=struct.unpack_from('<III',d,po+12*pr);args=''.join(self.types[u16(d,pa+4+2*k)] for k in range(u32(d,pa))) if pa else ''
            self.methods.append((self.types[c],self.strings[s],'('+args+')'+self.types[rt]))
        n,o=struct.unpack_from('<II',d,96)
        for i in range(n):
            *_,cd,sv=struct.unpack_from('<8I',d,o+i*32)
            if not cd:continue
            q=cd;counts=[]
            for _ in range(4):v,q=leb(d,q);counts.append(v)
            for size in counts[:2]:
                for _ in range(size):_,q=leb(d,q);_,q=leb(d,q)
            for size in counts[2:]:
                idx=0
                for _ in range(size):
                    delta,q=leb(d,q);idx+=delta;acc,q=leb(d,q);off,q=leb(d,q)
                    if off:
                        if self.methods[idx] in self.code:raise ValueError('duplicate method')
                        self.code[self.methods[idx]]=(off,acc)
    def insns(self,o):
        n=u32(self.d,o+12);p=o+16;end=p+2*n
        while p<end:
            w=width(self.d,p)
            if p+2*w>end:raise ValueError('instruction outside code item')
            yield p,w
            p+=2*w
        if p!=end:raise ValueError('bad code item')
    def targets(self,o):
        d=self.d; start=o+16;n=u32(d,o+12);bound=set()
        for p,w in self.insns(o):
            k=(p-start)//2;op=u16(d,p)&255
            if op==0x28:bound.add(k+struct.unpack_from('<b',d,p+1)[0])
            elif op==0x29 or 0x32<=op<=0x3d:bound.add(k+struct.unpack_from('<h',d,p+2)[0])
            elif op==0x2a:bound.add(k+struct.unpack_from('<i',d,p+2)[0])
            elif op in (0x26,0x2b,0x2c):
                t=k+struct.unpack_from('<i',d,p+2)[0];bound.add(t)
                if op in (0x2b,0x2c):
                    q=start+2*t;count=u16(d,q+2);q+=8 if op==0x2b else 4+4*count
                    for j in range(count):bound.add(k+struct.unpack_from('<i',d,q+4*j)[0])
        tries=u16(d,o+6)
        if tries:
            q=start+2*n+(2 if n%2 else 0)
            for i in range(tries):
                t,l,h=struct.unpack_from('<IHH',d,q+8*i);bound.update((t,t+l))
            q+=8*tries;size,q=leb(d,q)
            for _ in range(size):
                s,q=sleb(d,q)
                for __ in range(abs(s)):
                    _,q=leb(d,q);v,q=leb(d,q);bound.add(v)
                if s<=0:v,q=leb(d,q);bound.add(v)
        return bound
    def stub(self,method,mode,symbols=None):
        symbols=symbols or {}
        d=self.d;o,acc=self.code[method];regs=u16(d,o);ins=u16(d,o+2);outs=u16(d,o+4);ret=method[2].split(')')[1]
        if method[1] in ('<init>','<clinit>') or acc&0x20020:raise ValueError('constructor/synchronized not supported')
        if mode=='force-existing-if-eqz':
            # Replace a reviewed conditional branch with a same-width jump to
            # its existing target. No new edge, no register or try-table edit.
            if set(symbols)!={'branch_unit','target_unit'} or any(type(v) is not int for v in symbols.values()):
                raise ValueError('explicit branch and target units required')
            start=o+16; k=symbols['branch_unit']; t=symbols['target_unit']
            bounds={(p-start)//2:w for p,w in self.insns(o)}
            if k not in bounds or bounds[k]!=2 or t not in bounds or t<=k+2:
                raise ValueError('invalid forward conditional branch boundaries')
            pos=start+2*k
            if d[pos]!=0x38 or struct.unpack_from('<h',d,pos+2)[0]!=t-k:
                raise ValueError('expected reviewed if-eqz and original target')
            if k+1 in self.targets(o):raise ValueError('interior branch target')
            return pos,d[pos:pos+4],struct.pack('<Hh',0x0029,t-k)
        if mode=='void':
            assert ret=='V';words=[0x000e]
        elif mode in ('false','true'):
            assert ret=='Z' and regs>=1;words=[0x1012 if mode=='true' else 0x0012,0x000f]
        elif mode=='self':
            assert not acc&8 and ret==method[0] and 0<=regs-ins<=255;words=[0x11|((regs-ins)<<8)]
        elif mode=='unit':
            assert ret=='Ljava/lang/Object;' and regs>=1
            words=[0x0062,self.fields.index(tuple(symbols['unit_field'])),0x0011]
        elif mode=='empty-event':
            assert ret=='Ljava/lang/Object;' and regs>=1 and outs>=1
            t=self.types.index(symbols['event_type']);m=self.methods.index(tuple(symbols['event_constructor']));b=self.methods.index(tuple(symbols['event_builder']))
            words=[0x0022,t,0x1070,m,0,0x106e,b,0,0x000c,0x0011]
        elif mode=='empty-string':
            assert ret=='Ljava/lang/String;' and regs>=1
            index=self.strings.index(''); assert index<=65535
            words=[0x001a,index,0x0011]
        else:raise ValueError(mode)
        units=0
        for p,w in self.insns(o):
            units+=w
            if units>=len(words):break
        assert units>=len(words)
        # Never leave a move-result after replacing the invoke which produced it.
        # Even dead code must retain legal instruction adjacency.
        size=u32(d,o+12)
        if units<size and (u16(d,o+16+2*units)&255) in (0x0a,0x0b,0x0c):
            units+=1
        if any(0<t<units for t in self.targets(o)):raise ValueError(f'branch or try boundary inside prefix {method} {units}')
        pos=o+16; old=d[pos:pos+units*2];new=struct.pack('<'+'H'*units,*(words+[0]*(units-len(words))))
        return pos,old,new

# No module-level mutable state: active rules and the source hash are passed
# explicitly by engine.configure() through patch(..., rules=..., base_sha=...).
# Binary XML: remove only whole, exact uses-permission elements, no changes to
# resource IDs, namespaces, other attributes, string pool, or application components.
REMOVE_PERMISSIONS={
    'com.google.android.gms.permission.AD_ID',
    'com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE',
    'android.permission.REQUEST_INSTALL_PACKAGES',
}
def xml_strings(d,p):
    h=u16(d,p+2);n=u32(d,p+8);flags=u32(d,p+16);start=u32(d,p+20)+p;out=[]
    for i in range(n):
        q=start+u32(d,p+h+4*i)
        if flags&256:
            for _ in range(2):
                v=d[q];q+=1
                if v&128:v=((v&127)<<8)|d[q];q+=1
            out.append(d[q:q+v].decode('utf8','replace'))
        else:
            v=u16(d,q);q+=2
            if v&32768:v=((v&32767)<<16)|u16(d,q);q+=2
            out.append(d[q:q+v*2].decode('utf-16le','replace'))
    return out

def manifest_permissions(d,remove=frozenset()):
    assert u16(d,0)==3 and u32(d,4)==len(d)
    p=u16(d,2);stack=[];perms=[];spans=[];strings=[]
    while p<len(d):
        typ,h,size=struct.unpack_from('<HHI',d,p)
        assert 8<=h<=size and p+size<=len(d)
        if typ==1:strings=xml_strings(d,p)
        if typ==0x102:
            tag=strings[u32(d,p+20)];name=None
            if tag=='uses-permission':
                start,asz,ac=struct.unpack_from('<HHH',d,p+24)
                for i in range(ac):
                    q=p+16+start+i*asz;ns,n,r,vs,zero,t,v=struct.unpack_from('<IIIHBBI',d,q)
                    if strings[n]=='name' and ns!=0xffffffff and strings[ns]=='http://schemas.android.com/apk/res/android':
                        assert t==3;name=strings[v];perms.append(name)
            stack.append((tag,name,p))
        elif typ==0x103:
            tag,name,beg=stack.pop();assert tag==strings[u32(d,p+20)]
            if tag=='uses-permission' and name in remove:spans.append((beg,p+size,name))
        p+=size
    assert p==len(d) and not stack
    if not remove:return d,perms,[]
    assert {s[2] for s in spans}==set(remove)
    out=bytearray(d)
    for a,b,n in reversed(sorted(spans)):del out[a:b]
    struct.pack_into('<I',out,4,len(out))
    _,after,_=manifest_permissions(out)
    assert after==[p for p in perms if p not in remove]
    return bytes(out),after,[s[2] for s in sorted(spans)]

def patch(src,out,profile,report,rules=None,base_sha=None):
    if src.resolve()==out.resolve():raise ValueError('refuse overwrite input')
    if not rules or profile!='base' or not base_sha:raise ValueError('unconfigured; use engine.py')
    if hashlib.file_digest(open(src,'rb'),'sha256').hexdigest()!=base_sha:raise ValueError('unapproved source; use engine.py')
    changes=[];used=set();newdex={};removed=[];modified={}
    with zipfile.ZipFile(src) as z:
        if len(z.namelist())!=len(set(z.namelist())):raise ValueError('duplicate ZIP names')
        for name in z.namelist():
            if not re.fullmatch(r'classes\d*\.dex',name):continue
            original=z.read(name);x=Dex(original);buf=bytearray(original)
            assert hashlib.sha1(original[32:]).digest()==original[12:32] and zlib.adler32(original[12:])==u32(original,8)
            for i,r in enumerate(rules):
                if r['profile']=='extended' and profile!='extended':continue
                method=tuple(r['method'])
                if method not in x.code:continue
                if i in used:raise ValueError('multiple declarations')
                pos,old,new=x.stub(method,r['mode'],r.get('symbols')); assert buf[pos:pos+len(old)]==old
                buf[pos:pos+len(new)]=new;used.add(i)
                changes.append(dict(dex=name,offset=hex(pos),old=old.hex(),new=new.hex(),**r))
            buf[12:32]=hashlib.sha1(buf[32:]).digest();struct.pack_into('<I',buf,8,zlib.adler32(buf[12:]))
            assert len(buf)==len(original); newdex[name]=bytes(buf)
            y=Dex(newdex[name]);assert y.code==x.code
            for i,r in enumerate(rules):
                if i not in used:continue
                m=tuple(r['method'])
                if m in y.code:list(y.insns(y.code[m][0]))
        expected={i for i,r in enumerate(rules) if r['profile']=='base' or profile=='extended'}
        if used!=expected:raise ValueError('unresolved patch declarations: '+str(expected-used))
        modified.update(newdex)
        with zipfile.ZipFile(out,'w',allowZip64=False) as target:
            for info in z.infolist():
                # Drop legacy signature files only; original APK v2/v3 block is not copied by zipfile.
                if re.fullmatch(r'META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))',info.filename,re.I):continue
                newinfo=zipfile.ZipInfo(info.filename,info.date_time);newinfo.compress_type=info.compress_type;newinfo.external_attr=info.external_attr;newinfo.create_system=info.create_system
                target.writestr(newinfo,modified.get(info.filename) if info.filename in modified else z.read(info.filename))
        with zipfile.ZipFile(out) as target:
            assert target.testzip() is None
            for name in target.namelist():
                expected=modified[name] if name in modified else z.read(name)
                if target.read(name)!=expected:raise ValueError('post-build comparison failure '+name)
    result={'input_sha256':base_sha,'output_sha256':hashlib.file_digest(open(out,'rb'),'sha256').hexdigest(),'profile':profile,'patch_count':len(changes),'removed_permissions':removed,'modified_members':sorted(modified),'patches':changes,'validation':'ZIP CRC; all member bytes compared; DEX SHA-1/Adler32 recalculated; method table and patched instruction boundaries parsed. No ART/runtime test. Unsigned; align and sign locally.'}
    report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(changes)} patches, unsigned APK: {out}; report: {report}')

if __name__=='__main__':
    raise SystemExit('Use engine.py build / verify / inspect')

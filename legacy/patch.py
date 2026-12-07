#!/usr/bin/env python3
"""Version-locked, offline DEX privacy patch. No external dependencies."""
import argparse, csv, hashlib, json, pathlib, re, struct, zipfile, zlib
from collections import defaultdict
BASE_SHA='4773087c0410cbbe58350b0099882ffbaa5cc0cd257a12c38a81e9d806a55629'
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
    def stub(self,method,mode):
        d=self.d;o,acc=self.code[method];regs=u16(d,o);ins=u16(d,o+2);outs=u16(d,o+4);ret=method[2].split(')')[1]
        if method[1] in ('<init>','<clinit>') or acc&0x20_000:raise ValueError('constructor/synchronized not supported')
        if mode=='void':
            assert ret=='V';words=[0x000e]
        elif mode in ('false','true'):
            assert ret=='Z' and regs>=1;words=[0x1012 if mode=='true' else 0x0012,0x000f]
        elif mode=='self':
            assert not acc&8 and ret==method[0] and 0<=regs-ins<=255;words=[0x11|((regs-ins)<<8)]
        elif mode=='unit':
            assert ret=='Ljava/lang/Object;' and regs>=1
            words=[0x0062,self.fields.index(('Lhll;','a','Lhll;')),0x0011]
        elif mode=='empty-event':
            assert ret=='Ljava/lang/Object;' and regs>=1 and outs>=1
            t=self.types.index('Lg8b;');m=self.methods.index(('Lg8b;','<init>','()V'));b=self.methods.index(('Lg8b;','b','()Lg8b;'))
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
        if any(0<t<units for t in self.targets(o)):raise ValueError(f'branch or try boundary inside prefix {method} {units}')
        pos=o+16; old=d[pos:pos+units*2];new=struct.pack('<'+'H'*units,*(words+[0]*(units-len(words))))
        return pos,old,new

# Exact declarations are resolved by class + name + full DEX prototype.
# Base: suppress specific telemetry producers/sinks; preserve the real transport,
# authentication, security checks, account identity and push routing.
T='Lcom/my/tracker/MyTracker;'; U='Lcom/my/tracker/userlifecycle/MyTrackerUserLifecycle;'; P='Lcom/my/tracker/MyTrackerParams;'
LITE='Lru/ok/tracer/lite/crash/report/TracerCrashReportLite;'
RULES=[]
def rule(c,m,s,mode,reason,profile='base'):
    RULES.append(dict(method=[c,m,s],mode=mode,reason=reason,profile=profile))
rule('Lb5d;','a','(Landroid/app/Application;Lfu5;Loia;Ld1i;)V','void','MyTracker wrapper: configuration, initialization and account listener')
rule(T,'initTracker','(Ljava/lang/String;Landroid/app/Application;)V','void','MyTracker public initialization')
rule(T,'flush','()V','void','MyTracker flush')
rule(T,'trackEvent','(Ljava/lang/String;Ljava/util/Map;)V','void','MyTracker custom events')
for m,s in [('trackLoginEvent','(Ljava/lang/String;Ljava/lang/String;Ljava/util/Map;)V'),('trackRegistrationEvent','(Ljava/lang/String;Ljava/lang/String;Ljava/util/Map;)V'),('trackInviteEvent','(Ljava/util/Map;)V')]:rule(U,m,s,'void','MyTracker user lifecycle event')
for m,s in [('setCustomUserId','(Ljava/lang/String;)'),('setCustomUserIds','([Ljava/lang/String;)')]:rule(P,m,s+P,'self','MyTracker account analytics linkage')
rule('Loza;','h','(Ljava/lang/String;Ljava/lang/String;Ljava/util/Map;Z)V','void','MAX LogController event enrichment and enqueue')
rule('Loza;','d','()Z','false','MAX LogController analytics enable gate')
rule('Loza;','k','(Ljava/lang/String;Z)Z','false','MAX LogController send scheduling')
rule('La89;','b','(Ljava/lang/String;)Z','false','Tracer automatic HPROF creation')
rule('La89;','c','(Z)V','void','Tracer automatic heap dump processing')
rule('Lq2e;','b','(Ldo5;)V','void','OneMe Logcat collection')
rule('Lq2e;','c','(Lj2e;Ljava/nio/file/Path;Ldo5;)V','void','OneMe rotating Logcat collector')
rule('Lru/ok/android/onelog/GlobalOneLogAppender;','a','(Lftd;)V','void','OneLog append')
rule('Lgt4;','a','(Lftd;)V','void','OneLog persistence entry')
rule('Lgt4;','flush','()V','void','OneLog flush')
rule('Lgt4;','i','(Ljtd;)V','void','OneLog upload handling')
rule('Lru/ok/tracer/lite/TracerLite;','isDisabled','()Z','true','Tracer Lite disable gate')
rule(LITE,'reportException','(Ljava/lang/String;Ljava/lang/Throwable;Ljava/lang/String;)V','void','Tracer Lite crash submission')
rule(LITE,'reportException$lambda$2','(Lru/ok/tracer/lite/crash/report/TracerCrashReportLite;Ljava/lang/String;Ljava/lang/Throwable;Ljava/lang/String;)V','void','Tracer Lite HTTP crash submission')
rule(LITE,'log','(Ljava/lang/String;)V','void','Tracer Lite diagnostic log accumulation')
rule('Lru/ok/tracer/upload/SampleUploadWorker;','f','(Ljava/lang/Long;Ljava/lang/String;)Ljava/lang/String;','empty-string','Do not obtain diagnostic upload URL; leave worker cleanup intact')
rule('Lru/ok/tracer/upload/SampleUploadWorker;','g','(Ljava/io/File;Ljava/lang/String;)V','void','Block diagnostic file upload')
rule('Lr4f;','q','(Lbv5;Ljava/util/Collection;)V','void','Full Tracer crash, ANR, tombstone and native report upload')
rule('Lx5o;','a','(Ljava/util/List;)V','void','RuStore metrics HTTP batch POST')
rule('Lru/rustore/sdk/metrics/internal/presentation/SendMetricsEventJobService;','onStartJob','(Landroid/app/job/JobParameters;)Z','false','RuStore metrics delivery job')
# Extended: broader startup/control-flow changes, isolated for testing.
rule('Lekl;','L0','()V','void','UV statistics token POST with account and device identifiers','extended')
rule('Lvh6;','a','()Ljava/lang/String;','empty-string','Alternate UV statistics token request, no network','extended')
rule('Li6l;','a','(Landroid/content/Context;)V','void','Tracer startup dispatcher, including crash/performance/disk/heap collectors','extended')
rule('Lax1;','d','(Lzl4;Z)V','void','CallEventualStatSender flush','extended')
rule('Lax1;','e','(Lg2o;Ljava/lang/String;Ljava/lang/String;Lzl4;)V','void','CallEventualStatSender server statistic','extended')
rule('Lax1;','i','(Lzl4;Llk7;Lm1l;Ljava/lang/String;)V','void','CallEventualStatSender event accumulation','extended')
rule('Lby0;','A','(Ljava/lang/Object;)Ljava/lang/Object;','unit','Host reachability diagnostic producer (operator/IP/VPN/hosts)','extended')
rule('Lwvn;','a','(Lbo5;)Ljava/lang/Object;','empty-event','VK Push missing-host event: omit installed_apps payload, preserve package discovery','extended')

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

def patch(src,out,profile,report):
    if src.resolve()==out.resolve():raise ValueError('refuse overwrite input')
    if sha(src.read_bytes())!=BASE_SHA:raise ValueError('input SHA-256 mismatch; exact 26.43.0 required')
    changes=[];used=set();newdex={};removed=[];modified={}
    with zipfile.ZipFile(src) as z:
        if len(z.namelist())!=len(set(z.namelist())):raise ValueError('duplicate ZIP names')
        for name in z.namelist():
            if not re.fullmatch(r'classes\d*\.dex',name):continue
            original=z.read(name);x=Dex(original);buf=bytearray(original)
            assert hashlib.sha1(original[32:]).digest()==original[12:32] and zlib.adler32(original[12:])==u32(original,8)
            for i,r in enumerate(RULES):
                if r['profile']=='extended' and profile!='extended':continue
                method=tuple(r['method'])
                if method not in x.code:continue
                if i in used:raise ValueError('multiple declarations')
                pos,old,new=x.stub(method,r['mode']); assert buf[pos:pos+len(old)]==old
                buf[pos:pos+len(new)]=new;used.add(i)
                changes.append(dict(dex=name,offset=hex(pos),old=old.hex(),new=new.hex(),**r))
            buf[12:32]=hashlib.sha1(buf[32:]).digest();struct.pack_into('<I',buf,8,zlib.adler32(buf[12:]))
            assert len(buf)==len(original); newdex[name]=bytes(buf)
            y=Dex(newdex[name]);assert y.code==x.code
            for i,r in enumerate(RULES):
                if i not in used:continue
                m=tuple(r['method'])
                if m in y.code:list(y.insns(y.code[m][0]))
        expected={i for i,r in enumerate(RULES) if r['profile']=='base' or profile=='extended'}
        if used!=expected:raise ValueError('unresolved patch declarations: '+str(expected-used))
        modified.update(newdex)
        if profile=='extended':
            modified['AndroidManifest.xml'],_,removed=manifest_permissions(z.read('AndroidManifest.xml'),REMOVE_PERMISSIONS)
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
    result={'input_sha256':BASE_SHA,'output_sha256':sha(out.read_bytes()),'profile':profile,'patch_count':len(changes),'removed_permissions':removed,'modified_members':sorted(modified),'patches':changes,'validation':'ZIP CRC; all member bytes compared; DEX SHA-1/Adler32 recalculated; method table and patched instruction boundaries parsed. No ART/runtime test. Unsigned; align and sign locally.'}
    report.write_text(json.dumps(result,ensure_ascii=False,indent=2)+'\n')
    print(f'{len(changes)} patches, unsigned APK: {out}; report: {report}')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--profile',choices=['base','extended'],default='base');p.add_argument('--report',type=pathlib.Path,default=None);a=p.parse_args();patch(a.input,a.output,a.profile,a.report or a.output.with_suffix('.patches.json'))
if __name__=='__main__':main()

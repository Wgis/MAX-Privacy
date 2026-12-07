#!/usr/bin/env python3
'''Read-only DEX evidence extraction, not a runtime or full taint proof.'''
import sys,pathlib,zipfile,json,collections,re,struct
repo,apk,out=map(pathlib.Path,sys.argv[1:]);sys.path.insert(0,str(repo.resolve()))
from engine import dexes,digest,core
from scripts.sink_audit import instructions
watch={'Lgvo;','Lri;','Ly;','Ltr2;','Litd;','Lwpb;','Lctd;','Ldtd;','Lotb;','Lgsh;','Ldvl;','Lcvl;','Lir0;','Lha3;','Lup;','Lcnc;','Lax1;','Ljo1;','Llvl;','Lvw8;','Lss1;','Lbfh;','Ltha;','Lk9p;','Lbo6;','Lhx;','Lsn6;','Lqsc;','Lpgk;','Le9n;','Lg9n;','Lf5n;','Lcbn;','Lxg6;','Lone/me/android/deeplink/LinkInterceptorActivity;','Lone/me/calls/impl/service/telecom/CallLogPreferenceReceiver;','Lru/rustore/sdk/pushclient/internal/arbiter/ArbiterBroadcastReceiver;','Landroidx/core/telecom/internal/MuteStateReceiver;'}
watch.update({'Lgt4;','Ljcl;','Ltrl;','Lsve;','Ljxh;','Le20;','Lv6;','Li1o;','Lh1i;','Lcom/my/tracker/MyTracker;','Lstd;','Lone/me/android/initialization/AccountInitializer;','Lfif;','Lagf;','Lcxa;','Li6l;','Lone/me/android/initialization/BootCompletedReceiver;','Lone/me/background/wake/BackgroundWakeBootReceiver;','Lone/me/android/MainActivity;'})
patterns={'queue':r'(?i)GDT_CLIENT_METRICS|transport_contexts|log_event_dropped|global_log_event_state|DELETE FROM events|num_attempts|pseudonymous_id','config':r'(?i)^(analytics-enabled|mytracker-enabled|dps|tracer_is_disabled|tracer-oom-dump-version|app.logging.sensitive|android-use-logcat-logger|rustore-host-analytics|perf-registrar-config|session.opcode_stats|web_app:ssl_check)$','calls':r'vchat\.(clientStats|getLogUploadUrl)|calls-sdk-internal-analytics|CallAnalyticsUploader|signaling_ping_summary','ipc':r'(?i)arbiter|call_log_preference|device_id_column|WebAppVerifyMobileId|user_refused_provide_phone_number|WebViewHandler'}
rx={k:re.compile(v) for k,v in patterns.items()};refs=collections.defaultdict(list);hits=collections.defaultdict(list);rows=[];count=0;invokes=0
with zipfile.ZipFile(apk) as z:
 for n,x in dexes(z):
  for m,(o,a) in x.code.items():
   count+=1; ins=list(instructions(x,o)); chosen=m[0] in watch; st=[];calls=[]
   for p,k,v in ins:
    if k=='invoke':
     invokes+=1
     if v[0] in watch:refs[v].append([n,m,hex(p)])
     if chosen:calls.append([hex(p),v])
    elif k=='string':
     st.append([hex(p),v]);
     for key,r in rx.items():
      if r.search(v):hits[key].append([n,m,hex(p),v])
   if not chosen:continue
   decoded=[]
   for p,w in x.insns(o):
    d=x.d;word=core.u16(d,p);op=word&255;rec={'offset':hex(p),'raw':d[p:p+2*w].hex(),'op':op}
    if op in (0x1a,0x1b):rec['string']=x.strings[core.u16(d,p+2) if op==0x1a else core.u32(d,p+2)]
    elif 0x6e<=op<=0x72:
     rec['call']=x.methods[core.u16(d,p+2)];reg=core.u16(d,p+4);rec['regs']=([(reg>>(4*i))&15 for i in range(4)]+[(word>>8)&15])[:word>>12]
    elif 0x74<=op<=0x78:rec['call']=x.methods[core.u16(d,p+2)];start=core.u16(d,p+4);rec['regs']=list(range(start,start+(word>>8)))
    elif 0x52<=op<=0x6d:rec['field']=x.fields[core.u16(d,p+2)]
    elif op==0x12:rec.update(reg=(word>>8)&15,value=struct.unpack('b',bytes([d[p+1]&0xf0]))[0]>>4)
    elif 0x32<=op<=0x3d:rec['branch']=hex(p+2*struct.unpack_from('<h',d,p+2)[0])
    decoded.append(rec)
   rows.append({'dex':n,'method':m,'offset':hex(o),'access':a,'strings':st,'calls':calls,'instructions':decoded})
for r in rows:r['direct_callers']=refs[tuple(r['method'])]
(out/'methods.json').write_text(json.dumps(rows,ensure_ascii=False,separators=(',',':'))+'\n')
(out/'index.json').write_text(json.dumps({'apk_sha256':digest(apk),'methods':count,'invokes':invokes,'focused_methods':len(rows),'matches':hits},ensure_ascii=False,indent=2)+'\n')
print(count,invokes,len(rows),{k:len(v) for k,v in hits.items()})

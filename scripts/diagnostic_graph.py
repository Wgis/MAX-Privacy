#!/usr/bin/env python3
"""Read-only bounded reverse direct-call inventory, not control/data-flow proof."""
import argparse,collections,pathlib,sys,zipfile,re
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import dexes,digest,write,require
from scripts.sink_audit import instructions
WATCH={'vchat.clientStats','vchat.getLogUploadUrl','log.externalLog.upload','session.opcode_stats','fcm_notifications_analytics','call_notifications_analytics','notifications_tracker_messages','perf_snapshots'}

TABLES={"fcm_notifications_analytics","call_notifications_analytics","notifications_tracker_messages","perf_snapshots"}
TABLE_RX=re.compile(r"\b(?:"+"|".join(sorted(TABLES))+r")\b",re.I)

def scan(apk,depth=2,limit=250):
    require(0<=depth<=3 and 1<=limit<=1000,'bad bounds')
    reverse=collections.defaultdict(set); locations=collections.defaultdict(list); seeds=collections.defaultdict(set); count=0
    with zipfile.ZipFile(apk) as z:
        for name,x in dexes(z):
            for m,(o,_) in x.code.items():
                count+=1;locations[m].append(name)
                for p,k,v in instructions(x,o):
                    if k=='invoke':reverse[v].add(m)
                    elif k=='string':
                        if v in WATCH:seeds[v].add(m)
                        for table in TABLE_RX.findall(v):seeds[table.lower()].add(m)
    results={}
    for key in sorted(WATCH):
        start=set(seeds[key]); seen=set(start); frontier=set(start); layers=[]
        for distance in range(depth+1):
            ordered=sorted(frontier); layers.append({'distance':distance,'method_count':len(ordered),'methods':[{'method':m,'dex':locations[m]} for m in ordered[:limit]],'truncated':len(ordered)>limit})
            following={caller for m in frontier for caller in reverse[m]}-seen;seen.update(following);frontier=following
        results[key]=layers
    return {'sha256':digest(apk),'methods_scanned':count,'depth':depth,'indicators':results,'limitations':['Literal references and direct invoke targets only; dead code is included.','No interface dispatch, reflection, JNI, branch conditions, taint or runtime reachability proof.','A caller may implement unrelated functional behavior. No patch candidates are automatically generated.']}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();require(not a.out.exists(),'output exists');r=scan(a.apk);write(a.out,r);print(r['methods_scanned'],'methods')

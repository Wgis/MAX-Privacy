#!/usr/bin/env python3
"""Read-only inventory of known protocol/logging candidate strings; no active probing."""
import argparse, collections, pathlib, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import core,dexes,digest,write
from scripts.sink_audit import instructions
NAMES={
 'vchat.clientStats':'call statistics route candidate',
 'vchat.getLogUploadUrl':'call log upload URL route candidate',
 'log.externalLog':'external log route candidate',
 'log.externalLog.upload':'external log upload route candidate',
 'stat.appclock':'app-clock metric candidate',
 'stat.fresco':'image pipeline metric candidate',
 'stat.parse':'parsing metric candidate',
 'session.opcode_stats':'session statistics candidate',
 'app.stats.session.id':'session identifier preference candidate',
 'app.logging.sensitive':'logging preference candidate',
 'android.webrtc.stats':'WebRTC statistics candidate',
 'vkpns.analytics_payload.message_id':'push metadata candidate',
 'vkpns.analytics_payload.push_token_part':'push metadata candidate',
 'gcm.n.analytics_data':'push metadata candidate',
 'gcm.n.event_time':'push metadata candidate',
}
def scan(apk):
    found=[];callers=collections.defaultdict(list);methods=0
    with zipfile.ZipFile(apk) as z:
        for n,x in dexes(z):
            for m,(o,_) in x.code.items():
                methods+=1; ins=list(instructions(x,o)); literals=[(p,v) for p,k,v in ins if k=='string' and v in NAMES]
                for p,k,v in ins:
                    if k=='invoke':callers[v].append({'dex':n,'method':m,'offset':hex(p)})
                if not literals:continue
                for p,v in literals:
                    found.append({'name':v,'classification':NAMES[v],'dex':n,'method':m,'offset':hex(p),'code_offset':hex(o),'switch_sizes':[v for _,k,v in ins if k=='switch'],'calls':[{'offset':hex(p),'target':v} for p,k,v in ins if k=='invoke']})
    for r in found:r['direct_callers']=callers[tuple(r['method'])]
    return {'sha256':digest(apk),'methods_scanned':methods,'names':{k:sum(r['name']==k for r in found) for k in NAMES},'references':found,'limitations':'Literal and direct invoke inventory only. Candidate names may be preferences or logging keys, not server commands. Does not establish wire format, transmission, reachability, or malicious behavior.'}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('apk',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args();r=scan(a.apk);write(a.out,r);print(r['methods_scanned'],'methods;',len(r['references']),'matched references')

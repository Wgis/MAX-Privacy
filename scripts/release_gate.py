#!/usr/bin/env python3
"""Validate manually reviewed acceptance evidence bound to exact APK bytes.
This checks completeness/integrity, not truth of operator attestations.
"""
import argparse, pathlib, sys, re, datetime
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,read,write,require,version
REQUIRED=('install_art','auth','messages','contacts','media','calls','push_background','location_nfc','network','webview','update','telemetry','permissions','diagnostics','resources','security_review','distribution_rights')

def template(source,candidate,v):
    ver=version(v);require(digest(source)==ver['apk_sha256'],'source hash mismatch')
    return {'schema':1,'version':v,'source_sha256':digest(source),'candidate_sha256':digest(candidate),'profile':'daily','reviewer':'','reviewed_at':'','checks':{k:{'status':'pending','evidence':[]} for k in REQUIRED}}

def validate(report,source,candidate,v,evidence_dir):
    require(report['schema']==1 and report['version']==v and report['profile']=='daily','report schema/version/profile')
    require(report['source_sha256']==digest(source)==version(v)['apk_sha256'] and report['candidate_sha256']==digest(candidate),'report APK hash mismatch')
    require(isinstance(report['reviewer'],str) and bool(report['reviewer'].strip()),'missing reviewer')
    date=datetime.datetime.fromisoformat(report['reviewed_at']);require(date.tzinfo is not None,'review timestamp requires timezone')
    require(date<=datetime.datetime.now(datetime.timezone.utc),'future review timestamp')
    require(set(report['checks'])==set(REQUIRED),'missing/unknown checks')
    base=evidence_dir.resolve(); seen={}
    for k,item in report['checks'].items():
        require(item['status']=='pass' and isinstance(item['evidence'],list) and item['evidence'],'pending or failed check: '+k)
        for e in item['evidence']:
            name=e['file'];require(isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',name),'invalid evidence filename')
            f=base/name;require(f.is_file() and not f.is_symlink() and f.resolve().parent==base,'missing/unsafe evidence '+name)
            require(re.fullmatch(r'[0-9a-f]{64}',e['sha256']) and digest(f)==e['sha256'],'evidence hash mismatch '+name)
            seen[name]=e['sha256']
    return {'status':'complete_manual_attestation','candidate_sha256':report['candidate_sha256'],'checks':len(REQUIRED),'unique_evidence_files':len(seen),'limitations':'Does not independently prove test results, verify APK signature or authorize publication; reviewer must assess evidence and distribution rights.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['template','verify']);p.add_argument('source',type=pathlib.Path);p.add_argument('candidate',type=pathlib.Path);p.add_argument('--version',required=True);p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--evidence-dir',type=pathlib.Path);a=p.parse_args()
    if a.command=='template':require(not a.report.exists(),'report exists');write(a.report,template(a.source,a.candidate,a.version))
    else:require(a.evidence_dir is not None,'evidence directory required');print(validate(read(a.report),a.source,a.candidate,a.version,a.evidence_dir))
if __name__=='__main__':main()

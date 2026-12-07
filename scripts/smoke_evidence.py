#!/usr/bin/env python3
"""Bind unauthenticated smoke observations to the exact unsigned candidate and test APK.
This verifies report consistency; trusted CI must actually execute the tests.
"""
import argparse,pathlib,sys,re
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,read,write,require
from scripts.verify_signed_content import compare
CHECKS={'install','compile_verify','launch_1','alive_1','launch_2','alive_2','no_package_crash','cleanup'}
APIS=(35,36)

def check_report(r,sha,api):
    require(r['sha256']==sha and r['sdk']==str(api),'smoke APK/API mismatch')
    require(r['package']=='ru.oneme.app' and r['abi']=='x86_64','smoke environment mismatch')
    require(r['status']=='pass' and set(r['checks'])==CHECKS and all(v is True for v in r['checks'].values()),'incomplete/failed smoke')

def collect(source,unsigned,signed,api,original_report,candidate_report):
    require(api in APIS,'unsupported API'); compare(unsigned,signed)
    a,b=read(original_report),read(candidate_report)
    check_report(a,digest(source),api);check_report(b,digest(signed),api)
    return {'schema':1,'api':api,'source_sha256':digest(source),'unsigned_sha256':digest(unsigned),'test_signed_sha256':digest(signed),'original_report_sha256':digest(original_report),'candidate_report_sha256':digest(candidate_report),'scope':'Unauthenticated smoke only; not final signer or privacy certification.'}

def verify(source,unsigned,base):
    results=[]
    for api in APIS:
        d=base/f'smoke-api-{api}'; a=d/'original.json';b=d/'candidate.json';r=read(d/'binding.json')
        require(r['schema']==1 and r['api']==api,'binding schema/API mismatch')
        require(r['source_sha256']==digest(source) and r['unsigned_sha256']==digest(unsigned),'binding APK mismatch')
        require(re.fullmatch('[a-f0-9]{64}',r['test_signed_sha256']),'invalid test signature hash')
        require(r['original_report_sha256']==digest(a) and r['candidate_report_sha256']==digest(b),'changed smoke reports')
        check_report(read(a),r['source_sha256'],api);check_report(read(b),r['test_signed_sha256'],api)
        results.append(r)
    return {'status':'smoke_consistency_pass','reports':results,'limitations':'Trusts originating CI job and its payload comparison; does not certify the release signature, authenticated functions or privacy.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    for cmd in ('collect','verify'):
        s=sub.add_parser(cmd);s.add_argument('source',type=pathlib.Path);s.add_argument('unsigned',type=pathlib.Path);s.add_argument('--out',type=pathlib.Path,required=True)
        if cmd=='collect':
            s.add_argument('--signed',type=pathlib.Path,required=True);s.add_argument('--api',type=int,required=True);s.add_argument('--original-report',type=pathlib.Path,required=True);s.add_argument('--candidate-report',type=pathlib.Path,required=True)
        else:s.add_argument('--evidence-dir',type=pathlib.Path,required=True)
    a=p.parse_args();require(not a.out.exists(),'report exists')
    result=collect(a.source,a.unsigned,a.signed,a.api,a.original_report,a.candidate_report) if a.cmd=='collect' else verify(a.source,a.unsigned,a.evidence_dir)
    write(a.out,result)
if __name__=='__main__':main()

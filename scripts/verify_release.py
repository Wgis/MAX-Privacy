#!/usr/bin/env python3
"""Local final acceptance check. No publishing or secret handling.
Requires genuine manually reviewed evidence and the expected release certificate.
"""
import argparse,pathlib,re,subprocess,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import verify,digest,require,read,write
from scripts.verify_signed_content import compare
from scripts.release_gate import validate

def verify_signer(apk,apksigner,expected):
    require(re.fullmatch(r'[a-fA-F0-9]{64}',expected),'invalid expected signer')
    r=subprocess.run([apksigner,'verify','--verbose','--print-certs',str(apk)],capture_output=True,text=True,check=True,timeout=120)
    certs=re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F:]+)\s*$',r.stdout,re.M)
    require([x.replace(':','').lower() for x in certs]==[expected.lower()],'unexpected release signer')
    return expected.lower()

def check(source,unsigned,signed,v,ledger,report,evidence,apksigner,signer):
    verify(source,unsigned,v,'daily',ledger)
    members=compare(unsigned,signed)
    actual=verify_signer(signed,apksigner,signer)
    manual=validate(read(report),source,signed,v,evidence)
    return {'status':'candidate_acceptance_checks_passed','version':v,'source_sha256':digest(source),'unsigned_sha256':digest(unsigned),'signed_sha256':digest(signed),'release_signer_sha256':actual,'payload_members':members,'manual_attestation':manual,'limitations':'Verifies signature, approved patch bytes, payload equivalence, and manual evidence consistency. Does not independently validate human testimony or authorize distribution.'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','unsigned','signed'):p.add_argument(name,type=pathlib.Path)
    p.add_argument('--version',required=True);p.add_argument('--ledger',type=pathlib.Path,required=True);p.add_argument('--report',type=pathlib.Path,required=True);p.add_argument('--evidence-dir',type=pathlib.Path,required=True);p.add_argument('--apksigner',required=True);p.add_argument('--signer-sha256',required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args()
    require(not a.out.exists(),'report exists');write(a.out,check(a.source,a.unsigned,a.signed,a.version,a.ledger,a.report,a.evidence_dir,a.apksigner,a.signer_sha256))
if __name__=='__main__':main()

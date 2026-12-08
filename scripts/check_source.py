#!/usr/bin/env python3
"""APK authenticity: full apksigner verification + single pinned signer + hash policy.

Importable flow (used by scripts/download_source.py and the CLI):

  verify_apk(apk, reference, apksigner, allow_new=False) -> sha256 of the APK

Classification:
  apksigner verify fails        -> TransferIncomplete (incomplete/corrupt transfer, retryable)
  signer list != pinned signer  -> VerificationError (signature failure, never retried)
  complete APK, pinned signer,
  different SHA-256             -> UnapprovedSource (changed upstream; strict mode stops)
  --allow-new accepts the different hash after the full verification above.
"""
import argparse, pathlib, re, subprocess, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,digest,require

class VerificationError(Exception):pass
class TransferIncomplete(VerificationError):pass
class UnapprovedSource(Exception):pass

CERT_RE=re.compile(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F:]+)\s*$',re.M)

def verify_apk(apk,reference,apksigner,allow_new=False):
    """Verify a complete APK: pinned signer exactly once, return its SHA-256."""
    v=version(reference)
    r=subprocess.run([str(apksigner),'verify','--verbose','--print-certs',str(apk)],capture_output=True,text=True)
    if r.returncode!=0:
        raise TransferIncomplete('apksigner verify failed: incomplete or corrupt transfer\n'+r.stderr.strip())
    certs=[x.replace(':','').lower() for x in CERT_RE.findall(r.stdout)]
    if certs!=[v['signer_sha256']]:
        raise VerificationError('unexpected signer')
    h=digest(apk)
    if h!=v['apk_sha256'] and not allow_new:
        raise UnapprovedSource(f'unapproved source hash: got {h}, expected {v["apk_sha256"]}')
    return h

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('apk',type=pathlib.Path);p.add_argument('--reference',required=True)
    p.add_argument('--apksigner',required=True);p.add_argument('--allow-new',action='store_true')
    a=p.parse_args()
    try:
        print(verify_apk(a.apk,a.reference,a.apksigner,a.allow_new))
    except UnapprovedSource as e:
        print(e,file=sys.stderr);sys.exit(3)
    except VerificationError as e:
        print(e,file=sys.stderr);sys.exit(4)
if __name__=='__main__':main()

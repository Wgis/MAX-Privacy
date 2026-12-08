#!/usr/bin/env python3
"""Single shared downloader for the upstream APK, used by build.yml and monitor.yml.

Retry policy: transport errors (curl failure, timeout, truncation) AND clean
transfers with a wrong SHA-256 are retried — this CDN closes connections
cleanly mid-transfer, so a truncated file often looks like a successful
download (curl exit 0). A persistent mismatch across all attempts is a hard
failure (that would mean the CDN actually serves different content).
Authenticity (signature + signer pin + hash comparison against the approved
version file) is delegated to scripts/check_source.py.
"""
import argparse, pathlib, subprocess, sys, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,version,require

NETWORK_RETRIES=4
RETRY_PAUSE=10

def download(url,out,expected_sha):
    require(url.startswith('https://'),'APK URL must be https')
    # curl exit codes >= 18 (partial file) and transport classes are retryable;
    # 22 (--fail HTTP error) is retried too: CDN 5xx/429 are transient.
    # SHA-256 mismatch is retried as well: the CDN truncates "cleanly" (exit 0).
    # Retry attempts alternate: fresh download, then resume (-C -) over the
    # previous partial file, then fresh again — both strategies get a chance.
    for attempt in range(NETWORK_RETRIES+1):
        resume=attempt>0 and attempt%2==0 and out.exists()
        args=['curl','--fail','--silent','--show-error','--location',
              '--proto','=https','--proto-redir','=https','--max-time','900',
              '--max-filesize','500000000']
        if resume:args+=['-C','-']
        args+=[url,'-o',str(out)]
        r=subprocess.run(args)
        if r.returncode==0:
            got=digest(out)
            if got==expected_sha:
                return got
            if attempt<NETWORK_RETRIES:
                print(f'sha256 mismatch (got {got[:12]}…, resume={resume}), retry {attempt+1}/{NETWORK_RETRIES}',file=sys.stderr)
                if not resume:out.unlink(missing_ok=True)
                time.sleep(RETRY_PAUSE)
                continue
            raise SystemExit(f'SHA-256 mismatch after {NETWORK_RETRIES+1} attempts: got {got}, expected {expected_sha}')
        if attempt<NETWORK_RETRIES:
            print(f'network error (curl exit {r.returncode}), retry {attempt+1}/{NETWORK_RETRIES}',file=sys.stderr)
            if not resume:out.unlink(missing_ok=True)
            time.sleep(RETRY_PAUSE)
    raise SystemExit(f'download failed after {NETWORK_RETRIES+1} attempts (curl exit {r.returncode})')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--url',required=True);p.add_argument('--reference',required=True)
    p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--apksigner',required=True)
    p.add_argument('--allow-new',action='store_true',help='monitor mode: accept a hash absent from versions/')
    a=p.parse_args()
    require(not a.out.exists(),'output already exists')
    expected=version(a.reference)['apk_sha256']
    got=download(a.url,a.out,expected)
    subprocess.run([sys.executable,str(pathlib.Path(__file__).parent/'check_source.py'),str(a.out),
                    '--reference',a.reference,'--apksigner',a.apksigner]+(['--allow-new'] if a.allow_new else []),check=True)
    print(got)
if __name__=='__main__':main()

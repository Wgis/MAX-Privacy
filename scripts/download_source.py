#!/usr/bin/env python3
"""Single shared downloader for the upstream APK, used by build.yml and monitor.yml.

Retry policy: only transport errors (curl failure, timeout, truncation) are
retried. A SHA-256 mismatch after a clean transfer is a hard failure and is
never retried — a mismatched file is not a network problem. Authenticity
(signature + signer pin + hash comparison against the approved version file)
is delegated to scripts/check_source.py.
"""
import argparse, pathlib, subprocess, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,version,require

NETWORK_RETRIES=4
RETRY_PAUSE=10

def download(url,out,expected_sha):
    require(url.startswith('https://'),'APK URL must be https')
    # curl exit codes >= 18 (partial file) and transport classes are retryable;
    # 22 (--fail HTTP error) is retried too: CDN 5xx/429 are transient.
    for attempt in range(NETWORK_RETRIES+1):
        r=subprocess.run(['curl','--fail','--silent','--show-error','--location',
                          '--proto','=https','--proto-redir','=https','--max-time','600',
                          '--max-filesize','500000000',url,'-o',str(out)])
        if r.returncode==0:
            got=digest(out)
            if got==expected_sha:
                return got
            # clean transfer with wrong content: not a network error, do not retry
            raise SystemExit(f'SHA-256 mismatch after download: got {got}, expected {expected_sha}; not retrying')
        if attempt<NETWORK_RETRIES:
            print(f'network error (curl exit {r.returncode}), retry {attempt+1}/{NETWORK_RETRIES}',file=sys.stderr)
            import time;time.sleep(RETRY_PAUSE)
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

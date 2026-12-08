#!/usr/bin/env python3
"""Single shared downloader for the upstream APK, used by build.yml and monitor.yml.

Transfer policy:
  - downloads go to a unique temporary file in the output directory; the output
    is published (atomic rename) only after full verification, and the temporary
    file is removed on any failure. An existing output is rejected.
  - each attempt has a connect timeout and an attempt timeout; the retry loop
    has a total wall-clock budget.
  - transport errors and incomplete responses are retried. A transfer that is
    verifiably complete (apksigner verifies) with the pinned signer but a
    different SHA-256 is NOT a transport problem: it is changed upstream.
  - partial bytes are reused across retries only when the server returned a
    strong ETag, which is replayed with If-Range so byte ranges and object
    identity are verified; otherwise every retry starts a fresh transfer.

Authenticity (signature + signer pin + hash comparison against the approved
version file) is delegated to scripts/check_source.verify_apk.
"""
import argparse, os, pathlib, re, subprocess, sys, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import digest,version,require
from scripts.check_source import verify_apk,VerificationError,TransferIncomplete,UnapprovedSource

CONNECT_TIMEOUT=30
ATTEMPT_TIMEOUT=900
TOTAL_BUDGET=1800
MAX_ATTEMPTS=5
RETRY_PAUSE=10
MAX_FILESIZE=500000000
ETAG_RE=re.compile(r'^[Ee][Tt][Aa][Gg]\s*:\s*(\S+)\s*$',re.M)

def _curl_args(url,tmp,headers,resume_etag):
    args=['curl','--fail','--silent','--show-error','--location',
          '--proto','=https','--proto-redir','=https',
          '--connect-timeout',str(CONNECT_TIMEOUT),'--max-time',str(ATTEMPT_TIMEOUT),
          '--max-filesize',str(MAX_FILESIZE),'-D',str(headers)]
    if resume_etag:args+=['-C','-','--header','If-Range: '+resume_etag]
    return args+[url,'-o',str(tmp)]

def _strong_etag(headers_path):
    try:t=headers_path.read_text(encoding='utf-8',errors='replace')
    except OSError:return None
    m=ETAG_RE.search(t)
    return m.group(1) if m and not m.group(1).startswith('W/') else None

def download(url,out,expected_sha,apksigner=None,allow_new=False,reference=None):
    """Download url to out; verify before publishing. Returns the verified SHA-256.

    apksigner/reference are required for authenticity checks (None is only used
    by tests of the transport layer).
    """
    require(url.startswith('https://'),'APK URL must be https')
    require(not out.exists(),'output already exists')
    tmp=out.with_name(f'{out.name}.{os.getpid()}.part')
    headers=tmp.with_name(tmp.name+'.hdr')
    deadline=time.monotonic()+TOTAL_BUDGET
    last_error='transfer failed'
    etag=None
    try:
        for attempt in range(MAX_ATTEMPTS):
            if time.monotonic()>=deadline:
                raise SystemExit(f'download exceeded retry budget of {TOTAL_BUDGET}s: {last_error}')
            resume=attempt>0 and etag is not None and tmp.exists()
            if not resume:tmp.unlink(missing_ok=True)
            try:headers.unlink(missing_ok=True)
            except OSError:pass
            r=subprocess.run(_curl_args(url,tmp,headers,etag if resume else None))
            new_etag=_strong_etag(headers)
            if new_etag is not None:etag=new_etag
            if r.returncode==0:
                if apksigner is None:
                    got=digest(tmp)
                    if got==expected_sha:
                        tmp.replace(out);return got
                    tmp.unlink(missing_ok=True);last_error='sha256 mismatch'
                else:
                    try:
                        got=verify_apk(tmp,reference,apksigner,allow_new)
                    except TransferIncomplete as e:
                        last_error=str(e).splitlines()[0]
                        # corrupt/incomplete: keep partial bytes only under a strong ETag
                        time.sleep(RETRY_PAUSE);continue
                    except (VerificationError,UnapprovedSource):
                        raise
                    tmp.replace(out);return got
            else:
                last_error=f'network error (curl exit {r.returncode})'
                if r.returncode==28:last_error='attempt timeout'
            # reuse partial bytes on the next attempt only if a strong ETag is known
            if etag is None:tmp.unlink(missing_ok=True)
            time.sleep(RETRY_PAUSE)
        raise SystemExit(f'download failed after {MAX_ATTEMPTS} attempts: {last_error}')
    finally:
        tmp.unlink(missing_ok=True)
        try:headers.unlink(missing_ok=True)
        except OSError:pass

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--url',required=True);p.add_argument('--reference',required=True)
    p.add_argument('--out',type=pathlib.Path,required=True);p.add_argument('--apksigner',required=True)
    p.add_argument('--allow-new',action='store_true',help='monitor mode: accept a hash absent from versions/ after full verification')
    a=p.parse_args()
    expected=version(a.reference)['apk_sha256']
    try:
        print(download(a.url,a.out,expected,a.apksigner,a.allow_new,a.reference))
    except UnapprovedSource as e:
        # strict mode default: a complete, correctly signed APK with a different
        # hash is changed upstream — hard stop, manual review required
        raise SystemExit(f'unapproved-source: {e}')
    except VerificationError as e:
        raise SystemExit(f'signature verification failed: {e}')

if __name__=='__main__':main()

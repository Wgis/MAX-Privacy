"""Aligning and signing with the Android build tools. No key material handling here."""
import pathlib, re, subprocess
from .config import require
def _bt(build_tools):
    bt=pathlib.Path(build_tools)
    for tool in ('zipalign','apksigner'):
        require((bt/tool).exists() or (bt/(tool+'.bat')).exists(),'missing build tool '+tool)
    return bt
def zipalign(build_tools,src,out):
    require(not pathlib.Path(out).exists(),'aligned output exists')
    subprocess.run([str(_bt(build_tools)/'zipalign'),'-P','16','-f','4',str(src),str(out)],check=True)
def check_alignment(build_tools,apk):
    subprocess.run([str(_bt(build_tools)/'zipalign'),'-c','-P','16','4',str(apk)],check=True)
def signer_sha256(build_tools,apk):
    r=subprocess.run([str(_bt(build_tools)/'apksigner'),'verify','--verbose','--print-certs',str(apk)],capture_output=True,text=True,check=True,timeout=120)
    certs=re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([0-9a-fA-F:]+)\s*$',r.stdout,re.M)
    require(certs,'no signing certificate reported')
    return [c.replace(':','').lower() for c in certs]
def sign(build_tools,keystore,ks_pass,key_pass,key_alias,src,out):
    """Sign with keystore provided by the operator; keystore bytes are never copied or cached."""
    require(not pathlib.Path(out).exists(),'signed output exists')
    subprocess.run([str(_bt(build_tools)/'apksigner'),'sign','--ks',str(keystore),'--ks-key-alias',key_alias,
                    '--ks-pass','env:MAXPRIVACY_KS_PASS','--key-pass','env:MAXPRIVACY_KEY_PASS','--out',str(out),str(src)],check=True,
                   env={**__import__('os').environ,'MAXPRIVACY_KS_PASS':ks_pass,'MAXPRIVACY_KEY_PASS':key_pass})

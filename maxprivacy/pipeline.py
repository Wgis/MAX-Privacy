"""Build pipeline orchestration.

Delegates every stage to its single implementation (scripts/*.py, engine.py)
via subprocess with the current interpreter, so no build logic is duplicated.
Modes (section 10 of the optimization spec) are orthogonal to profiles:
  fast     - decode, patch, build, static audits
  verified - fast + independent full rebuild and comparison
  release  - verified + manual confirmation, signing, acceptance checks
The `research` profile is never releasable.
"""
import os, pathlib, subprocess, sys, hashlib
from .config import ROOT, require, digest, version

def _run(args,cwd=None,env=None):
    subprocess.run(args,check=True,cwd=cwd,env={**os.environ,**(env or {})})

def _script(name,*args,**kw):
    _run([sys.executable,str(ROOT/'scripts'/name),*[str(a) for a in args]],**kw)

def full_build(v,profile,original,workdir,apktool,build_tools):
    """fast mode: decode -> prepare -> spoof DEX -> rebrand -> patch -> audits."""
    original=pathlib.Path(original);wd=pathlib.Path(workdir);require(not wd.exists(),'workdir exists');wd.mkdir(parents=True)
    ver=version(v)
    require(digest(original)==ver['apk_sha256'] or profile=='research' and ver.get('seed_spoof'),'source hash must match the approved version')
    dec=wd/'dec';dist=wd/'dist';dist.mkdir()
    import zipfile
    _run([os.environ.get('JAVA','java'),'-jar',str(apktool),'d','-f','-o',str(dec),str(original)])
    _script('hash_smali.py',dec,'--out',wd/'smali-baseline.json')
    _script('about_patch.py',dec,'--version',v)
    _script('rebrand_apply.py',dec,'--version',v)
    _script('seed_constants.py',original,'--out',wd/'spoof-constants.json')
    _script('build_spoof_dex.py',dec,wd/'spoof-constants.json','--version',v,'--dex',wd/'spoof-classes.dex','--report',dist/'spoof-report.json','--apktool',apktool,'--stock',original,'--baseline',wd/'smali-baseline.json')
    _script('rebrand_build.py',dec,original,'--version',v,'--out',dist/'rebrand.apk','--report',dist/'rebrand-report.json','--apktool',apktool,'--workdir',wd/'rebrand-tree')
    _script('seed_spoof.py',original,wd/'spoofed.apk','--version',v,'--dex',wd/'spoof-classes.dex','--spoof-report',dist/'spoof-report.json','--rebrand-report',dist/'rebrand-report.json','--rebrand-apk',dist/'rebrand.apk','--report',dist/'spoof.json')
    _run([sys.executable,str(ROOT/'engine.py'),'build',str(wd/'spoofed.apk'),str(dist/'unsigned.apk'),'--version',v,'--profile',profile,'--spoof-report',str(dist/'spoof-report.json'),'--rebrand-report',str(dist/'rebrand-report.json'),'--ledger',str(dist/'ledger.json')])
    _script('residual_audit.py',wd/'spoofed.apk',dist/'unsigned.apk','--version',v,'--profile',profile,'--spoof-report',dist/'spoof-report.json','--rebrand-report',dist/'rebrand-report.json','--ledger',dist/'ledger.json','--out',dist/'residual.json')
    _script('bytecode_audit.py',dist/'unsigned.apk','--version',v,'--profile',profile,'--out',dist/'bytecode.json')
    members=['unsigned.apk','ledger.json','residual.json','bytecode.json','spoof.json','spoof-report.json','rebrand-report.json']
    sums={m:digest(dist/m) for m in members};(dist/'SHA256SUMS').write_text(''.join(f'{h}  {m}\n' for m,h in sums.items()),encoding='utf-8')
    return {'dist':dist,'sha256':sums}

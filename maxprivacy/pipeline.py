"""Build pipeline orchestration.

Delegates every stage to its single implementation (scripts/*.py, engine.py)
via subprocess with the current interpreter, so no build logic is duplicated.
Modes (section 10 of the optimization spec) are orthogonal to profiles:
  fast     - decode, patch, build, static audits
  verified - fast + independent full rebuild and comparison
  release  - verified + manual confirmation, signing, acceptance checks
The `research` profile is never releasable.

Shared entry points:
  prepare_stages - verified decode + preparation (used by candidate build and
                   by the release job's independent report recomputation)
  full_build     - the whole candidate build (used by CI build/reproduce and
                   by `python -m maxprivacy build --original ...`)
"""
import os, pathlib, subprocess, sys, hashlib
from .config import ROOT, require, digest, version

def _run(args,cwd=None,env=None):
    subprocess.run(args,check=True,cwd=cwd,env={**os.environ,**(env or {})})

def _script(name,*args,**kw):
    _run([sys.executable,str(ROOT/'scripts'/name),*[str(a) for a in args]],**kw)

MANIFEST_FILES=('unsigned.apk','ledger.json','residual.json','bytecode.json',
                'spoof.json','spoof-report.json','rebrand-report.json')

def prepare_stages(v,profile,original,workdir,apktool,verify_equivalence=False,dist=None):
    """Decode + preparation + spoof DEX + rebrand + seed swap. Returns (workdir, dist).

    Input paths are resolved before any stage runs; the workdir is fresh.
    """
    original=pathlib.Path(original).resolve()
    wd=pathlib.Path(workdir).resolve()
    apktool=pathlib.Path(apktool).resolve()
    require(not wd.exists(),'workdir exists');wd.mkdir(parents=True)
    ver=version(v)
    require(digest(original)==ver['apk_sha256'] or profile=='research' and ver.get('seed_spoof'),'source hash must match the approved version')
    dist=pathlib.Path(dist).resolve() if dist is not None else wd/'dist'
    require(not dist.exists(),'dist exists');dist.mkdir(parents=True)
    dec=wd/'dec'
    _run([os.environ.get('JAVA','java'),'-jar',str(apktool),'d','-f','-o',str(dec),str(original)])
    _script('hash_smali.py',dec,'--out',wd/'smali-baseline.json')
    _script('about_patch.py',dec,'--version',v)
    _script('update_patch.py',dec,'--version',v)
    _script('rebrand_apply.py',dec,'--version',v)
    _script('seed_constants.py',original,'--out',wd/'spoof-constants.json')
    _script('build_spoof_dex.py',dec,wd/'spoof-constants.json','--version',v,'--dex',wd/'spoof-classes.dex','--report',dist/'spoof-report.json','--apktool',apktool,'--stock',original,'--baseline',wd/'smali-baseline.json',*(('--verify-equivalence',) if verify_equivalence else ()))
    _script('rebrand_build.py',dec,original,'--version',v,'--out',dist/'rebrand.apk','--report',dist/'rebrand-report.json','--apktool',apktool,'--workdir',wd/'rebrand-tree')
    _script('seed_spoof.py',original,wd/'spoofed.apk','--version',v,'--dex',wd/'spoof-classes.dex','--spoof-report',dist/'spoof-report.json','--rebrand-report',dist/'rebrand-report.json','--rebrand-apk',dist/'rebrand.apk','--report',dist/'spoof.json')
    return wd,original,dist

def full_build(v,profile,original,workdir,apktool,verify_equivalence=False,dist=None):
    """fast mode: prepare -> patch -> audits; candidate outputs in dist."""
    wd,original,dist=prepare_stages(v,profile,original,workdir,apktool,verify_equivalence,dist)
    _run([sys.executable,str(ROOT/'engine.py'),'build',str(wd/'spoofed.apk'),str(dist/'unsigned.apk'),'--version',v,'--profile',profile,'--spoof-report',str(dist/'spoof-report.json'),'--rebrand-report',str(dist/'rebrand-report.json'),'--ledger',str(dist/'ledger.json')])
    _script('residual_audit.py',wd/'spoofed.apk',dist/'unsigned.apk','--version',v,'--profile',profile,'--spoof-report',dist/'spoof-report.json','--rebrand-report',dist/'rebrand-report.json','--ledger',dist/'ledger.json','--out',dist/'residual.json')
    _script('bytecode_audit.py',dist/'unsigned.apk','--version',v,'--profile',profile,'--out',dist/'bytecode.json')
    sums={m:digest(dist/m) for m in MANIFEST_FILES};(dist/'SHA256SUMS').write_text(''.join(f'{h}  {m}\n' for m,h in sums.items()),encoding='utf-8')
    return {'dist':dist,'sha256':sums}

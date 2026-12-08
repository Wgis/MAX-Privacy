"""Command line interface: python -m maxprivacy <command>.

Modes (fast/verified/release) are orthogonal to the laboratory profile
(daily/research). Releasing the research profile is forbidden.
"""
import argparse, pathlib, sys
from .config import require, version

MODES=('fast','verified','release')
PROFILES=('daily','research')

def _add_common(p):
    p.add_argument('--version',required=True);p.add_argument('--profile',choices=PROFILES,default='daily')

def cmd_build(a):
    require(a.mode in MODES,'invalid mode')
    if a.spoofed is not None:
        require(a.output is not None and a.ledger is not None,'--output and --ledger required with --spoofed')
        import engine
        engine.build(a.spoofed,a.output,a.version,a.profile,a.ledger,a.spoof_report,a.rebrand_report)
        return
    require(a.original is not None and a.workdir is not None and a.apktool is not None,'--original, --workdir and --apktool required')
    from .pipeline import full_build
    print('candidate in',full_build(a.version,a.profile,a.original,a.workdir,a.apktool,a.verify_equivalence,a.dist)['dist'])

def cmd_prepare(a):
    from .pipeline import prepare_stages
    wd,original,dist=prepare_stages(a.version,a.profile,a.original,a.workdir,a.apktool,a.verify_equivalence,a.dist)
    print('prepared',wd,'reports in',dist)

def cmd_verify(a):
    import engine
    engine.verify(a.input,a.output,a.version,a.profile,a.ledger,a.spoof_report,a.rebrand_report)

def cmd_inspect(a):
    import engine
    engine.inspect(a.input,a.reference,a.out)

def cmd_smoke(a):
    require(a.serial and a.serial.startswith('emulator-'),'only a disposable emulator serial is allowed')
    root=pathlib.Path(__file__).resolve().parents[1]
    import subprocess, os
    env={**os.environ,'MAXPRIVACY_MODE':a.mode}
    subprocess.run([sys.executable,str(root/'scripts'/'android_smoke.py'),str(a.apk),'--serial',a.serial,'--out',str(a.out),'--disposable-emulator'],check=True,env=env)

def cmd_release(a):
    require(a.mode=='release','release command requires --mode release')
    require(a.profile=='daily','the research profile is not releasable')
    require(a.confirm,'release requires explicit --confirm after manual review')
    ver=version(a.version);require(ver['status']=='reviewed','version is not approved for release')
    if a.signed:
        require(a.build_tools is not None,'--build-tools required for signing checks')
        # the upstream fingerprint in versions/<version>.json belongs to the stock APK;
        # the release signer is pinned separately in release_signer_sha256
        require(ver.get('release_signer_sha256'),'versions/<version>.json has no release_signer_sha256 pin (operator: add the release certificate fingerprint)')
        from .signing import check_alignment,signer_sha256
        check_alignment(a.build_tools,a.signed)
        got=signer_sha256(a.build_tools,a.signed)
        require(got==[ver['release_signer_sha256']],'unexpected release signer')
        print('release checks passed for',a.signed)

def main(argv=None):
    p=argparse.ArgumentParser(prog='python -m maxprivacy',description=__doc__)
    sub=p.add_subparsers(dest='cmd',required=True)
    b=sub.add_parser('build',help='build an unsigned candidate');_add_common(b)
    b.add_argument('--mode',choices=MODES,default='fast')
    b.add_argument('--original',type=pathlib.Path,help='stock APK for a full pipeline build')
    b.add_argument('--spoofed',type=pathlib.Path,help='seed-spoofed APK for a direct engine build')
    b.add_argument('--output',type=pathlib.Path);b.add_argument('--ledger',type=pathlib.Path)
    b.add_argument('--spoof-report',type=pathlib.Path);b.add_argument('--rebrand-report',type=pathlib.Path)
    b.add_argument('--workdir',type=pathlib.Path);b.add_argument('--apktool',type=pathlib.Path)
    b.add_argument('--dist',type=pathlib.Path,help='candidate output directory (default: <workdir>/dist)')
    b.add_argument('--verify-equivalence',action='store_true',help='compile reused smali trees and require stock equivalence')
    pp=sub.add_parser('prepare',help='verified decode+preparation stages (shared with release recomputation)')
    _add_common(pp);pp.add_argument('--original',type=pathlib.Path,required=True);pp.add_argument('--workdir',type=pathlib.Path,required=True)
    pp.add_argument('--apktool',type=pathlib.Path,required=True);pp.add_argument('--dist',type=pathlib.Path)
    pp.add_argument('--verify-equivalence',action='store_true')
    v=sub.add_parser('verify',help='verify an unsigned candidate against the ledger');_add_common(v)
    v.add_argument('input',type=pathlib.Path);v.add_argument('output',type=pathlib.Path);v.add_argument('ledger',type=pathlib.Path)
    v.add_argument('--spoof-report',type=pathlib.Path);v.add_argument('--rebrand-report',type=pathlib.Path)
    i=sub.add_parser('inspect',help='migration candidate inspection (no build)')
    i.add_argument('input',type=pathlib.Path);i.add_argument('--reference',required=True);i.add_argument('--out',type=pathlib.Path,required=True)
    s=sub.add_parser('smoke',help='cold-start test on a disposable emulator')
    s.add_argument('apk',type=pathlib.Path);s.add_argument('--serial',required=True);s.add_argument('--out',type=pathlib.Path,required=True);s.add_argument('--mode',choices=MODES,default='fast')
    r=sub.add_parser('release',help='final release checks (never publishes)')
    _add_common(r);r.add_argument('--mode',choices=MODES,default='release');r.add_argument('--signed',type=pathlib.Path);r.add_argument('--build-tools',type=pathlib.Path);r.add_argument('--confirm',action='store_true')
    a=p.parse_args(argv);{'build':cmd_build,'prepare':cmd_prepare,'verify':cmd_verify,'inspect':cmd_inspect,'smoke':cmd_smoke,'release':cmd_release}[a.cmd](a)

#!/usr/bin/env python3
"""Prepare a signed local LAB candidate; never publish or touch a phone.
Uses a user-owned keystore and local official Android Build Tools 35+.
No passwords accepted on the command line; apksigner prompts interactively.
"""
import argparse, os, pathlib, re, subprocess, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import build, verify, digest, require, write
from scripts.verify_signed_content import compare
from scripts.verify_release import verify_signer
from scripts.bytecode_audit import scan


def executable(base, name):
    p=base/(name+({'apksigner':'.bat','zipalign':'.exe'}.get(name,'') if os.name=='nt' else ''))
    require(p.is_file(),f'Android Build Tools executable missing: {p}')
    return str(p.resolve())


def prepare(source, out, sdk, keystore, alias, signer, version, profile):
    require(source.is_file() and keystore.is_file(),'source or local keystore missing')
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,80}',alias),'invalid key alias')
    require(re.fullmatch(r'[a-fA-F0-9]{64}',signer),'expected SHA-256 signer fingerprint required (no colons)')
    require(profile in ('daily','research'),'invalid profile')
    apksigner=executable(sdk,'apksigner');zipalign=executable(sdk,'zipalign')
    # Check official certificate and exact approved APK BEFORE creating output or signing.
    subprocess.run([sys.executable,str(pathlib.Path(__file__).with_name('check_source.py')),str(source),'--reference',version,'--apksigner',apksigner],check=True)
    out.mkdir(parents=True,exist_ok=False)
    unsigned=out/'unsigned.apk';aligned=out/'aligned.apk';signed=out/'MAX-Privacy-LAB.apk';ledger=out/'ledger.json'
    build(source,unsigned,version,profile,ledger)
    verify(source,unsigned,version,profile,ledger)
    bytecode=scan(unsigned,version,profile);require(bytecode['error_count']==0,'bytecode errors');write(out/'bytecode.json',bytecode)
    subprocess.run([zipalign,'-P','16','-f','4',str(unsigned),str(aligned)],check=True)
    # Let apksigner prompt locally for the keystore/key password.
    subprocess.run([apksigner,'sign','--ks',str(keystore.resolve()),'--ks-key-alias',alias,'--out',str(signed),str(aligned)],check=True)
    subprocess.run([zipalign,'-c','-P','16','4',str(signed)],check=True)
    members=compare(unsigned,signed);actual=verify_signer(signed,apksigner,signer)
    report={'status':'signed_lab_candidate_not_runtime_tested','version':version,'profile':profile,'source_sha256':digest(source),'unsigned_sha256':digest(unsigned),'signed_sha256':digest(signed),'signer_sha256':actual,'payload_members':members,'runtime_tested':False,'public_release_allowed':False}
    write(out/'lab-build.json',report)
    aligned.unlink()
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('source',type=pathlib.Path);p.add_argument('out',type=pathlib.Path);p.add_argument('--build-tools',type=pathlib.Path,required=True);p.add_argument('--keystore',type=pathlib.Path,required=True);p.add_argument('--alias',default='privacy-lab');p.add_argument('--signer-sha256',required=True);p.add_argument('--version',default='26.43.0');p.add_argument('--profile',choices=['daily','research'],default='research');a=p.parse_args()
    print(prepare(a.source,a.out,a.build_tools,a.keystore,a.alias,a.signer_sha256,a.version,a.profile))
if __name__=='__main__':main()

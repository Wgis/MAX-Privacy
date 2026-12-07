#!/usr/bin/env python3
"""Snapshot content hashes of every smali* directory in a decode tree.

Run immediately after `apktool d`, before any preparation stage, so that
scripts/build_spoof_dex.py can later detect which trees were touched by the
combined edits (about_patch, rebrand_apply, template injection, URL swaps).
"""
import argparse, json, pathlib, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from scripts.build_spoof_dex import dir_hash
from engine import require

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('--out',type=pathlib.Path,required=True)
    a=p.parse_args()
    baseline={d.name:dir_hash(d) for d in sorted(a.decode.glob('smali*'))}
    require(baseline,'no smali directories in decode')
    a.out.write_text(json.dumps(baseline,sort_keys=True,indent=2)+'\n',encoding='utf-8')
    print('baseline captured for',len(baseline),'smali trees')
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Make the self-update check treat the latest GitHub release as available.

The updater decides "a newer version exists" in cxg.smali by comparing the
server-reported version (xwg.b) with the installed one and branching on the
result. We force the comparison outcome to "newer" and force the update
channel flag (xwg.a) on, so the built-in updater always offers the update and
downloads whatever asset the patched full-APK URL points to (the latest
GitHub release). All edits are anchored replacements verified by count.
"""
import argparse, pathlib, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,require

CHANNEL_ANCHOR="""    iget-boolean v6, v4, Lxwg;->a:Z"""
CHANNEL_PATCH="""    const/4 v6, 0x1"""
COMPARE_ANCHOR="""    invoke-virtual {v10, v11}, Lw00;->a(Lw00;)I

    move-result v10

    if-lez v10, :cond_a"""
COMPARE_PATCH="""    invoke-virtual {v10, v11}, Lw00;->a(Lw00;)I

    const v10, 0x1

    if-lez v10, :cond_a"""

def apply(decode,v):
    ver=version(v);require('self_update' in ver,'no self_update config for '+v)
    cfg=ver['self_update'];decode=pathlib.Path(decode)
    f=decode/cfg['file'];t=f.read_text(encoding='utf-8')
    require(t.count(CHANNEL_ANCHOR)==1,'channel anchor missing')
    require(t.count(COMPARE_ANCHOR)==1,'compare anchor missing')
    t=t.replace(CHANNEL_ANCHOR,CHANNEL_PATCH).replace(COMPARE_ANCHOR,COMPARE_PATCH)
    f.write_text(t,encoding='utf-8')
    return {'file':cfg['file']}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('--version',required=True)
    a=p.parse_args();r=apply(a.decode,a.version)
    print('PASS: self-update patched (update always offered) in %s'%r['file'])

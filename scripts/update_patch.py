#!/usr/bin/env python3
"""Make the self-update check consult the latest GitHub release tag.

Installs Lone/me/privlab/GitHubUpdate.smali (with the build's release tag
substituted) into the decode tree and rewires cxg.smali, the updater's
availability check, to use it:
  - the channel flag (xwg.a) is forced on;
  - the "server version" (xwg.b) is replaced by the helper's verdict:
    the installed release tag compared with api.github.com releases/latest.
The updater then compares that dotted verdict with the installed version,
so the update banner appears only when a NEW release tag exists on GitHub.
All edits are anchored replacements verified by count.
"""
import argparse, os, pathlib, shutil, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,require,ROOT

CHANNEL_ANCHOR="""    iget-boolean v6, v4, Lxwg;->a:Z"""
CHANNEL_PATCH="""    const/4 v6, 0x1"""
SOURCE_ANCHOR="""    iget-object v12, v4, Lxwg;->b:Ljava/lang/String;"""
SOURCE_PATCH="""    invoke-static {}, Lone/me/privlab/GitHubUpdate;->latestVersion()Ljava/lang/String;

    move-result-object v12"""

def apply(decode,v,tag=None):
    ver=version(v);require('self_update' in ver,'no self_update config for '+v)
    cfg=ver['self_update'];decode=pathlib.Path(decode)
    tag=tag or os.environ.get('MAXPRIVACY_RELEASE_TAG')
    require(bool(tag),'release tag required (pass --tag or set MAXPRIVACY_RELEASE_TAG)')
    # obfuscation renames the updater state class each release; anchors are
    # version-specific and come from the self_update config (26.43.0 defaults)
    channel=cfg.get('channel_anchor',CHANNEL_ANCHOR)
    source=cfg.get('source_anchor',SOURCE_ANCHOR)
    f=decode/cfg['file'];t=f.read_text(encoding='utf-8')
    require(t.count(channel)==1,'channel anchor missing')
    require(t.count(source)==1,'version source anchor missing')
    t=t.replace(channel,CHANNEL_PATCH).replace(source,SOURCE_PATCH)
    f.write_text(t,encoding='utf-8')
    template=ROOT/cfg['helper']
    dst=decode/'smali'/'lone'/'me'/'privlab'
    dst.mkdir(parents=True,exist_ok=True)
    require('__RELEASE_TAG__' in template.read_text(encoding='utf-8'),'tag placeholder missing in helper template')
    shutil.copyfile(template,dst/'GitHubUpdate.smali')
    h=dst/'GitHubUpdate.smali';th=h.read_text(encoding='utf-8')
    h.write_text(th.replace('__RELEASE_TAG__',tag),encoding='utf-8')
    return {'file':cfg['file'],'tag':tag}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('--version',required=True)
    p.add_argument('--tag')
    a=p.parse_args();r=apply(a.decode,a.version,a.tag)
    print('PASS: self-update patched (GitHub tag %s is the update source)'%r['tag'])

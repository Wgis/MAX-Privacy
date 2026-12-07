#!/usr/bin/env python3
"""Apply reviewed rebrand edits to a fresh apktool decode tree.

Fixes the state_dragged attr lost by apktool, swaps the adaptive icon
foreground for the committed PNG, disables the monochrome layer, and rewrites
the About-screen version caption. Purely textual XML/asset edits; ids stay
stable because apktool re-derives them from res/values/public.xml.
"""
import argparse, pathlib, re, shutil, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import version,require,ROOT

def free_attr_id(public_text):
    ids=sorted(int(m,16) for m in re.findall(r'type="attr"[^>]*id="0x7f04([0-9a-f]{4})"',public_text))
    used=set(ids)
    for i in range(ids[0],ids[-1]+2):
        if i not in used:return '0x7f04%04x'%i
    raise ValueError('no free attr id')

def apply(decode,v):
    ver=version(v);require('rebrand' in ver,'no reviewed rebrand for '+v)
    rb=ver['rebrand'];decode=pathlib.Path(decode)
    pub=decode/'res/values/public.xml';pt=pub.read_text(encoding='utf-8')
    if 'state_dragged' not in pt:
        pt=pt.replace('<resources>\n','<resources>\n    <public type="attr" name="state_dragged" id="%s" />\n'%free_attr_id(pt),1)
        pub.write_text(pt,encoding='utf-8')
    attrs=decode/'res/values/attrs.xml';at=attrs.read_text(encoding='utf-8')
    if 'state_dragged' not in at:
        at=at.replace('</resources>','    <attr format="boolean" name="state_dragged"/>\n</resources>')
        attrs.write_text(at,encoding='utf-8')
    fg=decode/'res/drawable/ic_launcher_foreground.xml'
    require(fg.exists(),'stock icon foreground missing')
    fg.unlink()
    nodpi=decode/'res/drawable-nodpi';nodpi.mkdir(exist_ok=True)
    shutil.copyfile(ROOT/rb['icon_foreground'],nodpi/'ic_launcher_foreground.png')
    mipmap=decode/'res/mipmap-anydpi/ic_launcher.xml'
    m=mipmap.read_text(encoding='utf-8')
    m2=re.sub(r'[ \t]*<monochrome[^>]*/>\n?','',m)
    require(m2!=m,'monochrome layer not found')
    mipmap.write_text(m2,encoding='utf-8')
    strings=decode/'res/values/strings.xml';st=strings.read_text(encoding='utf-8')
    name=rb['about_string']['name'];value=rb['about_string']['value']
    st2,n=re.subn(r'(<string name="%s">)[^<]*(</string>)'%re.escape(name),lambda m:m.group(1)+value+m.group(2),st,count=1)
    require(n==1,'about string not found: '+name)
    strings.write_text(st2,encoding='utf-8')
    return {'version':v,'about_string':name,'icon':'res/drawable-nodpi/ic_launcher_foreground.png'}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('decode',type=pathlib.Path);p.add_argument('--version',required=True)
    a=p.parse_args();r=apply(a.decode,a.version)
    print('PASS: rebrand applied to',a.decode)

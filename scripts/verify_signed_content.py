#!/usr/bin/env python3
"""Compare unsigned and signed APK payload; signature validation is separate."""
import argparse, re, zipfile, pathlib, sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import require
SIG=re.compile(r'META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))',re.I)
def compare(unsigned,signed):
    with zipfile.ZipFile(unsigned) as a,zipfile.ZipFile(signed) as b:
        for z in (a,b):
            require(len(z.namelist())==len(set(z.namelist())),'duplicate ZIP entries');require(z.testzip() is None,'ZIP CRC failure')
        left={n for n in a.namelist() if not SIG.fullmatch(n)};right={n for n in b.namelist() if not SIG.fullmatch(n)}
        require(left==right,'payload member mismatch')
        for n in sorted(left):
            require(a.getinfo(n).compress_type==b.getinfo(n).compress_type,'compression changed: '+n)
            require(a.read(n)==b.read(n),'payload changed: '+n)
        return len(left)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('unsigned');p.add_argument('signed');a=p.parse_args();print('PASS: unchanged payload members:',compare(a.unsigned,a.signed))

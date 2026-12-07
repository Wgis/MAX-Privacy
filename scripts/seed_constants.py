#!/usr/bin/env python3
"""Derive CallsSdkInitializer integrity constants from a stock APK.

Replicates the on-device algorithm recovered from libmax.so (see REPORT.md in
the 26.43.0 RE kit): d_sig = SHA256 of each signer DER certificate (APK Signing
Block v2/v3), d_dex = SHA256 over base-APK *.dex entries (first min(20,size)
bytes each, name order), d_so = SHA256 over lib/<abi0>/*.so of base+splits
(full content). Validated byte-exact against all six known 26.34.1 constants.
"""
import argparse, hashlib, json, pathlib, re, sys, zipfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]))
from engine import require

def read_cert_sha(apk_path):
    d = open(apk_path,'rb').read()
    i = d.rfind(b'PK\x05\x06'); cd_off = int.from_bytes(d[i+16:i+20],'little'); magic_off = cd_off-16
    if d[magic_off:cd_off] != b'APK Sig Block 42': raise ValueError('no APK Signing Block (v1-only signing)')
    def lp32(buf,off):
        l = int.from_bytes(buf[off:off+4],'little'); return buf[off+4:off+4+l],off+4+l
    hashes = []
    for pidbytes in (b'\x1a\x87\x09\x71', b'\xc0\x68\x53\xf0', b'\x8c\x6f\xa0\x3b'):
        region = d[max(0,magic_off-8200):magic_off]
        for m in re.finditer(re.escape(pidbytes), region):
            off = max(0,magic_off-8200)+m.start()
            plen = int.from_bytes(d[off-8:off],'little'); v = d[off+4:off-8+8+plen]
            signers,_ = lp32(v,0); signer,_ = lp32(signers,0); signed_data,_ = lp32(signer,0)
            _,o2 = lp32(signed_data,0); certs_seq,_ = lp32(signed_data,o2); p = 0
            while p+4 <= len(certs_seq):
                cert,p = lp32(certs_seq,p); hashes.append(hashlib.sha256(cert).hexdigest())
    if not hashes: raise ValueError('no signer certificates found')
    return hashes

def calculate_meta(apk_paths, ext, size_limit, abi0):
    md = hashlib.sha256(); entries = []
    for path in apk_paths:
        with zipfile.ZipFile(path) as z:
            prefix = 'lib/'+abi0+'/'
            for info in z.infolist():
                name = info.filename
                if ext != '.dex' and not name.startswith(prefix): continue
                if not name.endswith(ext): continue
                entries.append((name, info.file_size, path))
    entries.sort(key=lambda e: e[0])
    for name, size, path in entries:
        with zipfile.ZipFile(path) as z:
            data = z.read(name); require(len(data) == size,'entry size mismatch '+name)
            md.update(data[:size if size_limit < 0 else min(size_limit,size)])
    return md.hexdigest(), [e[0] for e in entries]

def derive(apk_paths):
    certs = read_cert_sha(apk_paths[0])
    with zipfile.ZipFile(apk_paths[0]) as z:
        abis = sorted(set(n.split('/')[1] for n in z.namelist() if n.startswith('lib/') and n.count('/') >= 2))
    require(abis,'no native libraries in APK')
    out = {'d_sig': certs[0], 'd_dex': calculate_meta(apk_paths,'.dex',20,abis[0])[0]}
    for abi in abis:
        out['d_so_'+abi.replace('-','_')] = calculate_meta(apk_paths,'.so',-1,abi)[0]
    return out

if __name__=='__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('apk', nargs='+', type=pathlib.Path); p.add_argument('--out', type=pathlib.Path, required=True)
    a = p.parse_args(); require(not a.out.exists(),'output exists')
    r = derive([str(x.resolve()) for x in a.apk])
    a.out.write_text(json.dumps(r, indent=2, sort_keys=True)+'\n', encoding='utf-8')
    for k, v in sorted(r.items()): print(f'{k:18s} {v}')

"""Cache helpers: deterministic content fingerprints for cached inputs.

Every restored cache entry must be validated against these fingerprints
before use. Signing keys are never cached.
"""
import hashlib, pathlib
def file_sha256(p):
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def dir_hash(d):
    h=hashlib.sha256()
    for f in sorted(p for p in pathlib.Path(d).rglob('*') if p.is_file()):
        h.update(f.relative_to(d).as_posix().encode('utf-8'));h.update(b'\0')
        h.update(hashlib.sha256(f.read_bytes()).digest())
    return h.hexdigest()

"""Patch catalog (patches/*.json)."""
from .config import read, require
import pathlib
def catalog(root=None):
    root=pathlib.Path(root) if root else pathlib.Path(__file__).resolve().parents[1]/'patches'
    out={}
    for p in sorted(root.glob('*.json')):
        for r in read(p):
            require(r['id'] not in out,'duplicate rule');out[r['id']]=r
    return out

"""Configuration, version lockfiles and shared helpers."""
import hashlib, json, pathlib, re
ROOT=pathlib.Path(__file__).resolve().parents[1]
if not __debug__: raise RuntimeError('Do not use python -O')
def require(ok,msg):
    if not ok: raise ValueError(msg)
def read(p): return json.loads(pathlib.Path(p).read_text(encoding='utf-8'))
def write(p,x): pathlib.Path(p).write_text(json.dumps(x,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf-8')
def digest(p):
    """Streaming SHA-256 of a file; never reads the whole APK into memory."""
    with open(p,'rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def version(v):
    require(re.fullmatch(r'\d+(?:\.\d+)+',v),'invalid version')
    x=read(ROOT/'versions'/f'{v}.json');require(x['version']==v,'version mismatch');return x

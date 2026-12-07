"""Patch application. Single implementation lives in patch.patch()."""
import pathlib
import patch as core
from .config import require
def patch(src,out,profile,report,rules,base_sha):
    require(rules and base_sha,'unconfigured')
    return core.patch(pathlib.Path(src),pathlib.Path(out),'base',pathlib.Path(report),rules=list(rules),base_sha=base_sha)

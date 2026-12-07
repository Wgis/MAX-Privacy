"""Branding stage entry points (About screen, rebrand apply). Single implementations live in scripts/."""
import pathlib, sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
def rebrand_apply(decode,v):
    sys.path.insert(0,str(ROOT))
    from scripts.rebrand_apply import apply
    return apply(decode,v)
def about_patch(decode,v):
    sys.path.insert(0,str(ROOT))
    from scripts.about_patch import main as m
    argv=sys.argv[1:];sys.argv=[sys.argv[0],str(decode),'--version',v];m();sys.argv[1:]=argv

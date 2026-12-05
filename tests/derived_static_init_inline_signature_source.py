"""Check actual kind2 inline packets and complete Source refusal boundaries."""
import argparse
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_inline_existing_tests',ROOT/'tests/derived_inline_signature_source.py')
A=V.S
S=types.SimpleNamespace(**vars(A))
S.virtual_consumers=A.static_init_consumers;S.V=A.K;S.F=A.T
run,SOURCE_INVERSE=A.K.H.project(V.run,[("r['signature_kind']==1","r['signature_kind']==2")],dict(S=S,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','carrier','support','bspc','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

"""Replay actual static-init Code/support and retain complete refusal coverage."""
import argparse
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_init_source_existing_tests',ROOT/'tests/derived_lambdaform_virtual_source.py')
S=load('static_init_source_actual_support',ROOT/'scripts/derived-lambdaform-static-init-support-source.py')
U=load('static_init_source_typed_refusals',ROOT/'tests/derived_lambdaform_static_key_source.py')
_map_refusals,MAP_SOURCE_INVERSE=S.H.project(U._map_refusals,[],dict(S=S))
run,SOURCE_INVERSE=S.H.project(V.run,[
    ("shape['virtual_PC']","shape['static_PC']"),
    ("b['kind']=='StaticVirtualSignaturePolymorphic'","b['kind']=='StaticKeySignaturePolymorphic'"),
    ('all eight kind1 keys replay','all eight kind2 keys replay'),('missing virtual call','missing static call'),
    ('(__file__,S.__file__,F.__file__','(__file__,U.__file__,S.__file__,S.T.__file__,F.U.__file__,F.__file__'),
    ("    key=carrier['slots'][0]['call_sites'][0]['key_model']","        _map_refusals(sources,ns,carrier,reject)\n    key=carrier['slots'][0]['call_sites'][0]['key_model']")],
    dict(S=S,F=S.F,C=S.F.C,K=S.K,U=U,_map_refusals=_map_refusals,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('preparation','compiler-slots','support','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

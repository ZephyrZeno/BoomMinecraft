"""Execute actual static-init Code with controlled ASM peers and kind2 keys."""
import argparse
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_init_native_original_tests',ROOT/'tests/derived_lambdaform_virtual_native.py')
F=load('static_init_native_original_Code',ROOT/'scripts/derived-lambdaform-static-init-source.py')
H=V.H
base_peers,PEER_DOMAIN_SOURCE_INVERSE=H.project(V.peers,[],dict(F=F))
def peers(imports,slots):
    oldimports=[name.replace('boom_m45856','boom_m45855')for name in imports]
    text,ids,names,proof=base_peers(oldimports,slots);original=text;count=text.count('boom_m45855');assert count>0
    text=text.replace('boom_m45855','boom_m45856');assert text.count('boom_m45856')==count and text.replace('boom_m45856','boom_m45855')==original
    ids['boom_m45856']=ids.pop('boom_m45855')
    return text,ids,names,dict(original_peer=proof,helper_label_renamed_only=True,whole_previous_Source_inverse=True,occurrences=count,domain=PEER_DOMAIN_SOURCE_INVERSE)
run,RUN_SOURCE_INVERSE=H.project(V.run,[
    ("ids['boom_m45855']","ids['boom_m45856']"),
    ("for helper in('boom_trace_enter','boom_m45855'","for helper in('boom_trace_enter','boom_m45856'"),
    ("g['key_kind'].value==1","g['key_kind'].value==2")],dict(F=F,peers=peers,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

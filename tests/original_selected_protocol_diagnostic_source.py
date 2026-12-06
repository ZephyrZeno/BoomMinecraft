"""Check an original protocol cohort whose caller bodies are all selected."""
from pathlib import Path
import argparse,importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
BASE=load('selected_protocol_preserved_tests',ROOT/'tests/original_preflight_protocol_diagnostic_source.py')
H=load('selected_protocol_test_inverse',ROOT/'scripts/normal-lambda-initializer-source.py')
run,INVERSE=H.project(BASE.run,[
    ("and qualified['cached_preflight_only_callers']","and not qualified['cached_preflight_only_callers']and all(r['caller_Code_selected']for r in qualified['original_sites'])"),
    ("'explicit selected versus cached-only caller provenance'","'every current caller has exact selected original Code'"),
    ("ns['base_prefix'],A.artifact(__file__),*qualified['inputs']","ns['base_prefix'],A.artifact(__file__),A.artifact(CURRENT_FILE),A.artifact(H.__file__),*qualified['inputs']"),
    ('rejected=rejected,protocols=len(rows),','rejected=rejected,complete_frozen_test_inverse=INVERSE,protocols=len(rows),'),
],dict(CURRENT_FILE=__file__,H=H))
run.__globals__['INVERSE']=INVERSE


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('original','frontiers','namespace','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())

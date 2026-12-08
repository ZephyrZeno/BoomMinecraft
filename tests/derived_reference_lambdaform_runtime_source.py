"""Retain the complete raw-Code/VM-flags/mixed-identity rejection suite."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

T=load('reference_runtime_previous_tests',ROOT/'tests/derived_hidden_after_named_runtime_source.py')
D=load('reference_runtime_new_producer',ROOT/'scripts/derived-reference-lambdaform-runtime-source.py');F=D.F
_run,SOURCE_INVERSE=F.H.project(T.run,[],dict(D=D,F=F,__file__=__file__))

def run(args):
    _run(args)
    path=args.output/'verification.json';value=json.loads(path.read_bytes())
    value['corruption_suite_source_inverse']=SOURCE_INVERSE;value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('source','runtime-source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())

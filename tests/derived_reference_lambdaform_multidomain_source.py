"""Replay complete original multidomain Source and mixed-ledger reservation."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
T=load('multidomain_Source_existing_suite',ROOT/'tests/derived_reference_lambdaform_source.py')
F=load('multidomain_Source_contract',ROOT/'scripts/derived-reference-lambdaform-multidomain-source.py')
_run,SOURCE_INVERSE=F.H.project(T.run,[],dict(F=F,A=F.A,__file__=__file__))
def run(args):
    _run(args);path=args.output/'verification.json';value=json.loads(path.read_bytes());value.update(multidomain_replay=True,source_suite_inverse=SOURCE_INVERSE);value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source',type=Path,required=True);p.add_argument('--regression-source',type=Path,nargs='*',default=[]);p.add_argument('--output',type=Path,required=True);run(p.parse_args())

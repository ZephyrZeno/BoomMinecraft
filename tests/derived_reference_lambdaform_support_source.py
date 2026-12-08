"""Check dataflow support/Context reconstruction and damaged compiler carriers.

Reuse the maintained corruption suite with the new contract and the actual
two-call PCs. This suite is a Source check, not original MethodHandle execution.
"""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

T=load('reference_support_previous_tests',ROOT/'tests/derived_lambdaform_reference_projection_support_source.py')
S=load('reference_support_new_contract',ROOT/'scripts/derived-reference-lambdaform-support-source.py')
F=S.F
_run,SOURCE_INVERSE=F.H.project(T.run,[
    ("text.count('    call '+slot['call_sites'][0]['label']+'\\n')==1","text.count('    call '+slot['call_sites'][0]['label']+'\\n')==2"),
    ('map_(s,13).update(local_slots=[0,1,2])','map_(s,15).update(local_slots=[0,1,2])'),
    ('map_(s,13).update(operand_values=[0])','map_(s,15).update(operand_values=[0])'),
    ('map_(s,16).update(operand_values=[])','map_(s,36).update(operand_values=[])'),
    ('one_original_call_retained=True','all_original_calls_retained=True')],dict(S=S,F=F,__file__=__file__))

def run(args):
    _run(args)
    path=args.output/'verification.json';value=json.loads(path.read_bytes())
    value['corruption_suite_source_inverse']=SOURCE_INVERSE;value['inputs'].append(F.A.artifact(T.__file__))
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiler-slots','support-source','code-source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())

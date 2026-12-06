"""Check complete parent/default-interface/static-owner initialization edges."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
F=load('reference_predicate_initialization_tests',ROOT/'scripts/normal-lambda-reference-predicate-initialization-source.py')
A=load('reference_predicate_initialization_test_IO',ROOT/'scripts/original-source-delta.py')

def run(args):
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes())
    ns=json.loads(A.checked(source['namespace']).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes())
    original_ref=A.artifact(args.original);original=json.loads(A.checked(original_ref).read_bytes())
    selection=json.loads(A.checked(original['new_source']).read_bytes());rejected=[]
    with F.F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        proof=F.dependencies(sources,ns['new_normal_additions'],selection)
        assert F.verify(sources,ns['new_normal_additions'],selection,proof)
        assert proof['records']==len(ns['new_normal_additions'])and proof['records']>0
        trigger,=[row for row in proof['classes']if row['class_id']==22251]
        assert trigger['clinit_UID']==184537 and not trigger['requires_original_selection']
        if args.require_complete:assert not proof['missing_symbols']
        for label,change in[
            ('omitted edge',lambda p:p['uses'].pop()),
            ('omitted Class',lambda p:p['classes'].pop()),
            ('forged original digest',lambda p:p['classes'][0].update(Class_SHA256='0'*64)),
            ('changed state symbol',lambda p:p['uses'][0].update(symbol='boom_class0'))]:
            bad=copy.deepcopy(proof);change(bad)
            try:F.verify(sources,ns['new_normal_additions'],selection,bad)
            except ValueError:rejected.append(label)
            else:raise AssertionError('Accepted '+label)
    inputs=[source_ref,source['namespace'],ns['base_prefix'],original_ref,original['new_source'],*[A.artifact(module.__file__)for module in(F,F.F,F.OLD,A)],A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,source=source_ref,original_Source=original_ref,qualification=proof,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,original_or_native_execution_proven=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,records=proof['records'],classes=len(proof['classes']),missing=proof['missing_symbols'],refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','original','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--require-complete',action='store_true')
    run(parser.parse_args())

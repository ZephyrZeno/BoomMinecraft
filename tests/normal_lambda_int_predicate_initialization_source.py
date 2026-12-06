"""Replay every initialization edge and refuse omitted or forged dependencies."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
F=load('predicate_init_tests_API',ROOT/'scripts/normal-lambda-int-predicate-initialization-source.py')
A=load('predicate_init_tests_IO',ROOT/'scripts/original-source-delta.py')

def run(args):
    source_ref=A.artifact(args.source);source=json.loads(A.checked(source_ref).read_bytes())
    ns=json.loads(A.checked(source['namespace']).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes())
    original_ref=A.artifact(args.original);original=json.loads(A.checked(original_ref).read_bytes())
    selection=json.loads(A.checked(original['new_source']).read_bytes());rejected=[]
    with F.F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        proof=F.dependencies(sources,ns['new_normal_additions'],selection)
        assert F.verify(sources,ns['new_normal_additions'],selection,proof)
        assert proof['records']==50 and all(row['reason']in('generated-Class-superclass','declares-original-default-method','original-static-implementation-owner')for row in proof['uses'])
        predicate,=[row for row in proof['classes']if row['name']=='java/util/function/IntPredicate']
        assert predicate['interface']and predicate['default_methods']and predicate['clinit_UID']is None
        if args.expect_missing:assert proof['missing_symbols']==['boom_class7093']
        else:assert not proof['missing_symbols']
        for label,change in[
            ('omitted initialization edge',lambda p:p['uses'].pop()),
            ('omitted required Class',lambda p:p['classes'].pop()),
            ('changed original Class digest',lambda p:p['classes'][0].update(Class_SHA256='0'*64)),
            ('changed required symbol',lambda p:p['uses'][0].update(symbol='boom_class0')),
            ('forged initialized state',lambda p:p['classes'][0].update(requires_original_selection=not p['classes'][0]['requires_original_selection']))]:
            bad=copy.deepcopy(proof);change(bad)
            try:F.verify(sources,ns['new_normal_additions'],selection,bad)
            except ValueError:rejected.append(label)
            else:raise AssertionError('Accepted '+label)
    inputs=[source_ref,source['namespace'],ns['base_prefix'],original_ref,original['new_source'],*[A.artifact(module.__file__)for module in(F,F.F,A)],A.artifact(__file__)]
    for ref in inputs:A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    receipt=dict(verified=True,source=source_ref,original_Source=original_ref,qualification=proof,rejected=rejected,inputs=inputs,inputs_before_after_equal=True,original_or_native_execution_proven=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,records=proof['records'],classes=len(proof['classes']),missing=proof['missing_symbols'],refusals=len(rejected),receipt=A.artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','original','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--expect-missing',action='store_true')
    run(parser.parse_args())

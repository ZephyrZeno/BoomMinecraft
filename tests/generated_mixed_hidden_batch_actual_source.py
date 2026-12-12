"""Replay complete real mixed reservations and exact array/signature dispatch."""
from pathlib import Path
import copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]

def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

B=load('mixed_actual_batch',ROOT/'scripts/generated-mixed-hidden-batch-source.py')
C=load('mixed_actual_coupling',ROOT/'scripts/generated-mixed-hidden-coupling-source.py')

def run(args):
    io=load('mixed_actual_IO',args.actual_context);c=io.context();ref=io.artifact(args.preparation);prep=io.read(ref);ns=io.read(prep['namespace'])
    bound=B.MixedBatch(io,c);cases=[];inputs=[ref,prep['namespace'],io.artifact(__file__),io.artifact(B.__file__),io.artifact(C.__file__),*bound.binding['inputs']]
    with B.TYPED.C.S.base_scope(Path(c['prefix']['base']['batch']),Path(c['prefix']['base']['plan'])):
        sources=B.TYPED.C.Sources(Path(c['prefix']['base']['batch']),Path(c['prefix']['base']['plan']))
        classes,pins=bound.runtime.validate(sources,c['namespace'],ns);inputs+=pins
        assert len(classes)==len(ns['batch_groups']) and set(prep['source_families'])=={'typed','spread'}
        cases.append('whole independent original qualification/reservation/combined-namespace replay')
        resolve,model=C.resolver(sources,ns,read=io.read)
        assert resolve('[Ljava/lang/Object;')==58257 and resolve('java/lang/Object')==4591 and not model['array_Object_alias']
        assert model['source_families']==prep['source_families'] and model['complete_batch_group_count']==len(ns['batch_groups'])
        cases.append('whole mixed group ownership and distinct original Object[] identity')
        for name in ['[I','[[Ljava/lang/Object;','[Ljava/lang/String;']:
            try:resolve(name)
            except ValueError:cases.append('unqualified array rejected '+name)
            else:raise AssertionError(name)
        for schema in B.SCHEMAS.values():
            api=C.signature_api(schema)
            # Independent module loads produce distinct Python object identities;
            # compare the complete Code objects, including constants/nested Code.
            assert api.review_sites.__code__==C.T.review_sites.__code__
            cases.append('retained complete raw-signature validation code '+schema)
        first=ns['batch_groups'][0]['definition_source'];changed=copy.deepcopy(io.read(first));changed['schema']='not-a-source-family'
        def reader(r):return changed if r==first else io.read(r)
        try:C.resolver(sources,ns,read=reader)
        except ValueError:cases.append('unknown group source family rejected')
        else:raise AssertionError('Unknown family accepted')
        typed=[g for g in ns['batch_groups'] if B.family_for_schema(io.read(g['definition_source'])['schema'])=='typed']
        noarray,plain=C.resolver(sources,dict(ns,batch_groups=typed),read=io.read)
        assert not plain['array_Class_bindings'] and noarray('java/lang/Object')==4591
        try:noarray('[Ljava/lang/Object;')
        except ValueError:cases.append('typed-only view does not inherit an unproved array binding')
        else:raise AssertionError('Unproved array accepted')
    inputs += model['Source_APIs']+model['definition_sources']+[model['original_array_catalogue']]
    for r in inputs:io.checked(r)
    out=Path(args.output);assert out.resolve().is_relative_to(ROOT/'.boom') and not out.exists();out.mkdir(parents=True)
    file=out/'verification.json';file.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,model=model,
        full_original_reservation_replay=True,only_Source_contracts=True,no_native_admission_or_game_execution_inferred=True,inputs=inputs,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=len(cases),proof=io.artifact(file))),flush=True)

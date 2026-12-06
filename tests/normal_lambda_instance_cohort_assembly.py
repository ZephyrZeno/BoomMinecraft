"""Replay full ASM and reject unqualified or altered instance invocation routes."""
from pathlib import Path
import argparse,collections,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('instance_cohort_assembly_test',ROOT/'scripts/normal-lambda-instance-cohort-runtime-source.py')
R=importlib.util.module_from_spec(spec);spec.loader.exec_module(R)
A=R.MIRROR.A


def run(args):
    inputs={}
    def pin(ref):
        key=json.dumps(ref,sort_keys=True)
        if key not in inputs:A.checked(ref);inputs[key]=ref
        return Path(ref['path'])
    source_ref=A.artifact(args.source);source=json.loads(pin(source_ref).read_bytes())
    ns=json.loads(pin(source['namespace']).read_bytes());prefix=json.loads(pin(ns['base_prefix']).read_bytes())
    selection=json.loads(pin(source['new_original_Source']).read_bytes());symbols=set(json.loads(pin(source['available_Source_symbols']).read_bytes()))
    records=ns['new_normal_additions'];bindings=json.loads(pin(source['instance_bindings']).read_bytes());rejected=[];kinds=collections.Counter()
    assert source['verified']and source['Source_only']and not source['real_runtime_graph_admitted']and not source['full_game_ready']
    for ref in source['inputs']:pin(ref)
    def reject(label,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(label);return
        raise AssertionError('Accepted '+label)
    with R.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=R.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        qualification=R.ASM.qualify(sources,source['namespace'],source['handle_table_Source'])
        assert qualification==json.loads(pin(source['handle_table_qualification']).read_bytes())
        # Mutating a returned qualification must not modify its cached authority.
        bad=copy.deepcopy(qualification);bad['tables'][0]['rows'].pop()
        own=next(g for g in records if bindings[g['contract']['binding_label']]['kind']=='source-owned-instance-handle-dispatch')
        reject('pruned caller-supplied table authority',lambda:R.ASM.binding(sources,own['contract'],selection,symbols,bad))
        assert R.ASM.qualify(sources,source['namespace'],source['handle_table_Source'])==qualification
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'],selection,symbols,qualification)
        assert rendered.pop('code').encode()==pin(source['code_assembly']).read_bytes()
        assert rendered.pop('failure_storage').encode()==pin(source['failure_storage_assembly']).read_bytes()
        assert rendered==source['assembly_proofs']
        assert R.ASM.native_bridge().encode()==pin(source['native_bridge_assembly']).read_bytes()
        normalized={'Z':' and eax,1\n','I':' mov eax,eax\n','F':' mov eax,eax\n','J':'','D':'','V':None}
        examples={}
        for g,proof in zip(records,rendered['backend_proofs']):
            p=g['contract'];route=bindings[p['binding_label']];actual=R.ASM.binding(sources,p,selection,symbols,qualification)
            assert route==actual and not route['declaring_owner_initialized']and not route['direct_declaration_body']
            assert not route['label'].endswith('_body')
            assert proof['full_incoming_kind_and_pending_guard']and proof['first_Context32_preserved_through_cleanup']and proof['failure_returns_zero']
            assert proof['actual_three_method_PC_mapping']and proof['original_Java_Code_changed']is False
            assert proof['scalar_result_normalization']==normalized.get(p['sam_result'])
            kinds[route['kind']]+=1;examples.setdefault(route['kind'],(g,route))
            if route['kind']=='source-owned-instance-handle-dispatch':
                assert route['complete_receiver_inventory']and not route['receiver_pruning']and not route['original_Java_caller_claimed']and not route['original_target_execution_proven']
            if route['kind']=='source-Class-isInstance-assembly-service':
                assert route['original_native_implementation_reused']and not route['Java_body_supplied']and p['implementation_member']['code_sha256']is None
        assert len(kinds)==4 and kinds['source-owned-instance-handle-dispatch']and kinds['source-Class-isInstance-assembly-service']
        for kind,(g,route)in examples.items():
            for label,mutate in [
                ('unqualified entry',lambda r:r.update(label=r['label']+'_body')),
                ('invented owner initialization',lambda r:r.update(declaring_owner_initialized=True)),
                ('direct declaration body',lambda r:r.update(direct_declaration_body=True)),
            ]:
                bad=copy.deepcopy(route);mutate(bad)
                reject(kind+': '+label,lambda bad=bad,g=g:R.ASM.body(g,sources,bad,selection=selection,available_symbols=symbols,qualification=qualification))
        g,route=examples['source-owned-instance-handle-dispatch'];bad=copy.deepcopy(route);bad['table']['rows']=[]
        reject('route receiver rows pruned',lambda:R.ASM.body(g,sources,bad,selection=selection,available_symbols=symbols,qualification=qualification))
        reject('independent table authority omitted',lambda:R.ASM.binding(sources,g['contract'],selection,symbols,None))
    for path in (__file__,R.__file__,R.F.__file__,R.ASM.__file__,R.ASM.OLD.__file__,R.ASM.TABLES.__file__,A.__file__):pin(A.artifact(path))
    for ref in inputs.values():A.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,source=source_ref,sites=len(records),routes=dict(kinds),rejected=rejected,complete_Code_and_root_bank_replayed=True,canonical_independent_qualification_unchanged=True,inputs=list(inputs.values()),inputs_before_after_equal=True,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,sites=len(records),routes=dict(kinds),refusals=len(rejected),receipt=A.artifact(path))),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('source','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())

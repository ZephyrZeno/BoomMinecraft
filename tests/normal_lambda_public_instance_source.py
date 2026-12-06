"""Replay public REF5/9 sources, full dispatch recipes and complete emitted ASM."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
R=load('public_instance_test_runtime',ROOT/'scripts/normal-lambda-public-instance-runtime-source.py')
A=load('public_instance_test_backend',ROOT/'scripts/normal-lambda-public-instance-assembly.py')
IO=load('public_instance_test_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    inputs=[]
    def pin(ref):
        path=IO.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    artifact=R.C.S.artifact
    source_ref=artifact(args.source);source=json.loads(pin(source_ref).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());old=json.loads(pin(source['old_namespace']).read_bytes());records=ns['new_normal_additions']
    prefix=json.loads(pin(ns['base_prefix']).read_bytes());selection=json.loads(pin(source['new_original_Source']).read_bytes());symbols=set(selection['selected_function_sha256'])
    assert source['verified']and records
    for ref in source['inputs']:pin(ref)
    passed=[];rejected=[];routes=[]
    def reject(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected Source acceptance: '+name)
    with R.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=R.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));cid,uid,fid=(old[key]for key in('type_capacity','method_capacity','field_capacity'))
        for index,g in enumerate(records):
            p=g['contract'];R.F.verify_contract(sources,p);blob=pin(g['class_file']).read_bytes();R.normal_record(g,blob,cid,uid,fid)
            assert R.F.generated_class(p)==blob and A.domain(p)
            R.F.selected_callers(sources,p,selection)
            route=A.binding(sources,p,selection,symbols);routes.append(route)
            text,proof=A.body(g,sources,route,selection=selection,available_symbols=symbols)
            assert proof==source['assembly_proofs']['backend_proofs'][index]
            assert proof['full_incoming_kind_and_pending_guard']and proof['first_Context32_preserved_through_cleanup']and proof['failure_returns_zero']
            assert 'call '+route['label']+'\n'in text and not route['label'].endswith('_body')
            assert not route['declaring_owner_initialized']and not route['direct_declaration_body']
            if route['kind']=='source-final-normal-entry':
                assert route['final_owner']or route['final_member']
                assert 'call boom_heap_contains\n'in text and 'call boom_runtime_cast\n'in text
                assert 'jz lambda_m'+str(g['methods'][2]['id'])+'_null\n'in text
            else:assert route['source_table_and_constraints_replayed']and route['ordinary_dispatch']['table']['rows']
            if p['sam_result']=='Z':assert proof['scalar_result_normalization']==' and eax,1\n'
            cid+=1;uid+=3;fid+=len(g['layout']['fields'])
        assert(cid,uid,fid)==tuple(ns[key]for key in('type_capacity','method_capacity','field_capacity'))
        passed+=['original_Class_Code_callers_access_and_exact_global_tail','independent_generated_Class_and_full_Context32','final_normal_entry_or_complete_original_dispatch','boolean_result_normalization_and_actual_three_method_PCs']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'],selection,symbols)
        assert rendered['code'].encode()==pin(source['code_assembly']).read_bytes()and rendered['failure_storage'].encode()==pin(source['failure_storage_assembly']).read_bytes()
        passed.append('whole_Code_and_physical_failure_storage_Source_replay')
        sample=next(g for g in records if g['layout']['fields'])
        for name,mutate in(
            ('target_UID_changed',lambda q:q['contract']['implementation_member'].update(method=0)),
            ('original_Code_changed',lambda q:q['contract']['implementation_member'].update(code_sha256='0'*64)),
            ('original_call_PC_changed',lambda q:q['contract']['source_instruction'].update(pc=999999)),
            ('capture_reference_prefix_changed',lambda q:q['layout'].update(reference_prefix=0)),
            ('capture_offset_changed',lambda q:q['layout']['fields'][0].update(offset=8)),
            ('global_type_identity_changed',lambda q:q.update(type_id=q['type_id']+1)),
        ):
            bad=copy.deepcopy(sample);mutate(bad)
            def replay_bad(bad=bad):
                R.F.verify_contract(sources,bad['contract']);R.normal_record(bad,pin(sample['class_file']).read_bytes(),sample['type_id'],sample['methods'][0]['id'],sample['layout']['fields'][0]['id'])
                A.body(bad,sources,A.binding(sources,bad['contract'],selection,symbols),selection=selection,available_symbols=symbols)
            reject(name,replay_bad)
        for g,route in zip(records,routes):
            wrong=copy.deepcopy(route);wrong['label']=route['label']+'_body'
            reject('unqualified_body_CP'+str(g['contract']['constant']),lambda g=g,wrong=wrong:A.body(g,sources,wrong,selection=selection,available_symbols=symbols))
        virtual=next((g,r)for g,r in zip(records,routes)if r['kind']=='ordinary-original-dispatch')
        g,route=virtual;bad=copy.deepcopy(route);bad['ordinary_dispatch']['table']['rows']=[]
        reject('pruned_original_receiver_table',lambda:A.body(g,sources,bad,selection=selection,available_symbols=symbols))
        reject('missing_selected_dispatch_Code',lambda:A.binding(sources,g['contract'],selection,symbols-{route['label']}))
        g=next(g for g,r in zip(records,routes)if r['kind']=='source-final-normal-entry');owner=sources.classes[g['contract']['implementation_member']['class_id']];flags=owner['access']
        try:
            owner['access']&=~16
            reject('forged_nonfinal_original_Class_flags',lambda:A.binding(sources,g['contract'],selection,symbols))
        finally:owner['access']=flags
        abstract=next(g for g in records if g['contract']['implementation_member']['access']&0x400)
        assert str(abstract['contract']['implementation_member']['method'])not in selection['selected_methods']
        passed.append('identity_capture_Code_finality_and_complete_dispatch_refusals')
    for path in(__file__,R.__file__,R.F.__file__,A.__file__,IO.__file__):pin(artifact(path))
    for ref in inputs:IO.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    result=dict(verified=True,passed=passed,rejected=rejected,sites=len(records),routes=[dict(CP=g['contract']['constant'],kind=r['kind'])for g,r in zip(records,routes)],source=source_ref,inputs=inputs,inputs_before_after_equal=True,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),sites=len(records),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

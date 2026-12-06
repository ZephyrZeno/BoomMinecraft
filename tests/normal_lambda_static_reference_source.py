"""Replay every original contract and complete static-reference cohort Source."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
R=load('static_reference_cohort_runtime',ROOT/'scripts/normal-lambda-static-cohort-runtime-source.py')
A=load('static_reference_cohort_assembly',ROOT/'scripts/normal-lambda-static-cohort-assembly.py')
IO=load('static_reference_cohort_original_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    inputs=[]
    def pin(ref):
        path=IO.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    def artifact(path):return R.C.S.artifact(path)
    source_ref=artifact(args.source);source=json.loads(pin(source_ref).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions'];prefix=json.loads(pin(ns['base_prefix']).read_bytes());selection=json.loads(pin(source['new_original_Source']).read_bytes())
    baseline_ref=artifact(args.baseline_source);baseline=json.loads(pin(baseline_ref).read_bytes());oldns=json.loads(pin(baseline['namespace']).read_bytes())
    assert source['verified']and records and source['old_namespace']==baseline['namespace']
    for ref in source['inputs']:pin(ref)
    passed=[];rejected=[]
    def reject(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected Source acceptance: '+name)
    with R.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=R.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));counts={};references=0;scalars=0
        cid,uid,fid=(oldns[key]for key in('type_capacity','method_capacity','field_capacity'))
        for index,g in enumerate(records):
            p=g['contract'];R.F.verify_contract(sources,p);blob=pin(g['class_file']).read_bytes();R.normal_record(g,blob,cid,uid,fid)
            assert R.F.generated_class(p)==blob;counts[p['rule']]=counts.get(p['rule'],0)+1
            for instruction in R.F.instructions(p):
                expected=dict(class_id=p['host']['class_id'],name=instruction['name'],descriptor=instruction['descriptor'],code_sha256=instruction['code_sha256'],source_sha256=p['host']['origin']['sha256'])
                assert selection['selected_methods'][str(instruction['method'])]==expected
            assert str(p['implementation_member']['method'])in selection['selected_methods']
            text,proof=A.body(g,sources);assert proof==source['assembly_proofs']['backend_proofs'][index]
            if p['rule']==R.F.C.RULE:
                assert proof['full_incoming_kind_and_pending_guard']and proof['first_Context32_preserved_through_cleanup']and proof['recorded_contract_and_provenance_unchanged']and proof['failure_returns_zero']
            fields=g['layout']['fields'];references+=sum(f['reference']for f in fields);scalars+=sum(not f['reference']for f in fields)
            cid+=1;uid+=3;fid+=len(fields)
        assert (cid,uid,fid)==tuple(ns[key]for key in('type_capacity','method_capacity','field_capacity'))
        assert references==source['reference_capture_fields']and scalars==source['scalar_capture_fields']and len(records)*3==source['methods']
        passed+=['all_original_Class_Code_callers_targets_and_access_replayed','independent_generated_Class_and_exact_global_tail','full_Context_reference_boundaries_and_primitive_delegation']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code'].encode()==pin(source['code_assembly']).read_bytes()and rendered['failure_storage'].encode()==pin(source['failure_storage_assembly']).read_bytes()
        passed.append('whole_Code_and_failure_storage_replay')
        previous=R.render(oldns['new_normal_additions'],sources,baseline['root_storage_plan']['spans'][0]['symbol'])
        assert previous['code'].encode()==pin(baseline['code_assembly']).read_bytes()and previous['backend_proofs']==baseline['assembly_proofs']['backend_proofs']
        passed.append('previous_float_and_reference_Code_and_proofs_exact')
        for name,mutate in(
            ('original_target_changed',lambda q:q['contract']['implementation_member'].update(method=0)),
            ('original_Code_changed',lambda q:q['contract']['implementation_member'].update(code_sha256='0'*64)),
            ('original_call_PC_changed',lambda q:q['contract']['source_instruction'].update(pc=999999)),
            ('wrong_global_identity',lambda q:q.update(type_id=q['type_id']+1)),
            ('wrong_reference_prefix',lambda q:q['layout'].update(reference_prefix=q['layout']['reference_prefix']+1)),
        ):
            g=next(g for g in records if g['layout']['fields']);bad=copy.deepcopy(g);mutate(bad)
            def replay_bad(bad=bad,g=g):
                R.F.verify_contract(sources,bad['contract'])
                R.normal_record(bad,pin(g['class_file']).read_bytes(),g['type_id'],g['methods'][0]['id'],g['layout']['fields'][0]['id'])
            reject(name,replay_bad)
        scalar=next(g for g in records if any(f['descriptor']=='I'for f in g['layout']['fields']))
        for name,change in(('scalar_as_oop',dict(reference=True)),('scalar_width_changed',dict(storage_bytes=8))):
            bad=copy.deepcopy(scalar);next(f for f in bad['layout']['fields']if f['descriptor']=='I').update(change)
            reject(name,lambda bad=bad:A.body(bad,sources))
        passed.append('identity_Code_capture_layout_and_width_refusals')
    for path in(__file__,R.__file__,R.F.__file__,A.__file__,IO.__file__):pin(artifact(path))
    for ref in inputs:IO.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,passed=passed,rejected=rejected,records=len(records),rule_counts=counts,source=source_ref,retained_baseline=baseline_ref,reference_fields=references,scalar_fields=scalars,inputs=inputs,inputs_before_after_equal=True,Source_only=True,ML_LINK_JDK_or_Native=False,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),sites=len(records),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','baseline-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

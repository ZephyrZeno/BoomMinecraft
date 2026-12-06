"""Replay real float-capture Source, typed metadata and retained int/reference output."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


R=load('float_reference_runtime_Source',ROOT/'scripts/normal-lambda-static-cohort-runtime-source.py')
A=load('float_reference_assembly_Source',ROOT/'scripts/normal-lambda-static-cohort-assembly.py')
IO=load('float_reference_original_IO',ROOT/'scripts/original-source-delta.py')


def run(args):
    inputs=[]
    def pin(ref):
        path=IO.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    def artifact(path):return R.C.S.artifact(path)
    source_ref=artifact(args.source);source=json.loads(pin(source_ref).read_bytes())
    ns=json.loads(pin(source['namespace']).read_bytes());records=ns['new_normal_additions']
    assert source['verified'] and source['Source_only'] and records
    for ref in source['inputs']:pin(ref)
    prefix=json.loads(pin(ns['base_prefix']).read_bytes());normal=json.loads(pin(source['normal_proof']).read_bytes())
    baseline_ref=artifact(args.baseline_source);baseline=json.loads(pin(baseline_ref).read_bytes());oldns=json.loads(pin(baseline['namespace']).read_bytes())
    assert source['old_namespace']==baseline['namespace'] and len(records)==2
    passed=[];rejected=[]
    def reject(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected float Source acceptance: '+name)
    with R.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=R.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        floats=[g for g in records if A.FLOAT.domain(g['contract'])];assert len(floats)==1
        for index,g in enumerate(records):
            p=g['contract'];R.F.verify_contract(sources,p);blob=pin(g['class_file']).read_bytes();R.record_semantics(g,blob)
            assert R.F.generated_class(p)==blob
            fields=g['layout']['fields'];R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],fields[0]['id'])
            text,proof=A.body(g,sources);assert proof==source['assembly_proofs']['backend_proofs'][index]
            if g in floats:
                assert proof['capability']=='static-exact-float-captures-reference-SAM-result-v1'
                assert proof['float_capture_bits_preserved_without_arithmetic'] and proof['full_incoming_kind_and_pending_guard']
                assert proof['first_Context32_preserved_through_cleanup'] and proof['failure_returns_zero']
                assert not proof['primitive_widening'] and not proof['boxing'] and not proof['original_Java_Code_changed']
                assert proof['new_template_inverse']['complete_template_inverse'] and proof['actual_three_method_PC_mapping']['whole_PC_inverse']
                ids=normal['per_record'][str(g['type_id'])]['type_ids'];tid=ids['F'];original=sources.types[tid]
                assert original['kind']==0 and original['defining_loader']=='bootstrap' and original['name']=='F' and original['marker_flags']==6
                member_view=dict(g,fields=fields)
                params=R.constructor_params(member_view,0,[ids[f['descriptor']]for f in fields])
                assert params.count(f' DWORD 6,{tid}\n QWORD 0\n')==p['captures'].count('F')
                assert f' DWORD 4,{tid}\n'not in params and all(f['storage_bytes']==4 and not f['reference']for f in fields if f['descriptor']=='F')
        passed+=['original_Class_Code_access_and_independent_Class_replay','float_field_width_GC_prefix_and_CINV_kind6','complete_pending_cleanup_and_actual_PC_inverses']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code'].encode()==pin(source['code_assembly']).read_bytes()
        assert rendered['failure_storage'].encode()==pin(source['failure_storage_assembly']).read_bytes()
        passed.append('whole_current_Code_and_failure_bank_replay')
        old=R.render(oldns['new_normal_additions'],sources,baseline['root_storage_plan']['spans'][0]['symbol'])
        assert old['code'].encode()==pin(baseline['code_assembly']).read_bytes()
        assert old['failure_storage'].encode()==pin(baseline['failure_storage_assembly']).read_bytes()
        assert old['backend_proofs']==baseline['assembly_proofs']['backend_proofs']
        passed.append('retained_int_and_reference_bodies_and_proofs_exact')
        g=floats[0]
        for name,mutate in(
            ('capture_retyped_as_int',lambda q:q['contract']['captures'].__setitem__(0,'I')),
            ('capture_retyped_as_double',lambda q:q['contract']['captures'].__setitem__(0,'D')),
            ('wrong_original_target',lambda q:q['contract']['implementation_member'].update(method=0)),
            ('wrong_original_Code',lambda q:q['contract']['implementation_member'].update(code_sha256='0'*64)),
            ('float_field_widened',lambda q:q['layout']['fields'][0].update(storage_bytes=8)),
            ('float_marked_as_oop',lambda q:q['layout']['fields'][0].update(reference=True)),
            ('float_field_alias',lambda q:q['layout']['fields'][1].update(offset=q['layout']['fields'][0]['offset'])),
            ('wrong_GC_prefix',lambda q:q['layout'].update(reference_prefix=q['layout']['reference_prefix']+1)),
        ):
            bad=copy.deepcopy(g);mutate(bad);reject(name,lambda bad=bad:A.FLOAT.body(bad,sources))
        reject('virtual_binding',lambda:A.FLOAT.body(g,sources,dict(callee='host-pointer')))
        for name,mutate in(
            ('double_family_not_admitted',lambda p:p.update(captures=['D','D','Ljava/util/function/Function;'])),
            ('primitive_SAM_not_admitted',lambda p:p.update(sam_arguments=['F'],instantiated_arguments=['F'])),
            ('primitive_result_not_admitted',lambda p:p.update(sam_result='F')),
            ('nonstatic_handle',lambda p:p['implementation'].update(reference_kind=5)),
        ):
            bad=copy.deepcopy(g['contract']);mutate(bad);assert not A.FLOAT.domain(bad);rejected.append(name)
        passed.append('source_and_domain_refusals')
    for path in(__file__,R.__file__,R.F.__file__,A.__file__,A.FLOAT.__file__,IO.__file__):pin(artifact(path))
    for ref in inputs:IO.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,passed=passed,rejected=rejected,source=source_ref,retained_baseline=baseline_ref,inputs=inputs,inputs_before_after_equal=True,Source_only=True,ML_LINK_JDK_or_Native=False,original_game_executed=False,full_game_ready=False)
    target=out/'verification.json';target.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),receipt=artifact(target))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','baseline-source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

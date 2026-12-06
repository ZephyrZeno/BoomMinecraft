"""Replay every broad-cohort Class, selected caller, body and complete emitted module."""
from pathlib import Path
import argparse,copy,importlib.util,json

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
R=load('static_inventory_projection_runtime',ROOT/'scripts/normal-lambda-static-mirror-runtime-source.py')
ASM=load('static_inventory_projection_ASM',ROOT/'scripts/normal-lambda-static-cohort-assembly.py')
artifact=R.C.S.artifact


def run(args):
    inputs=[]
    def pin(ref):
        path=R.A.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    ref=artifact(args.source);source=json.loads(pin(ref).read_bytes());ns=json.loads(pin(source['namespace']).read_bytes());old=json.loads(pin(source['old_namespace']).read_bytes());prefix=json.loads(pin(ns['base_prefix']).read_bytes());selection=json.loads(pin(source['new_original_Source']).read_bytes());records=ns['new_normal_additions']
    for value in source['inputs']:pin(value)
    passed=[];rejected=[]
    def reject(name,action):
        try:action()
        except(ValueError,AssertionError):rejected.append(name);return
        raise AssertionError('Unexpected broad-cohort acceptance: '+name)
    with R.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=R.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));authority=sources.summary['class_literals']['index'];cid,uid,fid=(old[key]for key in('type_capacity','method_capacity','field_capacity'));refs=scalars=0
        for index,g in enumerate(records):
            plan=g['contract'];R.F.verify_contract(sources,plan);blob=pin(g['class_file']).read_bytes();R.normal_record(g,blob,cid,uid,fid,mirror_authority=authority)
            assert R.F.generated_class(plan)==blob
            for occurrence in R.F.instructions(plan):
                assert selection['selected_methods'][str(occurrence['method'])]==dict(class_id=plan['host']['class_id'],name=occurrence['name'],descriptor=occurrence['descriptor'],source_sha256=plan['host']['origin']['sha256'],code_sha256=occurrence['code_sha256'])
            assert str(plan['implementation_member']['method'])in selection['selected_methods']
            _,proof=ASM.body(g,sources);assert proof==source['assembly_proofs']['backend_proofs'][index]
            refs+=sum(field['reference']for field in g['layout']['fields']);scalars+=sum(not field['reference']for field in g['layout']['fields']);cid+=1;uid+=3;fid+=len(g['layout']['fields'])
        assert(cid,uid,fid)==tuple(ns[key]for key in('type_capacity','method_capacity','field_capacity'))and(refs,scalars)==(source['reference_capture_fields'],source['scalar_capture_fields'])
        passed+=['all_original_callers_targets_Class_Code_and_actual_global_tail','every_independent_generated_Class_layout_and_body_proof','canonical_loader_module_mirrors_and_reference_scalar_field_counts']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol']);assert rendered['code'].encode()==pin(source['code_assembly']).read_bytes()and rendered['failure_storage'].encode()==pin(source['failure_storage_assembly']).read_bytes()
        passed.append('whole_Code_and_failure_storage_Source_replay')
        sample=next(g for g in records if any(field['descriptor']=='I'for field in g['layout']['fields']))
        for label,change in(
            ('target_Code_SHA_changed',lambda g:g['contract']['implementation_member'].update(code_sha256='0'*64)),
            ('call_PC_changed',lambda g:g['contract']['source_instruction'].update(pc=999999)),
            ('scalar_as_reference',lambda g:next(field for field in g['layout']['fields']if field['descriptor']=='I').update(reference=True)),
            ('scalar_width_changed',lambda g:next(field for field in g['layout']['fields']if field['descriptor']=='I').update(storage_bytes=8)),
            ('global_UID_changed',lambda g:g['methods'][0].update(id=g['methods'][0]['id']+1)),
        ):
            bad=copy.deepcopy(sample);change(bad)
            def replay(bad=bad):
                R.F.verify_contract(sources,bad['contract']);R.normal_record(bad,pin(sample['class_file']).read_bytes(),sample['type_id'],sample['methods'][0]['id'],sample['layout']['fields'][0]['id'],mirror_authority=authority)
            reject(label,replay)
        passed.append('Code_PC_identity_and_capture_width_refusals')
    for path in(__file__,R.__file__,R.S.__file__,ASM.__file__):pin(artifact(path))
    for value in inputs:R.A.checked(value)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof=dict(verified=True,passed=passed,rejected=rejected,sites=len(records),hosts=len({g['contract']['host']['class_id']for g in records}),reference_fields=refs,scalar_fields=scalars,inputs=inputs,inputs_before_after_equal=True,Source_only=True,original_game_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(rejected),sites=len(records),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

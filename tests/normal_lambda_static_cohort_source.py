"""Replay mixed original static cohorts, shared origin and int capture boundaries."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    R=load('static_cohort_test_runtime',ROOT/'scripts/normal-lambda-static-cohort-runtime-source.py')
    A=load('static_cohort_test_ASM',ROOT/'scripts/normal-lambda-static-cohort-assembly.py');F=R.F
    original=load('static_cohort_test_original_IO',ROOT/'scripts/original-source-delta.py');inputs=[]
    def pin(ref):
        path=original.checked(ref)
        if ref not in inputs:inputs.append(ref)
        return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    source=read(artifact(args.source));ns=read(source['namespace']);prefix=read(ns['base_prefix']);selection=read(source['new_original_Source']);records=ns['new_normal_additions']
    passed=[];rejected=[]
    for module in(R,F,F.H,F.E,F.X,R.B,R.S,R.V,R.EV,R.U,A,A.STATIC,A.INT):pin(artifact(module.__file__))
    pin(artifact(__file__))
    def reject(name,action):
        try:action()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));counts={};shared=[];scalar=[]
        for g in records:
            p=g['contract'];F.verify_contract(sources,p);blob=pin(g['class_file']).read_bytes();R.record_semantics(g,blob)
            fid=g['layout']['fields'][0]['id']if g['layout']['fields']else ns['old_field_capacity'];R.normal_record(g,blob,g['type_id'],g['methods'][0]['id'],fid)
            assert F.generated_class(p)==blob;counts[p['rule']]=counts.get(p['rule'],0)+1
            text,proof=A.body(g,sources);assert proof==source['assembly_proofs']['backend_proofs'][records.index(g)]
            if p['rule']==F.C.RULE:
                if proof.get('capability')=='ordinary-static-reference-full-Context32-v1':
                    assert proof['recorded_rule']==p['rule'] and proof['recorded_contract_and_provenance_unchanged']
                    assert proof['full_incoming_kind_and_pending_guard'] and proof['first_Context32_preserved_through_cleanup']
                    assert proof['failure_returns_zero'] and proof['reference_body_Source_inverse']['whole_previous_function_inverse']
                else:
                    assert(text,proof)==A.STATIC.body(g,sources)
                assert p==F.H.MODULE.site(sources,sources.classes[p['host']['class_id']],p['constant'])
            elif p['rule']==F.SHARED_RULE:
                shared.append(g);rows=F.instructions(p);assert g['origin']['generated']['host_instructions']==rows
                for row in rows:
                    expected=dict(class_id=p['host']['class_id'],name=row['name'],descriptor=row['descriptor'],code_sha256=row['code_sha256'],source_sha256=p['host']['origin']['sha256'])
                    assert selection['selected_methods'][str(row['method'])]==expected
            else:
                scalar.append(g);assert p==F.E.primitive_site(sources,sources.classes[p['host']['class_id']],p['constant'])
                assert all(f['storage_bytes']==4 and not f['reference']for f in g['layout']['fields']if f['descriptor']=='I')
                if not p['sam_arguments']:assert text==A.INT.B.BASE.body(g,sources,None)[0]
        assert len(shared)==3 and len(scalar)==3 and counts[F.C.RULE]==22
        passed+=['all_original_contracts_and_single_rule_delegation','independent_Class_record_and_typed_capture_layout','complete_shared_Code_PC_and_selected_callers','all_ASM_and_reference_Context_boundaries']
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered['code'].encode()==pin(source['code_assembly']).read_bytes()and rendered['failure_storage'].encode()==pin(source['failure_storage_assembly']).read_bytes()
        passed.append('whole_Code_and_failure_bank_replay')
        p=shared[0]['contract']
        for name,change in [('omitted_shared_occurrence',lambda q:q['source_instructions'].pop()),('reordered_shared_occurrences',lambda q:q['source_instructions'].reverse()),
            ('changed_shared_PC',lambda q:q['source_instructions'][-1].update(pc=999999)),('changed_shared_Code',lambda q:q['source_instructions'][-1].update(code_sha256='0'*64))]:
            q=copy.deepcopy(p);change(q);reject(name,lambda q=q:F.verify_contract(sources,q))
        g=shared[0];q=copy.deepcopy(g);q['origin']['generated'].pop('host_instructions')
        reject('lost_shared_record_origin',lambda:R.normal_record(q,pin(g['class_file']).read_bytes(),q['type_id'],q['methods'][0]['id'],ns['old_field_capacity']))
        g=scalar[0];p=g['contract']
        for name,change in [('primitive_widening',lambda q:q['captures'].__setitem__(0,'J')),('changed_original_int_target',lambda q:q['implementation_member'].update(method=1)),
            ('wrong_original_access',lambda q:q['implementation_member'].update(access=0x101)),('changed_original_Code',lambda q:q['source_instruction'].update(code_sha256='0'*64))]:
            q=copy.deepcopy(p);change(q);reject(name,lambda q=q:F.verify_contract(sources,q))
        for name,change in [('int_marked_as_GC_reference',lambda q:q['layout']['fields'][0].update(reference=True)),('int_width_overrun',lambda q:q['layout']['fields'][0].update(storage_bytes=8)),
            ('int_offset_alias',lambda q:q['layout']['fields'][1].update(offset=0))]:
            q=copy.deepcopy(g);change(q);reject(name,lambda q=q:R.normal_record(q,pin(g['class_file']).read_bytes(),q['type_id'],q['methods'][0]['id'],g['layout']['fields'][0]['id']))
        reject('root_symbol_injection',lambda:R.render(records,sources,'boom_roots\nEND'))
        passed.append('shared_provenance_access_int_layout_and_storage_refusals')
    for ref in inputs:original.checked(ref)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    value=dict(verified=True,passed=passed,rejected=rejected,rule_counts=counts,inputs=inputs,inputs_before_after_equal=True,Native_or_JVM_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,groups=len(passed),rejected=len(rejected),receipt=artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

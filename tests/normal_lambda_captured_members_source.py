"""Check a real reference capture against Class, field, constructor and GC metadata."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def artifact(path):
    path = Path(path).resolve()
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def run(args):
    spec=importlib.util.spec_from_file_location('captured_members_test_api',ROOT/'scripts/normal-lambda-batch-members-source.py')
    api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api);inputs={}

    def checked(ref):
        assert artifact(ref['path'])==ref
        inputs[ref['path'].casefold()]=ref
        return Path(ref['path'])

    def read(ref):return json.loads(checked(ref).read_bytes())

    proof=read(artifact(args.source));ns=read(proof['namespace']);records=ns['new_normal_additions'];nest=read(proof['nestmate_proof'])
    plans={u['role']:u for u in proof['units']};roles=dict(NMTH='normal-Methods-capacity',MHRM='mhn-method-pool-and-original-services',MHCT='mhn-call-target-directory')
    sources={kind:checked(plans[role]['original_assembly']).read_text(encoding='utf8')for kind,role in roles.items()}
    for record in records:checked(record['class_file'])
    for module in(api,api.M,api.V,api.R,api.F):checked(artifact(module.__file__))
    checked(artifact(__file__));types=proof['original_descriptor_types'];before=copy.deepcopy(records)
    model=api.model(records,ns,sources,types,nest,reference_captures=True)
    assert model==read(proof['model']) and records==before
    assert records
    expected_fields=[]
    for record in records:
        declared=record['layout']['fields'];captures=record['contract']['captures']
        assert declared and len(declared)==len(captures) and all(api.V.C.reference(ty)for ty in captures)
        expected_fields.extend(dict(class_id=record['type_id'],declared_slot=i,field_id=field['id'],name='c'+str(i),
            descriptor=ty,type_id=types[ty],offset=8*i,access=0x1012,reference=True,storage_bytes=8)
            for i,(field,ty)in enumerate(zip(declared,captures)))
    fields=records[0]['layout']['fields']
    assert model['capture_field_facts']==expected_fields
    assert model['new_field_capacity']==ns['old_field_capacity']+len(expected_fields)==ns['field_capacity']
    assert len(model['members'])==3*len(records) and [r['slot']for r in model['NMTH_rows']]==[1,2]*len(records)
    assert [r['UID']for r in model['MHCT_rows']]==[m['id']for record in records for m in record['methods'][1:]]
    assert all(row['ClassRows64'][4]==fact['original_host_ClassRows64'][4]for row,fact in zip(model['ClassRows64'],model['nest_facts']))
    rendered,inverses=api.M.append_assemblies(model,sources)
    for kind,role in roles.items():
        assert rendered[kind].encode()==checked(plans[role]['assembly']).read_bytes()and inverses[kind]['complete_source_inverse_equal']
    rejected=[]

    def reject(name,expected,**overrides):
        values=dict(records=records,namespace=ns,sources=sources,type_ids=types,nestmate_proof=nest,reference_captures=True);values.update(overrides)
        try:api.model(**values)
        except ValueError as error:
            assert expected in str(error),(name,str(error));rejected.append(name);return
        raise AssertionError('Unexpected acceptance: '+name)

    reject('capture_requires_explicit_opt_in','Zero-capture',reference_captures=False)
    reject('integer_policy_is_not_boolean','boolean',reference_captures=1)
    bad=copy.deepcopy(records);bad[0]['contract']['captures']=['J']
    reject('primitive_capture_outside_reference_rule','static reference',records=bad)
    bad=copy.deepcopy(records);bad[0]['layout']['fields'][0]['offset']=8
    reject('field_outside_payload','capture declaration order',records=bad)
    bad=copy.deepcopy(records);bad[0]['layout']['reference_prefix']=0
    reject('missing_capture_GC_prefix','capture declaration order',records=bad)
    bad=copy.deepcopy(records);bad[0]['layout']['fields'][0]['reference']=False
    reject('nonreference_field_classification','capture declaration order',records=bad)
    bad=copy.deepcopy(records);bad[0]['layout']['fields'][0]['id']+=1
    reject('field_identity_outside_namespace_tail','contiguous capture field tail',records=bad)
    bad=copy.deepcopy(records);bad[0]['layout']['fields'][0]['id']=True
    reject('boolean_field_identity','capture field identity',records=bad)
    reject('stale_field_capacity','contiguous capture field tail',namespace=dict(ns,field_capacity=ns['old_field_capacity']))
    bad=copy.deepcopy(records);bad[0]['methods'][0]['code_sha256']='0'*64
    reject('changed_capture_constructor_Code','generated Code',records=bad)
    if len(fields)>1:
        bad=copy.deepcopy(records);bad[0]['layout']['fields'].reverse()
        reject('reordered_capture_declarations','capture declaration order',records=bad)
        bad=copy.deepcopy(records);bad[0]['layout']['reference_prefix']=len(fields)-1
        reject('omitted_last_capture_GC_root','capture declaration order',records=bad)
    if len(records)>1:
        bad=copy.deepcopy(records)
        bad[0]['layout']['fields'][0]['id'],bad[1]['layout']['fields'][0]['id']=bad[1]['layout']['fields'][0]['id'],bad[0]['layout']['fields'][0]['id']
        reject('swapped_cross_Class_field_identities','contiguous capture field tail',records=bad)
        bad=copy.deepcopy(records);bad[-1]['layout']['reference_prefix']=0
        reject('missing_later_Class_GC_prefix','capture declaration order',records=bad)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    for ref in inputs.values():assert artifact(ref['path'])==ref
    receipt=dict(verified=True,generated_Classes=len(records),capture_fields=len(expected_fields),passed=['original_reference_field_and_GC_layout','exact_field_namespace_tail','real_constructor_slots_and_method_targets',
        'host_nest_and_whole_Source_preserved','input_records_immutable'],rejected=rejected,inputs=list(inputs.values()),inputs_before_after_equal=True,
        Native_or_JVM_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8')
    print(json.dumps(dict(verified=True,passed=len(receipt['passed']),rejected=len(rejected))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    run(parser.parse_args())

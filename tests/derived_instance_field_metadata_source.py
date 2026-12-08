"""Validate the real small field view and reject incompatible Class layouts."""
from pathlib import Path
import argparse
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]


def run(args):
    spec=importlib.util.spec_from_file_location('instance_field_view_under_test',ROOT/'scripts/derived-instance-field-metadata-source.py')
    api=importlib.util.module_from_spec(spec);spec.loader.exec_module(api)
    nsref=api.A.artifact(args.namespace);namespace=json.loads(api.A.checked(nsref).read_bytes())
    viewref=api.A.artifact(args.view);view=json.loads(api.A.checked(viewref).read_bytes())
    actual=api.project(nsref)
    assert actual==view and actual['slots']==namespace['slots'] and viewref['digest']['size']<32*1024*1024
    cases=[]
    mutations=[
        ('duplicate_type',lambda n:n['slots'][1].update(type_id=n['slots'][0]['type_id'])),
        ('duplicate_field_ID',lambda n:n['slots'][0]['fields'][1].update(id=n['slots'][0]['fields'][0]['id'])),
        ('wrong_field_owner',lambda n:n['slots'][0]['fields'][0].update(class_id=0)),
        ('wrong_field_capacity',lambda n:n.update(field_capacity=n['field_capacity']-1)),
        ('overlapping_offset',lambda n:n['slots'][0]['fields'][1].update(offset=0)),
        ('scalar_relabel',lambda n:n['slots'][0]['fields'][0].update(reference=False)),
        ('wrong_GC_prefix',lambda n:n['slots'][0]['layout'].update(reference_prefix=0)),
        ('short_payload',lambda n:n['slots'][0]['layout'].update(payload_bytes=8)),
        ('wrong_storage_width',lambda n:n['slots'][0]['fields'][0].update(width=4)),
        ('wrong_profile',lambda n:n['slots'][0].update(definition_profile='lambdaform-mh')),
        ('wrong_Class_SHA',lambda n:n['slots'][0].update(source_sha256='0'*64)),
        ('erased_descriptor',lambda n:n['slots'][0]['fields'][0].update(descriptor='Ljava/lang/Object;')),
        ('wrong_declaration_name',lambda n:n['slots'][0]['fields'][0].update(name='foreign')),
        ('wrong_reference_access',lambda n:n['slots'][0]['fields'][0].update(access=8)),
    ]
    for name,mutate in mutations:
        candidate=dict(namespace);candidate['slots']=copy.deepcopy(namespace['slots'])
        candidate['all_slots']=namespace['all_slots'][:-len(candidate['slots'])]+candidate['slots'];mutate(candidate)
        try:api.slots_view(candidate)
        except ValueError as error:cases.append(dict(case=name,reason=str(error)))
        else:raise AssertionError('Incompatible field metadata accepted: '+name)
    assert api.project(nsref)==actual
    args.output.mkdir(parents=True,exist_ok=False)
    inputs=[api.A.artifact(__file__),api.A.artifact(api.__file__),nsref,viewref,namespace['class_file']]
    for ref in inputs:api.A.checked(ref)
    proof=dict(verified=True,namespace=nsref,metadata_view=viewref,slots=len(view['slots']),fields=sum(len(s['fields'])for s in view['slots']),
               small_view_bytes=viewref['digest']['size'],original_namespace_bytes=nsref['digest']['size'],semantic_refusals=len(cases),
               cases=cases,full_namespace_still_pinned=True,all_new_slot_fields_and_layouts_exact=True,inputs=inputs,
               inputs_before_after_equal=True,Native_executed=False,full_game_ready=False)
    path=args.output/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,fields=proof['fields'],refusals=len(cases),receipt=api.A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','view','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

"""Append ordinary Lambda metadata after retained ordinary named Classes.

The existing typed-Lambda writer and nineteen-role metadata producer remain
authoritative. This profile adds named records to the occupancy/retained
ledgers without relabelling them as Lambdas, HCD templates or new Java Code.
Private producer instances retain indexed names and dynamic Module capacity.
"""
from pathlib import Path
import copy
import importlib.util
import json
import types

ROOT=Path(__file__).resolve().parents[1]


def load(name):
    spec=importlib.util.spec_from_file_location('after_named_'+name,ROOT/'scripts'/(name+'.py'))
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


S=load('normal-lambda-static-primitive-sam-runtime-source')
N=load('named-generated-class-namespace-source')
C,F,A=S.C,S.F,N.A
require=S.require
propose,render,record,validator,normal_record=S.propose,S.render,S.record,S.validator,S.normal_record
members,member_layout=S.members,S.member_layout


def clone(fn,**bindings):
    return types.FunctionType(fn.__code__,dict(fn.__globals__,**bindings),fn.__name__,fn.__defaults__)


_ledger,LEDGER_INVERSE=F.H.project(S.B.ledger,[
    ("records=[('ordinary_prefix',g)for g in ordinary]+[('HCD',g)for g in hidden]+[('prior_ordinary',g)for g in extras]",
     "records=[('ordinary_prefix',g)for g in ordinary]+[('HCD',g)for g in hidden]+[('prior_ordinary',g)for g in extras]+[('prior_named',g)for g in prior.get('all_named_additions',[])]"),
    ("if domain!='HCD':","if domain not in('HCD','prior_named'):")],{})


def ledger(prefix,namespace):
    N.occupancy(namespace)
    result=_ledger(prefix,namespace)
    return dict(result,prior_named_classes=len(namespace.get('all_named_additions',[])),
                ordinary_named_records_not_relabelled=True,source_inverse=LEDGER_INVERSE)


def namespace(parent_ref,parent,prior_ref,prior,prefix_ref,prefix,record_inputs,root_storage_plan):
    retained=copy.deepcopy(prior.get('all_named_additions',[]))
    def complete_ledger(p,value):
        # The frozen normal writer constructs a fresh dictionary. Include the
        # independently retained named ledger in both of its occupancy checks.
        if 'all_named_additions'not in value:value=dict(value,all_named_additions=retained)
        return ledger(p,value)
    summary=json.loads(A.checked(prefix['base']['batch_summary']).read_bytes())
    writer=clone(S.BASE._namespace,normal_record=S.validator(summary['class_literals']['index']),ledger=complete_ledger)
    result=writer(parent_ref,parent,prior_ref,prior,prefix_ref,prefix,record_inputs,root_storage_plan)
    result.update(all_named_additions=retained,named_additions=[],new_named_classes=0,new_named_methods=0,new_named_fields=0)
    named_names={g['raw_class_name']for g in retained}
    require(all(g['contract']['generated_name']not in named_names for g in result['new_normal_additions']),
            'New Lambda name cannot collide with a retained named Class')
    require(result['all_named_additions']==prior.get('all_named_additions',[]),'Exact retained named ledger required')
    ledger(prefix,result)
    fields=[f for g in result['new_normal_additions']for f in g['layout']['fields']]
    return dict(result,new_capture_fields=len(fields),new_reference_fields=sum(f['reference']for f in fields),new_scalar_fields=sum(not f['reference']for f in fields))


def named_fields(rows,arena,ranges,record):
    """Reconstruct retained named reference-static UFMP rows, not captures."""
    require(record.get('definition_profile')==N.PROFILE and not record['own_instance_fields'],
            'Retained named inherited-instance profile required')
    raw=S.V.I.Source(A.checked(record['class_file']).read_bytes())
    require(raw.name==record['raw_class_name'] and record['class_file']['digest']['sha256']==record['source_sha256'] and
            len(raw.fields)==len(record['fields']) and record['type_id']==len(ranges),
            'Complete original named Class fields and exact type cursor required')
    appended=[];names=[]
    for index,(field,decl) in enumerate(zip(record['fields'],raw.fields)):
        require(field['id']==len(rows)+index and field['class_id']==record['type_id'] and field['index']==index and
                field['access']&8 and field['reference'] and field['storage_bytes']==8 and
                field['descriptor'].startswith(('L','[')) and
                all(field[key]==decl[key]for key in('name','descriptor','access')),
                'Exact retained reference-static named declaration required')
        data=field['name'].encode('utf-16-le','surrogatepass')
        encoded=[int.from_bytes(data[i:i+2],'little')for i in range(0,len(data),2)]
        appended.append(dict(id=field['id'],class_id=record['type_id'],class_sha256=record['source_sha256'],
            field_index=field['index'],name=field['name'],descriptor=field['descriptor'],access=field['access'],
            kind=9,storage_bytes=8,reference=True,name_offset=len(arena)+len(names),name_units=len(encoded),address_map=None))
        names.extend(encoded)
    ranges.append([len(rows),len(appended)]);rows.extend(appended);arena.extend(names)


def project_units(summary,prefix,prior,namespace,class_blobs,current_units,normal_proof,*,raw_reader=None,progress=None,dispatch_rows=None):
    require(namespace['all_named_additions']==prior.get('all_named_additions',[])and not namespace.get('named_additions'),
            'Only new normal Lambdas, with all named Classes unchanged, required')
    D=load('derived-class-runtime-source');I=load('jcls-indexed-name-source');MD=load('dynamic-modules-source')
    original=S.B.retained_after_prefix
    def retained(value):
        rows=original(value)+[(False,copy.deepcopy(g))for g in value.get('all_named_additions',[])]
        rows.sort(key=lambda row:row[1]['type_id'])
        require([g['type_id']for _,g in rows]==list(range(prefix['appended_ranges']['types'][1],value['type_capacity'])),
                'Complete interleaved HCD/normal/named metadata prefix required')
        return rows
    indexed,inverse=I.project(D.R.jcls_body)
    def jcls(*args):
        text,names=indexed(*args);text,proof=MD.class_pool(text,65,128)
        require(proof['module_capacity']==128,'Current dynamic Module roots must remain unchanged')
        return text,names
    D.R.jcls_body=jcls
    primitive=D.R.module('normal-lambda-primitive-runtime-source');primitive.checked_layout=S.P.checked_layout
    old_fields=D._append_static_fields
    def append_fields(rows,arena,ranges,records):
        for g in records:
            if g.get('definition_profile')==N.PROFILE:named_fields(rows,arena,ranges,g)
            else:old_fields(rows,arena,ranges,[g])
    D._append_static_fields=append_fields
    bindings=dict(normal_record=S.validator(summary['class_literals']['index']),ledger=ledger,
                  retained_after_prefix=retained,D=D,runtime_source=clone(S.B.runtime_source,D=D))
    if dispatch_rows is not None:
        bindings['append_dispatch']=clone(S.B.append_dispatch,append_dispatch_rows=dispatch_rows)
    producer=clone(S.BASE.project_units,**bindings)
    plans,model=producer(summary,prefix,prior,namespace,class_blobs,current_units,normal_proof,raw_reader=raw_reader,progress=progress)
    return plans,dict(model,retained_named_classes=len(prior.get('all_named_additions',[])),retained_named_metadata_exact=True,
        mixed_ledger_Source_inverse=LEDGER_INVERSE,indexed_JCLS_name_projection=inverse,current_Module_capacity_retained=128,
        private_producer_instance=True)

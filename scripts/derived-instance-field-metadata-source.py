"""Project exact new captured-field rows without copying the full old namespace.

The compiler still validates every field against the captured Classfile and its
independent reservation. This Source view preserves the parent namespace Ref;
it neither allocates identities nor changes either compiler artifact limit.
"""
from pathlib import Path
import copy
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


A=load('instance_field_view_io','original-source-delta.py')
I=load('instance_field_view_original_ir','verify-translation-ir.py')


def require(value,message):
    if not value:raise ValueError(message)


def slots_view(namespace):
    slots=namespace['slots'];count=len(slots)
    require(count>0 and namespace['all_slots'][-count:]==slots,'Exact new hidden slot suffix required')
    require(namespace['type_capacity']==namespace['old_type_capacity']+count,
            'Fresh contiguous type interval required')
    raw=I.Source(A.checked(namespace['class_file']).read_bytes());fields=raw.fields;nf=len(fields)
    require(1<=nf<=16 and all(f['access']==0x12 and f['constant_value']is None
            and f['descriptor'].startswith(('L','['))for f in fields),'Original private final reference captures required')
    require(namespace['field_capacity']==namespace['old_field_capacity']+count*nf,
            'Complete fresh instance-field interval required')
    for index,slot in enumerate(slots):
        cid=namespace['old_type_capacity']+index;rows=slot['fields']
        require(slot['type_id']==slot['class_id']==cid and slot['source_sha256']==namespace['class_file']['digest']['sha256']
                and slot['definition_profile']=='caller-captured-reference-lambda','Exact captured Class/type/source required')
        require(len(rows)==nf and slot['layout']==dict(abi=2,payload_bytes=8*nf,reference_prefix=nf,fields=rows),
                'Complete reference layout required')
        for ordinal,(row,field)in enumerate(zip(rows,fields)):
            require((row['id'],row['class_id'],row['index'])==
                    (namespace['old_field_capacity']+index*nf+ordinal,cid,ordinal),'Contiguous independent FieldIDs required')
            require(all(row[key]==field[key]for key in('name','descriptor','access'))
                    and row['offset']==8*ordinal and row['storage_bytes']==row['width']==8
                    and row['reference']is True,'Original field declaration and exact reference storage required')
    return copy.deepcopy(slots)


def project(namespace_ref):
    namespace=json.loads(A.checked(namespace_ref).read_bytes());slots=slots_view(namespace)
    result=dict(schema='source_bound_captured_field_metadata_view_v1',namespace=namespace_ref,
                slots=slots,only_new_slots=True,all_slot_fields_and_layouts_exact=True,
                original_captured_Class=namespace['class_file'],Source_only=True,
                identity_allocation_or_runtime_admission=False)
    require(len(json.dumps(result).encode())<32*1024*1024,'Bounded compiler metadata view required')
    require(result['slots']==namespace['slots'],'Whole new-slot projection inverse required')
    A.checked(namespace_ref)
    return result

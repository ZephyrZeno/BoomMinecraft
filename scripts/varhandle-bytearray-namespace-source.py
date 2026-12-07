"""Rebind current GET and SET pools when appending normal reference types.

Only the pool's type-capacity/epoch/token scalars change. Sites, primitive
identities, targets, layouts, bytecode facts and executable kernels stay exact.
"""
from pathlib import Path
import copy,importlib.util
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
GET=load('bytearray_namespace_GET','varhandle-bytearray-get-cohort-source.py')
SET=load('bytearray_namespace_SET','varhandle-bytearray-set-source.py')
check=GET.check
FIELDS=('type_capacity','source_epoch','namespace_token')

def project(get_model,set_model,get_fragment,set_fragment,old_get_sites,old_get_service,old_set_sites,old_set_service,old_bspc,new_bspc,new_namespace):
    GET.validate_model(get_model);SET.validate_model(set_model)
    check(set_model['receiver_GET_model']==get_model,'Complete current SET receiver/GET model identity required')
    before_get=GET.render(get_model,get_fragment);before_set=SET.render(set_model,set_fragment)
    check((before_get['sites'],before_get['service'],before_set['sites'],before_set['service'])==(old_get_sites,old_get_service,old_set_sites,old_set_service),'Whole actual GET and SET Sources required')
    check(all(get_model[k]==set_model[k]==old_bspc[k]for k in FIELDS),'Actual previous BSPC domains required')
    check(type(new_bspc['type_capacity'])is int and new_bspc['type_capacity']==new_namespace['type_capacity']and old_bspc['type_capacity']<new_bspc['type_capacity']<2**32,'Actual extended reference-type capacity required')
    check(old_bspc['canonical_type_ids']==new_bspc['canonical_type_ids']==set_model['canonical_types'],'Canonical primitive/reference role identities may not drift')
    for key in FIELDS[1:]:check(type(new_bspc[key])is int and 0<new_bspc[key]<2**64,'Explicit actual BSPC epoch and token required')
    current_get=copy.deepcopy(get_model)
    for key in FIELDS:current_get[key]=new_bspc[key]
    current_set=copy.deepcopy(set_model)
    for key in FIELDS:current_set[key]=new_bspc[key]
    current_set['receiver_GET_model']=copy.deepcopy(current_get)
    after_get=GET.render(current_get,get_fragment);after_set=SET.render(current_set,set_fragment)
    inverse=[]
    for kind,old,current,before,after,tail in(('GET',get_model,current_get,before_get,after_get,0),('SET',set_model,current_set,before_set,after_set,set_model['void_type'])):
        seams=[(' DWORD '+','.join(map(str,[old['type_capacity'],old['byte_array_type'],old['int_type'],tail]))+'\n',' DWORD '+','.join(map(str,[current['type_capacity'],old['byte_array_type'],old['int_type'],tail]))+'\n'),(' QWORD '+str(old['source_epoch'])+','+str(old['namespace_token'])+'\n',' QWORD '+str(current['source_epoch'])+','+str(current['namespace_token'])+'\n')]
        restored=after['service']
        for a,b in seams:check(restored.count(b)==1,'Unique immutable pool scalar seam required');restored=restored.replace(b,a,1)
        check(restored==before['service']and after['sites']==before['sites'],'Whole Source inverse outside three pool scalars required')
        check(after['imports']==before['imports']and after['exports']==before['exports'],'No target/import/export contract change allowed')
        inverse.append(dict(kind=kind,seams=seams,whole_Source_inverse=True,sites_exact=True,executable_kernels_dispatch_and_targets_exact=True))
    return current_get,current_set,after_get,after_set,dict(verified=True,old_values={k:get_model[k]for k in FIELDS},new_values={k:current_get[k]for k in FIELDS},inverse=inverse,exact_pool_offsets=[104,120,128],canonical_types_exact=True,old_GET_sites=len(get_model['sites']),old_SET_sites=len(set_model['sites']),all_sites_retained=True,new_roots=0,new_Java_Code=0,actual_new_BSPC_artifact_binding_by_caller_required=True,source_epoch_and_token_not_derived_from_namespace_hash=True,Native_executed=False,full_game_ready=False)

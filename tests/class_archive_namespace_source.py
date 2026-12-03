"""Finite namespace-append guards and optional real data/epoch Source checks.

The parent family check is bounded data replay, not original-Class reprojection.
No metadata projection, assembler, JVM, runtime DLL or guest is executed here.
"""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]


def need(value,message):
    if not value:raise AssertionError(message)


def run(args):
    spec=importlib.util.spec_from_file_location('archive_namespace_Source_under_test',ROOT/'scripts/class-archive-namespace-source.py')
    N=importlib.util.module_from_spec(spec);spec.loader.exec_module(N)
    A=N.A
    def checked(value):
        need(A.artifact(value['path'])==value,'Changed exact Source test input')
        return Path(value['path'])
    def read(value):return json.loads(checked(value).read_bytes())
    out=args.output.resolve()
    need(out.is_relative_to(ROOT/'.boom')and not out.exists(),'Fresh ignored test output')
    out.mkdir(parents=True)
    inputs=[A.artifact(__file__),A.artifact(N.__file__)]
    cases=[]
    def reject(name,action):
        try:action()
        except ValueError as error:cases.append(dict(name=name,rejected=True,reason=str(error)))
        else:raise AssertionError('Invalid namespace append accepted: '+name)
    old=dict(all_normal_additions=[{'old':1}],all_slots=[{'slot':1}],templates=[{'template':1}],
        type_capacity=10,method_capacity=30,field_capacity=50,runtime_rows=8)
    generated=dict(type_id=10,class_id=10,methods=[{'id':30+i}for i in range(3)],
        layout=dict(fields=[{'id':50+i}for i in range(3)]),origin=dict(loader='vanilla-application'),
        class_mirror=dict(type_id=10,component=None,superclass=4591,loader=2,module=44,flags=2,raw_access=4144,major=65))
    new={**copy.deepcopy(old),'all_normal_additions':old['all_normal_additions']+[generated],
        'new_normal_additions':[generated],'type_capacity':11,'method_capacity':33,'field_capacity':53,'runtime_rows':9}
    N.appended_namespace(old,new,generated)
    cases.append(dict(name='exact_single_free_namespace_tail',passed=True))
    for key in ('type_capacity','method_capacity','field_capacity','runtime_rows'):
        bad=copy.deepcopy(new);bad[key]+=1
        reject('wrong_'+key,lambda bad=bad:N.appended_namespace(old,bad,generated))
    bad=copy.deepcopy(new);bad['all_normal_additions'][0]['old']=2
    reject('changed_old_normal_prefix',lambda:N.appended_namespace(old,bad,generated))
    bad=copy.deepcopy(new);bad['templates'][0]['template']=2
    reject('changed_old_HCD_template',lambda:N.appended_namespace(old,bad,generated))
    mirror=generated['class_mirror']
    actual=dict(present=True,**{k:mirror[k]for k in ('component','superclass','loader','module','flags','raw_access','major')})
    N.validate_new_jcls_row(actual,generated)
    cases.append(dict(name='complete_generated_hidden_JCLS_mirror',passed=True))
    for key,value in [('module',0),('superclass',4496),('flags',6),('major',61)]:
        bad={**actual,key:value}
        reject('hidden_JCLS_wrong_'+key,lambda bad=bad:N.validate_new_jcls_row(bad,generated))
    bad=copy.deepcopy(generated);bad['class_mirror']['type_id']=9
    reject('JCLS_wrong_generated_record_CID',lambda:N.validate_new_jcls_row(actual,bad))
    registry_ref=dict(path='Source-fixture-registry',digest=dict(size=1,sha256='a'*64))
    dsource=dict(inputs=dict(registry_data=registry_ref))
    definition=dict(type_capacity=10,name_capacity=7,loader_count=3)
    N.validate_registry_binding(registry_ref,dsource,definition,old,10,7)
    cases.append(dict(name='exact_original_registry_and_dimensions',passed=True))
    bad=copy.deepcopy(registry_ref);bad['digest']['sha256']='b'*64
    reject('same_epoch_but_different_named_directory',lambda:N.validate_registry_binding(bad,dsource,definition,old,10,7))
    reject('wrong_old_name_capacity',lambda:N.validate_registry_binding(registry_ref,dsource,definition,old,10,8))
    reject('wrong_old_type_capacity',lambda:N.validate_registry_binding(registry_ref,dsource,definition,old,11,7))
    prefix='boom_java_class_records LABEL BYTE\n QWORD OFFSET boom_t0\n DWORD 0,0,0,0,0,0,0,0\n QWORD 0\n'
    extended=prefix+' QWORD OFFSET boom_t1\n DWORD 0,0,2,44,2,4144,65,0\n QWORD 0\n.data\n'
    need(N.row_prefix(prefix,1)==N.row_prefix(extended,1),'Old JCLS row prefix preserved')
    need(N.row_prefix(prefix,1)!=N.row_prefix(extended.replace('DWORD 0,0,0,0','DWORD 0,0,2,0',1),1),
        'Prefix includes every old row field')
    reject('duplicate_JCLS_directory_label',lambda:N.row_prefix(prefix+prefix,1))
    cases.append(dict(name='complete_old_JCLS_prefix_bytes',passed=True))
    actual_check=None
    if args.bridge_source:
        proof=read(A.artifact(args.bridge_source));inputs.append(A.artifact(args.bridge_source))
        need(proof['verified']and proof['Source_only']and proof['inputs_before_after_equal']
            and proof['schema']=='class_archive_hidden_namespace_append_Source_v1'
            and not proof['initial_state_seeded']and proof['coverage']==[0,0,0], 'Real Source-only namespace bridge')
        need(proof['inputs']['Source_API']==A.artifact(N.__file__),'Exact tested bridge API')
        for value in proof['inputs'].values():checked(value)
        o=proof['outputs'];ep=proof['Source_epoch'];old_ep=proof['previous_Source_epoch']
        need(ep!=old_ep and 0<ep<2**64,'Fresh full Source epoch')
        ns=read(proof['namespace']);oldns=read(proof['old_namespace']);g=read(proof['inputs']['generated_record'])
        N.appended_namespace(oldns,ns,g)
        old_reg=read(proof['inputs']['parent_registry'])
        for key,value in o['registry_tables'].items():
            raw=checked(value).read_bytes();previous=checked(old_reg['binary_table_witnesses'][key]).read_bytes()
            if key=='type_rows':
                need(raw[:-16]==previous and struct.unpack('<4I',raw[-16:])==tuple(proof['new_hidden_lookup_row']),
                    'Only hidden/excluded new TypeRow16 is appended')
            else:need(raw==previous,'Whole original NameBook/UTF16/G-map prefix: '+key)
        dm=read(o['definition_model']);am=read(o['archive_model']);book=read(o['matcher_book'])
        need(dm['Source_epoch']==am['Source_epoch']==book['Source_epoch']==ep
            and dm['type_capacity']==book['type_capacity']==ns['type_capacity']
            and am['namespace']==proof['namespace'],'Every model joins fresh epoch/namespace')
        old_dm=read(read(proof['inputs']['parent_definition_Source'])['outputs']['model'])
        need(dm['rows']==old_dm['rows']and dm['dependencies']==old_dm['dependencies'],'Every old definition row/dependency remains exact')
        registry=checked(o['registry_assembly']).read_text();definition_asm=checked(o['definition_assembly']).read_text()
        archive_asm=checked(o['archive_assembly']).read_text()
        need(registry.count(f'0{ep:016X}h')>=5 and f'0{old_ep:016X}h'not in registry,
            'Core/SourceBook/NameBook/G-map/Adapter all use the new epoch')
        need(definition_asm.count(str(ep))>=3 and str(old_ep)not in definition_asm,
            'State/Matcher/Definition pool epochs are all new')
        need(str(ep)in archive_asm and str(old_ep)not in archive_asm,'Archive and embedded Manifest epochs are new')
        need(len(o['Manifest_data'])==2,'Both original origin Manifest pools are rebound')
        manifests=[]
        for item in o['Manifest_data']:
            m=read(item['model']);raw=checked(item['actual_original_manifest']).read_bytes()
            asm=checked(item['assembly']).read_bytes()
            need(m['Source_epoch']==ep and N.M.data_assembly(m,raw).encode()==asm
                and str(old_ep).encode()not in asm,'Original per-origin bytes with exact fresh Manifest epoch')
            manifests.append(dict(symbol=item['symbols']['pool'],manifest_bytes=len(raw),Source_epoch=m['Source_epoch']))
        actual_check=dict(Source_epoch=ep,previous_Source_epoch=old_ep,type_capacity=ns['type_capacity'],
            name_capacity=proof['name_capacity'],new_hidden_ClassID=proof['new_hidden_ClassID'],Manifest_pools=manifests,
            parent_validation_scope='bounded data Source replay; not original-Class reprojection')
        cases.append(dict(name='actual_named_prefix_hidden_tail_and_all_pool_epochs',passed=True))
    for value in inputs:checked(value)
    return A.save(out/'verification.json',dict(verified=True,inputs=inputs,inputs_before_after_equal=True,cases=cases,
        positive_cases=sum(c.get('passed',False)for c in cases),rejected_cases=sum(c.get('rejected',False)for c in cases),
        actual_bridge_checked=bool(args.bridge_source),actual=actual_check,
        namespace_occupancy_or_machine_admitted=False,ML_LINK_Native_JVM_Git_executed=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--bridge-source',type=Path)
    p.add_argument('--output',type=Path,required=True)
    print(json.dumps(run(p.parse_args())),flush=True)

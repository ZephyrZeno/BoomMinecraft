"""Source qualification and mixed-ledger reservation for LF integer getters.

The rule follows the actual Code, original field and ClassData initializer.
It creates neither loaded classes nor replacement Java bodies. Code emission,
definition-bank publication and complete-image admission remain separate.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import zipfile

ROOT=Path(__file__).resolve().parents[1]


def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value


M=load('LF_leaf_mixed_occupancy','derived-injected-domain-source.py')
C=load('LF_leaf_original_sources','normal-lambda-source.py')
A=load('LF_leaf_original_artifacts','original-source-delta.py')
F=load('LF_leaf_original_frames','verify-batch-frames.py')
N=M.S
require=N.require
SCHEMA='source_bound_LambdaForm_integer_getter_v1'
PROFILE='lambdaform-mh-static-entry'


def qualify(sources,parent,capture):
    request=N.read(capture);require(request['available']and request['complete_original_arguments_observed']and request['parent_build']==parent,
        'Complete actual-parent hidden definition request required')
    blob=N.checked(request['classfile']).read_bytes();raw=C.I.Source(blob);name,methods=F.original_methods(blob)
    require(blob[:8]==bytes.fromhex('cafebabe00000041')and name==raw.name==request['name']['text']=='java/lang/invoke/LambdaForm$MH'and
        raw.access==0x30 and raw.parent=='java/lang/Object'and not raw.interfaces,'Original static LF declaration required')
    require(not any(key in('InnerClasses','EnclosingMethod','NestHost','NestMembers')for key,_ in raw.attrs),'LF nesting attributes need separate qualification')
    require(len(raw.fields)==1 and raw.fields[0]==dict(name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;',access=24,constant_value=None),
        'One actual static final LambdaForm ClassData field required')
    N.static_entry_pair(methods)
    require(methods[0]['descriptor']=='(Ljava/lang/Object;)I','Actual integer getter descriptor required')
    entry,initializer=[list(C.I.stream(raw.code(m)['bytes']))for m in raw.methods]
    require([i['opcode']for i in entry]==[42,192,180,172]and [i['pc']for i in entry]==[0,1,4,7],
        'Complete aload/checkcast/getfield/ireturn program required')
    require([i['opcode']for i in initializer]in([18,184,192,179,177],[19,184,192,179,177]),'Complete ClassData initializer program required')
    constant=lambda i:i['operand']['Constant']
    target=raw.class_name(constant(entry[1]));field=raw.member(constant(entry[2]))
    require(field['owner']==target and field['descriptor']=='I','Exact cast holder and int field getter required')
    holder=sources.lookup('bootstrap',target);require(holder is not None and holder['origin']['source_id']=='jdk:java.base'and not holder['origin'].get('generated'),
        'Original bootstrap field holder required')
    original=sources.raw(holder)
    require(original.access&0x10,'Fixed field offsets require an original final holder; inherited layout needs mapped access')
    matches=[(i,row)for i,row in enumerate(original.fields)if(row['name'],row['descriptor'])==(field['name'],'I')]
    require(len(matches)==1,'One original declared int field required');slot,declaration=matches[0]
    require(declaration['access']&0x18==0x10,'Final instance int field required')
    require(not declaration['access']&2 and target.rpartition('/')[0]=='java/lang/invoke',
        'Original non-private field in the lookup runtime package required')
    index=sources.summary['runtime_metadata']['index']
    with zipfile.ZipFile(A.checked(index))as archive:
        rows=[json.loads(line)for line in archive.open('fields.jsonl')]
    matches=[row for row in rows if(row['declaring_class'],row['declaring_field'])==(holder['id'],slot)]
    require(len(matches)==1,'Original source field metadata required');mapping=matches[0]
    require(mapping['storage_bytes']==4 and not mapping['reference'],'Four-byte non-reference field mapping required')
    offsets=[row['offset']for row in mapping['rows']if row['receiver_class']==holder['id']]
    require(len(offsets)==1,'Actual declaring receiver offset required')
    require(raw.class_name(constant(initializer[0]))==raw.name and raw.member(constant(initializer[1]))==dict(
        owner='java/lang/invoke/MethodHandles',name='classData',descriptor='(Ljava/lang/Class;)Ljava/lang/Object;',interface=False)and
        raw.class_name(constant(initializer[2]))=='java/lang/invoke/LambdaForm'and raw.member(constant(initializer[3]))==dict(
            owner=raw.name,name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;'),'Actual self-Class/ClassData/cast/static-store initializer required')
    lookup=request['lookup_class'];data=request['class_data']
    require(request['offset']==0 and request['length']==len(blob)and 0<len(blob)<=1048576 and
        request['definition_flags']==10 and request['initialize']==1 and lookup['represented_type_id']==4925 and
        lookup['loader_index']==lookup['module_index']==0 and request['loader_argument']['oop']==request['protection_domain']['oop']==0 and
        data['oop']!=0 and data['type_id']==4925,'Exact initialized bootstrap LF/ClassData request required')
    owner=sources.lookup('bootstrap','java/lang/invoke/MethodHandles');classdata=C.source_member(sources,owner,'classData','(Ljava/lang/Class;)Ljava/lang/Object;')
    require(classdata['method']==47111 and classdata['code_sha256']=='9015695a7d82b178377f8be44cb559db4e130e8023cbea89e12d01d230b95689',
        'Original ClassData method body required')
    return dict(schema=SCHEMA,verified=True,parent_build=parent,capture=capture,class_file=request['classfile'],profile=PROFILE,
        raw_class_name=raw.name,definition_flags=10,initialize=1,lookup_type=4925,class_data_type=4925,
        original_field_holder=holder,original_field_declaration=declaration,original_field_mapping=mapping,
        field_binding=dict(field_id=mapping['id'],holder=holder['id'],declared_slot=slot,name=field['name'],descriptor='I',offset=offsets[0],
            storage_bytes=4,reference=False,access=declaration['access'],Class_SHA256=holder['origin']['sha256']),
        getter_constant=constant(entry[2]),cast_constant=constant(entry[1]),classdata_constant=constant(initializer[1]),classdata_member=classdata,
        original_entry_program=entry,original_initializer_program=initializer,entry_Code_SHA256=hashlib.sha256(raw.code(raw.methods[0])['bytes']).hexdigest(),
        initializer_Code_SHA256=hashlib.sha256(raw.code(raw.methods[1])['bytes']).hexdigest(),
        no_signature_polymorphic_sites=True,int_result_is_GC_reference=False,Native_or_JVM_executed=False,full_game_ready=False)


def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    require(type(capacity)is int and 1<=capacity<=4096,'Bounded independent hidden identities required')
    proof=N.read(definition_source);require(proof==qualify(sources,parent,capture),'Complete LF getter source proof differs')
    build,old,view=map(N.read,(parent,previous,context));require(build['verified']and build['Original_Game_Main_call_preserved']and
        view['verified']and view['view_only']and view['Source_only']and view['actual_parent']==parent,'Actual original image and current metadata view required')
    pe=N.read(view['actual_PE']);metadata=N.read(view.get('metadata_candidate',view.get('metadata')))
    require(pe['verified']and pe['EXE']==build['EXE']and pe['linked_object_count']==len(build['objects'])and pe['complete_named_relocation_closure'],
        'Current actual PE named closure required')
    require(build['namespace']==metadata['derived_namespace']==previous and all(build['objects'].count(u['object'])==1 for u in metadata['units']),
        'Actual namespace and all effective owners required')
    hidden,ordinary=M.occupancy(old);require(len(hidden)+capacity<=4096 and len(old['templates'])<64,'Native bank limits exceeded')
    request=N.read(capture);require(request['classfile']['digest']['sha256']not in {t['class_file']['digest']['sha256']for t in old['templates']},
        'LF template already reserved')
    prefix=old.get('base_prefix')or old.get('prefix');N.checked(prefix);runtime_rows,name_units=N._dimensions(metadata,old)
    ot,om,of=[old[k]for k in('type_capacity','method_capacity','field_capacity')];require(max(ot+capacity,om+2*capacity,of+capacity)<2**32,'Native identity capacity exceeded')
    raw=C.I.Source(N.checked(request['classfile']).read_bytes());_,methods=F.original_methods(N.checked(request['classfile']).read_bytes());slots=[]
    for index in range(capacity):
        cid=ot+index;declarations=[]
        for ordinal,method in enumerate(methods):
            body=raw.code(raw.methods[ordinal])['bytes']
            declarations.append(dict(id=om+2*index+ordinal,class_id=cid,ordinal=ordinal,name=method['name'],descriptor=method['descriptor'],access=method['access'],
                code_length=len(body),code_sha256=hashlib.sha256(body).hexdigest(),frame_flags=F.flags(raw.name,method,True,True,False)))
        slots.append(dict(type_id=cid,class_id=cid,class_mirror=dict(component=None,flags=3,loader=0,major=65,module=0,raw_access=48,superclass=4591,type_id=cid),
            runtime_class_name=raw.name.replace('/','.')+'/0x'+format(cid,'016x'),methods=declarations,
            static_field=dict(id=of+index,index=0,name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;',access=24),
            layout=dict(abi=2,payload_bytes=0,reference_prefix=0,fields=[]),
            source_sha256=request['classfile']['digest']['sha256'],template_index=len(old['templates']),class_file=request['classfile'],
            definition_profile=PROFILE,leaf_integer_getter_source=definition_source))
    result=copy.deepcopy(old);root='boom_hidden_definition_roots_template'+str(len(old['templates']))
    result.update(schema=3,profile='fixed image/no Class unloading; exact independently compiled source templates',definition_profile=PROFILE,
        scope='One actual LF integer getter after the complete mixed ledger',parent=parent,metadata_context=context,old_namespace=previous,base_prefix=prefix,
        capture=capture,class_file=request['classfile'],definition_source=definition_source,flags=10,initialize=1,lookup_type=4925,
        old_type_capacity=ot,type_capacity=ot+capacity,old_method_capacity=om,method_capacity=om+2*capacity,old_field_capacity=of,field_capacity=of+capacity,
        old_name_units=name_units,name_units=name_units+4*capacity,pages=(of+capacity+1023)//1024,old_runtime_rows=runtime_rows,runtime_rows=runtime_rows+capacity,
        slots=slots,all_slots=copy.deepcopy(hidden)+slots,definition_capacity=len(hidden)+capacity,
        templates=copy.deepcopy(old['templates'])+[dict(index=len(old['templates']),class_file=request['classfile'],definition_profile=PROFILE,leaf_integer_getter_source=definition_source)],
        all_normal_additions=copy.deepcopy(ordinary),normal_additions=copy.deepcopy(ordinary),new_normal_additions=[],record_sources=[],lookup_types=[4925],
        additional_definition_root_cells=2*capacity,total_definition_root_cells=2*sum('static_field'in s for s in hidden+slots),
        parent_root_spans=build['root_span_count'],planned_root_spans=build['root_span_count']+1,new_failure_root_spans=[dict(symbol=root,count=2*capacity)],
        new_HCD_slots=capacity,new_HCD_templates=1,new_ordinary_classes=0,new_ordinary_methods=0,new_reference_fields=capacity,new_capture_fields=0,new_scalar_fields=0,
        prior_HCD_records_exact=True,prior_ordinary_records_exact=True,old_Class_Code_and_static_IDs_preserved=True,root_physical_registration_pending=True,
        source_only=True,compiled=False,linked=False,executed=False,fullGame=False)
    M.occupancy(result);require(result['all_slots'][:-capacity]==hidden and result['all_normal_additions']==ordinary,'Complete retained identities changed')
    return result

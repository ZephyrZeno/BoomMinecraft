"""Qualify a captured two-reference MethodHandle composition without execution.

The bytecode compiler remains responsible for Code emission. This module binds
the complete observed program to original final instance fields, the original
invokeBasic declaration and the original ClassData initializer. No captured oop
is installed as a runtime constant and no class is marked initialized.
"""
from pathlib import Path
import hashlib,importlib.util,types,zipfile,json

ROOT=Path(__file__).resolve().parents[1]

def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

L=load('reference_composition_original_reservation','derived-lambdaform-leaf-source.py')
C,N,M,F,A=L.C,L.N,L.M,L.F,L.A
require=N.require
PROFILE='lambdaform-mh-static-entry'
SCHEMA='source_bound_LambdaForm_reference_composition_v1'

def entry_shape(raw):
    entry=list(C.I.stream(raw.code(raw.methods[0])['bytes']))
    require(raw.methods[0]['name']=='invoke'and raw.methods[0]['descriptor']=='(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',
        'Two original Object inputs and an Object result required')
    require([i['opcode']for i in entry]==[42,192,89,75,180,77,44,192,43,182,78,42,180,58,25,192,45,182,176],
        'Complete bound reference composition program required')
    require(entry[0]['pc']==0 and all(a['next']==b['pc']for a,b in zip(entry,entry[1:])),
        'Complete contiguous original Code required')
    for at,index in((0,0),(3,0),(5,2),(6,2),(8,1),(10,3),(11,0),(13,4),(14,4),(16,3)):
        require(entry[at]['operand']==dict(Local=index),'Original intermediate local order required')
    cp=lambda at:entry[at]['operand']['Constant']
    target=raw.class_name(cp(1));fields=[raw.member(cp(i))for i in(4,12)]
    require(all(f['owner']==target and f['descriptor']=='Ljava/lang/Object;'for f in fields)and fields[0]!=fields[1],
        'Two distinct original Object fields on the cast holder required')
    require(raw.class_name(cp(7))==raw.class_name(cp(15))=='java/lang/invoke/MethodHandle'and cp(9)==cp(17),
        'Both original intermediate receivers must be MethodHandles')
    member=raw.member(cp(9))
    require(member==dict(owner='java/lang/invoke/MethodHandle',name='invokeBasic',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',interface=False),
        'Original reference invokeBasic call-site signature required')
    return dict(program=entry,holder=target,fields=fields,field_constants=[cp(4),cp(12)],
        cast_constant=cp(1),handle_cast_constants=[cp(7),cp(15)],invoke_constant=cp(9),
        invocation_descriptor=member['descriptor'],invoke_PCs=[entry[i]['pc']for i in(9,17)],return_PC=entry[-1]['pc'])

def qualify(sources,parent,capture):
    request=N.read(capture)
    require(request['available']and request['complete_original_arguments_observed']and request['parent_build']==parent,
        'Complete exact-parent hidden definition request required')
    blob=N.checked(request['classfile']).read_bytes();raw=C.I.Source(blob);name,methods=F.original_methods(blob)
    require(blob[:8]==bytes.fromhex('cafebabe00000041')and name==raw.name==request['name']['text']=='java/lang/invoke/LambdaForm$MH'and
        raw.access==0x30 and raw.parent=='java/lang/Object'and not raw.interfaces,'Original Java21 static LF declaration required')
    require(not any(k in('InnerClasses','EnclosingMethod','NestHost','NestMembers')for k,_ in raw.attrs),'Separate nesting qualification required')
    require(raw.fields==[dict(name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;',access=24,constant_value=None)],
        'One original static final ClassData field required')
    N.static_entry_pair(methods);shape=entry_shape(raw)
    initializer=list(C.I.stream(raw.code(raw.methods[1])['bytes']))
    require([i['opcode']for i in initializer]in([18,184,192,179,177],[19,184,192,179,177]),'Complete original ClassData initializer required')
    cp=lambda i:initializer[i]['operand']['Constant']
    require(raw.class_name(cp(0))==raw.name and raw.member(cp(1))==dict(owner='java/lang/invoke/MethodHandles',name='classData',descriptor='(Ljava/lang/Class;)Ljava/lang/Object;',interface=False)and
        raw.class_name(cp(2))=='java/lang/invoke/LambdaForm'and raw.member(cp(3))==dict(owner=raw.name,name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;'),
        'Original self Class, classData, cast and store operands required')
    require(request['offset']==0 and request['length']==len(blob)and 0<len(blob)<=1048576 and request['initialize']==1 and request['definition_flags']==10 and
        request['lookup_class']['represented_type_id']==4925 and request['lookup_class']['loader_index']==request['lookup_class']['module_index']==0 and
        request['loader_argument']['oop']==request['protection_domain']['oop']==0 and request['class_data']['oop']and request['class_data']['type_id']==4925,
        'Exact initialized bootstrap LambdaForm/ClassData domain required')
    holder=sources.lookup('bootstrap',shape['holder']);require(holder is not None and holder['origin']['source_id']=='jdk:java.base'and not holder['origin'].get('generated'),
        'Original bootstrap reference field holder required')
    original=sources.raw(holder)
    require(original.access&16 and shape['holder'].rpartition('/')[0]=='java/lang/invoke','Final holder in original lookup runtime package required')
    declarations=[]
    for field in shape['fields']:
        matches=[(i,m)for i,m in enumerate(original.fields)if(m['name'],m['descriptor'])==(field['name'],field['descriptor'])]
        require(len(matches)==1,'Unique original declared reference field required');slot,declaration=matches[0]
        require(declaration['access']&0x1a==0x10 and declaration['constant_value']is None,'Accessible final instance reference field required')
        declarations.append((slot,declaration))
    index=sources.summary['runtime_metadata']['index'];A.checked(index)
    wanted={(holder['id'],slot)for slot,_ in declarations}
    with zipfile.ZipFile(index['path'])as archive:
        mappings={(r['declaring_class'],r['declaring_field']):r for line in archive.open('fields.jsonl')if((r:=json.loads(line))['declaring_class'],r['declaring_field'])in wanted}
    bindings=[]
    for constant,(slot,declaration)in zip(shape['field_constants'],declarations):
        require((holder['id'],slot)in mappings,'Original field layout mapping required');mapping=mappings[holder['id'],slot]
        offsets=[r['offset']for r in mapping['rows']if r['receiver_class']==holder['id']]
        require(mapping['reference']and mapping['storage_bytes']==8 and len(offsets)==1,'Eight-byte reference at exact original receiver offset required')
        bindings.append(dict(constant=constant,field_id=mapping['id'],holder=holder['id'],declared_slot=slot,name=declaration['name'],descriptor=declaration['descriptor'],
            offset=offsets[0],storage_bytes=8,reference=True,access=declaration['access'],Class_SHA256=holder['origin']['sha256'],original_mapping=mapping))
    mh=sources.lookup('bootstrap','java/lang/invoke/MethodHandle');mhraw=sources.raw(mh)
    ordinal,method=next((i,m)for i,m in enumerate(mhraw.methods)if m['name']=='invokeBasic')
    _,frames=F.original_methods(C.S.original_class(sources.summary,mh))
    require(mh['id']==4941 and ordinal==4 and mh['method_ids'][ordinal]==46746 and method['access']&0x188==0x180 and mhraw.code(method)is None and
        method['descriptor']=='([Ljava/lang/Object;)Ljava/lang/Object;'and 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in frames[ordinal]['annotations'],
        'Original Code0 annotated invokeBasic declaration required')
    classdata=C.source_member(sources,sources.lookup('bootstrap','java/lang/invoke/MethodHandles'),'classData','(Ljava/lang/Class;)Ljava/lang/Object;')
    require(classdata['method']==47111 and classdata['code_sha256']=='9015695a7d82b178377f8be44cb559db4e130e8023cbea89e12d01d230b95689','Original classData Code required')
    inputs=[capture,request['classfile'],index,A.artifact(__file__),*[A.artifact(m.__file__)for m in(L,C,N,M,F,A,C.I,C.S)]]
    for cls in(holder,mh,sources.lookup('bootstrap','java/lang/invoke/MethodHandles')):
        _,backing=A.original_class(sources.summary,cls);inputs+=backing
    for value in inputs:A.checked(value)
    return dict(schema=SCHEMA,verified=True,parent_build=parent,capture=capture,class_file=request['classfile'],profile=PROFILE,
        raw_class_name=raw.name,definition_flags=10,initialize=1,lookup_type=4925,class_data_type=4925,
        original_field_holder=holder,field_bindings=bindings,entry_shape=shape,classdata_member=classdata,
        self_class_constant=cp(0),classdata_constant=cp(1),static_field_constant=cp(3),
        invoke_declaration=dict(holder=4941,declared_slot=4,declaration_uid=46746),
        original_initializer_program=initializer,entry_Code_SHA256=hashlib.sha256(raw.code(raw.methods[0])['bytes']).hexdigest(),
        initializer_Code_SHA256=hashlib.sha256(raw.code(raw.methods[1])['bytes']).hexdigest(),
        inputs=inputs,inputs_before_after_equal=True,captured_oops_not_runtime_constants=True,Native_or_JVM_executed=False,full_game_ready=False)

def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    original=types.FunctionType(L.reserve.__code__,dict(L.__dict__,qualify=qualify,PROFILE=PROFILE),L.reserve.__name__,L.reserve.__defaults__)
    original.__kwdefaults__=L.reserve.__kwdefaults__
    result=original(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['reference_composition_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['reference_composition_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result['scope']='One original two-reference LambdaForm composition after the complete mixed ledger'
    M.occupancy(result);return result

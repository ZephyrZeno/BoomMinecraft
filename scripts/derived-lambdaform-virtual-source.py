"""Qualify actual DMH virtual-entry Code and reserve independent hidden IDs."""
import importlib.util
from pathlib import Path
import types
import hashlib
import re


ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
L=load('DMH_virtual_retained_reservation','derived-lambdaform-leaf-source.py')
C,N,M,F=L.C,L.N,L.M,L.F
require=N.require
PROFILE='lambdaform-dmh-virtual'
SCHEMA='source_bound_LambdaForm_virtual_entry_v1'


def entry_arity(descriptor,*,minimum_arguments=2):
    match=re.fullmatch(r'\(((?:Ljava/lang/Object;)+)\)I',descriptor)
    require(match is not None,'Object parameters and an exact int virtual result required')
    count=len(match[1])//len('Ljava/lang/Object;')
    require(minimum_arguments in(1,2)and minimum_arguments<=count<=32,
        'Original entry needs its MethodHandle/receiver domain and at most32 raw slots')
    return count


def entry_shape(descriptor,program,*,minimum_arguments=2):
    """Follow original local operands; PCs depend on the source instruction widths."""
    count=entry_arity(descriptor,minimum_arguments=minimum_arguments)
    require(len(program)==count+6,'Complete original virtual-entry instruction inventory required')
    def local(instruction,index,load):
        op=instruction['wide_opcode']or instruction['opcode']
        return (op==(25 if load else 58)or(index<4 and op==(42 if load else 75)+index))and instruction['operand']==dict(Local=index)
    require(local(program[0],0,True)and program[1]['opcode']==184 and
        local(program[2],count,False)and
        all(local(instruction,index,True)for index,instruction in enumerate(program[3:-3],1))and
        [instruction['opcode']for instruction in program[-3:]]==[192,184,172],
        'Original internalMemberName, saved local, ordered receiver/arguments/MemberName, cast and virtual int return required')
    require(program[0]['pc']==0 and all(a['next']==b['pc']for a,b in zip(program,program[1:])),
        'Complete contiguous original virtual-entry Code required')
    return dict(argument_count=count,input_reference_locals=list(range(count)),
        cast_PC=program[-3]['pc'],virtual_PC=program[-2]['pc'],return_PC=program[-1]['pc'],
        target_descriptor='('+'Ljava/lang/Object;'*(count-1)+'Ljava/lang/invoke/MemberName;)I')


def qualify(sources,parent,capture):
    request=N.read(capture)
    require(request['available']and request['complete_original_arguments_observed']and request['parent_build']==parent,
        'Complete actual-parent definition arguments required')
    blob=N.checked(request['classfile']).read_bytes();raw=C.I.Source(blob);name,methods=F.original_methods(blob)
    require(blob[:8]==bytes.fromhex('cafebabe00000041')and name==raw.name==request['name']['text']=='java/lang/invoke/LambdaForm$DMH'and
        raw.access==0x30 and raw.parent=='java/lang/Object'and not raw.interfaces,
        'Original Java21 static DMH class required')
    require(not any(k in('InnerClasses','EnclosingMethod','NestHost','NestMembers')for k,_ in raw.attrs),
        'DMH nesting attributes need separate qualification')
    require(raw.fields==[dict(name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;',access=24,constant_value=None)],
        'One original final ClassData reference required')
    N.static_entry_pair(methods)
    require(methods[0]['name']=='invokeVirtual','Original virtual entry required')
    entry,initializer=[list(C.I.stream(raw.code(m)['bytes']))for m in raw.methods]
    shape=entry_shape(methods[0]['descriptor'],entry)
    require([i['opcode']for i in initializer]in([18,184,192,179,177],[19,184,192,179,177]),
        'Complete ClassData initializer required')
    cp=lambda i:i['operand']['Constant']
    internal=dict(owner='java/lang/invoke/DirectMethodHandle',name='internalMemberName',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',interface=False)
    target=dict(owner='java/lang/invoke/MethodHandle',name='linkToVirtual',descriptor=shape['target_descriptor'],interface=False)
    require(raw.member(cp(entry[1]))==internal and raw.class_name(cp(entry[-3]))=='java/lang/invoke/MemberName'and raw.member(cp(entry[-2]))==target,
        'Exact original internalMemberName/cast/linkToVirtual operands required')
    require(raw.class_name(cp(initializer[0]))==raw.name and raw.member(cp(initializer[1]))==dict(owner='java/lang/invoke/MethodHandles',name='classData',descriptor='(Ljava/lang/Class;)Ljava/lang/Object;',interface=False)and
        raw.class_name(cp(initializer[2]))=='java/lang/invoke/LambdaForm'and raw.member(cp(initializer[3]))==dict(owner=raw.name,name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;'),
        'Original self-Class/ClassData/cast/static-store initializer required')
    lookup,data=request['lookup_class'],request['class_data']
    require(request['offset']==0 and request['length']==len(blob)and 0<len(blob)<=1048576 and request['definition_flags']==10 and request['initialize']==1 and
        lookup['represented_type_id']==4925 and lookup['loader_index']==lookup['module_index']==0 and
        request['loader_argument']['oop']==request['protection_domain']['oop']==0 and data['oop']!=0 and data['type_id']==4925,
        'Exact initialized bootstrap LF lookup/ClassData domain required')
    original=[]
    for member in(internal,dict(owner='java/lang/invoke/MethodHandles',name='classData',descriptor='(Ljava/lang/Class;)Ljava/lang/Object;')):
        owner=sources.lookup('bootstrap',member['owner']);require(owner is not None and owner['origin']['source_id']=='jdk:java.base'and not owner['origin'].get('generated'),'Original bootstrap dependency required')
        bound=C.source_member(sources,owner,member['name'],member['descriptor']);require(bound['access']==8,'Original package static Code required')
        original.append(dict(bound,declared_slot=owner['method_ids'].index(bound['method'])))
    holder=sources.lookup('bootstrap',target['owner']);handle=sources.raw(holder);decls=[(i,m)for i,m in enumerate(handle.methods)if m['name']=='linkToVirtual'];require(len(decls)==1,'One original virtual intrinsic declaration required');ordinal,declaration=decls[0]
    _,frames=F.original_methods(C.S.original_class(sources.summary,holder))
    require(holder['id']==4941 and holder['method_ids'][ordinal]==46747 and declaration['access']&0x188==0x188 and handle.code(declaration)is None and
        declaration['descriptor']=='([Ljava/lang/Object;)Ljava/lang/Object;'and 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'in frames[ordinal]['annotations'],
        'Original Code0 annotated virtual intrinsic provenance required')
    return dict(schema=SCHEMA,verified=True,parent_build=parent,capture=capture,class_file=request['classfile'],profile=PROFILE,raw_class_name=raw.name,
        definition_flags=10,initialize=1,lookup_type=4925,class_data_type=4925,internal_member=original[0],classdata_member=original[1],
        internal_constant=cp(entry[1]),cast_constant=cp(entry[-3]),virtual_constant=cp(entry[-2]),classdata_constant=cp(initializer[1]),
        self_class_constant=cp(initializer[0]),static_field_constant=cp(initializer[3]),
        virtual_declaration=dict(holder=holder['id'],declared_slot=ordinal,declaration_uid=46747,access=declaration['access'],Code=None,Class_SHA256=holder['origin']['sha256']),
        original_entry_program=entry,original_initializer_program=initializer,entry_Code_SHA256=hashlib.sha256(raw.code(raw.methods[0])['bytes']).hexdigest(),initializer_Code_SHA256=hashlib.sha256(raw.code(raw.methods[1])['bytes']).hexdigest(),
        raw_signature_includes_existing_receiver=True,signature_kind=1,int_result_is_GC_reference=False,Native_or_JVM_executed=False,full_game_ready=False)


def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    original=types.FunctionType(L.reserve.__code__,dict(L.__dict__,qualify=qualify,PROFILE=PROFILE),L.reserve.__name__,L.reserve.__defaults__)
    original.__kwdefaults__=L.reserve.__kwdefaults__
    result=original(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['virtual_entry_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['virtual_entry_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result['scope']='One actual DMH virtual entry after the complete mixed ledger'
    M.occupancy(result)
    return result

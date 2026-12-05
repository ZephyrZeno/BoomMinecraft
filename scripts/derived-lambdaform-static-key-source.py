"""Qualify original noninitializing DMH static Code with Object/I/J/F/D parameters."""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_key_original_program','derived-lambdaform-virtual-source.py')
H=load('static_key_source_projection','normal-lambda-initializer-source.py')
L,C,N,M,F=V.L,V.C,V.N,V.M,V.F
require=V.require
PROFILE='lambdaform-dmh-static-key'
SCHEMA='source_bound_LambdaForm_static_key_entry_v1'

def entry_parameters(descriptor):
    parameters,result=C.P.signature(descriptor)
    require(result=='I'and 1<=len(parameters)<=32 and parameters[0]=='Ljava/lang/Object;'and
        all(value in('Ljava/lang/Object;','I','J','F','D')for value in parameters),
        'Static entry requires its Object MethodHandle, exact Object/I/J/F/D parameters and int result')
    return parameters

def entry_arity(descriptor):
    return len(entry_parameters(descriptor))

def entry_shape(descriptor,program):
    parameters=entry_parameters(descriptor);count=len(parameters);locals_=[];cursor=0
    for kind in parameters:locals_.append(cursor);cursor+=2 if kind in('J','D')else 1
    require(len(program)==count+6,'Complete original static instruction inventory required')
    def local(instruction,index,kind):
        op=instruction['wide_opcode']or instruction['opcode'];generic,short={'A':(25,42),'I':(21,26),'J':(22,30),'F':(23,34),'D':(24,38),'store':(58,75)}[kind]
        return(op==generic or index<4 and op==short+index)and instruction['operand']==dict(Local=index)
    loads=[(index,'A'if kind=='Ljava/lang/Object;'else kind)for index,kind in zip(locals_[1:],parameters[1:])]+[(cursor,'A')]
    require(local(program[0],0,'A')and program[1]['opcode']==184 and local(program[2],cursor,'store')and
        all(local(instruction,index,kind)for instruction,(index,kind)in zip(program[3:-3],loads))and
        [instruction['opcode']for instruction in program[-3:]]==[192,184,172],
        'Original MemberName, category2 local indexes, typed ordered loads, control cast and int return required')
    require(program[0]['pc']==0 and all(a['next']==b['pc']for a,b in zip(program,program[1:])),'Complete contiguous static Code required')
    return dict(argument_count=count,argument_local_slots=locals_,member_local=cursor,
        input_reference_locals=[index for index,kind in zip(locals_,parameters)if kind=='Ljava/lang/Object;'],
        cast_PC=program[-3]['pc'],static_PC=program[-2]['pc'],return_PC=program[-1]['pc'],
        target_descriptor='('+''.join(parameters[1:])+'Ljava/lang/invoke/MemberName;)I')

qualify,QUALIFIER_SOURCE_INVERSE=H.project(V.qualify,[
    ("methods[0]['name']=='invokeVirtual'","methods[0]['name']=='invokeStatic'"),
    ("name='linkToVirtual',descriptor=","name='linkToStatic',descriptor="),
    ("m['name']=='linkToVirtual'","m['name']=='linkToStatic'"),
    ("holder['method_ids'][ordinal]==46747","holder['method_ids'][ordinal]==46748"),
    ('virtual_constant=cp(entry[-2])','static_constant=cp(entry[-2])'),
    ('virtual_declaration=dict(','static_declaration=dict('),('declaration_uid=46747','declaration_uid=46748'),
    ('raw_signature_includes_existing_receiver=True,signature_kind=1','raw_signature_includes_existing_receiver=False,signature_kind=2'),
    ('Original virtual entry required','Original noninitializing static entry required'),
    ('Exact original internalMemberName/cast/linkToVirtual operands required','Exact original internalMemberName/cast/linkToStatic operands required')],
    dict(entry_shape=entry_shape,SCHEMA=SCHEMA,PROFILE=PROFILE))

def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    original=types.FunctionType(L.reserve.__code__,dict(L.__dict__,qualify=qualify,PROFILE=PROFILE),L.reserve.__name__,L.reserve.__defaults__);original.__kwdefaults__=L.reserve.__kwdefaults__
    result=original(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['static_key_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['static_key_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result['scope']='One actual noninitializing DMH static entry after the complete mixed ledger';M.occupancy(result);return result

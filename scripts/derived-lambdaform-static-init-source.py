"""Qualify original DMH static initialization, kind2 Code0 and ClassData."""
import importlib.util
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_init_original_program','derived-lambdaform-virtual-source.py')
H=load('static_init_source_projection','normal-lambda-initializer-source.py')
L,C,N,M,F=V.L,V.C,V.N,V.M,V.F
require=V.require
PROFILE='lambdaform-dmh-static-init'
SCHEMA='source_bound_LambdaForm_static_init_entry_v1'

def entry_arity(descriptor):
    return len(entry_parameters(descriptor))

def entry_parameters(descriptor):
    parameters,result=C.P.signature(descriptor)
    require(result=='I'and 1<=len(parameters)<=32 and parameters[0]=='Ljava/lang/Object;'and
        all(value in('Ljava/lang/Object;','I')for value in parameters),
        'Initializing static entry requires its Object MethodHandle, exact Object/I slots and int result')
    return parameters

def entry_shape(descriptor,program):
    parameters=entry_parameters(descriptor);count=len(parameters)
    require(len(program)==count+6,'Complete original initializing-static instruction inventory required')
    def local(instruction,index,kind):
        op=instruction['wide_opcode']or instruction['opcode'];generic,short={'A':(25,42),'I':(21,26),'store':(58,75)}[kind]
        return(op==generic or index<4 and op==short+index)and instruction['operand']==dict(Local=index)
    require(local(program[0],0,'A')and program[1]['opcode']==184 and local(program[2],count,'store')and
        all(local(instruction,index,'I'if index<count and parameters[index]=='I'else'A')for index,instruction in enumerate(program[3:-3],1))and
        [instruction['opcode']for instruction in program[-3:]]==[192,184,172],
        'Original initialized MemberName, typed ordered user loads, control cast and int return required')
    require(program[0]['pc']==0 and all(a['next']==b['pc']for a,b in zip(program,program[1:])),
        'Complete contiguous initializing-static Code required')
    return dict(argument_count=count,input_reference_locals=[index for index,value in enumerate(parameters)if value!='I'],
        cast_PC=program[-3]['pc'],static_PC=program[-2]['pc'],return_PC=program[-1]['pc'],
        target_descriptor='('+''.join(parameters[1:])+'Ljava/lang/invoke/MemberName;)I')

qualify,QUALIFIER_SOURCE_INVERSE=H.project(V.qualify,[
    ("methods[0]['name']=='invokeVirtual'","methods[0]['name']=='invokeStaticInit'"),
    ("name='internalMemberName',descriptor=","name='internalMemberNameEnsureInit',descriptor="),
    ("name='linkToVirtual',descriptor=","name='linkToStatic',descriptor="),
    ("m['name']=='linkToVirtual'","m['name']=='linkToStatic'"),
    ("holder['method_ids'][ordinal]==46747","holder['method_ids'][ordinal]==46748"),
    ('virtual_constant=cp(entry[-2])','static_constant=cp(entry[-2])'),
    ('virtual_declaration=dict(','static_declaration=dict('),
    ('declaration_uid=46747','declaration_uid=46748'),
    ('raw_signature_includes_existing_receiver=True,signature_kind=1','raw_signature_includes_existing_receiver=False,signature_kind=2'),
    ('Original virtual entry required','Original initializing static entry required'),
    ('Exact original internalMemberName/cast/linkToVirtual operands required','Exact original internalMemberNameEnsureInit/cast/linkToStatic operands required')],
    dict(entry_shape=entry_shape,SCHEMA=SCHEMA,PROFILE=PROFILE))

def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    original=types.FunctionType(L.reserve.__code__,dict(L.__dict__,qualify=qualify,PROFILE=PROFILE),L.reserve.__name__,L.reserve.__defaults__)
    original.__kwdefaults__=L.reserve.__kwdefaults__
    result=original(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['static_init_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['static_init_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result['scope']='One actual initialized-static DMH entry after the complete mixed ledger'
    M.occupancy(result)
    return result

"""Source-qualified reference projection LambdaForm; emission stays in the backend.

The observed program drops one declared input, reads one final bound handle and
calls it with the other input. No captured oop becomes an executable constant.
Mixed reservations preserve named Classes separately from hidden slot ownership.
"""
from pathlib import Path
import importlib.util,types

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

R=load('reference_projection_composition_source','derived-lambdaform-reference-composition-source.py')
MIX=load('reference_projection_mixed_namespace','named-generated-class-namespace-source.py')
H=load('reference_projection_source_projection','normal-lambda-initializer-source.py')
L,C,N,M,F,A=R.L,R.C,R.N,R.M,R.F,R.A
require=N.require
PROFILE=R.PROFILE
SCHEMA='source_bound_LambdaForm_reference_projection_v1'

def entry_shape(raw):
    entry=list(C.I.stream(raw.code(raw.methods[0])['bytes']))
    require(raw.methods[0]['name']=='invoke'and raw.methods[0]['descriptor']=='(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;',
            'Three original Object inputs and an Object result required')
    require([r['opcode']for r in entry]==[42,192,180,78,45,192,44,182,176]and
            [r['pc']for r in entry]==[0,1,4,7,8,9,12,13,16]and
            all(a['next']==b['pc']for a,b in zip(entry,entry[1:])),
            'Complete original one-field reference projection required')
    for at,local in[(0,0),(3,3),(4,3),(6,2)]:
        require(entry[at]['operand']==dict(Local=local),'Preserve original dropped input and bound receiver local order')
    def cp(at):
        index=entry[at]['operand']['Constant'];tag={1:7,2:9,5:7,7:10}[at]
        require(type(index)is int and 0<index<len(raw.cp)and raw.cp[index]is not None and raw.cp[index][0]==tag,
                'Exact original Class/Fieldref/Methodref constant tag required')
        return index
    holder=raw.class_name(cp(1));field=raw.member(cp(2))
    require(field['owner']==holder and field['descriptor']=='Ljava/lang/Object;',
            'One original Object reference field on the cast holder required')
    require(raw.class_name(cp(5))=='java/lang/invoke/MethodHandle','Original MethodHandle receiver cast required')
    member=raw.member(cp(7))
    require(member==dict(owner='java/lang/invoke/MethodHandle',name='invokeBasic',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',interface=False),
            'Original reference invokeBasic signature required')
    return dict(program=entry,holder=holder,fields=[field],field_constants=[cp(2)],cast_constant=cp(1),
                handle_cast_constants=[cp(5)],invoke_constant=cp(7),invocation_descriptor=member['descriptor'],
                invoke_PCs=[entry[7]['pc']],return_PC=entry[-1]['pc'],dropped_parameter_local=1,forwarded_parameter_local=2)

def qualify(sources,parent,capture):
    fn=types.FunctionType(R.qualify.__code__,dict(R.__dict__,entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__),R.qualify.__name__)
    proof=fn(sources,parent,capture)
    proof['inputs'] += [A.artifact(R.__file__),A.artifact(H.__file__),A.artifact(MIX.__file__)]
    for ref in proof['inputs']:A.checked(ref)
    return proof

def mixed_occupancy(namespace):
    hidden,ordinary,named=MIX.occupancy(namespace)
    for row in hidden:
        require(row['class_id']==row['type_id']and 0<=row['template_index']<len(namespace['templates'])and
                row['source_sha256']==namespace['templates'][row['template_index']]['class_file']['digest']['sha256'],
                'Every hidden slot retains exact template provenance')
    return hidden,ordinary

_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(qualify=qualify,PROFILE=PROFILE,M=types.SimpleNamespace(occupancy=mixed_occupancy)))

def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['reference_projection_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['reference_projection_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='One complete original reference projection LambdaForm after hidden, ordinary and named Classes',
                  named_additions=[],new_named_classes=0,new_named_methods=0,new_named_fields=0,
                  reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions',[])==old.get('all_named_additions',[]),'Retain every named Class separately from hidden slots')
    mixed_occupancy(result)
    return result

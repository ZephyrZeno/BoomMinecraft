"""Bind a reference LambdaForm from its complete original instruction/dataflow.

This discovers fields and invokeBasic sites without an opcode-sequence, PC,
field-count or parameter-position template. The Rust verifier/emitter still
owns translation. Unsupported instruction or defining domains fail explicitly.
"""
from pathlib import Path
import importlib.util,types,re
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
P=load('reference_lf_previous_projection','derived-lambdaform-reference-projection-source.py')
R,L,C,N,M,F,A,H=P.R,P.L,P.C,P.N,P.M,P.F,P.A,P.H
require=N.require;PROFILE=P.PROFILE;SCHEMA='source_bound_reference_LambdaForm_dataflow_v1'
mixed_occupancy=P.mixed_occupancy

def object_parameters(descriptor):
    match=re.fullmatch(r'\(((?:Ljava/lang/Object;){1,31})\)Ljava/lang/Object;',descriptor)
    require(match is not None,'Original all-Object parameters and Object result required')
    return len(match[1])//len('Ljava/lang/Object;')

def entry_shape(raw):
    require(raw.methods, 'Original concrete reference entry required')
    method=raw.methods[0];parameter_count=object_parameters(method['descriptor']);code=raw.code(method)
    require(code is not None and not code['handlers'] and code['max_locals']>=parameter_count and method['access']==8,
            'Original concrete static reference entry required')
    program=list(C.I.stream(code['bytes']));require(program and program[0]['pc']==0 and program[-1]['next']==len(code['bytes'])and
            all(a['next']==b['pc']for a,b in zip(program,program[1:])),'Complete original instruction stream required')
    locals_={i:dict(type='java/lang/Object',expression=dict(parameter=i))for i in range(parameter_count)}
    stack=[];fields={};casts=[];sites={};maps=[];result=None;used_parameters=set()
    def cp(op,tag):
        operand=op['operand'];require(isinstance(operand,dict)and set(operand)=={'Constant'},'Exact symbolic CP operand required');index=operand['Constant']
        require(type(index)is int and 0<index<len(raw.cp)and raw.cp[index]is not None and raw.cp[index][0]==tag,
                'Exact original CP constant tag required')
        return index
    def pop():
        require(stack,'Original reference operand stack underflow');return stack.pop()
    for position,op in enumerate(program):
        pc,opcode=op['pc'],op['opcode'];maps.append(dict(pc=pc,local_slots=sorted(locals_),operand_values=list(range(len(stack)))))
        if opcode in(25,42,43,44,45):
            index=op['operand']['Local'];require(type(index)is int and index in locals_,'Read of an uninitialized reference local')
            stack.append(locals_[index])
        elif opcode in(58,75,76,77,78):
            index=op['operand']['Local'];require(type(index)is int and 0<=index<code['max_locals'],'Original local store bound required');locals_[index]=pop()
        elif opcode==1:stack.append(dict(type='null',expression=dict(null=True)))
        elif opcode==89:
            value=pop();stack.extend([value,value])
        elif opcode==192:
            constant=cp(op,7);name=raw.class_name(constant);require(not name.startswith('['),'Separate reference-array qualification required')
            value=pop();stack.append(dict(type=name,expression=dict(cast=name,value=value['expression'])))
            casts.append(dict(constant=constant,name=name,PC=pc))
        elif opcode==180:
            constant=cp(op,9);field=raw.member(constant);receiver=pop()
            require(field['descriptor']=='Ljava/lang/Object;'and receiver['type']==field['owner'],
                    'Original cast holder and Object instance field required')
            fields.setdefault(constant,field);stack.append(dict(type='java/lang/Object',expression=dict(field_constant=constant,receiver=receiver['expression'])))
        elif opcode==182:
            constant=cp(op,10);member=raw.member(constant);count=object_parameters(member['descriptor'])
            require(member['owner']=='java/lang/invoke/MethodHandle'and member['name']=='invokeBasic'and member['interface']is False,
                    'Only the original reference invokeBasic declaration is in this binding domain')
            args=[pop()for _ in range(count)][::-1];receiver=pop();require(receiver['type']=='java/lang/invoke/MethodHandle','Original MethodHandle receiver cast required')
            sites.setdefault(constant,dict(member=member,PCs=[]))['PCs'].append(pc)
            stack.append(dict(type='java/lang/Object',expression=dict(invoke_constant=constant,receiver=receiver['expression'],arguments=[a['expression']for a in args])))
        elif opcode==176:
            result=pop()['expression'];require(not stack and position==len(program)-1,'One complete terminal Object return required')
        else:raise ValueError('Separate binding qualification required for opcode '+str(opcode)+' at PC '+str(pc))
        require(len(stack)<=code['max_stack'],'Original maximum reference stack exceeded')
    require(result is not None and fields and len(sites)==1,'Reference field-backed LF with one signature CP domain required')
    holders={row['owner']for row in fields.values()};require(len(holders)==1,'Separate multi-holder field qualification required')
    holder,=holders;constant,site=next(iter(sites.items()))
    def parameters(value):
        if isinstance(value,dict):
            if set(value)=={'parameter'}:used_parameters.add(value['parameter'])
            for child in value.values():parameters(child)
        elif isinstance(value,list):
            for child in value:parameters(child)
    parameters(result)
    holder_casts=[c['constant']for c in casts if c['name']==holder];handle_casts=[c['constant']for c in casts if c['name']=='java/lang/invoke/MethodHandle']
    require(holder_casts and handle_casts,'Actual holder and handle cast provenance required')
    return dict(program=program,holder=holder,fields=list(fields.values()),field_constants=list(fields),cast_constant=holder_casts[0],
                handle_cast_constants=list(dict.fromkeys(handle_casts)),invoke_constant=constant,invocation_descriptor=site['member']['descriptor'],
                invoke_PCs=site['PCs'],return_PC=program[-1]['pc'],parameter_count=parameter_count,
                expected_reference_maps=maps,result_expression=result,used_parameter_locals=sorted(used_parameters),
                dropped_parameter_locals=sorted(set(range(parameter_count))-used_parameters))

def qualify(sources,parent,capture):
    fn=types.FunctionType(R.qualify.__code__,dict(R.__dict__,entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__),R.qualify.__name__)
    proof=fn(sources,parent,capture);proof['inputs'] += [A.artifact(R.__file__),A.artifact(P.__file__),A.artifact(H.__file__),A.artifact(P.MIX.__file__)]
    for ref in proof['inputs']:A.checked(ref)
    return proof

_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(qualify=qualify,PROFILE=PROFILE,M=types.SimpleNamespace(occupancy=P.mixed_occupancy)))
def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['reference_dataflow_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['reference_dataflow_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Original reference LF bound from complete dataflow after mixed hidden/ordinary/named identities',named_additions=[],new_named_classes=0,new_named_methods=0,new_named_fields=0,reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions',[])==old.get('all_named_additions',[]),'Every prior named Class must remain exact')
    P.mixed_occupancy(result);return result

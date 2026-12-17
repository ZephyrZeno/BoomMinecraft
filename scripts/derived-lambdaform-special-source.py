"""Source-qualified DMH special entries with exact Object/I/J/D inputs and Object/I/J/D/V results.

Follow the entire original typed instruction stream. MemberName must come from
the original internalMemberName helper and reach the original linkToSpecial
control tail. No fixed opcode sequence, PC, arity or temporary-local profile.
Code translation remains the self-authored Rust-to-ASM compiler's job.
"""
from pathlib import Path
import importlib.util,types,hashlib
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


V=load('special_original_qualifier','derived-lambdaform-virtual-source.py')
P=load('special_mixed_reservation','derived-lambdaform-reference-projection-source.py')
L,C,N,M,F,A,H=P.L,P.C,P.N,P.M,P.F,P.A,P.H
require,PROFILE=N.require,'lambdaform-dmh-special'
SCHEMA='source_bound_LambdaForm_special_typed_dataflow_v1'
mixed_occupancy=P.mixed_occupancy
OBJECT='Ljava/lang/Object;';MEMBER='Ljava/lang/invoke/MemberName;'


def entry_parameters(descriptor, *, allow_long=False):
    parameters,result=C.P.signature(descriptor)
    allowed = (OBJECT, 'I', 'D', 'J') if allow_long else (OBJECT, 'I', 'D')
    require(2<=len(parameters)<=32 and parameters[0]==OBJECT and parameters.count(OBJECT)>=2 and
            all(value in allowed for value in parameters) and result in (*allowed, 'V'),
            'Expected a DMH, receiver and supported primitive or reference types')
    return parameters


def double_signature(descriptor):
    arguments,result=C.P.signature(descriptor)
    return 'D' in arguments or result=='D'


def double_entry(shape):
    return 'D' in shape['parameter_descriptors'] or shape['entry_result_descriptor']=='D'


def double_proof(proof):
    shape=proof['entry_shape']
    return (proof['entry_result_descriptor']==shape['entry_result_descriptor'] and double_entry(shape)
            and double_signature(shape['target_descriptor']))


def wide_signature(descriptor):
    args, result = C.P.signature(descriptor)
    return bool({'J', 'D'}.intersection([*args, result]))


def wide_proof(proof):
    """A wide value must be present in both the entry and the original static call."""
    shape = proof['entry_shape']
    args, result = C.P.signature(shape['target_descriptor'])
    entry_result = shape['entry_result_descriptor']
    wide = {'J', 'D'}.intersection([*shape['parameter_descriptors'], entry_result])
    return (bool(wide) and entry_result == result == proof['entry_result_descriptor']
            and wide == {'J', 'D'}.intersection([*args, result]))


def entry_shape(raw):
    require(raw.methods and raw.methods[0]['name']=='invokeSpecial'and raw.methods[0]['access']==8,
            'Original static invokeSpecial entry required')
    method=raw.methods[0];parameters=entry_parameters(method['descriptor'], allow_long=True);_,entry_result=C.P.signature(method['descriptor'])
    code=raw.code(method);require(code is not None and not code['handlers']and code['max_locals']>=len(parameters)+parameters.count('D')+parameters.count('J'),
                                 'Concrete straight-line DMH Code with complete input locals required')
    program=list(C.I.stream(code['bytes']));require(program and program[0]['pc']==0 and program[-1]['next']==len(code['bytes'])and
        all(a['next']==b['pc']for a,b in zip(program,program[1:])),'Complete contiguous original DMH instruction stream required')
    kinds={OBJECT:'reference','I':'int','J':'long','D':'double'}
    def value(kind,expression,type_=None):
        default_type={'int':'I','long':'J','double':'D','reference':'java/lang/Object'}[kind]
        return dict(kind=kind,type=type_ or default_type,expression=expression)
    # JVM locals have two slots per long or double. Expressions and raw argv use one value.
    locals_={};slot=0;input_references=[]
    for argument,descriptor in enumerate(parameters):
        locals_[slot]=value(kinds[descriptor],dict(parameter=argument))
        if descriptor==OBJECT:input_references.append(slot)
        slot+=2 if descriptor in ('J','D') else 1
    loads={op:kind for kind,ops in [('reference',(25,42,43,44,45)),('int',(21,26,27,28,29)),
                                     ('long',(22,30,31,32,33)),('double',(24,38,39,40,41))] for op in ops}
    stores={op:kind for kind,ops in [('reference',(58,75,76,77,78)),('int',(54,59,60,61,62)),
                                      ('long',(55,63,64,65,66)),('double',(57,71,72,73,74))] for op in ops}
    stack=[];maps=[];effects=[];internal=[];special=[];casts=[];returned=None
    def pop(kind=None):
        require(stack,'Original operand stack underflow');row=stack.pop()
        require(kind is None or row['kind']==kind,'Original special operand type mismatch');return row
    def local(op):
        operand=op['operand'];require(isinstance(operand,dict)and set(operand)=={'Local'},'Original local operand required')
        index=operand['Local'];require(type(index)is int and 0<=index<code['max_locals'],'Original local bound required');return index
    def constant(op,tag):
        operand=op['operand'];require(isinstance(operand,dict)and set(operand)=={'Constant'},'Original CP operand required')
        index=operand['Constant'];require(type(index)is int and 0<index<len(raw.cp)and raw.cp[index]is not None and raw.cp[index][0]==tag,
                                         'Original exact CP tag required');return index
    for position,op in enumerate(program):
        pc,opcode=op['pc'],op['opcode']
        maps.append(dict(pc=pc,local_slots=sorted(i for i,row in locals_.items()if row['kind']=='reference'),
                         operand_values=[i for i,row in enumerate(stack)if row['kind']=='reference']))
        if opcode in loads:
            index=local(op);kind=loads[opcode]
            require(index in locals_ and locals_[index]['kind']==kind,'Initialized exact-type original local load required');stack.append(locals_[index])
        elif opcode in stores:
            index=local(op);kind=stores[opcode];width=2 if kind in ('long','double') else 1
            require(index+width<=code['max_locals'],'Complete local store exceeds original local bound')
            row=pop(kind)
            # A write into either half invalidates the entire old category-2 local.
            if index-1 in locals_ and locals_[index-1]['kind'] in ('long','double'):del locals_[index-1]
            if width==2:locals_.pop(index+1,None)
            locals_[index]=row
        elif opcode==1:stack.append(value('reference',dict(null=True),'null'))
        elif 2<=opcode<=8:stack.append(value('int',dict(integer=opcode-3)))
        elif opcode==89:
            row=pop();require(row['kind'] not in ('long','double'),'dup requires a category-1 operand');stack.extend([row,row])
        elif opcode==192:
            cp=constant(op,7);name=raw.class_name(cp);require(name=='java/lang/invoke/MemberName','Original MemberName control cast required')
            row=pop('reference');expression=dict(cast=name,value=row['expression']);stack.append(value('reference',expression,name));casts.append(dict(constant=cp,PC=pc,expression=expression))
        elif opcode==184:
            cp=constant(op,10);member=raw.member(cp)
            if member==dict(owner='java/lang/invoke/DirectMethodHandle',name='internalMemberName',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',interface=False):
                argument=pop('reference');expression=dict(internal_member_constant=cp,argument=argument['expression']);internal.append(dict(constant=cp,PC=pc,expression=expression));effects.append(expression);stack.append(value('reference',expression))
            else:
                require(member['owner']=='java/lang/invoke/MethodHandle'and member['name']=='linkToSpecial'and member['interface']is False,
                        'Only original internalMemberName and static linkToSpecial are in this binding domain')
                args,result=C.P.signature(member['descriptor'])
                require(2<=len(args)<=32 and args[0]==OBJECT and args[-1]==MEMBER and all(kind in(OBJECT,'I','D','J')for kind in args[:-1])and
                        result==entry_result,'Original Object receiver, exact Object/I/J/D users, MemberName tail and matching result required')
                arguments=[pop('reference'if kind==MEMBER else kinds[kind])for kind in args[::-1]][::-1]
                require(arguments[-1]['type']=='java/lang/invoke/MemberName'and len(internal)==1,
                        'Original helper-derived MemberName control required')
                origin=arguments[-1]['expression']
                while isinstance(origin,dict)and origin.get('cast')=='java/lang/invoke/MemberName':origin=origin['value']
                require(origin==internal[0]['expression'],'Caller-supplied or unrelated MemberName must not replace original helper result')
                expression=dict(special_constant=cp,arguments=[row['expression']for row in arguments]);effects.append(expression)
                special.append(dict(constant=cp,PC=pc,descriptor=member['descriptor'],expression=expression,argument_types=args,result=result))
                if result!='V':stack.append(value(kinds[result],expression))
        elif opcode in(172,173,175,176,177):
            expected={'I':172,'J':173,'D':175,OBJECT:176,'V':177}[entry_result]
            require(opcode==expected and position==len(program)-1,'Original exact-type terminal return required')
            returned=dict(void=True)if opcode==177 else pop(kinds[entry_result])['expression']
            require(not stack,'No discarded value at the original return')
        else:raise ValueError('Separate special binding qualification required for opcode '+str(opcode)+' at PC '+str(pc))
        # Reference maps index values. The class-file stack budget counts JVM slots.
        slots=sum(2 if row['kind'] in ('long','double') else 1 for row in stack)
        require(slots<=code['max_stack'],'Original maximum operand stack exceeded')
    require(returned is not None and len(internal)==len(special)==1 and casts,'One original helper/control derivation and one special call required')
    target=special[0]
    require(entry_result=='V'or returned==target['expression'],'Original special result must reach the actual terminal return')
    controls=[row for row in casts if row['expression']==target['expression']['arguments'][-1]]
    require(len(controls)==1,'Unique original control cast provenance required')
    return dict(program=program,parameter_descriptors=parameters,entry_result_descriptor=entry_result,
                input_reference_locals=input_references,
                internal_constant=internal[0]['constant'],internal_PC=internal[0]['PC'],cast_constant=controls[0]['constant'],
                cast_PC=controls[0]['PC'],special_constant=target['constant'],special_PC=target['PC'],return_PC=program[-1]['pc'],
                target_descriptor=target['descriptor'],raw_argument_descriptors=target['argument_types'],argument_count=len(target['argument_types']),
                expected_reference_maps=maps,ordered_call_expressions=effects,result_expression=returned)


_qualify,QUALIFIER_SOURCE_INVERSE=H.project(V.qualify,[
    ("methods[0]['name']=='invokeVirtual'","methods[0]['name']=='invokeSpecial'"),
    ("shape=entry_shape(methods[0]['descriptor'],entry)","shape=entry_shape(raw)"),
    ("name='linkToVirtual',descriptor=","name='linkToSpecial',descriptor="),
    ("raw.member(cp(entry[1]))==internal and raw.class_name(cp(entry[-3]))=='java/lang/invoke/MemberName'and raw.member(cp(entry[-2]))==target",
     "raw.member(shape['internal_constant'])==internal and raw.class_name(shape['cast_constant'])=='java/lang/invoke/MemberName'and raw.member(shape['special_constant'])==target"),
    ("m['name']=='linkToVirtual'","m['name']=='linkToSpecial'"),
    ("holder['method_ids'][ordinal]==46747","holder['method_ids'][ordinal]==46749"),
    ("internal_constant=cp(entry[1]),cast_constant=cp(entry[-3]),virtual_constant=cp(entry[-2])",
     "internal_constant=shape['internal_constant'],cast_constant=shape['cast_constant'],special_constant=shape['special_constant']"),
    ('virtual_declaration=dict(','special_declaration=dict('),('declaration_uid=46747','declaration_uid=46749'),
    ('raw_signature_includes_existing_receiver=True,signature_kind=1','raw_signature_includes_existing_receiver=True,signature_kind=3'),
    ('Original virtual entry required','Original special entry required'),
    ('Exact original internalMemberName/cast/linkToVirtual operands required','Exact original internalMemberName/cast/linkToSpecial operands required'),
],dict(entry_shape=entry_shape,SCHEMA=SCHEMA,PROFILE=PROFILE))


def qualify(sources,parent,capture):
    proof=_qualify(sources,parent,capture);blob=N.checked(proof['class_file']).read_bytes();raw=C.I.Source(blob)
    require(not raw.code(raw.methods[1])['handlers'],'Separate initializer handler qualification required')
    proof.update(entry_shape=entry_shape(raw),qualifier_Source_inverse=QUALIFIER_SOURCE_INVERSE,
                 synthetic_reference_result=False,entry_result_descriptor=C.P.signature(raw.methods[0]['descriptor'])[1])
    inputs=[capture,proof['class_file'],sources.summary['runtime_metadata']['index'],*[A.artifact(module.__file__)for module in(V,P,L,C,N,M,F,A,H,P.MIX)],A.artifact(__file__)]
    for name in('java/lang/invoke/DirectMethodHandle','java/lang/invoke/MethodHandles','java/lang/invoke/MethodHandle'):
        _,backing=A.original_class(sources.summary,sources.lookup('bootstrap',name));inputs.extend(backing)
    for ref in inputs:A.checked(ref)
    proof.update(inputs=inputs,inputs_before_after_equal=True,captured_oops_not_runtime_constants=True)
    return proof


_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(qualify=qualify,PROFILE=PROFILE,M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['special_entry_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['special_entry_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Original special entry with exact Object/I/J/D inputs and Object/I/J/D/V result after complete mixed hidden/ordinary/named identities',named_additions=[],
                  new_named_classes=0,new_named_methods=0,new_named_fields=0,reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result['all_named_additions']==old['all_named_additions'],'Every prior named identity must remain exact')
    mixed_occupancy(result);return result

"""Qualify field-backed BMH dataflow with typed inputs and exact terminal results.

Original final fields, casts, invokeBasic CPs and ClassData remain source-bound.
The existing bytecode backend owns Code emission. Captured oops are never Code.
"""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('bound_typed_flow','derived-reference-lambdaform-int-source.py')
R,L,C,N,M,F,A,H,P=BASE.R,BASE.L,BASE.C,BASE.N,BASE.M,BASE.F,BASE.A,BASE.H,BASE.P
require,PROFILE,mixed_occupancy=BASE.require,BASE.PROFILE,BASE.mixed_occupancy
LONG_FLOW = load('bound_long_flow', 'derived-lambdaform-long-flow.py')
LONG_ARGUMENT_SCHEMA = 'source_bound_BMH_long_arguments_v1'
SCHEMA='source_bound_BMH_exact_Object_int_dataflow_v1'
DOUBLE_SCHEMA='source_bound_BMH_terminal_double_v1'
LONG_SCHEMA='source_bound_BMH_terminal_long_v1'
DOUBLE_ARGUMENT_SCHEMA='source_bound_BMH_double_arguments_v1'
OBJECT='Ljava/lang/Object;'
BOUND='java/lang/invoke/LambdaForm$BMH'


def signature(descriptor,*,allow_zero_user=False,allow_double=False):
    require(isinstance(descriptor,str),'Original typed descriptor required')
    parameters,result=C.P.signature(descriptor)
    require((parameters or allow_zero_user)and len(parameters)<=31 and
            all(p in (OBJECT,'I') or (allow_double and p=='D') for p in parameters) and
            (result in(OBJECT,'I','V') or (allow_double and result=='D')),
            'Expected bounded typed arguments and an admitted result type')
    return parameters,result


def object_parameters(descriptor,*,allow_zero_user=False):
    """Compatibility count only; callers must not infer that each value is a ref."""
    return len(signature(descriptor,allow_zero_user=allow_zero_user)[0])


def terminal_double(raw, code, program, position, stack, expression, result_descriptor, *, owner=BOUND):
    """A double occupies two Java stack slots and carries no GC reference."""
    require(raw.name == owner and result_descriptor == 'D' and not stack and
            position == len(program)-2 and program[-1]['opcode'] == 175,
            'A double call must feed the final dreturn directly')
    require(code['max_stack'] >= 2, 'A double result needs two Java stack slots')
    stack.append(dict(kind='double', type='D', expression=expression))


def terminal_result(opcode, descriptor, pop, effects):
    require(opcode == {'I': 172, 'D': 175, OBJECT: 176, 'V': 177}[descriptor],
            'Exact original terminal result type required')
    if descriptor == 'V':
        return dict(void_effects=effects)
    return pop({'I': 'int', 'D': 'double', OBJECT: 'reference'}[descriptor])['expression']


SHARED_EDITS=[
    ("parameter_count = object_parameters(method['descriptor'])","parameter_descriptors,result_descriptor=signature(method['descriptor']);parameter_count=len(parameter_descriptors)"),
    ("method['name'] == 'invoke' and method['descriptor'].endswith(')I')","N.static_entry_pair(raw.methods)==method and parameter_descriptors[0]==OBJECT"),
    ("locals_ = {i: reference('java/lang/Object', dict(parameter=i)) for i in range(parameter_count)}",
     "locals_={i:reference('java/lang/Object',dict(parameter=i))if p==OBJECT else dict(kind='int',type='I',expression=dict(parameter=i))for i,p in enumerate(parameter_descriptors)}"),
    ("elif opcode == 89:","elif 2<=opcode<=8:\n            stack.append(dict(kind='int',type='I',expression=dict(integer=opcode-3)))\n        elif opcode == 89:"),
    ("count = object_parameters(member['descriptor'], allow_zero_user=True)","argument_descriptors,call_result=signature(member['descriptor'],allow_zero_user=True);count=len(argument_descriptors)"),
    ("arguments = [pop('reference') for _ in range(count)][::-1]","arguments=[pop('reference'if p==OBJECT else'int')for p in argument_descriptors[::-1]][::-1]"),
    ("else:\n                stack.append(reference('java/lang/Object', expression))","elif call_result==OBJECT:\n                stack.append(reference('java/lang/Object', expression))"),
    ("elif opcode == 172:\n            result = pop('int')['expression']\n            require(not stack and position == len(program) - 1, 'One complete terminal ireturn required')",
     "elif opcode in(172,176,177):\n            require(opcode=={'I':172,OBJECT:176,'V':177}[result_descriptor],'Exact original terminal result type required')\n            result=dict(void_effects=effects)if opcode==177 else pop('int'if opcode==172 else'reference')['expression']\n            require(not stack and position==len(program)-1,'Complete original terminal return with no discarded operand required')"),
    ("entry_result_descriptor='I')","entry_result_descriptor=result_descriptor,parameter_descriptors=parameter_descriptors)")
]

# Other LambdaForm profiles reuse the original edit list without BMH result rules.
_shared_entry, DATAFLOW_SOURCE_INVERSE = H.project(
    BASE.entry_shape, SHARED_EDITS, dict(signature=signature, OBJECT=OBJECT, N=N))


def double_signature(descriptor, *, allow_zero_user=False):
    return signature(descriptor, allow_zero_user=allow_zero_user, allow_double=True)


def uses_double(descriptor):
    arguments, result = C.P.signature(descriptor)
    return 'D' in arguments or result == 'D'


def double_shape(shape):
    return 'D' in shape['parameter_descriptors'] or shape['entry_result_descriptor'] == 'D'


def input_locals(descriptors):
    """Keep raw argv indices in expressions and JVM slots in local maps."""
    values, starts = {}, []
    slot = 0
    for index, descriptor in enumerate(descriptors):
        starts.append(slot)
        values[slot] = dict(kind=VALUE_KINDS[descriptor],
                            type='java/lang/Object' if descriptor == OBJECT else descriptor,
                            expression=dict(parameter=index))
        slot += 2 if descriptor == 'D' else 1
    return values, starts


def store_local(locals_, index, value, limit):
    width = 2 if value['kind'] == 'double' else 1
    require(index + width <= limit, 'Double store exceeds the local slot budget')
    # Only the start of a double is readable. An overlapping write kills both halves.
    if index - 1 in locals_ and locals_[index - 1]['kind'] == 'double':
        del locals_[index - 1]
    if width == 2:
        locals_.pop(index + 1, None)
    locals_[index] = value


VALUE_KINDS = {OBJECT: 'reference', 'I': 'int', 'D': 'double'}
LOADS = {op: kind for kind, ops in [('reference', (25, 42, 43, 44, 45)), ('int', (21, 26, 27, 28, 29)),
                                    ('double', (24, 38, 39, 40, 41))] for op in ops}
STORES = {op: kind for kind, ops in [('reference', (58, 75, 76, 77, 78)), ('int', (54, 59, 60, 61, 62)),
                                     ('double', (57, 71, 72, 73, 74))] for op in ops}


# Extend the original field, cast and invocation checks only for the typed double flow.
SLOT_EDITS = [
    ("code['max_locals'] >= parameter_count", "code['max_locals'] >= parameter_count + parameter_descriptors.count('D')"),
    ('opcode in (25, 42, 43, 44, 45, 21, 26, 27, 28, 29)', 'opcode in LOADS'),
    ("kind = 'reference' if opcode in (25, 42, 43, 44, 45) else 'int'", 'kind = LOADS[opcode]'),
    ('opcode in (58, 75, 76, 77, 78, 54, 59, 60, 61, 62)', 'opcode in STORES'),
    ("kind = 'reference' if opcode in (58, 75, 76, 77, 78) else 'int'", 'kind = STORES[opcode]'),
    ('locals_[index] = pop(kind)', "store_local(locals_, index, pop(kind), code['max_locals'])"),
    ('stack.extend([value, value])', """require(value['kind'] != 'double', 'dup cannot duplicate a category-2 value')
            stack.extend([value, value])"""),
    ("len(stack) <= code['max_stack']", "sum(2 if v['kind'] == 'double' else 1 for v in stack) <= code['max_stack']"),
    ("used.add(value['parameter'])", "used.add(starts[value['parameter']])"),
    ('sorted(set(range(parameter_count)) - used)', 'sorted(set(starts) - used)'),
    ('Original reference/int stack type mismatch', 'Original typed stack mismatch'),
]


def double_edit(before, after):
    if before.startswith('locals_ ='):
        after = 'locals_, starts = input_locals(parameter_descriptors)'
    elif before.startswith('arguments ='):
        after = 'arguments = [pop(VALUE_KINDS[p]) for p in argument_descriptors[::-1]][::-1]'
    elif before.startswith('else:'):
        after += """
            elif call_result == 'D':
                terminal_double(raw, code, program, position, stack, expression, result_descriptor)"""
    elif before.startswith('elif opcode == 172:'):
        after = """elif opcode in (172, 175, 176, 177):
            result = terminal_result(opcode, result_descriptor, pop, effects)
            require(not stack and position == len(program)-1, 'Complete terminal return required')"""
    return before, after


def double_flow(owner):
    """Use a separate dataflow checker for each original bootstrap class."""
    require(owner in (BOUND, 'java/lang/invoke/LambdaForm$MH'), 'Unsupported double-returning owner')

    def finish(*args):
        terminal_double(*args, owner=owner)

    return H.project(
        BASE.entry_shape, [double_edit(*edit) for edit in SHARED_EDITS] + SLOT_EDITS,
        dict(signature=double_signature, OBJECT=OBJECT, N=N,
             terminal_double=finish, terminal_result=terminal_result, VALUE_KINDS=VALUE_KINDS,
             LOADS=LOADS, STORES=STORES, input_locals=input_locals, store_local=store_local))


_double_entry, DOUBLE_FLOW_INVERSE = double_flow(BOUND)


def long_signature(descriptor, *, allow_zero_user=False):
    """Keep the bound long result separate from double and long arguments."""
    args, result = C.P.signature(descriptor)
    require((args or allow_zero_user) and len(args) <= 31 and all(p == OBJECT for p in args)
            and result == 'J', 'Expected Object arguments and a primitive long result')
    return args, result


def _terminal_long(code, program, position, stack, expression):
    require(not stack and position == len(program) - 2 and program[-1]['opcode'] == 173,
            'The bound long invocation must feed lreturn directly')
    require(code['max_stack'] >= 2, 'A long result needs two Java stack slots')
    stack.append(dict(kind='long', type='J', expression=expression))


# Reuse the original CP, receiver, local and per-instruction root checks. Only
# the final call can produce a category-2 value, and it cannot be duplicated.
_long_entry, LONG_FLOW_INVERSE = H.project(BASE.entry_shape, [
    SHARED_EDITS[0], SHARED_EDITS[1], SHARED_EDITS[4],
    ("""if member['descriptor'].endswith(')I'):
                stack.append(dict(kind='int', type='I', expression=expression))
            else:
                stack.append(reference('java/lang/Object', expression))""",
     'terminal_long(code, program, position, stack, expression)'),
    (SHARED_EDITS[7][0], """elif opcode == 173:
            result = pop('long')['expression']
            require(not stack and position == len(program) - 1, 'A terminal lreturn is required')"""),
    SHARED_EDITS[8],
], dict(signature=long_signature, OBJECT=OBJECT, N=N, terminal_long=_terminal_long))


def long_shape(shape):
    return 'J' in shape['parameter_descriptors'] or shape['entry_result_descriptor'] == 'J'


def has_long_argument(descriptor):
    return 'J' in C.P.signature(descriptor)[0]


def entry_shape(raw):
    if raw.methods and has_long_argument(raw.methods[0]['descriptor']):
        require(getattr(raw, 'name', None) == BOUND and raw.methods[0]['name'] == 'reinvoke',
                'Expected a bound reinvoke entry with a long argument')
        return LONG_FLOW.entry_shape(raw)
    if raw.methods and raw.methods[0]['descriptor'].endswith(')J'):
        require(getattr(raw, 'name', None) == BOUND and raw.methods[0]['name'] == 'reinvoke',
                'Expected a bound reinvoke entry returning long')
        return _long_entry(raw)
    if raw.methods and uses_double(raw.methods[0]['descriptor']):
        require(getattr(raw, 'name', None) == BOUND, 'Expected a bound LambdaForm using double')
        return _double_entry(raw)
    return _shared_entry(raw)


_qualify,QUALIFIER_SOURCE_INVERSE=H.project(R.qualify,[
    ("'java/lang/invoke/LambdaForm$MH'","'java/lang/invoke/LambdaForm$BMH'")
],dict(entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__))


def schema_for(shape):
    if 'J' in shape['parameter_descriptors']:
        require(not double_shape(shape), 'Mixed long and double BMH arguments need a separate contract')
        return LONG_ARGUMENT_SCHEMA
    if shape['entry_result_descriptor'] == 'J':
        return LONG_SCHEMA
    if 'D' in shape['parameter_descriptors']:
        return DOUBLE_ARGUMENT_SCHEMA
    return DOUBLE_SCHEMA if shape['entry_result_descriptor']=='D' else SCHEMA


def qualify(sources,parent,capture):
    proof=_qualify(sources,parent,capture);raw=C.I.Source(N.checked(proof['class_file']).read_bytes())
    require(not raw.code(raw.methods[1])['handlers'],'Separate ClassData initializer handler qualification required')
    proof.update(schema=schema_for(proof['entry_shape']),entry_result_descriptor=proof['entry_shape']['entry_result_descriptor'],
                 input_parameter_descriptors=proof['entry_shape']['parameter_descriptors'],
                 signature_domains=len(proof['entry_shape']['invoke_sites']),synthetic_reference_result=False,
                 ordered_call_expressions_preserved=True,
                 qualifier_Source_inverse=QUALIFIER_SOURCE_INVERSE)
    if proof['schema'] == LONG_ARGUMENT_SCHEMA:
        proof.update(long_values_are_GC_references=False, category2_slots_source_checked=True,
                     long_flow_source=A.artifact(LONG_FLOW.__file__))
        proof['inputs'].extend([proof['long_flow_source'], A.artifact(LONG_FLOW.BASE.__file__)])
    else:
        proof['dataflow_Source_inverse'] = (LONG_FLOW_INVERSE if proof['schema'] == LONG_SCHEMA
                                            else DOUBLE_FLOW_INVERSE if double_shape(proof['entry_shape'])
                                            else DATAFLOW_SOURCE_INVERSE)
    proof['inputs'] += [A.artifact(module.__file__)for module in(BASE,R,P,H,P.MIX)]
    for ref in proof['inputs']:A.checked(ref)
    return proof


_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(qualify=qualify,PROFILE=PROFILE,M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['typed_bound_dataflow_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['typed_bound_dataflow_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Source-qualified typed bound LF after the complete retained ledger',named_additions=[],
                  new_named_classes=0,new_named_methods=0,new_named_fields=0,reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result['all_named_additions']==old['all_named_additions'],'All prior named identities must remain exact')
    mixed_occupancy(result);return result

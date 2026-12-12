"""Qualify original MH Object/int/long flow with exact JVM category-2 slots.

This is an offline source contract. The existing bytecode compiler emits Code;
neither captured object addresses nor a host interpreter execute game logic.
The established Object/int contract remains unchanged.
"""
from pathlib import Path
import importlib.util
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'scripts'/filename)
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module


BASE = load('reference_long_retained', 'derived-lambdaform-reference-typed-source.py')
R, L, C, N, M, F, A, H, P = (getattr(BASE, name) for name in
                             ('R', 'L', 'C', 'N', 'M', 'F', 'A', 'H', 'P'))
require, PROFILE, mixed_occupancy = BASE.require, BASE.PROFILE, BASE.mixed_occupancy
OBJECT = BASE.OBJECT
SCHEMA = 'source_bound_MH_exact_Object_int_long_dataflow_v1'
KINDS = {OBJECT: 'reference', 'I': 'int', 'J': 'long'}
WIDTHS = {'reference': 1, 'int': 1, 'long': 2}


def signature(descriptor, *, allow_zero_user=False):
    require(isinstance(descriptor, str), 'Original method descriptor required')
    parameters, result = C.P.signature(descriptor)
    require((parameters or allow_zero_user) and len(parameters) <= 31 and
            all(value in KINDS for value in parameters) and
            result in (*KINDS, 'V'),
            'Bounded exact Object/int/long inputs and Object/int/long/void result required')
    require(sum(WIDTHS[KINDS[value]] for value in parameters) <= 255,
            'Original JVM parameter slot bound exceeded')
    return parameters, result


def object_parameters(descriptor, *, allow_zero_user=False):
    return len(signature(descriptor, allow_zero_user=allow_zero_user)[0])


def entry_shape(raw):
    require(raw.methods, 'Concrete original entry required')
    method = raw.methods[0]
    parameters, result_descriptor = signature(method['descriptor'])
    require(N.static_entry_pair(raw.methods) == method and parameters[0] == OBJECT,
            'Original static MH entry and reference receiver parameter required')
    code = raw.code(method)
    require(code is not None and method['access'] == 8 and not code['handlers'],
            'Concrete static straight-line entry without handlers required')
    locals_, parameter_slots = {}, []
    cursor = 0
    for descriptor in parameters:
        kind = KINDS[descriptor]; parameter_slots.append(cursor)
        locals_[cursor] = dict(kind=kind,
                              type='java/lang/Object' if kind == 'reference' else descriptor,
                              expression=dict(parameter=cursor))
        if kind == 'long':
            locals_[cursor+1] = dict(kind='top', head=cursor)
        cursor += WIDTHS[kind]
    require(cursor <= code['max_locals'], 'Complete category-2 parameter locals required')
    program = list(C.I.stream(code['bytes']))
    require(program and program[0]['pc'] == 0 and
            program[-1]['next'] == len(code['bytes']) and
            all(left['next'] == right['pc'] for left, right in zip(program, program[1:])),
            'Complete contiguous original instruction stream required')
    stack, maps, casts, effects = [], [], [], []
    fields, sites = {}, {}
    result = None; maximum_slots = 0; long_seen = 'J' in parameters or result_descriptor == 'J'

    def reference(type_, expression):
        return dict(kind='reference', type=type_, expression=expression)

    def constant(op, tag):
        operand = op['operand']
        require(isinstance(operand, dict) and set(operand) == {'Constant'},
                'Exact original CP operand required')
        index = operand['Constant']
        require(type(index) is int and 0 < index < len(raw.cp) and
                raw.cp[index] is not None and raw.cp[index][0] == tag,
                'Exact original CP tag required')
        return index

    def pop(kind=None):
        require(stack, 'Original operand stack underflow')
        value = stack.pop()
        require(kind is None or value['kind'] == kind,
                'Original reference/int/long operand type mismatch')
        return value

    def local_index(op):
        operand = op['operand']
        require(isinstance(operand, dict) and set(operand) == {'Local'},
                'Exact original local operand required')
        index = operand['Local']
        require(type(index) is int and 0 <= index < code['max_locals'],
                'Original local index outside Code bounds')
        return index

    def invalidate(index):
        prior = locals_.pop(index, None)
        if prior is not None and prior['kind'] == 'top':
            locals_.pop(prior['head'], None)
        elif prior is not None and prior['kind'] == 'long':
            locals_.pop(index+1, None)

    loads = {**dict.fromkeys((25, 42, 43, 44, 45), 'reference'),
             **dict.fromkeys((21, 26, 27, 28, 29), 'int'),
             **dict.fromkeys((22, 30, 31, 32, 33), 'long')}
    stores = {**dict.fromkeys((58, 75, 76, 77, 78), 'reference'),
              **dict.fromkeys((54, 59, 60, 61, 62), 'int'),
              **dict.fromkeys((55, 63, 64, 65, 66), 'long')}
    for position, op in enumerate(program):
        pc, opcode = op['pc'], op['opcode']
        maps.append(dict(pc=pc,
                         local_slots=sorted(index for index, value in locals_.items()
                                            if value['kind'] == 'reference'),
                         operand_values=[index for index, value in enumerate(stack)
                                         if value['kind'] == 'reference']))
        if opcode in loads:
            index = local_index(op); kind = loads[opcode]
            require(index in locals_ and locals_[index]['kind'] == kind,
                    'Initialized exact-type local required; TOP cannot be loaded')
            if kind == 'long':
                require(locals_.get(index+1) == dict(kind='top', head=index),
                        'Both category-2 local slots must remain valid')
                long_seen = True
            stack.append(locals_[index])
        elif opcode in stores:
            index = local_index(op); kind = stores[opcode]; value = pop(kind)
            require(index + WIDTHS[kind] <= code['max_locals'],
                    'Complete category-2 store exceeds local bounds')
            if kind == 'long':
                invalidate(index+1); long_seen = True
            invalidate(index); locals_[index] = value
            if kind == 'long':
                locals_[index+1] = dict(kind='top', head=index)
        elif opcode == 1:
            stack.append(reference('null', dict(null=True)))
        elif 2 <= opcode <= 8:
            stack.append(dict(kind='int', type='I', expression=dict(integer=opcode-3)))
        elif opcode in (9, 10):
            stack.append(dict(kind='long', type='J', expression=dict(long=opcode-9)))
            long_seen = True
        elif opcode == 89:
            value = pop(); require(WIDTHS[value['kind']] == 1,
                                   'dup cannot split a category-2 operand')
            stack.extend((value, value))
        elif opcode == 192:
            cp = constant(op, 7); name = raw.class_name(cp)
            require(not name.startswith('['), 'Separate array-cast qualification required')
            value = pop('reference')
            stack.append(reference(name, dict(cast=name, value=value['expression'])))
            casts.append(dict(constant=cp, name=name, PC=pc))
        elif opcode == 180:
            cp = constant(op, 9); field = raw.member(cp); receiver = pop('reference')
            require(field['descriptor'] == OBJECT and receiver['type'] == field['owner'],
                    'Original cast holder and Object instance field required')
            fields.setdefault(cp, field)
            stack.append(reference('java/lang/Object', dict(
                field_constant=cp, receiver=receiver['expression'])))
        elif opcode == 182:
            cp = constant(op, 10); member = raw.member(cp)
            arguments, call_result = signature(member['descriptor'], allow_zero_user=True)
            require(member['owner'] == 'java/lang/invoke/MethodHandle' and
                    member['name'] == 'invokeBasic' and member['interface'] is False,
                    'Original instance invokeBasic declaration required')
            values = [pop(KINDS[value]) for value in arguments[::-1]][::-1]
            receiver = pop('reference')
            require(receiver['type'] == 'java/lang/invoke/MethodHandle',
                    'Original MethodHandle receiver cast required')
            sites.setdefault(cp, dict(member=member, PCs=[]))['PCs'].append(pc)
            expression = dict(invoke_constant=cp, receiver=receiver['expression'],
                              arguments=[value['expression'] for value in values])
            effects.append(expression); long_seen |= 'J' in arguments or call_result == 'J'
            if call_result == OBJECT:
                stack.append(reference('java/lang/Object', expression))
            elif call_result != 'V':
                stack.append(dict(kind=KINDS[call_result], type=call_result,
                                  expression=expression))
        elif opcode in (172, 173, 176, 177):
            require(opcode == {'I': 172, 'J': 173, OBJECT: 176, 'V': 177}[result_descriptor],
                    'Exact original terminal result type required')
            result = (dict(void_effects=effects) if opcode == 177 else
                      pop(KINDS[result_descriptor])['expression'])
            require(not stack and position == len(program)-1,
                    'Complete terminal return without discarded operands required')
        else:
            raise ValueError('Separate binding qualification required for opcode ' +
                             str(opcode) + ' at PC ' + str(pc))
        slots = sum(WIDTHS[value['kind']] for value in stack)
        maximum_slots = max(maximum_slots, slots)
        require(slots <= code['max_stack'], 'Original maximum JVM stack slots exceeded')
    require(result is not None and fields and sites and long_seen,
            'Original field-backed long dataflow required')
    holders = {row['owner'] for row in fields.values()}
    require(len(holders) == 1, 'Separate multi-holder qualification required')
    holder, = holders
    holder_casts = [row['constant'] for row in casts if row['name'] == holder]
    handle_casts = [row['constant'] for row in casts
                    if row['name'] == 'java/lang/invoke/MethodHandle']
    require(holder_casts and handle_casts, 'Actual holder and MethodHandle cast provenance required')
    used = set()

    def parameters_used(value):
        if isinstance(value, dict):
            if set(value) == {'parameter'}:
                used.add(value['parameter'])
            for child in value.values():
                parameters_used(child)
        elif isinstance(value, list):
            for child in value:
                parameters_used(child)

    parameters_used([result, effects])
    return dict(program=program, holder=holder, fields=list(fields.values()),
                field_constants=list(fields), cast_constant=holder_casts[0],
                handle_cast_constants=list(dict.fromkeys(handle_casts)),
                invoke_sites=[dict(constant=cp, invocation_descriptor=row['member']['descriptor'],
                                   invoke_PCs=row['PCs']) for cp, row in sites.items()],
                invoke_PCs=[op['pc'] for op in program if op['opcode'] == 182],
                return_PC=program[-1]['pc'], parameter_count=len(parameters),
                parameter_descriptors=parameters, parameter_local_slots=parameter_slots,
                parameter_slot_count=cursor, maximum_operand_slots=maximum_slots,
                expected_reference_maps=maps, result_expression=result,
                ordered_call_expressions=effects, used_parameter_locals=sorted(used),
                dropped_parameter_locals=sorted(set(parameter_slots)-used),
                entry_result_descriptor=result_descriptor,
                long_values_are_GC_references=False, category2_TOP_loads_forbidden=True)


_qualify = types.FunctionType(R.qualify.__code__, dict(
    R.__dict__, entry_shape=entry_shape, SCHEMA=SCHEMA, __file__=__file__), R.qualify.__name__)


def qualify(sources, parent, capture):
    proof = _qualify(sources, parent, capture)
    raw = C.I.Source(N.checked(proof['class_file']).read_bytes())
    require(not raw.code(raw.methods[1])['handlers'],
            'Separate ClassData initializer handler qualification required')
    shape = proof['entry_shape']
    proof.update(entry_result_descriptor=shape['entry_result_descriptor'],
                 input_parameter_descriptors=shape['parameter_descriptors'],
                 signature_domains=len(shape['invoke_sites']),
                 synthetic_reference_result=False, ordered_call_expressions_preserved=True,
                 long_values_are_GC_references=False, category2_slots_source_checked=True)
    proof['inputs'] += [A.artifact(module.__file__) for module in (BASE, R, P, H, P.MIX)]
    for ref in proof['inputs']:
        A.checked(ref)
    return proof


_reserve = types.FunctionType(BASE._reserve.__code__, dict(
    BASE._reserve.__globals__, qualify=qualify), BASE._reserve.__name__,
    BASE._reserve.__defaults__)
_reserve.__kwdefaults__ = BASE._reserve.__kwdefaults__


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    result = _reserve(sources, parent, previous, capture, definition_source, context,
                      capacity=capacity)
    for slot in result['slots']:
        slot['typed_reference_dataflow_source'] = slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['typed_reference_dataflow_source'] = result['templates'][-1].pop(
        'leaf_integer_getter_source')
    result.update(scope='Original long-parameter MH dataflow after complete retained ledger',
                  named_additions=[], new_named_classes=0, new_named_methods=0,
                  new_named_fields=0, long_contract_source=A.artifact(__file__))
    require(result['all_named_additions'] == N.read(previous)['all_named_additions'],
            'All previous named identities must remain exact')
    mixed_occupancy(result)
    return result

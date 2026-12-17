"""Verify field-backed Object/int/long bytecode for both MH and BMH entries."""
from pathlib import Path
import importlib.util


_spec = importlib.util.spec_from_file_location(
    'long_flow_contracts', Path(__file__).with_name('derived-reference-lambdaform-int-source.py'))
BASE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BASE)
C, N, require = BASE.C, BASE.N, BASE.require
OBJECT = 'Ljava/lang/Object;'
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
            'Original static handle entry and reference receiver parameter required')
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

"""Qualify reference-flow LambdaForms with an exact Java int result.

This is a typed, straight-line dataflow rule, not a captured PC/opcode template.
Original Code remains the input to the Rust bytecode verifier and ASM emitter.
The rule keeps reference-valued intermediates, integer locals, ordered calls and
per-CP signatures separate. It does not execute Code or install captured oops.
"""
from pathlib import Path
import importlib.util
import re
import types

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BASE = load('int_reference_existing', 'derived-reference-lambdaform-multidomain-source.py')
R, L, C, N, M, F, A, H = BASE.R, BASE.L, BASE.C, BASE.N, BASE.M, BASE.F, BASE.A, BASE.H
P, require, PROFILE = BASE.P, BASE.require, BASE.PROFILE
SCHEMA = 'source_bound_reference_LambdaForm_exact_int_dataflow_v1'
mixed_occupancy = BASE.mixed_occupancy


def object_parameters(descriptor, *, allow_zero_user=False):
    """Only Object parameters and exact Object/I results, never Z/B/C/S aliases."""
    require(isinstance(descriptor, str), 'Original method descriptor required')
    match = re.fullmatch(r'\(((?:Ljava/lang/Object;){0,31})\)(Ljava/lang/Object;|I)', descriptor)
    require(match is not None, 'Original Object inputs and exact Object/int result required')
    count = len(match[1]) // len('Ljava/lang/Object;')
    require(count > 0 or allow_zero_user, 'At least one original entry parameter required')
    return count


def entry_shape(raw):
    require(raw.methods, 'Original concrete int entry required')
    method = raw.methods[0]
    parameter_count = object_parameters(method['descriptor'])
    require(method['name'] == 'invoke' and method['descriptor'].endswith(')I'),
            'Original invoke entry with exact int result required')
    code = raw.code(method)
    require(code is not None and not code['handlers'] and method['access'] == 8 and
            code['max_locals'] >= parameter_count, 'Concrete static straight-line int entry required')
    program = list(C.I.stream(code['bytes']))
    require(program and program[0]['pc'] == 0 and program[-1]['next'] == len(code['bytes']) and
            all(a['next'] == b['pc'] for a, b in zip(program, program[1:])),
            'Complete contiguous original instruction stream required')

    def reference(type_, expression):
        return dict(kind='reference', type=type_, expression=expression)

    locals_ = {i: reference('java/lang/Object', dict(parameter=i)) for i in range(parameter_count)}
    stack, maps, casts, effects = [], [], [], []
    fields, sites = {}, {}
    result = None

    def constant(op, tag):
        operand = op['operand']
        require(isinstance(operand, dict) and set(operand) == {'Constant'}, 'Exact CP operand required')
        index = operand['Constant']
        require(type(index) is int and 0 < index < len(raw.cp) and raw.cp[index] is not None and
                raw.cp[index][0] == tag, 'Exact original CP tag required')
        return index

    def pop(kind=None):
        require(stack, 'Original operand stack underflow')
        value = stack.pop()
        require(kind is None or value['kind'] == kind, 'Original reference/int stack type mismatch')
        return value

    def local_index(op):
        operand = op['operand']
        require(isinstance(operand, dict) and set(operand) == {'Local'}, 'Exact local operand required')
        index = operand['Local']
        require(type(index) is int and 0 <= index < code['max_locals'], 'Original local bound required')
        return index

    for position, op in enumerate(program):
        pc, opcode = op['pc'], op['opcode']
        maps.append(dict(pc=pc,
                         local_slots=sorted(i for i, value in locals_.items() if value['kind'] == 'reference'),
                         operand_values=[i for i, value in enumerate(stack) if value['kind'] == 'reference']))
        if opcode in (25, 42, 43, 44, 45, 21, 26, 27, 28, 29):
            index = local_index(op)
            kind = 'reference' if opcode in (25, 42, 43, 44, 45) else 'int'
            require(index in locals_ and locals_[index]['kind'] == kind, 'Initialized exact-type local load required')
            stack.append(locals_[index])
        elif opcode in (58, 75, 76, 77, 78, 54, 59, 60, 61, 62):
            index = local_index(op)
            kind = 'reference' if opcode in (58, 75, 76, 77, 78) else 'int'
            locals_[index] = pop(kind)
        elif opcode == 1:
            stack.append(reference('null', dict(null=True)))
        elif opcode == 89:
            value = pop()
            stack.extend([value, value])
        elif opcode == 192:
            cp = constant(op, 7)
            name = raw.class_name(cp)
            require(not name.startswith('['), 'Separate array-cast qualification required')
            value = pop('reference')
            stack.append(reference(name, dict(cast=name, value=value['expression'])))
            casts.append(dict(constant=cp, name=name, PC=pc))
        elif opcode == 180:
            cp = constant(op, 9)
            field, receiver = raw.member(cp), pop('reference')
            require(field['descriptor'] == 'Ljava/lang/Object;' and receiver['type'] == field['owner'],
                    'Original cast holder and Object instance field required')
            fields.setdefault(cp, field)
            stack.append(reference('java/lang/Object', dict(field_constant=cp, receiver=receiver['expression'])))
        elif opcode == 182:
            cp = constant(op, 10)
            member = raw.member(cp)
            count = object_parameters(member['descriptor'], allow_zero_user=True)
            require(member['owner'] == 'java/lang/invoke/MethodHandle' and member['name'] == 'invokeBasic' and
                    member['interface'] is False, 'Original instance invokeBasic declaration required')
            arguments = [pop('reference') for _ in range(count)][::-1]
            receiver = pop('reference')
            require(receiver['type'] == 'java/lang/invoke/MethodHandle', 'Original MethodHandle receiver cast required')
            sites.setdefault(cp, dict(member=member, PCs=[]))['PCs'].append(pc)
            expression = dict(invoke_constant=cp, receiver=receiver['expression'],
                              arguments=[value['expression'] for value in arguments])
            effects.append(expression)
            if member['descriptor'].endswith(')I'):
                stack.append(dict(kind='int', type='I', expression=expression))
            else:
                stack.append(reference('java/lang/Object', expression))
        elif opcode == 172:
            result = pop('int')['expression']
            require(not stack and position == len(program) - 1, 'One complete terminal ireturn required')
        else:
            raise ValueError('Separate binding qualification required for opcode ' + str(opcode) + ' at PC ' + str(pc))
        require(len(stack) <= code['max_stack'], 'Original maximum operand stack exceeded')

    require(result is not None and fields and sites, 'Original field-backed int-result dataflow required')
    holders = {row['owner'] for row in fields.values()}
    require(len(holders) == 1, 'Separate multi-holder qualification required')
    holder, = holders
    holder_casts = [row['constant'] for row in casts if row['name'] == holder]
    handle_casts = [row['constant'] for row in casts if row['name'] == 'java/lang/invoke/MethodHandle']
    require(holder_casts and handle_casts, 'Actual holder and MethodHandle cast provenance required')
    used = set()

    def parameters(value):
        if isinstance(value, dict):
            if set(value) == {'parameter'}:
                used.add(value['parameter'])
            for child in value.values():
                parameters(child)
        elif isinstance(value, list):
            for child in value:
                parameters(child)

    parameters([result, effects])
    return dict(program=program, holder=holder, fields=list(fields.values()), field_constants=list(fields),
                cast_constant=holder_casts[0], handle_cast_constants=list(dict.fromkeys(handle_casts)),
                invoke_sites=[dict(constant=cp, invocation_descriptor=row['member']['descriptor'], invoke_PCs=row['PCs'])
                              for cp, row in sites.items()],
                invoke_PCs=[op['pc'] for op in program if op['opcode'] == 182], return_PC=program[-1]['pc'],
                parameter_count=parameter_count, expected_reference_maps=maps, result_expression=result,
                ordered_call_expressions=effects, used_parameter_locals=sorted(used),
                dropped_parameter_locals=sorted(set(range(parameter_count)) - used), entry_result_descriptor='I')


def qualify(sources, parent, capture):
    fn = types.FunctionType(R.qualify.__code__, dict(R.__dict__, entry_shape=entry_shape, SCHEMA=SCHEMA,
                                                   __file__=__file__), R.qualify.__name__)
    proof = fn(sources, parent, capture)
    proof.update(signature_domains=len(proof['entry_shape']['invoke_sites']), entry_result_descriptor='I',
                 int_result_is_GC_reference=False, ordered_call_expressions_preserved=True,
                 synthetic_reference_result=False)
    proof['inputs'] += [A.artifact(module.__file__) for module in (BASE, R, P, H, P.MIX)]
    for ref in proof['inputs']:
        A.checked(ref)
    return proof


_reserve, RESERVATION_SOURCE_INVERSE = H.project(L.reserve, [], dict(
    qualify=qualify, PROFILE=PROFILE, M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    old = N.read(previous)
    result = _reserve(sources, parent, previous, capture, definition_source, context, capacity=capacity)
    for slot in result['slots']:
        slot['int_reference_dataflow_source'] = slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['int_reference_dataflow_source'] = result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Original reference-flow LF with exact int result after the complete mixed ledger',
                  named_additions=[], new_named_classes=0, new_named_methods=0, new_named_fields=0,
                  reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions', []) == old.get('all_named_additions', []),
            'Every prior named Class identity must remain exact')
    mixed_occupancy(result)
    return result

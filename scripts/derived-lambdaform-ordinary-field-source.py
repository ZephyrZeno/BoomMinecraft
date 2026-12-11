"""Bind original reference/long field LambdaForms, without replacing their Code.

The independent straight-line interpreter discovers CP uses and GC reference
maps. The Rust verifier still owns translation and access checks. Native
virtual targets require a separately qualified complete dispatcher/provider;
Code-less native declarations are not recorded as supplied Java bodies.
"""
from pathlib import Path
import hashlib
import importlib.util
import json
import re
import types
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


P = load('ordinary_field_previous_contract', 'derived-lambdaform-reference-projection-source.py')
L, C, N, A, F, H = P.L, P.C, P.N, P.A, P.F, P.H
require = N.require
PROFILE = P.PROFILE
SCHEMA = 'source_bound_LambdaForm_ordinary_field_dataflow_v1'
mixed_occupancy = P.mixed_occupancy


def descriptor_types(descriptor):
    """Explicit reference/long method domain; J consumes two JVM local slots."""
    match = re.fullmatch(r'\(((?:L[^;()]+;|J)*)\)(L[^;()]+;|J|V)', descriptor)
    require(match is not None, 'Separate descriptor domain qualification required')
    parameters = re.findall(r'L[^;()]+;|J', match[1])
    require(''.join(parameters) == match[1], 'Complete method descriptor required')
    return parameters, match[2]


def entry_shape(raw):
    method = raw.methods[0]
    params, result_type = descriptor_types(method['descriptor'])
    require(method['name'] == 'invoke' and method['access'] == 8 and params and
            all(p == 'Ljava/lang/Object;' for p in params) and result_type == 'Ljava/lang/Object;',
            'Original static all-Object entry and Object result required')
    code = raw.code(method)
    require(code is not None and not code['handlers'] and code['max_locals'] >= len(params),
            'Complete handler-free original Code required')
    program = list(C.I.stream(code['bytes']))
    require(program and program[0]['pc'] == 0 and program[-1]['next'] == len(code['bytes']) and
            all(a['next'] == b['pc'] for a, b in zip(program, program[1:])),
            'Complete contiguous original instruction stream required')
    locals_ = {i: dict(type=p, expression=dict(parameter=i)) for i, p in enumerate(params)}
    stack, maps, statics, calls, casts = [], [], {}, {}, {}
    result = None

    def pop(expected=None):
        require(stack, 'Original operand stack underflow')
        value = stack.pop()
        require(expected is None or value['type'] == expected or
                (expected.startswith('L') and value['type'].startswith('L')),
                'Reference/long operand type mismatch')
        return value

    def constant(op, tag):
        operand = op['operand']
        require(isinstance(operand, dict) and set(operand) == {'Constant'}, 'Exact CP operand required')
        cp = operand['Constant']
        require(type(cp) is int and 0 < cp < len(raw.cp) and raw.cp[cp] is not None and raw.cp[cp][0] == tag,
                'Exact original CP tag required')
        return cp

    for ordinal, op in enumerate(program):
        pc, opcode = op['pc'], op['opcode']
        maps.append(dict(pc=pc, local_slots=sorted(i for i, v in locals_.items() if v['type'].startswith('L')),
                         operand_values=[i for i, v in enumerate(stack) if v['type'].startswith('L')]))
        if opcode in (25, 42, 43, 44, 45, 22, 30, 31, 32, 33):
            index = op['operand']['Local']
            expected = 'J' if opcode in (22, 30, 31, 32, 33) else 'L'
            require(type(index) is int and index in locals_ and locals_[index]['type'].startswith(expected),
                    'Original initialized local of correct category required')
            stack.append(locals_[index])
        elif opcode in (58, 75, 76, 77, 78, 55, 63, 64, 65, 66):
            index = op['operand']['Local']
            is_long = opcode in (55, 63, 64, 65, 66)
            width = 2 if is_long else 1
            require(type(index) is int and 0 <= index and index + width <= code['max_locals'],
                    'Original local store bound required')
            value = pop('J' if is_long else 'Ljava/lang/Object;')
            # A store into either half invalidates a previously occupying long.
            for old in list(locals_):
                old_width = 2 if locals_[old]['type'] == 'J' else 1
                if old < index + width and index < old + old_width:
                    del locals_[old]
            locals_[index] = value
        elif opcode == 192:
            cp = constant(op, 7)
            name = raw.class_name(cp)
            require(not name.startswith('['), 'Separate array-cast qualification required')
            value = pop('Ljava/lang/Object;')
            stack.append(dict(type='L' + name + ';', expression=dict(cast=name, value=value['expression'])))
            casts[cp] = dict(constant=cp, name=name)
        elif opcode == 178:
            cp = constant(op, 9)
            field = raw.member(cp)
            require(re.fullmatch(r'L[^;]+;', field['descriptor']) is not None, 'Reference static read required')
            statics.setdefault(cp, dict(constant=cp, **field))
            stack.append(dict(type=field['descriptor'], expression=dict(static_field_constant=cp)))
        elif opcode in (184, 182):
            cp = constant(op, 10)
            member = raw.member(cp)
            require(member['interface'] is False and member['name'] not in ('<init>', '<clinit>', 'invokeBasic', 'invokeExact', 'invoke'),
                    'Ordinary non-interface non-polymorphic invocation required')
            parameters, returns = descriptor_types(member['descriptor'])
            arguments = [pop(t) for t in reversed(parameters)][::-1]
            receiver = pop('L' + member['owner'] + ';') if opcode == 182 else None
            if receiver is not None:
                require(receiver['type'] == 'L' + member['owner'] + ';', 'Exact source receiver cast required')
            row = calls.setdefault(cp, dict(constant=cp, opcode=opcode, member=member, PCs=[]))
            require(row['opcode'] == opcode, 'One CP cannot mix static and virtual access')
            row['PCs'].append(pc)
            if returns != 'V':
                stack.append(dict(type=returns, expression=dict(call_constant=cp,
                    receiver=None if receiver is None else receiver['expression'], arguments=[a['expression'] for a in arguments])))
        elif opcode == 176:
            result = pop('Ljava/lang/Object;')['expression']
            require(not stack and ordinal == len(program) - 1, 'One terminal Object return required')
        else:
            raise ValueError('Separate opcode qualification required: ' + str(opcode) + ' at PC ' + str(pc))
        require(sum(2 if v['type'] == 'J' else 1 for v in stack) <= code['max_stack'], 'Original JVM stack-slot bound exceeded')
    require(result is not None and statics and any(c['opcode'] == 182 for c in calls.values()),
            'Original static reference read and ordinary virtual field operation required')
    return dict(program=program, parameter_count=len(params), static_fields=list(statics.values()),
                calls=list(calls.values()), casts=list(casts.values()), expected_reference_maps=maps,
                result_expression=result, return_PC=program[-1]['pc'], category2_locals_are_not_roots=True)


def qualify(sources, parent, capture):
    request = N.read(capture)
    require(request['available'] and request['complete_original_arguments_observed'] and request['parent_build'] == parent,
            'Complete exact-parent hidden definition request required')
    blob = N.checked(request['classfile']).read_bytes()
    raw = C.I.Source(blob)
    name, methods = F.original_methods(blob)
    require(blob[:8] == bytes.fromhex('cafebabe00000041') and name == raw.name == request['name']['text'] == 'java/lang/invoke/LambdaForm$MH'
            and raw.access == 0x30 and raw.parent == 'java/lang/Object' and not raw.interfaces, 'Original Java21 LF declaration required')
    require(not any(k in ('InnerClasses', 'EnclosingMethod', 'NestHost', 'NestMembers') for k, _ in raw.attrs), 'Separate nest qualification required')
    require(raw.fields == [dict(name='_D_0', descriptor='Ljava/lang/invoke/LambdaForm;', access=24, constant_value=None)],
            'One original ClassData field required')
    N.static_entry_pair(methods)
    shape = entry_shape(raw)
    initializer = list(C.I.stream(raw.code(raw.methods[1])['bytes']))
    require([o['opcode'] for o in initializer] in ([18, 184, 192, 179, 177], [19, 184, 192, 179, 177]),
            'Complete original ClassData initializer required')
    cp = lambda i: initializer[i]['operand']['Constant']
    require(raw.class_name(cp(0)) == raw.name and raw.member(cp(1)) == dict(owner='java/lang/invoke/MethodHandles', name='classData',
            descriptor='(Ljava/lang/Class;)Ljava/lang/Object;', interface=False) and raw.class_name(cp(2)) == 'java/lang/invoke/LambdaForm'
            and raw.member(cp(3)) == dict(owner=raw.name, name='_D_0', descriptor='Ljava/lang/invoke/LambdaForm;'),
            'Original self/ClassData/cast/store initializer operands required')
    require(request['offset'] == 0 and request['length'] == len(blob) and 0 < len(blob) <= 1048576 and request['initialize'] == 1
            and request['definition_flags'] == 10 and request['lookup_class']['represented_type_id'] == 4925
            and request['lookup_class']['loader_index'] == request['lookup_class']['module_index'] == 0
            and request['loader_argument']['oop'] == request['protection_domain']['oop'] == 0
            and request['class_data']['oop'] and request['class_data']['type_id'] == 4925,
            'Exact initialized bootstrap LambdaForm/ClassData domain required')
    # The runtime-layout directory contains instance fields only. Original
    # static identities belong to the complete Unsafe declaration catalogue.
    index = sources.summary['unsafe_fields']['index']
    inputs = [capture, request['classfile'], index, A.artifact(__file__), *[A.artifact(m.__file__) for m in (P, L, C, N, A, F, H, C.I, C.S)]]
    statics, calls = [], []
    wanted = {}
    for field in shape['static_fields']:
        holder = sources.lookup('bootstrap', field['owner'])
        require(holder is not None and holder['origin']['source_id'] == 'jdk:java.base', 'Original bootstrap static holder required')
        original = sources.raw(holder)
        matches = [(i, f) for i, f in enumerate(original.fields) if (f['name'], f['descriptor']) == (field['name'], field['descriptor'])]
        require(len(matches) == 1, 'Unique original static declaration required')
        slot, declaration = matches[0]
        require(declaration['access'] & 8 and not declaration['access'] & 2 and
                (declaration['access'] & 1 and original.access & 1 or field['owner'].rpartition('/')[0] == 'java/lang/invoke'),
                'Accessible original static field required')
        wanted[holder['id'], slot] = dict(field, holder=holder['id'], declared_slot=slot, access=declaration['access'],
            original_Class_SHA256=holder['origin']['sha256'], storage_symbol=f'boom_s{holder["id"]}_{slot}',
            Class_state_symbol=f'boom_class{holder["id"]}', same_runtime_package_access=field['owner'].rpartition('/')[0] == 'java/lang/invoke')
        _, backing = A.original_class(sources.summary, holder)
        inputs += backing
    with zipfile.ZipFile(A.checked(index)) as archive:
        mappings = {(r['class_id'], r['field_index']): r for line in archive.open('fields.jsonl')
                    if ((r := json.loads(line))['class_id'], r['field_index']) in wanted}
    require(set(mappings) == set(wanted), 'Complete original static metadata coverage required')
    for key, row in wanted.items():
        mapping = mappings[key]
        require(mapping['reference'] and mapping['storage_bytes'] == 8 and mapping['name'] == row['name'] and
                mapping['descriptor'] == row['descriptor'] and mapping['access'] == row['access'] and
                mapping['class_sha256'] == row['original_Class_SHA256'], 'Original reference declaration catalogue required')
        statics.append(dict(row, field_id=mapping['id'], original_mapping=mapping))
    all_calls = shape['calls'] + [dict(constant=cp(1), opcode=184, member=raw.member(cp(1)), PCs=[initializer[1]['pc']], initializer=True)]
    for call in all_calls:
        member = call['member']
        holder = sources.lookup('bootstrap', member['owner'])
        require(holder is not None and holder['origin']['source_id'] == 'jdk:java.base', 'Original bootstrap method holder required')
        original = sources.raw(holder)
        matches = [(i, m) for i, m in enumerate(original.methods) if (m['name'], m['descriptor']) == (member['name'], member['descriptor'])]
        require(len(matches) == 1, 'Unique original method declaration required')
        slot, declaration = matches[0]
        uid = holder['method_ids'][slot]
        code = original.code(declaration)
        if call['opcode'] == 184:
            require(declaration['access'] & 8 and not declaration['access'] & (2 | 0x500) and code is not None,
                    'Concrete accessible original static Code required')
            require(declaration['access'] & 1 or member['owner'].rpartition('/')[0] == 'java/lang/invoke', 'Original runtime package access required')
        else:
            require(original.access & 0x11 == 0x11 and declaration['access'] & (1 | 2 | 8 | 0x100 | 0x400) == 0x101 and code is None,
                    'This ordinary virtual domain requires a public native on an original public final holder')
        calls.append(dict(call, holder=holder['id'], declared_slot=slot, method_uid=uid, access=declaration['access'],
            Code_bytes=None if code is None else len(code['bytes']), code_sha256=None if code is None else hashlib.sha256(code['bytes']).hexdigest(),
            original_Class_SHA256=holder['origin']['sha256'], native_provider_required=code is None,
            Java_body_required=code is not None, complete_receiver_domain_is_final_holder=call['opcode'] == 182))
        _, backing = A.original_class(sources.summary, holder)
        inputs += backing
    for ref in inputs:
        A.checked(ref)
    return dict(verified=True, schema=SCHEMA, parent_build=parent, capture=capture, class_file=request['classfile'], profile=PROFILE,
        raw_class_name=raw.name, definition_flags=10, initialize=1, lookup_type=4925, class_data_type=4925, entry_shape=shape,
        static_field_bindings=statics, method_bindings=calls, self_class_constant=cp(0), classdata_constant=cp(1), static_field_constant=cp(3),
        original_initializer_program=initializer, entry_Code_SHA256=hashlib.sha256(raw.code(raw.methods[0])['bytes']).hexdigest(),
        initializer_Code_SHA256=hashlib.sha256(raw.code(raw.methods[1])['bytes']).hexdigest(), inputs=inputs,
        captured_oops_not_runtime_constants=True, native_provider_admission_remains_separate=True, Native_or_JVM_executed=False, full_game_ready=False)


_reserve, RESERVATION_SOURCE_INVERSE = H.project(L.reserve, [], dict(qualify=qualify, PROFILE=PROFILE,
    M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources, parent, previous, capture, definition_source, context, *, capacity=8):
    old = N.read(previous)
    result = _reserve(sources, parent, previous, capture, definition_source, context, capacity=capacity)
    for slot in result['slots']:
        slot['ordinary_field_dataflow_source'] = slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['ordinary_field_dataflow_source'] = result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Complete original ordinary field LF after the whole mixed ledger', named_additions=[], new_named_classes=0,
                  new_named_methods=0, new_named_fields=0, reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions', []) == old.get('all_named_additions', []), 'Every prior named identity must remain exact')
    mixed_occupancy(result)
    return result

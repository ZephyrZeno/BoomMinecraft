"""Validate and reserve captured field-backed and DMH LambdaForms on the clean image."""
from pathlib import Path
import importlib.util
from types import SimpleNamespace


def load(name):
    spec = importlib.util.spec_from_file_location('getter_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTE = load('lookup-request-preflight-source')
DIRECT = load('lookup-direct-definition-source')
FIELD = ROUTE.FIELD
BASE = load('generated-reference-void-prepare')
H = FIELD.H
require = ROUTE.require
OBJECT = 'Ljava/lang/Object;'
HANDLE = 'java/lang/invoke/DirectMethodHandle'
UNSAFE = 'jdk/internal/misc/Unsafe'


def getter(shape):
    """Check the data and control dependencies of a static reference field access."""
    require(shape['parameter_count'] == 1 and len(shape['static_fields']) == 1
            and len(shape['calls']) in (4, 5) and shape['category2_locals_are_not_roots'],
            'Expected a unary field getter')
    field = shape['static_fields'][0]
    require((field['owner'], field['name'], field['descriptor']) == (
                'java/lang/invoke/MethodHandleStatics', 'UNSAFE', 'L' + UNSAFE + ';'),
            'The receiver must use the original MethodHandleStatics.UNSAFE')
    calls = shape['calls']
    signatures = [(HANDLE, 'staticBase', f'({OBJECT}){OBJECT}', 184),
                  (HANDLE, 'staticOffset', f'({OBJECT})J', 184)]
    initializes = len(calls) == 5
    if initializes:
        signatures.append((HANDLE, 'ensureInitialized', f'({OBJECT})V', 184))
    signatures.extend([(UNSAFE, 'getReference', f'({OBJECT}J){OBJECT}', 182),
                       (HANDLE, 'checkCast', f'({OBJECT}{OBJECT}){OBJECT}', 184)])
    pcs = []
    for row, (owner, name, descriptor, opcode) in zip(calls, signatures, strict=True):
        require(row['member'] == dict(owner=owner, name=name, descriptor=descriptor, interface=False)
                and row['opcode'] == opcode and len(row['PCs']) == 1,
                'Expected one original call for each field getter operation')
        pcs.append(row['PCs'][0])
    require(pcs == sorted(set(pcs)) and pcs[-1] < shape['return_PC']
            and pcs == [op['pc'] for op in shape['program'] if op['opcode'] in (182, 184)],
            'All original getter calls must precede the return in bytecode order')
    by_pc = {row['pc']: row for row in shape['program']}
    for row, pc in zip(calls, pcs, strict=True):
        instruction = by_pc.get(pc)
        require(instruction and instruction['opcode'] == row['opcode']
                and instruction['operand'] == dict(Constant=row['constant']), 'Original call operands changed')
    # ensureInitialized returns void, so it has no node in the result expression.
    if initializes:
        before = [op for op in shape['program'] if op['pc'] < pcs[2]]
        require(before and before[-1]['next'] == pcs[2] and before[-1]['opcode'] in (25, 42)
                and before[-1]['operand'] == dict(Local=0)
                and all(op['opcode'] not in (55, 58, 63, 64, 65, 66, 75, 76, 77, 78)
                        or op['operand']['Local'] != 0 for op in before),
                'Initialization must use the unmodified MethodHandle parameter')
    handle = dict(parameter=0)

    def call(i, arguments, receiver=None):
        return dict(call_constant=calls[i]['constant'], arguments=arguments, receiver=receiver)

    receiver = dict(cast=UNSAFE, value=dict(static_field_constant=field['constant']))
    value = call(-2, [call(0, [handle]), call(1, [handle])], receiver)
    require(shape['result_expression'] == call(-1, [handle, value]),
            'Wrong field base, long offset, receiver or checked reference result')
    return dict(original_call_PCs=pcs, field_constant=field['constant'], return_PC=shape['return_PC'])


def reserve(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('field', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


def reserve_special(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('special', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


reserve_special_double = reserve_special


def reserve_bound_double(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('bound_double', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


def reserve_bound_long(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('bound_long', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


def reserve_reference_double(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('reference_double', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


def reserve_long(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('long', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


def reserve_typed(io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    return _reserve('typed', io, sources, context, preflight_ref, proof_ref, binding, view, capacity=capacity)


TYPED_RESERVATIONS = {'bound_double': reserve_bound_double, 'reference_double': reserve_reference_double,
                      'bound_long': reserve_bound_long, 'long': reserve_long, 'typed': reserve_typed}


def typed_signature(family, descriptor):
    """Keep each typed entry in its own descriptor domain."""
    require(family in TYPED_RESERVATIONS, 'Unknown typed handle family')
    if family == 'bound_long':
        if ROUTE.BOUND.has_long_argument(descriptor):
            args, result = ROUTE.BOUND.LONG_FLOW.signature(descriptor)
            require(args[0] == OBJECT, 'Expected the bound handle as the first argument')
            return args, result
        return ROUTE.BOUND.long_signature(descriptor)
    if family == 'long':
        args, result = ROUTE.F.signature(descriptor)
        require(args[0] == OBJECT, 'Expected a reference receiver for the long MH entry')
        return args, result
    args, result = ROUTE.TYPED.signature(descriptor, allow_double=family != 'typed')
    require(args[0] == OBJECT and (('D' in args or result == 'D') == (family != 'typed')),
            'The handle receiver and descriptor must match the source family')
    return args, result


def check_typed_definition(family, proof):
    """Validate the owner and every signature, including non-terminal calls."""
    require(family in TYPED_RESERVATIONS, 'Unknown typed handle family')
    reader = ROUTE.FAMILIES[family]
    owner = reader.BOUND if family in ('bound_double', 'bound_long') else ROUTE.TYPED.OWNER
    shape = proof['entry_shape']
    args, result = typed_signature(family, '(' + ''.join(shape['parameter_descriptors'])
                                   + ')' + shape['entry_result_descriptor'])
    require(proof['raw_class_name'] == owner and proof['schema'] == ROUTE.proof_schema(family, shape)
            and proof['entry_result_descriptor'] == result and shape['parameter_descriptors'] == args
            and shape['invoke_sites'], 'Expected the original typed declaration and invocation sites')
    if family == 'bound_long' and 'J' in args:
        require(proof.get('category2_slots_source_checked') is True
                and proof.get('long_values_are_GC_references') is False
                and shape.get('long_values_are_GC_references') is False
                and shape.get('category2_TOP_loads_forbidden') is True,
                'Expected a checked bound long argument and exact reference maps')
        for site in shape['invoke_sites']:
            reader.LONG_FLOW.signature(site['invocation_descriptor'], allow_zero_user=True)
        return shape
    if family == 'long':
        signatures = [reader.signature(site['invocation_descriptor'], allow_zero_user=True)
                      for site in shape['invoke_sites']]
        require(('J' in args or result == 'J' or any('J' in params or ret == 'J' for params, ret in signatures))
                and proof.get('category2_slots_source_checked') is True
                and proof.get('long_values_are_GC_references') is False
                and shape.get('long_values_are_GC_references') is False
                and shape.get('category2_TOP_loads_forbidden') is True,
                'Expected an original long value and checked category-2 reference maps')
        return shape
    for site in shape['invoke_sites']:
        if family == 'bound_long':
            reader.long_signature(site['invocation_descriptor'], allow_zero_user=True)
        else:
            reader.signature(site['invocation_descriptor'], allow_zero_user=True, allow_double=family != 'typed')
    return shape


def _reserve(family, io, sources, context, preflight_ref, proof_ref, binding, view, *, capacity=8):
    """Assign new identities only after validating the observation and the retained kernel."""
    target, previous = context['actual_parent_ref'], context['namespace_ref']
    preflight = io.read(preflight_ref)
    proof = io.read(proof_ref)
    reader = ROUTE.FAMILIES[family]
    if family == 'field':
        label, scope = 'ordinary_field_dataflow_source', 'Original static reference getter'
    elif family in TYPED_RESERVATIONS:
        check_typed_definition(family, proof)
        label, scope = {
            'long': ('typed_reference_dataflow_source', 'Original MH composition using long'),
            'typed': ('typed_reference_dataflow_source', 'Original MH composition using Object and int'),
            'reference_double': ('typed_reference_dataflow_source', 'Original MH composition using double'),
            'bound_double': ('typed_bound_dataflow_source', 'Original BMH entry using double'),
            'bound_long': ('typed_bound_dataflow_source', 'Original BMH entry using long'),
        }[family]
    else:
        require(family == 'special' and reader.wide_proof(proof),
                'Expected a DMH special request with a long or double argument or result')
        label, scope = 'special_entry_source', 'Original DMH special entry with a long or double argument or result'
    require(preflight['verified'] and preflight['proof'] == proof and preflight['family'] == family
            and preflight['selected_target'] == target and not preflight['clean_class_bytes_claimed']
            and not preflight['linked'] and not preflight['compiled'], 'Verified matching observation required')
    for ref in preflight['inputs']:
        io.checked(ref)
    capture = proof['capture']
    request = io.read(capture)
    observed = request['parent_build']
    require(binding['verified'] and binding['namespace'] == previous and binding['actual_build'] == target
            and binding['actual_PE'] == context['current_PE'] and binding['installed_templates'] ==
            len(context['namespace']['templates']) < binding['template_limit']
            and binding['installed_slots'] == len(context['namespace']['all_slots'])
            and type(capacity) is int and 0 < capacity <= binding['slot_limit'] - binding['installed_slots'],
            'Wrong definition bank or invalid reservation')
    require(proof['verified'] and proof['parent_build'] == preflight['observed_build'] == observed
            and proof['schema'] == ROUTE.proof_schema(family, proof.get('entry_shape')),
            'Source proof must match the observed definition')
    direct = 'direct_observations' in preflight
    if direct:
        require(preflight['selected_PE'] == context['current_PE'] and observed == target,
                'The observed server must be the selected executable')
        DIRECT.definition(io, preflight, target, capture, family)
    else:
        diagnostic = io.read(observed)
        receipt = io.read(request['actual_observation_proof'])
        require(observed != target and diagnostic['clean_actual'] == target
                and diagnostic['clean_PE'] == context['current_PE'] and diagnostic['diagnostic_kernel_after_error_only']
                and receipt['verified'] and receipt['target_build'] == target and receipt['actual_build'] == observed
                and diagnostic['namespace'] == previous and diagnostic['Original_Game_Main_call_preserved']
                and receipt['actual_PE'] != context['current_PE'],
                'The diagnostic must preserve the selected entry and namespace')
    if family == 'field':
        getter(proof['entry_shape'])

    def qualify(actual_sources, parent, ref):
        require(parent == target and ref == capture, 'Different definition request')
        return reader.qualify(actual_sources, observed, ref)

    def entry(build):
        if direct:
            return build['Original_Game_Main_call_preserved'] and build['namespace'] == previous
        ROUTE.GROUPS.K.REQUEST.preserved_entry(io, target, build, diagnostic, receipt)
        return True

    # Both observation paths allocate slots on the selected server.
    allocate, inverse = H.project(reader.L.reserve, [
        ("build['Original_Game_Main_call_preserved']", 'entry(build)'),
        ("len(old['templates'])<64", "len(old['templates'])<NATIVE_TEMPLATE_LIMIT")],
        dict(qualify=qualify, PROFILE=reader.PROFILE, M=SimpleNamespace(occupancy=reader.mixed_occupancy),
             entry=entry, NATIVE_TEMPLATE_LIMIT=binding['template_limit']))
    result = allocate(sources, target, previous, capture, proof_ref, view, capacity=capacity)
    for item in [*result['slots'], result['templates'][-1]]:
        item[label] = item.pop('leaf_integer_getter_source')
    result.pop('named_holder_origin', None)
    result.update(scope=scope, named_additions=[], new_named_classes=0,
                  new_named_methods=0, new_named_fields=0, native_capacity_binding=binding,
                  native_capacity_reservation_Source_inverse=inverse, source_families=[family])
    old = context['namespace']
    require(result['templates'][:-1] == old['templates'] and result['all_slots'][:-capacity] == old['all_slots']
            and result['all_normal_additions'] == old['all_normal_additions']
            and result['all_named_additions'] == old['all_named_additions'],
            'Existing identities must remain unchanged')
    reader.mixed_occupancy(result)
    return result


def static_dependencies(proof, selection):
    """Require the original Java entries and bodies for all ordinary static calls."""
    results = []
    for row in proof['method_bindings']:
        if row['native_provider_required']:
            require(row['opcode'] == 182 and row['member']['owner'] == UNSAFE
                    and row['member']['name'] == 'getReference' and row['code_sha256'] is None,
                    'Unexpected native call')
            continue
        uid = row['method_uid']
        method = selection['selected_methods'].get(str(uid))
        member = row['member']
        require(row['opcode'] == 184 and row['Java_body_required'] and method == dict(
            class_id=row['holder'], name=member['name'], descriptor=member['descriptor'],
            code_sha256=row['code_sha256'], source_sha256=row['original_Class_SHA256']),
            'Selected Java method differs from the original static call')
        exports = [f'boom_m{uid}', f'boom_m{uid}_body']
        code = selection['selected_function_sha256']
        require(all(symbol in code for symbol in exports), 'Missing selected static entry or body')
        results.append(dict(method_uid=uid, code_sha256=row['code_sha256'], normal_entry_provided=True,
                            normal_body_provided=True, original_member=row,
                            compiled_original_functions={name: code[name] for name in exports}))
    return results

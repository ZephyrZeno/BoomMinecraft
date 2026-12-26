"""Verify static and private receiver-bound lambda batches before runtime admission."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'static_consumer_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = _load('normal-lambda-mixed-after-named-runtime-source')
Q = _load('normal-lambda-mixed-class-queries-source')
require = M.require


def _supported(plan):
    if 'host_initializer' in plan:
        return M.STATIC.F.OLD.F.interface_initializer_callback(plan)
    if M.STATIC.F.OLD.F.CLOCK.domain(plan):
        return True
    if plan['interface']['name'] == 'java/util/concurrent/ThreadFactory':
        return M.STATIC.F.OLD.F.thread_factory(plan)
    if plan['interface']['name'] == 'java/util/function/IntFunction':
        return M.STATIC.F.OLD.F.int_function(plan)
    if plan['captures']:
        return False
    if plan['interface']['name'] == 'java/security/PrivilegedAction':
        return M.STATIC.F.OLD.F.privileged_action(plan)
    if plan['interface']['name'] == 'java/util/function/Consumer':
        # A Consumer may narrow its argument, but its erased and concrete returns must both be void.
        if not M.STATIC.F.OLD.F.reference_consumer(plan):
            return False
        target, member = plan['implementation'], plan['implementation_member']
        return (member['access'] & 0x508 == 8 and target.get('name') is not None
                and member.get('name') == target['name'] and member['owner'] == target['owner'])
    if plan['interface']['name'] == 'java/util/function/ToIntFunction':
        return M.STATIC.F.OLD.F.reference_to_int(plan)
    if plan['interface']['name'] == 'java/util/function/LongUnaryOperator':
        return M.STATIC.F.OLD.F.long_unary(plan)
    if plan['interface']['name'] == 'java/lang/Thread$UncaughtExceptionHandler':
        return M.STATIC.F.OLD.F.thread_handler(plan)
    return plan['rule'] == M.C.RULE


def _static(plan):
    return _supported(plan) and plan['implementation']['reference_kind'] == 6


def _bound(plan):
    """Only admit a private REF5 declared by the lookup class with an exact captured receiver."""
    if not M.domain(plan) or plan['rule'] != M.PRIVATE.F.RULE:
        return False
    receiver = 'L' + plan['host']['name'] + ';'
    args, result = M.C.P.signature(plan['implementation']['descriptor'])
    captures = plan['captures']
    return (captures[:1] == [receiver] and plan['invocation'].get('receiver_source') == 'capture0'
            and plan['implementation_arguments'] == [receiver, *args]
            and plan['implementation_arguments'][:len(captures)] == captures
            and len(captures) + len(plan['sam_arguments']) == 1 + len(args)
            and result == plan['implementation_result'])


def _reference(plan):
    """Reference-only static or receiver-bound factories, including shared constants."""
    if not M.domain(plan):
        return False
    impl, member = plan['implementation'], plan['implementation_member']
    args, result = M.C.P.signature(impl['descriptor'])
    captures = plan['captures']
    if impl['reference_kind'] == 5:
        return _bound(plan)
    return (impl['reference_kind'] == 6 and member['access'] & 0x508 == 8
            and (member['owner'], member['name'], member['descriptor'])
            == (impl['owner'], impl['name'], impl['descriptor'])
            and args == plan['implementation_arguments'] == captures + plan['instantiated_arguments']
            and all(M.C.reference(t) for t in [*args, result])
            and result == plan['implementation_result'])


def check_reference_tail(records, old, new):
    return _tail(records, old, new, _reference)


def check_tail(records, old, new):
    return _tail(records, old, new, _static)


def check_bound_tail(records, old, new):
    return _tail(records, old, new, _bound)


def _tail(records, old, new, supported):
    """Allocate a constructor, factory and erased SAM per site, preserving every existing ID."""
    count = len(records)
    fields = [field for record in records for field in record['layout']['fields']]
    first = old['field_capacity']
    refs = sum(field['reference'] for field in fields)
    require(count and new['new_capture_fields'] == len(fields) and new['new_reference_fields'] == refs
            and new['new_scalar_fields'] == len(fields) - refs
            and [f.get('id') for f in fields] == list(range(first, first + len(fields))),
            'Expected contiguous capture fields with exact reference and scalar counts')
    for key, added in (('type_capacity', count), ('method_capacity', 3 * count), ('field_capacity', len(fields))):
        require(new['old_' + key] == old[key] and new[key] == old[key] + added,
                'Original namespace mismatch for ' + key)
    labels, names = set(), set()
    for index, record in enumerate(records):
        plan = record['contract']
        cid = old['type_capacity'] + index
        start = old['method_capacity'] + index * 3
        label = f"boom_batch_call_{plan['host']['class_id']}_{plan['constant']}_186"
        params = '(' + ''.join(plan['captures']) + ')'
        require(supported(plan) and record['type_id'] == record['class_id'] == cid
                and plan['factory_descriptor'] == params + 'L' + plan['interface']['name'] + ';'
                and plan['binding_label'] == label and label not in labels and plan['generated_name'] not in names,
                'Invalid factory or duplicate identity')
        labels.add(label)
        names.add(plan['generated_name'])
        require([(m['class_id'], m['id'], m['name'], m['descriptor']) for m in record['methods']] == [
            (cid, start, '<init>', params + 'V'),
            (cid, start + 1, '$capture', plan['factory_descriptor']),
            (cid, start + 2, plan['sam_name'], plan['sam_descriptor'])],
            'Unexpected generated class, method range or erased signature')
        M.member_layout(record)
    return [g['type_id'] for g in records]


def check_archive_tail(sources, prefix, old, new):
    return _archive_tail(sources, prefix, old, new, check_tail)


def check_reference_archive_tail(sources, prefix, old, new):
    return _archive_tail(sources, prefix, old, new, check_reference_tail)


def check_bound_archive_tail(sources, prefix, old, new):
    return _archive_tail(sources, prefix, old, new, check_bound_tail)


def _archive_tail(sources, prefix, old, new, validate):
    M._source_domain(sources, prefix, old)
    M.validate_lineage(prefix, old, new)
    records = new['new_normal_additions']
    ids = validate(records, old, new)
    end = M._validate_records(sources, records, old)
    require(end == (new['type_capacity'], new['method_capacity'], new['field_capacity']),
            'Incomplete generated class tail')
    return ids


def check_bindings(record, bindings, normal):
    plan = record['contract']
    require(_static(plan) and plan['implementation_member']['access'] & 8, 'Static implementation required')
    if plan['interface']['name'] == 'java/util/function/IntFunction':
        M.member_layout(record)
        ids = normal['per_record'][str(record['type_id'])]['type_ids']
        if M.STATIC.F.OLD.F.reference_int_function(plan):
            result = plan['implementation_result']
            require(all(type(ids.get(d)) is int and ids[d] >= 0 for d in (result, 'I'))
                    and ids['I'] != ids[result] and ids['I'] not in bindings.values()
                    and bindings.get(result[1:-1], ids[result]) == ids[result],
                    'Invalid original IntFunction argument or result type')
            if plan['captures']:
                # A field descriptor need not occur in a CONSTANT_Class entry.
                # Keep repeated occurrences in the order used by the static call.
                original = {(c['name'], c['type_id']) for c in normal['original_classes']}
                descriptors = [*plan['captures'], result]
                constraints = plan.get('reference_loader_constraints', [])
                require(len(constraints) == len(descriptors), 'Missing IntFunction loader constraint')
                for desc, constraint in zip(descriptors, constraints, strict=True):
                    ident = ids.get(desc)
                    require(type(ident) is int and ident >= 0 and ident != ids['I']
                            and (desc[1:-1], ident) in original and bindings.get(desc[1:-1], ident) == ident
                            and constraint['descriptor'] == desc
                            and type(constraint['host_type_id']) is type(constraint['declaring_loader_type_id']) is int
                            and constraint['host_type_id'] == constraint['declaring_loader_type_id'] == ident,
                            'Different original IntFunction capture or result class')
            return _bindings(record, bindings, normal)
        if plan['captures']:
            element = plan['implementation_result']
            array = '[' + element
        else:
            array = plan['implementation_result']
            element = array[1:]
        arrays = [t for t in normal['original_array_types'] if t['name'] == array]
        require(all(type(ids.get(d)) is int and ids[d] >= 0 for d in (array, element, 'I'))
                and len({ids[array], ids[element], ids['I']}) == 3
                and len(arrays) == 1 and arrays[0]['kind'] == 3 and arrays[0]['id'] == ids[array]
                and arrays[0].get('parent_component') == ids[element],
                'Array differs from original component or int argument type')
    return _bindings(record, bindings, normal)


def check_reference_bindings(record, bindings, normal):
    plan = record['contract']
    require(_reference(plan), 'Expected a reference-only lambda target')
    M.member_layout(record)
    types = normal['per_record'][str(record['type_id'])]['type_ids']
    for capture in plan['captures']:
        ident = types.get(capture)
        require(type(ident) is int and ident >= 0, 'Missing original capture type')
        if capture == 'L' + plan['host']['name'] + ';':
            require(ident == plan['host']['class_id'], 'Capture owner differs from lookup class')
    return _bindings(record, bindings, normal)


def check_bound_bindings(record, bindings, normal):
    plan = record['contract']
    require(_bound(plan), 'Private virtual target with captured lookup receiver required')
    M.member_layout(record)
    proof = normal['per_record'][str(record['type_id'])]
    require(proof['type_ids'].get(plan['captures'][0]) == plan['host']['class_id'],
            'Capture type differs from original lookup class')
    return _bindings(record, bindings, normal)


def _unbox_class(plan, proof, normal):
    """Resolve the generated invokevirtual against the original bootstrap Boolean class."""
    require(M.STATIC.F.OLD.F.boolean_result(plan), 'Expected the original boxed predicate')
    member = plan['result_unbox']
    cid = member.get('class_id')
    require(type(cid) is int and cid >= 0 and cid == proof['type_ids'].get('Ljava/lang/Boolean;'),
            'Boolean result and unboxing owner differ')
    candidates = [item for item in normal['original_classes']
                  if item['type_id'] == cid and item['name'] == member['owner']]
    require(len(candidates) == 1, 'Unique original Boolean class required')
    cls = candidates[0]
    origin = cls['origin']
    require((origin['loader'], origin['source_id']) == ('bootstrap', 'jdk:java.base')
            and not origin.get('generated') and
            cls['class_file']['digest']['sha256'] == origin['sha256'] == member['class_sha256'],
            'Unboxing class differs from the original java.base class')
    raw = M.C.I.Source(M.C.S.checked(cls['class_file']).read_bytes())
    first, count = cls['current_method_UID_range']
    index = member['method'] - first
    require(raw.name == member['owner'] and raw.access & 0x211 == 0x11
            and len(raw.methods) == count and 0 <= index < count, 'Invalid final Boolean or method index')
    method = raw.methods[index]
    require((method['name'], method['descriptor'], method['access']) ==
            (member['name'], member['descriptor'], member['access']), 'Unboxing declaration changed')
    body = raw.code(method)
    require(body and sha256(body['bytes']).hexdigest() == member['code_sha256'], 'Unboxing Code changed')
    return cid


def _bindings(record, bindings, normal):
    """Compare all CONSTANT_Class entries to the owners and casts required by the generated Code."""
    cid, plan = record['type_id'], record['contract']
    proof = normal['per_record'][str(cid)]
    host = plan['host']
    member = plan['implementation_member']
    require(member['owner'] == plan['implementation']['owner']
            and proof['host_type_id'] == host['class_id']
            and proof['interface_type_id'] == plan['interface']['class_id']
            and proof['type_ids']['Ljava/lang/Object;'] == record['object_constructor']['class_id'],
            'Different original host, interface, Object or implementation')
    expected = {}

    def add(name, ident):
        require(type(ident) is int and ident >= 0 and expected.setdefault(name, ident) == ident,
                'Conflicting constant pool Class identity')

    add(plan['generated_name'], cid)
    add('java/lang/Object', record['object_constructor']['class_id'])
    add(plan['interface']['name'], plan['interface']['class_id'])
    add(member['owner'], member['class_id'])
    if 'result_unbox' in plan or plan.get('rule') == M.STATIC.F.OLD.F.BOOLEAN_RULE:
        add('java/lang/Boolean', _unbox_class(plan, proof, normal))
    if member['owner'] == host['name']:
        require(member['class_id'] == host['class_id'], 'Original lookup host identity changed')
    casts = list(zip(plan['sam_arguments'], plan['instantiated_arguments'], strict=True))
    # REF_newInvokeSpecial returns the retained allocation. Widening that
    # reference to the SAM result emits no checkcast or CONSTANT_Class.
    if plan['implementation'].get('reference_kind') != 8:
        casts.append((plan['implementation_result'], plan['instantiated_result']))
    for declared, actual in casts:
        if declared == actual or not M.C.reference(actual):
            continue
        target = proof['type_ids'].get(actual)
        if actual.startswith('['):
            arrays = [r for r in normal['original_array_types'] if r['name'] == actual and r['id'] == target]
            require(len(arrays) == 1 and arrays[0]['kind'] == 3, 'Missing original array cast type')
            name = actual
        else:
            require(actual.endswith(';'), 'Invalid reference descriptor')
            name = actual[1:-1]
        add(name, target)
    require(len(set(expected.values())) == len(expected) and bindings == expected,
            'Factory Class constants differ from the original owners or casts')
    return expected


def queries(sources, prefix, old, new, proof, units):
    check_archive_tail(sources, prefix, old, new)
    return Q.project_units(new, proof, sources.summary['class_literals']['index'], units,
                           sources=sources, prefix=prefix, prior=old)

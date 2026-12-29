"""Verify the generated class and constant-pool identities of mixed callback batches."""
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAPTURED = _load('original-captured-factories')
M = CAPTURED.PROFILE
FUNCTION = _load('normal-lambda-function-declarations')
CONSUMERS = M.private_module(_load('original-static-lambda-consumers'), M=M)
require = M.require


def _interface(plan):
    """Only bind a captured receiver with the exact original interface identity."""
    if not CAPTURED.interface(plan):
        return False
    handle, call = plan['implementation'], plan['invocation']
    owner = 'L' + handle['owner'] + ';'
    declared, result = M.C.P.signature(handle['descriptor'])
    return (plan['captures'][:1] == [owner]
            and plan['implementation_arguments'] == call['effective_arguments'] == [owner, *declared]
            and call['declared_arguments'] == declared and plan['implementation_result'] == result
            and plan['implementation_arguments'][:len(plan['captures'])] == plan['captures']
            and len(plan['captures']) + len(plan['sam_arguments']) == 1 + len(declared))


def _static_object_argument(plan):
    """A reference cast at the SAM boundary can precede a static call accepting Object."""
    if plan.get('rule') != M.STATIC.F.OLD.F.H.MODULE.RULE or not M.domain(plan):
        return False
    impl, member = plan['implementation'], plan['implementation_member']
    args, result = M.C.P.signature(impl['descriptor'])
    obj = 'Ljava/lang/Object;'
    return (impl['reference_kind'] == 6 and member['access'] & 0x50f == 9
            and all(member[k] == impl[k] for k in ('owner', 'name', 'descriptor'))
            and not plan['captures'] and args == plan['implementation_arguments'] == plan['sam_arguments'] == [obj]
            and len(plan['instantiated_arguments']) == 1 and M.C.reference(plan['instantiated_arguments'][0])
            and plan['sam_result'] == obj and M.C.reference(result)
            and result == plan['instantiated_result'] == plan['implementation_result']
            and plan['ordinary_target']['class_sha256'] == member['class_sha256']
            and plan['ordinary_target']['CallerSensitive'] is False
            and plan['ordinary_target']['signature_polymorphic'] is False
            and {r['descriptor'] for r in plan['reference_loader_constraints']} >= {obj, result}
            and all(r['host_type_id'] == r['declaring_loader_type_id'] for r in plan['reference_loader_constraints']))


def _unbound_private_action(plan):
    """An own-private virtual handle can take its receiver from the first SAM argument."""
    if (plan.get('rule') != M.PRIVATE.F.RULE or plan.get('captures') != []
            or not M._private_domain(plan)):
        return False
    host = plan['host']
    invocation = plan['invocation']
    receiver = 'L' + host['name'] + ';'
    declared, result = M.C.P.signature(plan['implementation']['descriptor'])
    effective = [receiver, *declared]
    erased = plan['sam_arguments']
    return (plan['private_access'].get('original_handle_preserved') is True
            and invocation.get('receiver_source') == 'SAM0'
            and invocation.get('declared_arguments') == declared
            and invocation.get('effective_arguments') == effective
            and plan['implementation_arguments'] == plan['instantiated_arguments'] == effective
            and len(effective) == len(erased) <= 15
            and all(a in (b, 'Ljava/lang/Object;') for a, b in zip(erased, effective, strict=True))
            and result == plan['implementation_result'] == plan['instantiated_result'] == plan['sam_result'] == 'V'
            and plan['factory_descriptor'] == '()L' + plan['interface']['name'] + ';'
            and plan['sam_descriptor'] == '(' + ''.join(erased) + ')V'
            and plan['instantiated_descriptor'] == '(' + ''.join(effective) + ')V')


def _host_to_int(plan):
    """A noncapturing ToIntFunction that calls its lookup class directly."""
    if not M.STATIC.F.OLD.F.reference_to_int(plan):
        return False
    host, member = plan['host'], plan['implementation_member']
    return (plan['implementation'].get('interface') is False
            and member['owner'] == host['name'] and member['class_id'] == host['class_id']
            and 'result_unbox' not in plan)


def _supported(plan):
    if plan.get('rule') == CAPTURED.GETTER.RULE:
        return CAPTURED.GETTER.domain(plan)
    if plan.get('rule') == CAPTURED.INTEGER.F.RULE or 'integer_adapter' in plan:
        return CAPTURED.INTEGER.F.domain(plan)
    kind = plan['implementation']['reference_kind']
    if kind == 8:
        return CAPTURED.reference_constructor(plan)
    if 'action_interface_owner' in plan:
        return M.STATIC.F.OLD.F.reference_action(plan)
    if kind == 6 and (plan.get('interface', {}).get('name') == FUNCTION.FUNCTION
                      or 'function_declarations' in plan):
        return FUNCTION.matches(plan) and CONSUMERS._reference(plan)
    if kind == 7:
        return CAPTURED.bound_private(plan)
    if kind == 9:
        return _interface(plan) or CAPTURED.private_interface(plan) or CAPTURED.BOUND_INT.domain(plan)
    if kind == 5 and (CAPTURED.public_getter(plan) or CAPTURED.public_comparator(plan)
                      or CAPTURED.SCALAR.F.domain(plan) or _unbound_private_action(plan)):
        return True
    if kind == 6:
        static = M.STATIC.F.OLD.F
        if (_host_to_int(plan) or static.boolean_result(plan) or static.int_function(plan)
                or static.boolean_capture_function(plan)
                or M.STATIC.F.long_function(plan)
                or M.STATIC.F.shared_int_callback(plan) or M.STATIC.F.shared_int_function(plan)
                or M.STATIC.F.exact_predicate(plan) or M.STATIC.F.exact_callback(plan)
                or M.STATIC.F.exact_reference_result(plan) or M.STATIC.F.exact_void_consumer(plan)):
            return True
        if _static_object_argument(plan):
            return True
        if static.reference_consumer(plan):
            return CONSUMERS._static(plan)
        if static.captured_consumer(plan) or static.captured_biconsumer(plan) or static.static_comparator(plan):
            return True
    return kind in (5, 6) and CONSUMERS._reference(plan)


def implementation_requests(sources, selection, units, frontiers):
    """Collect concrete original targets of source-qualified callback sites.

    A shared constant may be imported by several callers. Recheck each caller,
    emit one request per missing implementation, and leave virtual dispatch
    to the receiver table builder. This does not install any factory.
    """
    methods = {int(uid): method for uid, method in selection['selected_methods'].items()}
    require(len(methods) == len(selection['selected_methods']), 'Ambiguous selected method')
    jobs, targets, dispatch, calls, contracts = {}, {}, {}, set(), {}
    for row in frontiers:
        label, caller = row['symbol'], row['binding']['caller_method']
        unit = units.get(caller)
        require(unit and unit['UID'] == caller and unit['complete_COFF_equal'] is True
                and label in unit['imports'] and (label, caller) not in calls,
                'Expected a unique callback import in a paired caller')
        calls.add((label, caller))
        proof = CAPTURED.Expansion.qualify(sources, row, methods)
        plan = proof['contract']
        require(_supported(plan) and plan['binding_label'] == label and contracts.setdefault(label, plan) == plan,
                'Unsupported or conflicting callback contract')
        member = plan['implementation_member']
        uid = member['method']
        require(type(uid) is int and uid >= 0, 'Invalid callback method identity')
        if CAPTURED.public_instance(plan):
            dispatch[label] = uid
            continue
        kind, flags = plan['implementation']['reference_kind'], member['access']
        require(not flags & 0x500 and member['code_sha256']
                and ((kind == 6 and flags & 8) or (kind in (5, 7, 9) and flags & 0xa == 2)
                     or (kind == 8 and CAPTURED.reference_constructor(plan))),
                'Expected a concrete static, private or constructor callback target')
        targets[label] = uid
        target = proof['target']
        if uid in methods:
            require(methods[uid] == target, 'Selected callback implementation changed')
            continue
        request = dict(method_id=uid, class_id=target['class_id'], name=target['name'],
                       descriptor=target['descriptor'], class_sha256=target['source_sha256'],
                       code_sha256=target['code_sha256'])
        require(jobs.setdefault(uid, request) == request, 'Conflicting callback implementation identities')
    return dict(requests=[jobs[i] for i in sorted(jobs)], targets=targets, dispatch=dispatch,
                caller_count=len(calls), linked=False, executed=False)


def check_tail(records, old, new):
    return CONSUMERS._tail(records, old, new, _supported)


def check_archive_tail(sources, prefix, old, new):
    return CONSUMERS._archive_tail(sources, prefix, old, new, check_tail)


def check_bindings(record, bindings, normal):
    """Resolve captures from the host loader even when the descriptor has no class constant."""
    plan = record['contract']
    require(_supported(plan), 'Unsupported generated callback metadata')
    M.member_layout(record)
    if 'function_declarations' in plan:
        FUNCTION.check_object(require, plan, record['object_constructor'])
    if plan['interface']['name'] == 'java/util/Comparator':
        inherited = plan['comparator_declarations']['inherited']
        require(inherited['class_id'] == record['object_constructor']['class_id']
                and inherited['class_sha256'] == record['object_constructor']['class_sha256'],
                'Comparator.equals and constructor must use the same Object class')
    proof = normal['per_record'][str(record['type_id'])]
    types = proof['type_ids']
    original = {}
    for item in normal['original_classes']:
        original.setdefault('L' + item['name'] + ';', set()).add(item['type_id'])
    for item in normal['original_array_types']:
        original.setdefault(item['name'], set()).add(item['id'])
    scalars = set()
    integer = CAPTURED.INTEGER.F.domain(plan)
    unboxing = plan.get('rule') in CAPTURED.CTOR.F.UNBOX_RULES
    int_constructor = plan.get('rule') == CAPTURED.CTOR.F.PUBLIC_INT_FUNCTION_RULE
    if int_constructor:
        # The SAM can expose an interface while the constructor allocates a concrete class.
        for descriptor in (plan['sam_result'], plan['instantiated_result']):
            ident = types.get(descriptor)
            require(type(ident) is int and ident in original.get(descriptor, ()),
                    'Missing or different IntFunction result type')
    adapters = CAPTURED.CTOR.F.unbox_adapters(plan) if unboxing else ()
    if integer:
        adapters = (plan['integer_adapter'],)
    for adapter in adapters:
        wrapper = adapter['member']
        wrapper_type = CAPTURED.INTEGER.F.INTEGER if integer else 'L' + wrapper['owner'] + ';'
        for descriptor, owner in ((wrapper_type, wrapper['class_id']),
                                  ('L' + plan['host']['name'] + ';', plan['host']['class_id'])):
            ident = types.get(descriptor)
            require(type(ident) is int and ident == owner and ident in original.get(descriptor, ()),
                    'Wrapper conversion resolves to a different class')
    getter = CAPTURED.GETTER.domain(plan)
    if getter and 'boxing' in plan:
        wrapper = plan['boxing']['member']
        require(types.get(CAPTURED.GETTER.LONG) == wrapper['class_id']
                and wrapper['class_id'] in original.get(CAPTURED.GETTER.LONG, ()), 'Different Long class binding')
    virtual = getter or CAPTURED.public_getter(plan) or CAPTURED.public_comparator(plan) or CAPTURED.INTEGER.virtual(plan)
    private_scalar = CAPTURED.SCALAR.F.domain(plan)
    interface_int = CAPTURED.BOUND_INT.domain(plan)
    array_lookup = M.STATIC.F.OLD.F.array_int_function(plan)
    if M.STATIC.F.OLD.F.reference_int_function(plan) and plan['captures']:
        return CONSUMERS.check_bindings(record, bindings, normal)
    factory = (array_lookup or M.STATIC.F.OLD.F.boolean_result(plan) or M.STATIC.F.exact_reference_result(plan)
               or M.STATIC.F.OLD.F.boolean_capture_function(plan)
               or M.STATIC.F.long_function(plan)
               or M.STATIC.F.shared_int_callback(plan) or M.STATIC.F.shared_int_function(plan)
               or M.STATIC.F.exact_void_consumer(plan))
    to_int = _host_to_int(plan)
    if to_int:
        # The erased SAM still casts to the instantiated type when the
        # implementation accepts Object. Both resolve in the lookup loader.
        for descriptor in [*plan['sam_arguments'], *plan['instantiated_arguments']]:
            ident = types.get(descriptor)
            require(type(ident) is int and ident >= 0 and ident in original.get(descriptor, ()),
                    'Missing original ToIntFunction argument type')
    # A private receiver can capture an int between two references. Only the
    # reference positions contribute constraints in the declaring loader.
    bound_int = 'I' in plan['captures'] and CAPTURED.bound_function_or_action(plan)
    if (integer or unboxing or int_constructor or to_int or virtual or private_scalar or factory or bound_int or interface_int
            or M.STATIC.F.exact_predicate(plan) or M.STATIC.F.exact_callback(plan)):
        scalars = set(plan['captures'] + plan['sam_arguments'] + [plan['sam_result']]) & {'D', 'I', 'J', 'Z'}
        if integer:
            scalars.add('I')
        if getter and 'boxing' in plan:
            scalars.add('J')
        if unboxing:
            scalars.update(t for t in plan['implementation_arguments'] if t in CAPTURED.CTOR.F.WRAPPERS)
        for descriptor in scalars:
            ident = types.get(descriptor)
            require(type(ident) is int and ident >= 0 and ident not in bindings.values()
                    and all(ident not in ids for ids in original.values())
                    and all(other == descriptor or value != ident for other, value in types.items()),
                    'Callback scalar must have a distinct primitive type')
    for descriptor in plan['captures']:
        if descriptor in scalars:
            continue
        ident = types.get(descriptor)
        require(type(ident) is int and ident >= 0 and ident in original.get(descriptor, ()),
                'Capture has no matching original class or array')
        if descriptor == 'L' + plan['host']['name'] + ';':
            require(ident == plan['host']['class_id'], 'Capture owner differs from the lookup class')
    unbound = _unbound_private_action(plan)
    instance = virtual or unbound or private_scalar or plan['implementation']['reference_kind'] in (7, 9)
    if instance:
        # A captured subtype may implement the interface that declares the indexed operation.
        receiver = plan['implementation_arguments'][0] if virtual or unbound or interface_int else plan['captures'][0]
        owner = plan['implementation_member']['class_id']
        require(types.get(receiver) == owner, 'Receiver differs from its declaring class')
    constructor = plan['implementation']['reference_kind'] == 8
    if constructor:
        require(types.get(plan['implementation_result']) == plan['implementation_member']['class_id'],
                'Allocated class differs from the constructor owner')
    if (integer or instance or factory or constructor or M.STATIC.F.OLD.F.reference_action(plan)
            or (to_int and 'reference_loader_constraints' in plan)):
        # The original resolver emits one constraint per reference position.
        # The same type can appear more than once.
        descriptors = list(plan['implementation_arguments'])
        if factory or private_scalar or integer or unboxing or int_constructor or bound_int or interface_int:
            descriptors = [t for t in descriptors if M.C.reference(t)]
        if M.C.reference(plan['implementation_result']):
            descriptors.append(plan['implementation_result'])
        constraints = plan.get('reference_loader_constraints', [])
        require(len(constraints) == len(descriptors), 'Missing or extra callback loader constraint')
        for descriptor, constraint in zip(descriptors, constraints, strict=True):
            ident = types.get(descriptor)
            require(type(ident) is int and ident >= 0 and ident in original.get(descriptor, ())
                    and constraint['descriptor'] == descriptor
                    and type(constraint['host_type_id']) is int and type(constraint['declaring_loader_type_id']) is int
                    and constraint['host_type_id'] == constraint['declaring_loader_type_id'] == ident,
                    'Callback argument or result resolves to a different class or loader')
    if array_lookup:
        # Resolve the array's component even when it has no CONSTANT_Class entry.
        return CONSUMERS.check_bindings(record, bindings, normal)
    return CONSUMERS._bindings(record, bindings, normal)

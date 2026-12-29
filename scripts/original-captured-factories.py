"""Select and lower nested Java callbacks from original method handles.

Static and private handles select their concrete implementation Code. Public
virtual calls keep the original receiver table, including error rows.
"""
import importlib.util
import re
from collections import Counter
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SCALAR = _load('original-private-scalar-runtime')
BASE = SCALAR.F.BATCH
CALLERS = _load('normal-lambda-long-supplier-runtime-source')
M = BASE.F.MIXED
I = _load('normal-lambda-instance-cohort-runtime-source')
GETTERS = _load('normal-lambda-entry-target-source')
OWN = _load('normal-lambda-private-interface-runtime-source')
OWN_ASM = _load('normal-lambda-private-interface-assembly')
CTOR = _load('normal-lambda-reference-constructor-assembly')
INTEGER = _load('original-integer-function-assembly')
GETTER = _load('original-unbound-getters')
BOUND_INT = _load('original-bound-int-function')
INT_INTERFACE = BOUND_INT.profile(I, M)
require = M.require
PROTOCOL = BASE.PROTOCOL


def _public_source():
    """Use the original instance reader with the same Object.equals proof as static comparators."""
    static = M.STATIC.F.OLD.F
    original = I.F.BASE.BASE
    comparator, _ = static.H.project(original.instance_site, [
        ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
         "members=_comparator_declarations(sources,interface,abstract,name,sam)"),
        ("return dict(schema=1,rule=RULE,host=",
         "return dict(schema=1,rule=RULE,comparator_declarations=members,host=")
    ], dict(_comparator_declarations=static._comparator_declarations))

    def instance_site(sources, host, constant):
        raw = sources.raw(host)
        if raw.symbol(constant)['InvokeDynamic']['descriptor'] == '()Ljava/util/Comparator;':
            plan = comparator(sources, host, constant)
            require(public_comparator(plan), 'Expected an unbound virtual Comparator')
            return plan
        return original.instance_site(sources, host, constant)

    reader = M.private_module(original, instance_site=instance_site)
    shared = M.private_module(I.F.BASE, BASE=reader)
    return M.private_module(I.F, BASE=shared, record=shared.record)


_PUBLIC_SOURCE = _public_source()
PUBLIC = M.private_module(I.ASM.OLD, F=_PUBLIC_SOURCE.BASE)


def interface(plan):
    """Recognize the public, receiver-bound REF_invokeInterface rule only."""
    try:
        impl, member = plan['implementation'], plan['implementation_member']
        invocation = plan['invocation']
        return (PUBLIC.domain(plan) and impl['reference_kind'] == 9 and impl['interface'] is True
                and invocation['reference_kind'] == 9 and invocation['opcode'] == 185
                and bool(plan['captures']) and invocation['receiver_source'] == 'capture0'
                and invocation['direct_declared_Java_body_required'] is False
                and invocation['declaring_owner_initialization_requested'] is False
                and 'private_access' not in plan and 'normalized_invocation_kind' not in plan
                and member['access'] & 0xb == 1
                and all(member[k] == impl[k] for k in ('owner', 'name', 'descriptor'))
                and plan['ordinary_target']['class_sha256'] == member['class_sha256']
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False)
    except (AttributeError, KeyError, IndexError, TypeError):
        return False


def private_interface(plan):
    """Require the private declaration on the original lookup interface itself."""
    try:
        if plan.get('rule') != OWN.F.RULE:
            return False
        handle, member = plan['implementation'], plan['implementation_member']
        host, access = plan['host'], plan['private_access']
        lookup, call = access['lookup_host'], plan['invocation']
        origin = host['origin']
        declared = call['declared_arguments']
        receiver = 'L' + host['name'] + ';'
        effective = [receiver, *declared]
        return (handle['reference_kind'] == call['reference_kind'] == 9 and handle['interface'] is True
                and call['opcode'] == 185 and lookup['access'] & 0x200 != 0
                and host['class_id'] == lookup['id'] == member['class_id']
                and host['name'] == lookup['name'] == handle['owner'] == member['owner']
                and all(handle[k] == member[k] for k in ('name', 'descriptor'))
                and origin == lookup['origin'] == access['declaring_Class']
                and not origin.get('generated') and not origin.get('transformed')
                and origin['loader'] == member['loader'] and origin['source_id'] == member['source_id']
                and origin['sha256'] == member['class_sha256'] == plan['ordinary_target']['class_sha256']
                and member['access'] & 0x53f == 2 and not member['name'].startswith('<')
                and re.fullmatch('[0-9a-f]{64}', member['code_sha256']) is not None
                and access['target_method'] == member['method'] and access['hidden_nestmate'] is True
                and access['STRONG'] is True and access['raw_NestHost_invented'] is False
                and access['private_method_non_overridable'] is True and 'normalized_invocation_kind' not in plan
                and call['exact_original_normal_member_entry_required'] is True
                and call['virtual_override_selection_required'] is False
                and call['declaring_owner_initialization_requested'] is False
                and call['direct_declared_Java_body_required'] is False
                and call['receiver_source'] == 'capture0' and plan['captures'][:1] == [receiver]
                and handle['descriptor'] == '(' + ''.join(declared) + ')' + plan['implementation_result']
                and call['effective_arguments'] == plan['implementation_arguments'] == effective
                and plan['captures'] == effective[:len(plan['captures'])]
                and len(plan['instantiated_arguments']) == len(plan['sam_arguments'])
                and len(plan['captures']) + len(plan['sam_arguments']) == len(effective)
                and all(M.C.reference(t) for t in plan['captures'] + plan['sam_arguments']
                        + plan['instantiated_arguments'] + plan['implementation_arguments'])
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False)
    except (AttributeError, KeyError, TypeError):
        return False


def _value_getter(plan):
    """A public no-argument method, with exactly one receiver and no boxing."""
    impl, call = plan['implementation'], plan['invocation']
    member = plan['implementation_member']
    owner = 'L' + impl['owner'] + ';'
    result = plan['implementation_result']
    if not (PUBLIC.domain(plan) and GETTERS._ordinary(plan)
            and impl['reference_kind'] == call['reference_kind'] == 5 and call['opcode'] == 182
            and member['access'] & 15 == 1 and not call['declaring_owner_initialization_requested']
            and not call['direct_declared_Java_body_required'] and impl['descriptor'] == '()' + result
            and plan['implementation_arguments'] == [owner] and plan['instantiated_result'] == result):
        return False
    sam = plan['sam_result']
    arguments = plan['sam_arguments']
    dynamic = plan['instantiated_arguments']
    if (plan['sam_descriptor'] != '(' + ''.join(arguments) + ')' + sam
            or plan['instantiated_descriptor'] != '(' + ''.join(dynamic) + ')' + result
            or plan['factory_descriptor'] != '(' + ''.join(plan['captures']) + ')L' + plan['interface']['name'] + ';'):
        return False
    if plan['captures']:
        return (plan['captures'] == [owner] and call['receiver_source'] == 'capture0'
                and arguments == dynamic == []
                and (sam == result == 'Z' or M.C.reference(sam) and M.C.reference(result)))
    return (call['receiver_source'] == 'SAM0' and arguments == ['Ljava/lang/Object;']
            and dynamic == [owner] and sam == result == 'J')


def public_getter(plan):
    try:
        return ('private_access' not in plan and 'normalized_invocation_kind' not in plan
                and (GETTERS.getter(plan) or _value_getter(plan)) and plan['invocation']['declared_arguments'] == []
                and plan['invocation']['effective_arguments'] == plan['implementation_arguments'])
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def public_comparator(plan):
    """The first erased operand supplies the virtual receiver after its checked cast."""
    try:
        impl, call = plan['implementation'], plan['invocation']
        owner = 'L' + impl['owner'] + ';'
        args = plan['instantiated_arguments']
        return (PUBLIC.domain(plan) and GETTERS._ordinary(plan)
                and M.STATIC.F.OLD.F.comparator_declarations_match(plan)
                and 'private_access' not in plan and 'normalized_invocation_kind' not in plan
                and impl['reference_kind'] == call['reference_kind'] == 5 and call['opcode'] == 182
                and plan['implementation_member']['access'] & 0xf == 1
                and not call['declaring_owner_initialization_requested'] and not call['direct_declared_Java_body_required']
                and call['receiver_source'] == 'SAM0' and plan['captures'] == []
                and plan['factory_descriptor'] == '()Ljava/util/Comparator;'
                and plan['sam_name'] == 'compare' and plan['sam_arguments'] == ['Ljava/lang/Object;'] * 2
                and plan['sam_descriptor'] == '(Ljava/lang/Object;Ljava/lang/Object;)I'
                and len(args) == 2 and args[0] == args[1]
                and plan['instantiated_descriptor'] == '(' + ''.join(args) + ')I'
                and call['declared_arguments'] == [owner] and impl['descriptor'] == '(' + owner + ')I'
                and call['effective_arguments'] == plan['implementation_arguments'] == [owner, owner]
                and plan['sam_result'] == plan['instantiated_result'] == plan['implementation_result'] == 'I')
    except (AttributeError, KeyError, IndexError, TypeError, ValueError):
        return False


def public_instance(plan):
    return (INTEGER.virtual(plan) or interface(plan) or public_getter(plan) or public_comparator(plan)
            or BOUND_INT.domain(plan))


def bound_comparator(plan):
    """The private handle binds its own receiver before the two compare operands."""
    if not BASE.F.F.domain(plan):
        return False
    args = plan['instantiated_arguments']
    host = plan['host']
    receiver = 'L' + host['name'] + ';'
    return (plan['interface']['name'] == 'java/util/Comparator'
            and not host['origin'].get('transformed')
            and plan['captures'] == [receiver]
            and plan['factory_descriptor'] == '(' + receiver + ')Ljava/util/Comparator;'
            and len(args) == 2 and args == plan['invocation']['declared_arguments']
            and plan['instantiated_descriptor'] == plan['implementation']['descriptor']
            and not plan['private_access']['lookup_host']['access'] & 0x200
            and plan['ordinary_target']['CallerSensitive'] is False
            and plan['ordinary_target']['signature_polymorphic'] is False)


def bound_reference(plan):
    """Private REF_invokeSpecial with two erased reference operands and a reference return."""
    if not BASE.F.F.domain(plan):
        return False
    try:
        host, args, result = plan['host'], plan['instantiated_arguments'], plan['implementation_result']
        receiver, obj = 'L' + host['name'] + ';', 'Ljava/lang/Object;'
        return (not host['origin'].get('transformed') and not plan['object_overrides']
                and not plan['private_access']['lookup_host']['access'] & 0x200
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False
                and plan['captures'] == [receiver]
                and plan['factory_descriptor'] == '(' + receiver + ')L' + plan['interface']['name'] + ';'
                and plan['sam_arguments'] == [obj, obj] and plan['sam_result'] == obj
                and plan['sam_descriptor'] == '(' + obj + obj + ')' + obj
                and len(args) == 2 and args == plan['invocation']['declared_arguments']
                and plan['instantiated_result'] == result and M.C.reference(result)
                and plan['instantiated_descriptor'] == plan['implementation']['descriptor'])
    except (AttributeError, KeyError, TypeError):
        return False


def bound_function_or_action(plan):
    """A private implementation with a captured receiver and no argument or result conversions."""
    if not BASE.F.F.domain(plan):
        return False
    try:
        host = plan['host']
        target = plan['implementation']
        args, result = plan['instantiated_arguments'], plan['instantiated_result']
        captures = plan['captures']
        obj = 'Ljava/lang/Object;'
        action = (plan['interface']['name'] == 'java/lang/Runnable' and plan['sam_name'] == 'run'
                  and not plan['object_overrides'] and args == [] and result == 'V')
        function = (plan['sam_name'] == 'apply' and args == [obj] and result == obj
                    and plan['object_overrides'] in ([], [['equals', '(' + obj + ')Z']]))
        return ((action or function) and not host['origin'].get('transformed')
                and not plan['private_access']['lookup_host']['access'] & 0x200
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False
                and captures[0] == 'L' + host['name'] + ';'
                and plan['factory_descriptor'] == '(' + ''.join(captures) + ')L' + plan['interface']['name'] + ';'
                and plan['sam_arguments'] == args
                and plan['sam_result'] == plan['implementation_result'] == result
                and plan['instantiated_descriptor'] == plan['sam_descriptor'] == '(' + ''.join(args) + ')' + result
                and plan['invocation']['declared_arguments'] == captures[1:] + args
                and target['descriptor'] == '(' + ''.join(captures[1:] + args) + ')' + result)
    except (AttributeError, IndexError, KeyError, TypeError):
        return False


def bound_private(plan):
    return bound_comparator(plan) or bound_reference(plan) or bound_function_or_action(plan)


def reference_constructor(plan):
    """Check the REF_newInvokeSpecial contract before reusing a generated class."""
    if plan.get('rule') not in CTOR.F.RULES:
        return False
    try:
        handle, member = plan['implementation'], plan['implementation_member']
        host, target = plan['host'], plan['ordinary_target']
        owner = 'L' + handle['owner'] + ';'
        args, result = M.C.P.signature(handle['descriptor'])
        erased, actual = plan['sam_arguments'], plan['instantiated_arguments']
        if ('lookup_access' in plan) != (plan['rule'] in CTOR.F.LOOKUP_RULES):
            return False
        if ('private_access' in plan) != (plan['rule'] in CTOR.F.PRIVATE_RULES):
            return False
        if plan['rule'] in CTOR.F.LOOKUP_RULES:
            origin = host['origin']
            if not (plan['access_proof'] == CTOR.F.LOOKUP_ACCESS and member['access'] & 7 in (0, 4)
                    and host['class_id'] == member['class_id'] and host['name'] == member['owner']
                    and not origin.get('generated') and member['class_sha256'] == origin['sha256']
                    and member['loader'] == origin['loader'] and member['source_id'] == origin['source_id']
                    and plan['lookup_access'] == dict(class_id=host['class_id'], name=host['name'], origin=origin,
                                                      method=member['method'], access=member['access'])):
                return False
        elif plan['rule'] in CTOR.F.PRIVATE_RULES:
            proof = plan['private_access']
            lookup = proof['lookup_host']
            if not (plan['access_proof'] == CTOR.F.PRIVATE_ACCESS and member['access'] & 7 == 2
                    and host['class_id'] == lookup['id'] == member['class_id']
                    and host['name'] == lookup['name'] == member['owner']
                    and lookup['origin'] == proof['declaring_Class'] == host['origin']
                    and not host['origin'].get('generated')
                    and member['class_sha256'] == host['origin']['sha256']
                    and member['loader'] == host['origin']['loader']
                    and member['source_id'] == host['origin']['source_id']
                    and proof['target_method'] == member['method']
                    and proof['hidden_nestmate'] is proof['STRONG'] is proof['original_handle_preserved'] is True
                    and proof['raw_NestHost_invented'] is False):
                return False
        elif not (plan['access_proof'] == CTOR.F.PUBLIC_ACCESS and member['access'] & 7 == 1
                  and 'private_access' not in plan):
            return False
        call = plan['invocation']
        return (handle['reference_kind'] == call['reference_kind'] == 8 and handle['interface'] is False
                and handle['name'] == member['name'] == '<init>' and handle['owner'] == member['owner']
                and handle['descriptor'] == member['descriptor'] and result == 'V'
                and not member['access'] & 0x508 and bool(member['code_sha256'])
                and target['CallerSensitive'] is target['signature_polymorphic'] is False
                and target['class_sha256'] == member['class_sha256']
                and call['opcode'] == 183 and call['allocation_opcode'] == 187
                and call['receiver_source'] == 'new_original_target_object'
                and call['result_source'] == 'allocated_object_not_void_constructor_result'
                and call['declaring_owner_initialization_requested'] is True
                and call['target_initialization_at_factory'] is False
                and call['exact_original_normal_member_entry_required'] is True
                and call['virtual_override_selection_required'] is False
                and plan['captures'] == [] and plan['implementation_result'] == owner
                and call['declared_arguments'] == plan['implementation_arguments'] == args
                and call['effective_arguments'] == [owner, *args]
                and len(erased) == len(actual) == len(args) <= 15
                and CTOR.F.conversion_shape(plan)
                and (plan['rule'] == CTOR.F.PUBLIC_INT_FUNCTION_RULE
                     or ((plan['rule'] in CTOR.F.UNBOX_RULES or all(M.C.reference(t) for t in args))
                         and all(M.C.reference(t) for t in erased + actual)))
                and all(M.C.reference(t) for t in [plan['instantiated_result'], plan['sam_result']])
                and plan['factory_descriptor'] == '()L' + plan['interface']['name'] + ';'
                and plan['sam_descriptor'] == '(' + ''.join(erased) + ')' + plan['sam_result']
                and plan['instantiated_descriptor'] == '(' + ''.join(actual) + ')' + plan['instantiated_result'])
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def boolean_function(plan):
    """A Function that boxes a getter result or unboxes one Boolean constructor argument."""
    if plan.get('rule') == GETTER.RULE:
        return (GETTER.domain(plan) and 'boxing' in plan and plan['implementation_result'] == 'Z')
    return plan.get('rule') == CTOR.F.PUBLIC_BOOLEAN_FUNCTION_RULE and reference_constructor(plan)


def conversion_pair(getter, constructor):
    """Recognize complementary factories from the same original methods, even if their order varies."""
    if not (getter.get('rule') == GETTER.RULE and constructor.get('rule') == CTOR.F.PUBLIC_BOOLEAN_FUNCTION_RULE
            and boolean_function(getter) and boolean_function(constructor)
            and getter['host'] == constructor['host'] and getter['constant'] != constructor['constant']):
        return False
    read, create = getter['implementation_member'], constructor['implementation_member']
    box, unbox = getter['boxing']['member'], constructor['constructor_unbox']['member']
    identity = ('owner', 'class_id', 'loader', 'source_id', 'class_sha256')
    if not all(read[k] == create[k] and box[k] == unbox[k] for k in identity):
        return False

    def positions(rows):
        return {(r['method'], r['code_sha256']): r['pc'] for r in rows}

    first, second = PROFILE.instructions(getter), PROFILE.instructions(constructor)
    a, b = positions(first), positions(second)
    return (len(first) == len(second) == len(a) == len(b) and a.keys() == b.keys()
            and all(a[key] != b[key] for key in a) and any(a[key] < b[key] for key in a))


def domain(plan):
    return (GETTER.domain(plan) or INTEGER.F.domain(plan) or reference_constructor(plan) or SCALAR.F.domain(plan)
            or public_instance(plan) or private_interface(plan)
            or bound_private(plan) or M.domain(plan))


def _record_semantics(record, blob):
    require(public_instance(record['contract']) and record['origin']['generated']['generator'] == record['contract']['rule'],
            'Different public instance factory provenance')
    return I.V.semantics(blob, record['contract'], record)


INSTANCE = SimpleNamespace(F=_PUBLIC_SOURCE, record=M.clone(I.MIRROR.record, S=_PUBLIC_SOURCE),
                           normal_record=I.normal_record,
                           semantics=I.V.semantics, record_semantics=_record_semantics)


def _private_runtime():
    # Keep the private-interface class writer and the canonical host mirror checks.
    source = SimpleNamespace(verify_contract=OWN.F.verify_contract, generated_class=OWN.F.generated_class,
                             instructions=I.F.instructions, instruction_origin=I.F.instruction_origin)
    writer = M.clone(I.F.record, verify_contract=source.verify_contract, generated_class=source.generated_class)
    record = M.clone(I.MIRROR.record, S=SimpleNamespace(record=writer))
    validate = M.clone(M.PRIVATE._normal_record, F=source, record_semantics=OWN.record_semantics)

    def normal_record(g, blob, cid, uid, fid, *, mirror_authority):
        return M.clone(validate, mirror_authority=mirror_authority)(g, blob, cid, uid, fid)

    return SimpleNamespace(F=source, record=record, normal_record=normal_record,
                           semantics=OWN.V.semantics, record_semantics=OWN.record_semantics)


PRIVATE_INTERFACE = _private_runtime()
BOUND_PRIVATE = BASE.F.PROFILE.PRIVATE


def _runtime(plan):
    if plan.get('rule') == BOUND_INT.RULE:
        require(BOUND_INT.domain(plan), 'Invalid interface IntFunction')
        return INT_INTERFACE
    if plan.get('rule') == GETTER.RULE:
        require(GETTER.domain(plan), 'Invalid virtual getter')
        return GETTER
    if plan.get('rule') == INTEGER.F.RULE:
        require(INTEGER.F.domain(plan), 'Invalid Integer Function')
        return INTEGER.F
    if plan.get('rule') in CTOR.F.RULES:
        require(reference_constructor(plan), 'Invalid original constructor callback')
        return CTOR.R
    if plan.get('rule') == SCALAR.F.RULE:
        require(SCALAR.F.domain(plan), 'Invalid private scalar callback')
        return SCALAR
    if bound_private(plan):
        return BOUND_PRIVATE
    if private_interface(plan):
        return PRIVATE_INTERFACE
    return INSTANCE if public_instance(plan) else M._runtime(plan)


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original invokedynamic constant required')
    index, _ = raw.cp[constant][1]
    require(0 <= index < len(raw.bootstraps), 'Missing original bootstrap')
    _, args = raw.bootstraps[index]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16), 'Expected metafactory arguments')
    # Route by the original implementation handle before applying either access policy.
    handle = M.C.handle(raw, args[1])
    kind = handle['reference_kind']
    if GETTER.candidate(raw, constant, handle):
        return GETTER.site(sources, host, constant)
    if INTEGER.F.candidate(raw, host, constant, handle):
        return INTEGER.F.site(sources, host, constant)
    if kind == 8:
        require(handle['name'] == '<init>' and handle['interface'] is False, 'Expected a constructor handle')
        private = lookup = False
        if handle['owner'] == host['name']:
            member = M.C.source_member(sources, host, handle['name'], handle['descriptor'])
            private = member['access'] & 7 == 2
            lookup = member['access'] & 7 in (0, 4)
        plan = CTOR.F.site(sources, host, constant, private=private, lookup=lookup)
        require(reference_constructor(plan), 'Unsupported reference constructor')
        return plan
    if kind == 7:
        plan = BASE.F.F.site(sources, host, constant)
        require(bound_private(plan), 'Unsupported receiver-bound private method reference')
        return plan
    if kind in (5, 9) and handle['owner'] == host['name']:
        member = M.C.source_member(sources, host, handle['name'], handle['descriptor'])
        if member['access'] & 2:
            if kind == 5:
                # Select the profile from the original factory descriptor before
                # checking the implementation. A rejected site stays rejected.
                _, nt = raw.cp[constant][1]
                require(type(nt) is int and 0 < nt < len(raw.cp) and raw.cp[nt]
                        and raw.cp[nt][0] == 12, 'Expected factory NameAndType')
                captures, _ = M.C.P.signature(raw.text(raw.cp[nt][1][1]))
                if any(t in ('I', 'J', 'D') for t in captures):
                    plan = SCALAR.F.site(sources, host, constant)
                    require(SCALAR.F.domain(plan), 'Invalid private scalar callback')
                    return plan
                return M.site(sources, host, constant)
            plan = OWN.F.site(sources, host, constant)
            require(private_interface(plan), 'Expected the lookup interface private declaration')
            return plan
    if kind == 5:
        plan = _PUBLIC_SOURCE.site(sources, host, constant)
        require(public_getter(plan) or public_comparator(plan), 'Unsupported public virtual callback')
        return plan
    if kind == 9:
        if BOUND_INT.candidate(raw.symbol(constant)['InvokeDynamic'], handle):
            return INT_INTERFACE.F.site(sources, host, constant)
        plan = I.F.site(sources, host, constant)
        require(interface(plan), 'Expected a public captured interface receiver')
        return plan
    return M.site(sources, host, constant)


def route(sources, plan, selection, available):
    """Replay the original site and all receivers before emitting a generated SAM."""
    require(public_instance(plan) and selection['dispatch_rows_pruned'] is False,
            'Expected complete public instance dispatch')
    if INTEGER.virtual(plan):
        return INTEGER.binding(sources, plan, selection, available)
    backend = INT_INTERFACE if BOUND_INT.domain(plan) else PUBLIC
    binding = backend.binding(sources, plan, selection, available)
    if binding['kind'] == 'source-final-normal-entry':
        require((public_getter(plan) or public_comparator(plan)) and binding['label'] in available
                and binding['normal_entry_not_body'] and (binding['final_owner'] or binding['final_member']),
                'Expected a final public virtual target')
        return binding
    require(binding['kind'] == 'ordinary-original-dispatch' and binding['label'] in available
            and binding['source_table_and_constraints_replayed'] and binding['receiver_checked_by_original_dispatch']
            and not binding['direct_declaration_body'] and not binding['declaring_owner_initialized'],
            'Original instance dispatch required')
    return binding


def _target(sources, plan, selection, available=None):
    if GETTER.domain(plan):
        return GETTER.target(plan, selection, available)
    if INTEGER.F.domain(plan):
        conversion = M.selected_member(plan['integer_adapter']['member'], selection, available)
        target = M.selected_member(plan['implementation_member'], selection, available)
        if INTEGER.virtual(plan):
            symbols = set(selection['selected_function_sha256']) if available is None else available
            target.update(dispatch=route(sources, plan, selection, symbols), direct_declaration_body=False)
        return dict(target, integer_conversion=conversion)
    if not public_instance(plan):
        if M.STATIC.F.long_function(plan):
            for declaration in plan['long_function_declarations'].values():
                if declaration['access'] == 1:
                    M.selected_member(declaration, selection, available)
        target = M.selected_member(plan['implementation_member'], selection, available)
        if plan['rule'] in CTOR.F.UNBOX_RULES:
            require(reference_constructor(plan), 'Invalid unboxing constructor')
            wrappers = [M.selected_member(a['member'], selection, available)
                        for a in CTOR.F.unbox_adapters(plan)]
            if plan['rule'] == CTOR.F.PUBLIC_BOOLEAN_INT_RULE:
                target['constructor_unboxes'] = wrappers
            else:
                target['constructor_unbox'], = wrappers
        if M.STATIC.F.OLD.F.boolean_result(plan):
            target['result_unbox'] = M.selected_member(plan['result_unbox'], selection, available)
        return target
    if available is None:
        available = set(selection['selected_function_sha256'])
    binding = route(sources, plan, selection, available)
    return dict(original_member=plan['implementation_member'], dispatch=binding,
                direct_declaration_body=False, actual_graph_admitted=False)


def _body(record, sources, selection, available):
    if _runtime(record['contract']) is GETTER:
        return GETTER.body(record, sources, selection, available)
    if _runtime(record['contract']) is INTEGER.F:
        _target(sources, record['contract'], selection, available)
        return INTEGER.body(record, sources, selection, available)
    if _runtime(record['contract']) is CTOR.R:
        _target(sources, record['contract'], selection, available)
        return CTOR.body(record, sources)
    if _runtime(record['contract']) is SCALAR:
        return SCALAR.body(record, sources, selection=selection, available_symbols=available)
    if bound_private(record['contract']):
        return BASE.F.body(record, sources, selection=selection, available_symbols=available)
    if private_interface(record['contract']):
        M.selected_member(record['contract']['implementation_member'], selection, available)
        return OWN_ASM.body(record, sources)
    binding = route(sources, record['contract'], selection, available)
    backend = INT_INTERFACE if BOUND_INT.domain(record['contract']) else PUBLIC
    return backend.body(record, sources, binding, selection=selection, available_symbols=available)


def _counts(records):
    counts = Counter()
    for record in records:
        runtime = _runtime(record['contract'])
        counts['box_boolean_REF5' if runtime is GETTER and 'boxing' in record['contract']
               and record['contract']['implementation_result'] == 'Z' else
               'box_long_REF5' if runtime is GETTER and 'boxing' in record['contract'] else
               'class_interface_query_REF5' if runtime is GETTER else
               'box_integer_REF5' if INTEGER.virtual(record['contract']) else
               'unbox_integer_REF6' if runtime is INTEGER.F else
               'lookup_mixed_constructor_REF8' if record['contract']['rule'] in CTOR.F.LOOKUP_UNBOX_RULES else
               'lookup_constructor_REF8' if record['contract']['rule'] == CTOR.F.LOOKUP_RULE else
               'private_integer_constructor_REF8' if record['contract']['rule'] == CTOR.F.PRIVATE_INT_RULE else
               'public_int_function_constructor_REF8' if record['contract']['rule'] == CTOR.F.PUBLIC_INT_FUNCTION_RULE else
               'public_reference_integer_constructor_REF8' if record['contract']['rule'] == CTOR.F.PUBLIC_REF_INT_RULE else
               'public_boolean_function_REF8' if record['contract']['rule'] == CTOR.F.PUBLIC_BOOLEAN_FUNCTION_RULE else
               'public_boolean_constructor_REF8' if record['contract']['rule'] == CTOR.F.PUBLIC_BOOLEAN_RULE else
               'public_boolean_integer_constructor_REF8' if record['contract']['rule'] == CTOR.F.PUBLIC_BOOLEAN_INT_RULE else
               'public_float_pair_constructor_REF8' if record['contract']['rule'] == CTOR.F.PUBLIC_FLOAT_PAIR_RULE else
               'private_constructor_REF8' if record['contract']['rule'] == CTOR.F.PRIVATE_RULE else
               'public_constructor_REF8' if runtime is CTOR.R else
               'own_private_scalar_REF5' if runtime is SCALAR else
               'bound_reference_REF7' if bound_reference(record['contract']) else
               'bound_function_or_action_REF7' if bound_function_or_action(record['contract']) else
               'bound_comparator_REF7' if runtime is BOUND_PRIVATE else
               'own_private_REF9' if runtime is PRIVATE_INTERFACE else
               'unbound_comparator_REF5' if public_comparator(record['contract']) else
               'bound_virtual_REF5' if public_getter(record['contract']) and record['contract']['captures'] else
               'unbound_virtual_REF5' if public_getter(record['contract']) else
               'bound_int_function_REF9' if runtime is INT_INTERFACE else
               'bound_interface_REF9' if runtime is INSTANCE else
               'own_private_REF5' if runtime is M.PRIVATE else 'typed_static'] += 1
    return dict(counts)


def _profile():
    """Extend the existing producer in a private scope, retaining its source checks."""
    api = M.private_module(M, site=site, domain=domain, _runtime=_runtime, rule_counts=_counts)
    original_layout = api.capture_layout

    def capture_layout(plan):
        if _runtime(plan) is SCALAR:
            return SCALAR.F.capture_layout(plan)
        if bound_private(plan):
            return BASE.F.F.capture_layout(plan)
        return original_layout(plan)

    api.capture_layout = capture_layout
    # A factory may be created inside <clinit>. Only the caller uses the Class
    # initializer entry. Implementation targets still need a normal method entry.
    api.selected_callers = M.clone(api.selected_callers, selected_member=CALLERS.caller_entry)
    project = M.STATIC.F.H.project
    api.preflight, api.preflight_inverse = project(api.preflight, [
        ("selected_member(plan['implementation_member'], selection)", "_target(sources, plan, selection)")
    ], dict(_target=_target))
    api.render, api.render_inverse = project(api.render, [
        ("selected_member(plan['implementation_member'], selection, available_symbols)",
         "_target(sources, plan, selection, available_symbols)"),
        ("if _runtime(g['contract']) is PRIVATE:",
         "if _runtime(g['contract']) in (INSTANCE, INT_INTERFACE, PRIVATE_INTERFACE, BOUND_PRIVATE, SCALAR, CTOR.R, INTEGER.F, GETTER):\n"
         "            return _body(g, inputs, selection, available_symbols)\n"
         "        if _runtime(g['contract']) is PRIVATE:")
    ], dict(INSTANCE=INSTANCE, PRIVATE_INTERFACE=PRIVATE_INTERFACE, BOUND_PRIVATE=BOUND_PRIVATE, SCALAR=SCALAR, CTOR=CTOR,
            GETTER=GETTER, INT_INTERFACE=INT_INTERFACE,
            INTEGER=INTEGER, _target=_target, _body=_body))
    api._members = M.clone(M.STATIC._members, PROFILE=SimpleNamespace(domain=domain),
                           member_layout=api.member_layout,
                           V=SimpleNamespace(C=M.C, I=M.C.I, semantics=api.semantics))
    return api


PROFILE = _profile()
propose = PROFILE.propose
render = PROFILE.render
namespace = PROFILE.namespace
members = PROFILE.members
project_units = M.clone(BASE.F._producer, PROFILE=PROFILE, checked_layout=SCALAR.checked_layout)()


def replay_factory(sources, selection, record, blob, unit):
    """Match the generated Class, implementation and assembled callback to its caller."""
    plan = record['contract']
    callers = PROFILE.selected_callers(sources, plan, selection)
    require(blob == PROFILE.generated_class(plan), 'Different generated callback class')
    PROFILE.record_semantics(record, blob)
    available = set(selection['selected_function_sha256'])
    target = _target(sources, plan, selection, available)
    if _runtime(plan) is GETTER:
        label = target['label']
        if 'boxing' in plan:
            require('boom_m' + str(plan['boxing']['member']['method']) in unit['imports'], 'Missing wrapper conversion')
        body, _ = _body(record, sources, selection, available)
    elif _runtime(plan) is INTEGER.F:
        label = target['dispatch']['label'] if INTEGER.virtual(plan) else 'boom_m' + str(plan['implementation_member']['method'])
        conversion = 'boom_m' + str(plan['integer_adapter']['member']['method'])
        require(conversion in unit['imports'], 'Missing original Integer conversion')
        body, _ = _body(record, sources, selection, available)
    elif public_instance(plan):
        binding = target['dispatch']
        label = binding['label']
        body, _ = _body(record, sources, selection, available)
    else:
        label = 'boom_m' + str(plan['implementation_member']['method'])
        if bound_private(plan) or private_interface(plan) or _runtime(plan) in (CTOR.R, SCALAR):
            body, _ = _body(record, sources, selection, available)
        elif _runtime(plan) is M.PRIVATE:
            body, _ = M.PRIVATE_ASM.body(record, sources, selection=selection, available_symbols=available)
        else:
            body, _ = M.STATIC.ASM.body(record, sources)
    if plan['rule'] in CTOR.F.UNBOX_RULES:
        expected = ['boom_m' + str(m['method']) for m in CTOR.F.unbox_calls(plan).values()]
        actual = [line[6:] for line in body.splitlines() if line.startswith(' call ') and line[6:] in expected]
        require(expected and actual == expected and set(expected) <= set(unit['imports']),
                'Missing or reordered original constructor unboxing call')
    # The batch writer moves just the failure cell into the shared root bank.
    cell = 'boom_lambda_failure_root' + str(record['type_id'])
    declaration = f'PUBLIC {cell}\n{cell} QWORD ?\n'
    require(body.count(declaration) == 1 and {label, cell} <= set(unit['imports']),
            'Missing original callback import or failure root')
    expected = body.replace(declaration, '', 1)
    require(unit['complete_COFF_equal'] and unit['assembly']['digest'] == unit['canonical_assembly']['digest']
            and M.A.checked(unit['assembly']).read_text('utf8').count(expected) == 1,
            'Different assembly for the selected callback')
    return callers


def _caller_dependencies(plan, binding, methods):
    """Identify unselected co-callers while requiring the reported caller's original Code."""
    host = plan['host']
    positions, missing, caller = set(), {}, None
    for row in PROFILE.instructions(plan):
        uid, pc = row['method'], row['pc']
        require(type(uid) is int and type(pc) is int and uid >= 0 and pc >= 0
                and (uid, pc) not in positions, 'Invalid or repeated callback position')
        positions.add((uid, pc))
        expected = dict(class_id=host['class_id'], name=row['name'], descriptor=row['descriptor'],
                        source_sha256=host['origin']['sha256'], code_sha256=row['code_sha256'])
        if uid not in methods and uid != binding['caller_method']:
            require(missing.setdefault(uid, expected) == expected, 'Conflicting shared callback caller Code')
            continue
        require(methods.get(uid) == expected, 'Shared callback caller Code is absent or different')
        if uid == binding['caller_method'] and caller is None:
            caller = row
    require(caller is not None, 'Callback binding has no matching caller')
    return caller, missing


class MissingSharedCallers(ValueError):
    """The reported caller matches, but other methods share this constant."""


def _factory_caller(plan, binding, methods):
    """Only admit the factory once every original shared caller is present."""
    caller, missing = _caller_dependencies(plan, binding, methods)
    if missing:
        raise MissingSharedCallers('Shared callback caller Code is absent')
    return caller


def shared_caller_requests(sources, selection, units, frontiers):
    """Re-read shared constants from the original hosts without admitting the factories."""
    methods = {int(uid): method for uid, method in selection['selected_methods'].items()}
    jobs, sites, calls, contracts = {}, {}, set(), {}

    def collect(plan, binding, selected):
        caller, missing = _caller_dependencies(plan, binding, selected)
        label = plan['binding_label']
        require(contracts.setdefault(label, plan) == plan, 'Conflicting shared callback contracts')
        require(sites.setdefault(label, sorted(missing)) == sorted(missing),
                'Shared constant has different missing callers')
        for uid, row in missing.items():
            request = dict(method_id=uid, class_id=row['class_id'], name=row['name'], descriptor=row['descriptor'],
                           class_sha256=row['source_sha256'], code_sha256=row['code_sha256'])
            require(jobs.setdefault(uid, request) == request, 'Different Code for the same shared caller')
        return caller

    for row in frontiers:
        uid, label = row['binding']['caller_method'], row['symbol']
        unit = units.get(uid)
        require(unit and unit['UID'] == uid and unit['complete_COFF_equal'] is True
                and label in unit['imports'] and (label, uid) not in calls,
                'Expected a unique shared callback import in a paired caller')
        calls.add((label, uid))
        BASE.qualify(sources, row, methods, profile=PROFILE, caller_for_binding=collect)
    return dict(requests=[jobs[i] for i in sorted(jobs)], sites=sites, contracts=contracts,
                linked=False, executed=False)


class Expansion(BASE.Expansion):
    """Follow concrete Java targets. Keep interface declarations for dispatch replay."""

    @staticmethod
    def qualify(sources, row, methods):
        return BASE.qualify(sources, row, methods, profile=PROFILE, caller_for_binding=_factory_caller)

    def _targets(self):
        targets = {}
        for factory in self.factories.values():
            plan = factory['contract']
            if interface(plan):
                continue
            uid = plan['implementation_member']['method']
            require(domain(plan) and targets.setdefault(uid, factory['target']) == factory['target'],
                    'Conflicting original callback targets')
        return targets

    def proposal(self):
        result = super().proposal()
        for factory in result['factories'].values():
            _factory_caller(factory['contract'], factory['frontier']['binding'], self.last['methods'])
        result['interface_declarations'] = {
            label: factory['contract']['implementation_member']['method']
            for label, factory in self.factories.items() if interface(factory['contract'])}
        return result

"""Validate original receiver-bound REF_invokeSpecial lambda factories.

A private implementation is resolved in the original lookup class. The hidden
nestmate calls the ordinary non-overridable Java entry after the receiver check.
The original handle stays in the contract even though the generated instruction
is invokevirtual. Capture order and the physical managed-heap layout differ.
"""
import importlib.util
from pathlib import Path
import re


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


OWN = _load('normal-lambda-private-own-source')
EXACT = _load('normal-lambda-exact-primitive-source')
SHARED = _load('normal-lambda-shared-cp-source')
CHECK = _load('verify-normal-lambda-private-source')
H = _load('normal-lambda-initializer-source')
STATIC = _load('normal-lambda-static-cohort-source')
FUNCTION = _load('normal-lambda-function-declarations')
C, require = OWN.C, OWN.require
RULE = 'normal-lambda-bound-private-reference-int-v1'


def _parameters(captures, sam, dynamic, target):
    require(captures and C.reference(captures[0]), 'Bound private receiver required')
    require(all(C.reference(t) or t == 'I' for t in captures)
            and all(C.reference(t) for t in sam + dynamic),
            'Only exact int captures and reference arguments supported')
    require(target[:len(captures)] == captures and all(C.reference(t) for t in target[len(captures):]),
            'Every captured argument must have its exact implementation type')


def _object_overrides(sources, abstract):
    """Ignore only complete public Object signatures in the functional interface."""
    obj = sources.lookup('bootstrap', 'java/lang/Object')
    require(obj and obj['name'] == 'java/lang/Object' and obj['origin']['loader'] == 'bootstrap'
            and obj['origin']['source_id'] == 'jdk:java.base' and not obj['origin'].get('generated'),
            'Original java.base Object required')
    raw = sources.raw(obj)
    # A final instance method cannot legally be redeclared in an interface.
    return sorted(abstract.intersection((m['name'], m['descriptor']) for m in raw.methods
                  if m['access'] & 7 == 1 and not m['access'] & (8 | 16) and not m['name'].startswith('<')))


# Keep the published boolean-capture profile unchanged. Project only the
# functional-method check and keep its inverse alongside the source generator.
_read_site, SITE_INVERSE = H.project(OWN.private_site, [
    ("require(abstract=={(name,sam)},'single_exact_erased_SAM_required')",
     "ignored=_object_overrides(sources,abstract)\n"
     "    require(abstract-set(ignored)=={(name,sam)},'single_exact_erased_SAM_required')"),
    ('return dict(schema=1,rule=RULE,host=', 'return dict(schema=1,rule=RULE,object_overrides=[list(x) for x in ignored],host='),
], dict(RULE=RULE, _parameter_boundary=_parameters,
        _object_overrides=_object_overrides, capture_layout=EXACT.capture_layout))


def implementation_kind(raw, constant):
    """Read the original class MethodHandle before choosing its access rules."""
    def cp(index, tag):
        require(type(index) is int and 0 < index < len(raw.cp) and raw.cp[index]
                and raw.cp[index][0] == tag, 'Wrong bound factory constant type')
        return raw.cp[index][1]

    index, signature = cp(constant, 18)
    cp(signature, 12)
    require(0 <= index < len(raw.bootstraps), 'Missing factory bootstrap')
    handle, args = raw.bootstraps[index]
    require(len(args) == 3, 'Expected standard metafactory arguments')
    kind, member = cp(handle, 15)
    cp(member, 10)
    require(kind == 6, 'Static metafactory required')
    cp(args[0], 16)
    cp(args[2], 16)
    kind, member = cp(args[1], 15)
    cp(member, 10)
    return kind


def site(sources, host, constant):
    require(implementation_kind(sources.raw(host), constant) == 7,
            'Original private REF_invokeSpecial method handle required')
    plan = _read_site(sources, host, constant)
    if plan['interface']['name'] in ('java/util/Comparator', FUNCTION.FUNCTION):
        interface = sources.classes[plan['interface']['class_id']]
        sam = (plan['sam_name'], plan['sam_descriptor'])
        abstract = {sam, *map(tuple, plan['object_overrides'])}
        if plan['interface']['name'] == FUNCTION.FUNCTION:
            plan['function_declarations'] = FUNCTION.declarations(C, sources, interface, abstract, *sam)
        else:
            plan['comparator_declarations'] = STATIC._comparator_declarations(sources, interface, abstract, *sam)
    require(domain(plan), 'Receiver-bound private lambda required')
    require(instructions(plan) == SHARED.occurrences(sources, host, constant),
            'Original invokedynamic instruction differs')
    return plan


def domain(plan):
    try:
        return _bound_domain(plan)
    except (KeyError, TypeError, AttributeError, ValueError, IndexError):
        return False


def _bound_domain(plan):
    host, impl = plan['host'], plan['implementation']
    member, access, call = plan['implementation_member'], plan['private_access'], plan['invocation']
    captures = plan['captures']
    args, result = C.P.signature(impl['descriptor'])
    owner = 'L' + host['name'] + ';'
    _parameters(captures, plan['sam_arguments'], plan['instantiated_arguments'], [owner, *args])
    if plan['interface']['name'] == FUNCTION.FUNCTION or 'function_declarations' in plan:
        if (not FUNCTION.matches(plan) or plan['object_overrides'] != [list(FUNCTION.EQUALS)]
                or plan['sam_arguments'] != ['Ljava/lang/Object;'] or plan['sam_result'] != 'Ljava/lang/Object;'
                or 'comparator_declarations' in plan):
            return False
    if plan['interface']['name'] == 'java/util/Comparator':
        if (plan['object_overrides'] != [list(STATIC._EQUALS)]
                or (plan['sam_name'], plan['sam_descriptor']) != STATIC._COMPARE
                or plan['sam_arguments'] != ['Ljava/lang/Object;'] * 2
                or not all(plan[k + '_result'] == 'I' for k in ('sam', 'instantiated', 'implementation'))
                or not STATIC.comparator_declarations_match(plan)):
            return False
    return (plan['rule'] == RULE and impl['reference_kind'] == call['reference_kind'] == 7
            and not impl['interface'] and host['name'] == impl['owner'] == member['owner']
            and all(impl[k] == member[k] for k in ('name', 'descriptor'))
            and host['class_id'] == member['class_id'] == access['lookup_host']['id']
            and host['name'] == access['lookup_host']['name']
            and host['origin'] == access['lookup_host']['origin'] == access['declaring_Class']
            and member['class_sha256'] == host['origin']['sha256']
            and member['loader'] == host['origin']['loader'] and member['source_id'] == host['origin']['source_id']
            and member['access'] & 7 == 2 and not member['access'] & (8 | 0x100 | 0x400)
            and not member['name'].startswith('<') and bool(re.fullmatch('[0-9a-f]{64}', member['code_sha256'] or ''))
            and access['target_method'] == member['method'] and access['hidden_nestmate'] is True
            and access['STRONG'] is True and access['raw_NestHost_invented'] is False
            and access['private_method_non_overridable'] is True and not host['origin'].get('generated')
            and plan['normalized_invocation_kind'] == call['normalized_reference_kind'] == 5
            and call['opcode'] == 182 and call['receiver_source'] == 'capture0'
            and call['exact_original_normal_member_entry_required'] is True
            and not any(call[k] for k in ('virtual_override_selection_required',
                                         'direct_declared_Java_body_required', 'declaring_owner_initialization_requested'))
            and call['declared_arguments'] == args and plan['implementation_result'] == result
            and call['effective_arguments'] == plan['implementation_arguments'] == [owner, *args]
            and len(plan['instantiated_arguments']) == len(plan['sam_arguments'])
            and len(captures) + len(plan['sam_arguments']) == 1 + len(args) <= 16
            and len(captures) <= 15 and plan['capture_layout'] == EXACT.capture_layout(captures))


def instructions(plan):
    require(domain(plan), 'Invalid private bound contract')
    return [plan['source_instruction'].copy()]


def instruction_origin(plan):
    row, = instructions(plan)
    return dict(host_method=row['method'], host_Code_sha256=row['code_sha256'], site=plan['constant'], pc=row['pc'])


def verify_contract(sources, plan):
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Private lambda differs from the original caller, target or captures')
    return True


def capture_layout(plan):
    require(domain(plan), 'Expected a validated private capture layout')
    return EXACT.capture_layout(plan['captures'])


def generated_class(plan):
    require(domain(plan), 'Bound receiver required for hidden class')
    return OWN._private_generated_class(plan)


# The independent decoder distinguishes aload from iload and checks each
# field descriptor, constructor argument, cast, call and return instruction.
_decode, DECODE_INVERSE = H.project(CHECK.semantics, [
    ("or t=='Z' for t in captures", "or t=='I' for t in captures"),
    ("captured_booleans=sum(t=='Z' for t in captures)", "captured_ints=sum(t=='I' for t in captures)"),
], {})


def semantics(blob, plan, record=None):
    require(domain(plan) and blob == generated_class(plan), 'Unexpected generated private Class bytes')
    return _decode(blob, plan, record)

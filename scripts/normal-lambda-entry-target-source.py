"""Additional entry factories for final virtual getters and static int predicates.

The original constant determines the rule. Shared invokedynamic sites retain
every occurrence, even if a particular call is outside the selected code.
"""
from pathlib import Path
import importlib.util
import re


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


BOUND = _load('normal-lambda-bound-private-runtime')
PUBLIC = _load('normal-lambda-public-instance-runtime-source')
PRIMITIVE = _load('normal-lambda-static-primitive-sam-runtime-source')
C, require = BOUND.C, BOUND.require
SHARED, EXACT = PUBLIC.F, PRIMITIVE.F.E
instructions = SHARED.instructions
instruction_origin = SHARED.instruction_origin


def _ordinary(plan):
    member, handle, ordinary = (plan[k] for k in ('implementation_member', 'implementation', 'ordinary_target'))
    return (not handle['interface'] and not member['access'] & (0x100 | 0x400)
            and all(member[k] == handle[k] for k in ('owner', 'name', 'descriptor'))
            and not member['name'].startswith('<')
            and bool(re.fullmatch('[0-9a-f]{64}', member['code_sha256'] or ''))
            and member['class_sha256'] == ordinary['class_sha256']
            and ordinary['CallerSensitive'] is False and ordinary['signature_polymorphic'] is False)


def getter(plan):
    """The first SAM argument supplies the receiver after an erased reference cast."""
    if plan.get('rule') not in (SHARED.RULE, SHARED.BASE.RULE):
        return False
    impl, call = plan['implementation'], plan['invocation']
    owner = 'L' + impl['owner'] + ';'
    return (PUBLIC.ASM.domain(plan) and _ordinary(plan)
            and impl['reference_kind'] == call['reference_kind'] == 5
            and plan['implementation_member']['access'] & 15 == 1
            and call['opcode'] == 182 and call['receiver_source'] == 'SAM0'
            and not call['declaring_owner_initialization_requested']
            and not call['direct_declared_Java_body_required']
            and not plan['captures'] and len(plan['sam_arguments']) == 1
            and plan['implementation_arguments'] == plan['instantiated_arguments'] == [owner]
            and all(C.reference(plan[k]) for k in ('sam_result', 'instantiated_result', 'implementation_result'))
            and impl['descriptor'] == '()' + plan['implementation_result'])


def predicate(plan):
    if plan.get('rule') != EXACT.RULE:
        return False
    captures, args = plan['captures'], plan['sam_arguments']
    return (_ordinary(plan) and plan['implementation']['reference_kind'] == 6
            and bool(plan['implementation_member']['access'] & 8)
            and plan['primitive_type_adaptation'] == 'exact_descriptor_identity_only'
            and all(C.reference(t) or t == 'I' for t in captures)
            and 1 <= len(args) <= 15 and len(captures) + len(args) <= 16
            and all(t == 'I' for t in args) and args == plan['instantiated_arguments']
            and plan['implementation_arguments'] == captures + args
            and plan['sam_result'] == plan['instantiated_result'] == plan['implementation_result'] == 'Z'
            and plan['sam_descriptor'] == plan['instantiated_descriptor'] == '(' + ''.join(args) + ')Z'
            and plan['implementation']['descriptor'] == '(' + ''.join(captures + args) + ')Z'
            and plan['capture_layout'] == EXACT.capture_layout(captures))


def domain(plan):
    try:
        return getter(plan) or predicate(plan)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def final_owner(sources, plan):
    member = plan['implementation_member']
    cls = sources.classes[member['class_id']]
    raw = sources.raw(cls)
    require(cls['id'] == member['class_id'] and cls['name'] == member['owner']
            and cls['origin']['sha256'] == member['class_sha256']
            and cls['access'] == raw.access and not raw.access & 0x200
            and (raw.access | member['access']) & 16,
            'Overridable public reference needs its full virtual dispatch table')


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp) and raw.cp[constant]
            and raw.cp[constant][0] == 18, 'Original invokedynamic constant required')
    index, _ = raw.cp[constant][1]
    require(0 <= index < len(raw.bootstraps), 'Missing original bootstrap')
    handle, args = raw.bootstraps[index]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] for i in [handle, *args])
            and [raw.cp[i][0] for i in [handle, *args]] == [15, 16, 15, 16],
            'Expected standard LambdaMetafactory constants')
    kind = C.handle(raw, args[1])['reference_kind']
    if kind == 5:
        plan = SHARED.site(sources, host, constant)
        require(getter(plan), 'Expected a public receiver-only reference')
        final_owner(sources, plan)
    else:
        require(kind == 6, 'Expected public REF5 or static REF6')
        plan = EXACT.primitive_site(sources, host, constant)
        require(predicate(plan), 'Expected exact int arguments and a boolean result')
    require(instructions(plan) == SHARED.occurrences(sources, host, constant),
            'Original invokedynamic occurrence inventory changed')
    return plan


def verify_contract(sources, plan):
    require(domain(plan) and site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Entry factory differs from original caller, target or capture types')
    return True


def generated_class(plan):
    require(domain(plan), 'Expected an exact predicate or public getter')
    return (SHARED if getter(plan) else EXACT).generated_class(plan)


def capture_layout(plan):
    require(domain(plan), 'Invalid additional entry capture domain')
    if getter(plan):
        return dict(abi=2, reference_prefix=0, payload_bytes=0, fields=[])
    return EXACT.capture_layout(plan['captures'])


def semantics(blob, plan, record=None):
    require(blob == generated_class(plan), 'Generated Class bytes changed')
    return (PUBLIC.V if getter(plan) else PRIMITIVE.BASE.EV).semantics(blob, plan, record)

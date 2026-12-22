"""Compose exact I/Z arguments and unary long callbacks with the static module profile.

The existing primitive Source API owns eligibility, Class serialization and
loader/access proofs. Exact int/boolean arguments can feed a reference result
or an uncaptured void action in the originating interface. Exact predicates
preserve each primitive argument and return a boolean. An exact (J)J callback
passes one full-width value through the same Context32 boundary.
"""
from pathlib import Path
import importlib.util

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


OLD = load('primitive_SAM_preserved_static_profile', 'normal-lambda-static-module-cohort-source.py')
C, H, E = OLD.C, OLD.H, OLD.E
require = C.require


def exact_predicate(plan):
    """Reference or I/Z captures followed by exact I/Z parameters and a Z return."""
    if (plan.get('rule') != E.RULE or 'host_initializer' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    captures, args = plan.get('captures'), plan.get('sam_arguments')
    if (not isinstance(captures, list) or not isinstance(args, list)
            or len(captures) > 15 or not 1 <= len(args) <= 15 or len(captures) + len(args) > 16
            or not all(isinstance(t, str) and (C.reference(t) or t in ('I', 'Z')) for t in captures)
            or not all(t in ('I', 'Z') for t in args)):
        return False
    target, member = plan.get('implementation', {}), plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    interface = plan.get('interface', {}).get('name')
    sam = '(' + ''.join(args) + ')Z'
    full = '(' + ''.join(captures + args) + ')Z'
    return (isinstance(interface, str) and bool(interface)
            and plan.get('factory_descriptor') == '(' + ''.join(captures) + ')L' + interface + ';'
            and plan.get('capture_layout') == E.capture_layout(captures)
            and plan.get('sam_descriptor') == plan.get('instantiated_descriptor') == sam
            and plan.get('instantiated_arguments') == args
            and plan.get('implementation_arguments') == captures + args
            and plan.get('sam_result') == plan.get('instantiated_result') == plan.get('implementation_result') == 'Z'
            and target.get('reference_kind') == 6 and target.get('interface') is False
            and target.get('descriptor') == member.get('descriptor') == full
            and all(target.get(k) is not None and target[k] == member.get(k) for k in ('owner', 'name'))
            and member.get('access', 0) & 0x508 == 8 and bool(member.get('code_sha256'))
            and bool(member.get('class_sha256')) and ordinary.get('class_sha256') == member['class_sha256']
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


def primitive_sam_domain(plan):
    if 'host_initializer' in plan:
        return OLD.F.interface_initializer_action(plan)
    if exact_predicate(plan) or OLD.F.long_unary(plan) or OLD.F.array_int_function(plan):
        return True
    return (plan.get('rule') == E.RULE and plan['implementation']['reference_kind'] == 6
            and plan['primitive_type_adaptation'] == 'exact_descriptor_identity_only'
            and all(C.reference(t) for t in plan['captures'])
            and any(t in ('I', 'Z') for t in plan['sam_arguments'])
            and all(C.reference(t) or t in ('I', 'Z') for t in
                    plan['sam_arguments'] + plan['instantiated_arguments'] + plan['implementation_arguments'])
            and all(C.reference(plan[k]) for k in ('sam_result', 'instantiated_result', 'implementation_result'))
            and len(plan['captures']) <= 15 and len(plan['sam_arguments']) <= 15
            and len(plan['implementation_arguments']) <= 16
            and plan['ordinary_target']['CallerSensitive'] is False
            and plan['ordinary_target']['signature_polymorphic'] is False)


def domain(plan):
    return OLD.domain(plan) or primitive_sam_domain(plan)


def site(sources, host, constant):
    raw = sources.raw(host)
    require(type(constant) is int and 0 < constant < len(raw.cp)
            and raw.cp[constant] is not None and raw.cp[constant][0] == 18,
            'Original InvokeDynamic constant required')
    bootstrap, _ = raw.cp[constant][1]
    _, args = raw.bootstraps[bootstrap]
    require(len(args) == 3 and all(0 < i < len(raw.cp) and raw.cp[i] is not None for i in args)
            and tuple(raw.cp[i][0] for i in args) == (16, 15, 16),
            'Original standard MethodType/Handle/MethodType constants required')
    sam_args, result = C.P.signature(C.method_type(raw, args[0]))
    if not any(not C.reference(t) for t in sam_args):
        return OLD.site(sources, host, constant)
    if result == 'V':
        plan = OLD.site(sources, host, constant)
        require(OLD.F.interface_initializer_action(plan), 'Expected an exact interface initializer action')
        return plan
    plan = E.primitive_site(sources, host, constant)
    require(primitive_sam_domain(plan), 'Expected a supported exact primitive SAM')
    return plan


instructions = OLD.instructions
instruction_origin = OLD.instruction_origin
capture_layout = OLD.capture_layout


def verify_contract(sources, plan):
    require(site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Complete original primitive SAM contract differs')
    require(instructions(plan) == OLD.F.X.occurrences(sources, sources.classes[plan['host']['class_id']], plan['constant']),
            'Complete original instruction inventory required')
    return True


def generated_class(plan):
    require(domain(plan), 'Qualified static Class program required')
    return E.generated_class(plan) if primitive_sam_domain(plan) else OLD.generated_class(plan)

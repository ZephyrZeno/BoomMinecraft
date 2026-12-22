"""Compose exact I/Z arguments and unary long callbacks with the static module profile.

The existing primitive Source API owns eligibility, Class serialization and
loader/access proofs. Exact int/boolean arguments can feed a reference result
or an uncaptured void action in the originating interface. Exact predicates
preserve each primitive argument and return a boolean. An exact (J)J callback
passes one full-width value through the same Context32 boundary.
Reference predicates preserve the erased argument cast. Suppliers with no
dynamic arguments read captured state in declaration order.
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
    return _exact_static(plan, captures, args, args, 'Z')


def _exact_static(plan, captures, erased, instantiated, result, *, erased_result=None):
    """Check the complete signature again at the metadata and assembly boundaries."""
    target, member = plan.get('implementation', {}), plan.get('implementation_member', {})
    ordinary = plan.get('ordinary_target', {})
    interface = plan.get('interface', {}).get('name')
    if erased_result is None:
        erased_result = result
    sam = '(' + ''.join(erased) + ')' + erased_result
    dynamic = '(' + ''.join(instantiated) + ')' + result
    full = '(' + ''.join(captures + instantiated) + ')' + result
    return (isinstance(interface, str) and bool(interface)
            and plan.get('factory_descriptor') == '(' + ''.join(captures) + ')L' + interface + ';'
            and plan.get('capture_layout') == E.capture_layout(captures)
            and plan.get('sam_arguments') == erased and plan.get('sam_descriptor') == sam
            and plan.get('instantiated_arguments') == instantiated and plan.get('instantiated_descriptor') == dynamic
            and plan.get('implementation_arguments') == captures + instantiated
            and plan.get('sam_result') == erased_result
            and plan.get('instantiated_result') == plan.get('implementation_result') == result
            and target.get('reference_kind') == 6 and target.get('interface') is False
            and target.get('descriptor') == member.get('descriptor') == full
            and all(target.get(k) is not None and target[k] == member.get(k) for k in ('owner', 'name'))
            and member.get('access', 0) & 0x508 == 8 and bool(member.get('code_sha256'))
            and bool(member.get('class_sha256')) and ordinary.get('class_sha256') == member['class_sha256']
            and ordinary.get('CallerSensitive') is False and ordinary.get('signature_polymorphic') is False)


_OBJECT = 'Ljava/lang/Object;'
_CALLBACKS = {
    'java/util/function/Predicate': ('test', [_OBJECT], 'Z'),
    'java/util/function/BooleanSupplier': ('getAsBoolean', [], 'Z'),
    'java/util/function/IntSupplier': ('getAsInt', [], 'I'),
    'java/util/function/Supplier': ('get', [], _OBJECT),
}


def exact_callback(plan):
    """Allow one erased reference predicate or an exact no-argument supplier."""
    shape = _CALLBACKS.get(plan.get('interface', {}).get('name'))
    if (shape is None or plan.get('rule') != E.RULE or 'host_initializer' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    name, erased, result = shape
    captures, actual = plan.get('captures'), plan.get('instantiated_arguments')
    if (plan.get('sam_name') != name or not isinstance(captures, list) or len(captures) > 15
            or not isinstance(actual, list) or len(actual) != len(erased)
            or not all(isinstance(t, str) and C.reference(t) for t in actual)
            or not all(isinstance(t, str) and (C.reference(t) or t in ('I', 'J', 'Z')) for t in captures)):
        return False
    # Existing reference-only and int/float Supplier records keep their rule.
    if result == _OBJECT and 'J' not in captures:
        return False
    return _exact_static(plan, captures, erased, actual, result)


def exact_reference_result(plan):
    """A static factory takes exact I/Z and reference parameters and returns a reference.

    Only the result may erase to Object. No parameter casts, boxing, or
    narrowing of the implementation result are needed for this case.
    """
    if (plan.get('rule') != E.RULE or 'host_initializer' in plan
            or plan.get('primitive_type_adaptation') != 'exact_descriptor_identity_only'):
        return False
    captures, args = plan.get('captures'), plan.get('sam_arguments')
    result, erased = plan.get('instantiated_result'), plan.get('sam_result')
    if (not isinstance(captures, list) or not isinstance(args, list)
            or len(captures) > 15 or len(args) > 15 or len(captures) + len(args) > 16
            or not all(isinstance(t, str) and C.reference(t) for t in captures)
            or not any(t in ('I', 'Z') for t in args)
            or not all(isinstance(t, str) and (C.reference(t) or t in ('I', 'Z')) for t in args)
            or not isinstance(result, str) or not C.reference(result) or erased not in (result, _OBJECT)):
        return False
    return _exact_static(plan, captures, args, args, result, erased_result=erased)


def primitive_sam_domain(plan):
    if 'host_initializer' in plan:
        return OLD.F.interface_initializer_action(plan)
    if exact_predicate(plan) or exact_callback(plan) or OLD.F.long_unary(plan) or OLD.F.array_int_function(plan):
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
    factory = raw.symbol(constant)['InvokeDynamic']
    captures, interface = C.P.signature(factory['descriptor'])
    shape = _CALLBACKS.get(interface[1:-1]) if interface.startswith('L') else None
    if (shape is not None and shape[1:] == (sam_args, result)
            and (result != _OBJECT or 'J' in captures)
            and all(C.reference(t) or t in ('I', 'J', 'Z') for t in captures)):
        plan = E.primitive_site(sources, host, constant, allow_scalar_result_only=True)
        require(exact_callback(plan), 'Expected an exact static predicate or supplier')
        return plan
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

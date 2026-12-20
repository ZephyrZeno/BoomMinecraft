"""Compose exact I/Z arguments and unary long callbacks with the static module profile.

The existing primitive Source API owns eligibility, Class serialization and
loader/access proofs. Exact int/boolean arguments can feed a reference result
or an uncaptured void action in the originating interface. An exact (J)J callback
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


def primitive_sam_domain(plan):
    if 'host_initializer' in plan:
        return OLD.F.interface_initializer_action(plan)
    if OLD.F.long_unary(plan) or OLD.F.array_int_function(plan):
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

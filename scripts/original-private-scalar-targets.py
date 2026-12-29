"""Find original Java bodies behind same-host REF5 callbacks with scalar captures.

The discovery API preserves the original method and field identities for
the assembly producer. Neither operation installs a factory or a method table.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BATCH = _load('original-bound-lambda-batch')
VERIFY = _load('verify-normal-lambda-exact-primitive-source')
F = BATCH.F.F
C = F.C
require, reference, project = F.require, F.C.reference, F.H.project
RULE = 'normal-lambda-own-private-scalar-REF5-source-v1'


def _parameters(captures, sam, dynamic, target):
    require(captures and reference(captures[0]) and any(t in ('I', 'J', 'D') for t in captures)
            and all(reference(t) or t in ('I', 'J', 'D', 'Z') for t in captures),
            'Expected a captured receiver and exact int, long or double captures')
    require(captures + dynamic == target and len(sam) == len(dynamic)
            and all((reference(t) and reference(v)) or t == v == 'I'
                    for t, v in zip(sam, dynamic)),
            'Capture prefix or exact SAM parameter differs')


# Keep the same hidden-nest access and class-loader checks as the original
# private profile. The handle already denotes invokevirtual, so no REF7
# normalization is allowed. Preserve the historical writers and decoders.
_read, SITE_INVERSE = project(F.OWN.private_site, [
    ("implementation['reference_kind']==7,'own_private_REF7_handle_required'",
     "implementation['reference_kind']==5,'own_private_REF5_handle_required'"),
], dict(RULE=RULE, _parameter_boundary=_parameters, capture_layout=F.EXACT.capture_layout))
_bound, DOMAIN_INVERSE = project(F._bound_domain, [
    ("impl['reference_kind'] == call['reference_kind'] == 7",
     "impl['reference_kind'] == call['reference_kind'] == 5"),
], dict(RULE=RULE, _parameters=_parameters))


def _check(plan):
    require(_bound(plan) and plan['implementation_result'] == plan['instantiated_result']
            and plan['factory_descriptor'] == '(' + ''.join(plan['captures']) + ')L' + plan['interface']['name'] + ';',
            'Expected the original non-overridable receiver and exact result')
    for name in ('sam', 'instantiated'):
        require(plan[name + '_descriptor'] ==
                '(' + ''.join(plan[name + '_arguments']) + ')' + plan[name + '_result'],
                'SAM descriptor differs from its arguments and result')
    erased, actual = plan['sam_result'], plan['instantiated_result']
    require(erased == actual or (reference(actual) and erased == 'Ljava/lang/Object;'),
            'Result conversion requires a separate rule')


def site(sources, host, constant):
    require(F.implementation_kind(sources.raw(host), constant) == 5, 'Original REF5 handle required')
    plan = _read(sources, host, constant)
    _check(plan)
    require([plan['source_instruction']] == F.SHARED.occurrences(sources, host, constant),
            'Expected one original invokedynamic instruction')
    return plan


# Long and double captures use two local slots in <init> and $capture. The original
# primitive serializer and independent decoder already handle both layouts.
_write, WRITER_INVERSE = project(F.EXACT.generated_class, [
    ('ref(sam,0xb8,p.member(', 'ref(sam,0xb6,p.member('),
], {})
_steps, STEPS_INVERSE = project(VERIFY.steps, [
    ('(0xb4,0xb5,0xb7,0xb8)', '(0xb4,0xb5,0xb6,0xb7)'),
], {})
_decode, DECODER_INVERSE = project(VERIFY.semantics, [
    ("plan['implementation']['reference_kind']==6 and plan['primitive_type_adaptation']=='exact_descriptor_identity_only'",
     "plan['implementation']['reference_kind']==5 and plan['rule']==RULE"),
    ('Explicit exact primitive static contract required', 'Private scalar REF5 contract required'),
    ("args,result=C.P.signature(impl['descriptor'])",
     "declared,result=C.P.signature(impl['descriptor']);args=['L'+impl['owner']+';',*declared]"),
    ("sam.append((0xb8,impl['owner']", "sam.append((0xb6,impl['owner']"),
    ('static invocation/return semantics', 'private invocation/return semantics'),
    ('original_handle_kind=6,invocation_opcode=184', 'original_handle_kind=5,invocation_opcode=182'),
], dict(steps=_steps, RULE=RULE))


def generated_class(plan):
    _check(plan)
    return _write(plan)


def semantics(blob, plan, record=None):
    _check(plan)
    return _decode(blob, plan, record)


def domain(plan):
    """The private scalar producer only handles exact primitive values."""
    try:
        if plan.get('rule') != RULE:
            return False
        _check(plan)
        return (not plan['host']['origin'].get('transformed')
                and not plan['private_access']['lookup_host']['access'] & 0x200
                and plan['ordinary_target']['CallerSensitive'] is False
                and plan['ordinary_target']['signature_polymorphic'] is False
                and (reference(plan['sam_result']) or plan['sam_result'] in ('V', 'I', 'J', 'Z')))
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        return False


def verify_contract(sources, plan):
    require(domain(plan) and site(sources, sources.classes[plan['host']['class_id']], plan['constant']) == plan,
            'Private scalar factory differs from the original host and handle')
    return True


def instructions(plan):
    require(domain(plan), 'Invalid private scalar callback')
    return [plan['source_instruction'].copy()]


def instruction_origin(plan):
    row, = instructions(plan)
    return dict(host_method=row['method'], host_Code_sha256=row['code_sha256'], site=plan['constant'], pc=row['pc'])


def capture_layout(plan):
    require(domain(plan), 'Invalid private scalar capture layout')
    return F.EXACT.capture_layout(plan['captures'])


_PROFILE = SimpleNamespace(site=site, instructions=lambda plan: [plan['source_instruction']],
                           generated_class=generated_class, semantics=semantics)


def implementation_requests(sources, selection, units, frontiers):
    """Verify the caller, handle, emitted descriptor and Code before queuing a target."""
    methods = {int(k): v for k, v in selection['selected_methods'].items()}
    require(len(methods) == len(selection['selected_methods']), 'Ambiguous selected method')
    sites, jobs = {}, {}
    for row in frontiers:
        label, caller = row['symbol'], row['binding']['caller_method']
        unit = units.get(caller)
        require(label not in sites and unit and unit['UID'] == caller and unit['complete_COFF_equal'] is True
                and label in unit['imports'], 'Expected one paired caller per private factory')
        proof = BATCH.qualify(sources, row, methods, profile=_PROFILE)
        sites[label] = proof
        uid, target = proof['contract']['implementation_member']['method'], proof['target']
        require(type(uid) is int and uid >= 0, 'Invalid private target identity')
        if uid in methods:
            require(methods[uid] == target, 'Selected private implementation differs')
            continue
        request = dict(method_id=uid, class_id=target['class_id'], name=target['name'],
                       descriptor=target['descriptor'], class_sha256=target['source_sha256'],
                       code_sha256=target['code_sha256'])
        require(jobs.setdefault(uid, request) == request, 'Conflicting original private implementations')
    return dict(requests=[jobs[i] for i in sorted(jobs)], sites=sites,
                factory_installed=False, linked=False, executed=False)

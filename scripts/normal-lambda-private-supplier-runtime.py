"""Build receiver-bound Supplier classes for original same-host REF_invokeSpecial sites.

Only a private method with the original lookup class as its receiver can use
this profile. Keep the original handle in metadata. The generated get method
uses the existing private invocation lowerer and the normal Java method entry.
"""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RETAINED = _load('normal-lambda-retained-runtime-source')
BATCH = _load('post-hidden-normal-batch-runtime-source')
SOURCE = _load('original-captured-supplier-source')
ASM = _load('normal-lambda-private-own-assembly')
MIXED = RETAINED.MIXED
SHARED = MIXED.PRIVATE.F.SHARED
OWN = BATCH.OWN
C, require = MIXED.C, MIXED.require


def check(plan):
    BATCH._private_contract_shape(plan)
    receiver = 'L' + plan['host']['name'] + ';'
    require(plan['interface']['name'] == SOURCE.SUPPLIER and plan['sam_name'] == 'get'
            and plan['sam_descriptor'] == '()Ljava/lang/Object;' and not plan['sam_arguments']
            and plan['factory_descriptor'] == f'({receiver})L{SOURCE.SUPPLIER};'
            and plan['captures'] == plan['implementation_arguments'] == [receiver]
            and plan['capture_layout'] == OWN.capture_layout([receiver])
            and plan['invocation']['receiver_source'] == 'capture0'
            and C.reference(plan['implementation_result'])
            and plan['implementation_result'] == plan['instantiated_result']
            and plan['implementation']['descriptor'] == '()' + plan['implementation_result'],
            'Expected a private reference-returning Supplier with one captured host')
    return True


def site(sources, host, constant):
    plan = OWN.private_site(sources, host, constant)
    check(plan)
    return plan


def verify_contract(sources, plan):
    check(plan)
    return BATCH.verify_contract(sources, plan)


def semantics(blob, plan, record=None):
    check(plan)
    return BATCH.PRIVATE.semantics(blob, plan, record)


def _body(record, sources, *, selection, available_symbols):
    plan = record['contract']
    verify_contract(sources, plan)
    MIXED.selected_member(plan['implementation_member'], selection, available_symbols)
    text, proof = ASM.private_body(record, sources)
    member = plan['implementation_member']['method']
    require(proof['target_original_normal_entry'] == f'boom_m{member}' and proof['reference_kind'] == 7
            and proof['normalized_reference_kind'] == 5 and not proof['virtual_override_selection_required'],
            'Expected exact private method invocation')
    return text, proof


def _profile():
    # Compose new records with the existing named, ordinary and hidden classes.
    # Use isolated function scopes so other factory rules keep their own checks.
    metadata = SimpleNamespace(RULE=OWN.RULE, instructions=SHARED.instructions,
                               instruction_origin=SHARED.instruction_origin, generated_class=OWN.generated_class)
    writer = MIXED.clone(SHARED.record, verify_contract=verify_contract, generated_class=OWN.generated_class)
    mirror = MIXED.PRIVATE.MIRROR
    create = MIXED.clone(mirror.record, S=SimpleNamespace(record=writer))
    validate = MIXED.clone(MIXED.PRIVATE.BASE._normal_record, F=metadata,
                           record_semantics=BATCH.record_semantics)

    def normal(record, blob, cid, uid, fid, *, mirror_authority):
        check(record['contract'])
        return MIXED.clone(validate, mirror_authority=mirror_authority)(record, blob, cid, uid, fid)

    def counts(records):
        for g in records:
            check(g['contract'])
        return dict(own_private_REF7=len(records))

    runtime = SimpleNamespace(F=metadata, record=create, normal_record=normal, semantics=semantics,
                              record_semantics=BATCH.record_semantics)

    def selected(plan):
        check(plan)
        return runtime

    profile = MIXED.private_module(MIXED, PRIVATE=runtime, PRIVATE_ASM=SimpleNamespace(body=_body),
                                   site=site, verify_contract=verify_contract, domain=check,
                                   _runtime=selected, rule_counts=counts)
    profile._members = MIXED.clone(MIXED.STATIC._members, PROFILE=SimpleNamespace(domain=check),
                                   member_layout=profile.member_layout,
                                   V=SimpleNamespace(C=C, I=C.I, semantics=semantics))
    return profile


PROFILE = _profile()
propose = PROFILE.propose
namespace = PROFILE.namespace
render = PROFILE.render
members = PROFILE.members
project_units = MIXED.clone(RETAINED.project_units,
                             _producer=MIXED.clone(RETAINED._producer, MIXED=PROFILE))

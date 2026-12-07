"""Compose typed SAM Class programs with the complete preserved runtime profile."""
from pathlib import Path
import importlib.util, types

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = load('primitive_SAM_runtime_Source', 'normal-lambda-static-primitive-sam-source.py')
M = load('primitive_SAM_preserved_runtime', 'normal-lambda-static-module-cohort-runtime-source.py')
P = load('primitive_SAM_retained_scalar_layouts', 'normal-lambda-retained-int-predicate-fields-source.py')
ASM = load('primitive_SAM_runtime_assembly', 'normal-lambda-static-primitive-sam-assembly.py')
C, B, V, BASE, MIRROR = F.C, M.B, M.V, M.BASE, M.MIRROR
require, clone = F.require, M.clone


def semantics(blob, plan, record=None):
    require(F.domain(plan), 'Qualified static primitive SAM or preserved module Class required')
    return (BASE.EV if plan['rule'] == F.E.RULE else V).semantics(blob, plan, record)


record_semantics = clone(M.record_semantics, semantics=semantics)
record_layout = clone(M.record_layout, F=F)
validate_fields = clone(M.validate_fields, F=F)
_record = clone(M._record, F=F, verify_contract=F.verify_contract, generated_class=F.generated_class,
                instruction_origin=F.instruction_origin, record_layout=record_layout)
record = clone(M.record, S=types.SimpleNamespace(record=_record))
validator = clone(M.validator, F=F, record_semantics=record_semantics, validate_fields=validate_fields)
normal_record = clone(M.normal_record, validator=validator)
propose = clone(M.propose, F=F, record=record, validator=validator)
namespace = clone(M.namespace, validator=validator)
_project_units = clone(M.project_units, validator=validator)


def project_units(*args, **kwargs):
    helper = B.D.R.module('normal-lambda-primitive-runtime-source')
    original = helper.checked_layout
    try:
        helper.checked_layout = P.checked_layout
        plans, model = _project_units(*args, **kwargs)
    finally:
        helper.checked_layout = original
    return plans, dict(model, retained_field_qualification=dict(
        checker=B.R.artifact(P.__file__), source_inverse=P.SOURCE_INVERSE,
        all_original_layout_checks_preserved=True, original_checker_restored=True))


def render(records, sources, failure_symbol):
    writer, inverse = F.H.project(BASE.S.render, [
        ("require(record['contract']['rule'] == C.RULE, 'Only original static reference rule')",
         "require(F.verify_contract(sources,record['contract']), 'Complete original typed static cohort required')")],
        dict(F=F, ASM=ASM))
    result = writer(records, sources, failure_symbol)
    result['renderer_source_inverse'] = inverse
    return result


member_layout = clone(M.member_layout, F=F)
_members = clone(M._members, PROFILE=F, member_layout=member_layout,
                 V=types.SimpleNamespace(C=C, I=C.I, semantics=semantics))
members = clone(M.members, F=F, normal_record=normal_record, _members=_members)
qualified_mirror_record, named_bootstrap, PROVENANCE = M.qualified_mirror_record, M.named_bootstrap, M.PROVENANCE

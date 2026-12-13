"""Runtime metadata for int-capturing predicates with a reference SAM.

Use the existing class and field readers for the entire previous namespace.
The additional layout requires a verified original bootstrap, generated Class
bytes, declaration order, field identities and ABI2 scalar widths.
"""
from pathlib import Path
import importlib.util
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'predicate_runtime_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


F = _load('normal-lambda-int-capture-reference-predicate')
AFTER = _load('normal-lambda-after-named-runtime-source')
NAMED = _load('named-generated-class-runtime-source')
OLD = AFTER.S.P
C, require, clone = F.C, F.require, F.clone


def _retained(record, declarations):
    plan = record['contract']
    if plan['rule'] != F.RULE:
        return OLD.retained_predicate(record, declarations)
    require(F.domain(plan) and record['origin']['generated']['generator'] == F.RULE,
            'Int capture predicate identity required')
    blob = OLD.A.checked(record['class_file']).read_bytes()
    require(blob == F.generated_class(plan), 'Generated predicate Class differs')
    F.semantics(blob, plan, record)
    raw = C.I.Source(blob)
    require(raw.fields == declarations, 'Predicate field declarations differ')
    F._validate_fields(record, raw, record['layout']['fields'][0]['id'])
    return True


checked_layout = clone(OLD.checked_layout, retained_predicate=_retained)


def validator(authority):
    def validate(record, blob, cid, uid, fid):
        return F.normal_record(record, blob, cid, uid, fid, mirror_authority=authority)
    return validate


def named_fields(rows, arena, ranges, record):
    if not record['own_instance_fields']:
        return AFTER.named_fields(rows, arena, ranges, record)
    require(record.get('definition_profile') == AFTER.N.PROFILE, 'Verified named profile required')
    ref = record['class_file']
    raw = C.I.Source(OLD.A.checked(ref).read_bytes())
    fields = record['fields']
    require(raw.name == record['raw_class_name'] and ref['digest']['sha256'] == record['source_sha256']
            and len(fields) == len(raw.fields)
            and all(all(field[key] == decl[key] for key in ('name', 'descriptor', 'access'))
                    for field, decl in zip(fields, raw.fields)), 'Retained named Class declarations differ')
    NAMED.append_named_fields(rows, arena, ranges, record, AFTER.N)


def _profile():
    return SimpleNamespace(BASE=AFTER.S.BASE, B=AFTER.S.B, P=SimpleNamespace(checked_layout=checked_layout),
                           validator=validator, V=AFTER.S.V)


def namespace(*args):
    return clone(AFTER.namespace, S=_profile())(*args)


def project_units(summary, prefix, prior, proposed, blobs, units, proof, **kwargs):
    require(proposed['new_normal_additions'] and
            all(F.domain(g['contract']) for g in proposed['new_normal_additions']),
            'Only int capture predicates in the current batch')
    project = clone(AFTER.project_units, S=_profile(), named_fields=named_fields)
    return project(summary, prefix, prior, proposed, blobs, units, proof, **kwargs)


def members(sources, records, proposed, assemblies, type_ids, nestmate_proof, *, inspect_sources=None):
    base = F.RUNTIME.BASE
    module = base._members.__globals__['M']
    if inspect_sources is not None:
        module = SimpleNamespace(**dict(vars(module), inspect_sources=inspect_sources))
    model = clone(base._members, M=module, PROFILE=F, member_layout=clone(base.member_layout, F=F),
                  V=SimpleNamespace(C=C, I=C.I, semantics=F.semantics))
    validate = validator(sources.summary['class_literals']['index'])
    project = clone(base.members, F=F, normal_record=validate, _members=model)
    return project(sources, records, proposed, assemblies, type_ids, nestmate_proof)

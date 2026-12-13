"""Validate one original initializer factory for loading, member and Class lookup."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = _load('normal-lambda-mixed-after-named-runtime-source')
Q = _load('normal-lambda-class-queries-source')
require = M.require
CAPACITIES = ('type_capacity', 'method_capacity', 'field_capacity')


def check_archive_tail(sources, prefix, old, new):
    """Bind the entire new tail to the retained layout and the generated Class bytes."""
    M._source_domain(sources, prefix, old)
    M.validate_lineage(prefix, old, new)
    records = new['new_normal_additions']
    require(len(records) == 1, 'One generated Class required for the Class query writer')
    require(all(new['old_' + key] == old[key] for key in CAPACITIES),
            'The factory must start at the current Class, method and field limits')
    end = M._validate_records(sources, records, old)
    require(end == tuple(new[key] for key in CAPACITIES), 'Incomplete factory tail')
    record, = records
    M.member_layout(record)
    fields = record['layout']['fields']
    refs = sum(f['reference'] for f in fields)
    require(len(fields) == new['new_capture_fields'] and refs == new['new_reference_fields']
            and len(fields) - refs == new['new_scalar_fields'],
            'Archive capture counts differ from the generated fields')
    return record['type_id']


def queries(sources, prefix, old, new, proof, units):
    """Keep the single-Class query writer and use the original mixed factory validator."""
    check_archive_tail(sources, prefix, old, new)
    profile = SimpleNamespace(A=M.A, require=require,
                              validator=lambda authority: M.validator(authority, sources=sources))
    project = M.clone(Q.project_units, S=profile)
    return project(new, proof, sources.summary['class_literals']['index'], units)


def members(sources, prefix, old, new, assemblies, type_ids, nestmate_proof, *, inspect_sources):
    """Inspect the current member tables without changing the shared reader."""
    check_archive_tail(sources, prefix, old, new)
    reader = M._members.__globals__['M']
    local = SimpleNamespace(**dict(vars(reader), inspect_sources=inspect_sources))
    writer = M.clone(M._members, M=local)
    project = M.clone(M.members, _members=writer)
    return project(sources, new['new_normal_additions'], new, assemblies, type_ids,
                   nestmate_proof, prefix=prefix, prior=old)

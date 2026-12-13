"""Bind int-capturing predicates to Class queries, stack traces and archive data."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'int_capture_consumer_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = _load('normal-lambda-int-capture-runtime-source')
Q = _load('normal-lambda-class-queries-source')
STE = _load('normal-lambda-stack-trace-source')
require = T.require
_profile = SimpleNamespace(validator=T.validator, require=require, A=T.AFTER.A)
queries = T.clone(Q.project_units, S=_profile)
trace = T.clone(STE.project, N=_profile)


def check_archive_tail(old, new, authority):
    """Qualify a single ordinary predicate and leave all hidden and named rows intact."""
    additions = new['new_normal_additions']
    require(len(additions) == 1 and new['all_normal_additions'] == old['all_normal_additions'] + additions
            and not new['slots'] and not new['named_additions']
            and all(new[key] == old[key] for key in ('all_named_additions', 'templates', 'all_slots')),
            'Only a single ordinary predicate may extend the retained namespace')
    item, = additions
    require(T.F.domain(item['contract']), 'Int-capturing static reference predicate required')
    blob = T.AFTER.A.checked(item['class_file']).read_bytes()
    T.validator(authority)(item, blob, old['type_capacity'], old['method_capacity'], old['field_capacity'])
    fields = T.checked_layout(item, T.C.I.Source(blob).fields)
    references = sum(f['reference'] for f in fields)
    require(len(fields) == new['new_capture_fields'] and references == new['new_reference_fields']
            and len(fields) - references == new['new_scalar_fields']
            and new['type_capacity'] == old['type_capacity'] + 1
            and new['method_capacity'] == old['method_capacity'] + len(item['methods'])
            and new['field_capacity'] == old['field_capacity'] + len(fields),
            'Archive field counts and tail capacities must match the original declaration')
    return item['type_id']

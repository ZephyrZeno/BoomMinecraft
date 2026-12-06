"""Execute complete private REF5 compiler/root objects with controlled ASM peers.

The established instance-cohort tests retain parameter, null, first Context32
and cleanup checks for every real record. Original Java callees and heap/type
services remain explicit peers; this is not original game or GC execution.
"""
from pathlib import Path
import argparse
import importlib.util
import inspect
import hashlib
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('private_instance_native_cohort_base',ROOT/'tests/normal_lambda_instance_cohort_native.py')
BASE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(BASE)
H = BASE.H


def bindings_from_source(source, records):
    rows = source['selected_original_invocations']
    by_type = {row['type_id']:row['route'] for row in rows}
    assert len(by_type) == len(rows) == len(records)
    bindings = {}
    for g in records:
        route = by_type[g['type_id']]
        assert route['kind'] == 'source-own-private-normal-entry'
        assert route['reference_kind'] == 5 and route['opcode'] == 182
        assert route['original_member'] == g['contract']['implementation_member']
        assert route['label'] == 'boom_m'+str(g['contract']['implementation_member']['method'])
        bindings[g['contract']['binding_label']] = route
    return bindings


_edits = [
    ("bindings=json.loads(pin(source['instance_bindings']).read_bytes())",'bindings=bindings_from_source(source,records)'),
    ('ordinary_dispatch_executed_by_controlled_peer=True','private_normal_entries_executed_by_controlled_peers=True'),
    ('Class_query_and_source_owned_invocations_controlled_peers=True',
     'private_normal_entry_and_heap_type_services_controlled_peers=True'),
]
_previous = inspect.getsource(BASE.BASE.run)
for _edit in BASE.RUN_INVERSE['edits']:
    assert _previous.count(_edit['before']) == 1
    _previous = _previous.replace(_edit['before'],_edit['after'],1)
assert hashlib.sha256(_previous.encode()).hexdigest() == BASE.RUN_INVERSE['projected_function_SHA256']
_current = _previous
for _before,_after in _edits:
    assert _current.count(_before) == 1
    _current = _current.replace(_before,_after,1)
_inverse = _current
for _before,_after in reversed(_edits):
    assert _inverse.count(_after) == 1
    _inverse = _inverse.replace(_after,_before,1)
assert _inverse == _previous
RUN_INVERSE = dict(previous_cohort_projection=BASE.RUN_INVERSE,
    previous_function_SHA256=hashlib.sha256(_previous.encode()).hexdigest(),
    current_function_SHA256=hashlib.sha256(_current.encode()).hexdigest(),
    edits=[dict(before=a,after=b) for a,b in _edits],whole_previous_function_inverse=True)
_scope = dict(BASE.run.__globals__,bindings_from_source=bindings_from_source,__file__=__file__,RUN_INVERSE=RUN_INVERSE)
exec(compile(_current,str(Path(__file__).resolve()),'exec'),_scope)
run = _scope['run']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','compiled','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())

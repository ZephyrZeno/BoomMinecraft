"""Reconcile a logical original selection with source-qualified retained initializers.

An earlier no-clinit projection can already own a descriptor, failure root and
guarded original trampoline. Such ownership must be proved before forming an
effective baseline for a later physical delta. Original selections stay intact;
the view records both canonical compiler Source and its retained guard adapter.
"""
import copy
import hashlib
import importlib.util
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('retained_initializer_original_delta', 'original-source-delta.py')
I = load('retained_initializer_original_semantics', 'class-initializer-source.py')
require = A.require


def qualify(sources, state, record, actual_assembly, original_assembly, *,
            root_span, registered_spans, physical_root, actual_owner, actual_objects):
    """Pure validation; physical_root comes from the current AMD64 object reader."""
    cid = state['class_id']
    require(record['class_id'] == cid and record['source_state'] == state
            and state['initializer'] is None and state['fields'] == [] and state['diagnostic'] is None,
            'Exact retained original no-clinit/no-static state required')
    cls = sources.classes[cid]
    I.original_state(sources, cls, state)
    require(record['original_origin'] == cls['origin'] and record['initialization_dependencies'] == state['dependencies'],
            'Original retained Class origin and dependency order differ')
    name = 'boom_batch_initialize_' + str(cid)
    canonical = I.procedure(original_assembly, name)
    require(canonical == record['original_procedure'] and record['has_initialization_work'] is True,
            'Whole original initialization trampoline required')
    guarded, inverse = I.guarded(canonical, cid)
    actual = I.procedure(actual_assembly, name)
    require(actual == guarded, 'Actual retained trampoline must equal the guarded original Source')
    descriptor = (f'boom_class{cid} DWORD 0434C4153h,2,0,0\n QWORD OFFSET {name}\n'
                  f' DWORD {cid},0\n QWORD 0,0,0,OFFSET boom_batch_class_failure_root{cid}\n')
    require(actual_assembly.count(descriptor) == 1, 'Exact unseeded retained Class descriptor required')
    root = 'boom_batch_class_failure_root' + str(cid)
    require(record['descriptor_symbol'] == 'boom_class'+str(cid) and record['failure_root_symbol'] == root,
            'Exact retained descriptor and failure-root names required')
    require(sum(r['symbol'] == root_span['symbol'] and r['count'] == root_span['count'] for r in registered_spans) == 1,
            'Retained root span must be registered exactly once in the actual entry')
    require(physical_root['verified'] and physical_root['symbol'] == root and physical_root['span'] == root_span['symbol']
            and physical_root['section_matches'] and physical_root['offset_cells'] < root_span['count']
            and physical_root['offset_cells'] >= 0 and physical_root['span_bytes'] == 8*root_span['count']
            and physical_root['zero_initialized'], 'Current retained failure root must lie in real zero-initialized storage')
    require(actual_objects.count(actual_owner['object']) == 1 and physical_root['object'] == actual_owner['object'],
            'Unique actual retained initializer object required')
    return dict(verified=True, class_id=cid, source_state=copy.deepcopy(state), original_origin=copy.deepcopy(cls['origin']),
                initializer_symbol=name, canonical_function_SHA256=hashlib.sha256(canonical.encode()).hexdigest(),
                retained_function_SHA256=hashlib.sha256(actual.encode()).hexdigest(),
                retained_descriptor=descriptor, guarded_Source_inverse=inverse,
                root_span=copy.deepcopy(root_span), physical_root=copy.deepcopy(physical_root), actual_owner=copy.deepcopy(actual_owner),
                canonical_original_Source=canonical, retained_executable_Source=actual,
                no_initialized_state_seeded=True, original_Java_method_body_added=False, full_game_ready=False)


def effective_baseline(previous, current, qualifications):
    """Return a physical-ownership view; do not change either logical input."""
    require(qualifications and len({q['class_id'] for q in qualifications}) == len(qualifications),
            'Unique nonempty retained initializer qualifications required')
    result = copy.deepcopy(previous)
    old = {s['class_id']: s for s in previous['selected_classes']}
    now = {s['class_id']: s for s in current['selected_classes']}
    facts = []
    for q in qualifications:
        cid, name = q['class_id'], q['initializer_symbol']
        require(q['verified'] and q['no_initialized_state_seeded'] and not q['original_Java_method_body_added']
                and cid not in old and now.get(cid) == q['source_state'],
                'Retained Class must be a real newly selected logical state')
        require(name not in previous['selected_function_sha256']
                and current['selected_function_sha256'].get(name) == q['canonical_function_SHA256'],
                'Canonical compiler trampoline hash must match the new logical selection')
        result['selected_classes'].append(copy.deepcopy(q['source_state']))
        result['selected_function_sha256'][name] = q['canonical_function_SHA256']
        result['unprovided_diagnostic_symbols'] = [s for s in result['unprovided_diagnostic_symbols'] if s != name]
        facts.append(dict(class_id=cid, symbol=name, canonical_SHA256=q['canonical_function_SHA256'],
                          retained_SHA256=q['retained_function_SHA256'], guarded_Source_inverse=q['guarded_Source_inverse']))
    delta = A.source_difference(result, current)
    require(not set(q['initializer_symbol'] for q in qualifications) & set(delta['new_original_function_sha256'])
            and not set(q['class_id'] for q in qualifications) & {s['class_id'] for s in delta['new_Class_states']},
            'Qualified existing initializers must not be emitted or allocated twice')
    return result, delta, dict(verified=True, view_only=True, original_logical_inputs_unchanged=True,
                              retained_initializers=facts, new_Java_IDs=0, full_game_ready=False)

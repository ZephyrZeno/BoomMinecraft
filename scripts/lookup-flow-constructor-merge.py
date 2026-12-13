"""Reapply a hidden-class map extension to a newer constructor directory.

The previous projection and the current constructor addition must both be
reproducible from the same assembly owner. Compare both application orders,
allowing only the order of their disjoint EXTERN prefixes to differ. No PE
or namespace from an older executable becomes current through this check.
"""
import importlib.util
from pathlib import Path


def _load(name):
    path = Path(__file__).with_name(name + '.py')
    spec = importlib.util.spec_from_file_location('merge_dispatch_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


D = _load('derived-class-runtime-source')
C = _load('original-constructor-selection-source')
require = D.require
START = 'boom_java_class_initialization_map LABEL QWORD\n'
END = '\n.const'
ROLE = 'selected-dispatch'


def _append(unit, capacity, ids):
    edit = D.R.Edit(unit)
    old = D.region(edit.text, START, END)
    require(old.count(' QWORD ') == capacity, 'Class initialization map size differs')
    tail = ''.join(f' QWORD OFFSET boom_class{cid},0\n' for cid in ids)
    edit.replace(START + old + END, START + old.rstrip('\n') + '\n' + tail + '\n' + END,
                 'New exact SALC initializer map tail')
    edit.externs(f'boom_class{cid}' for cid in ids)
    require(len(edit.extern_prefix.splitlines()) == len(ids), 'New class imports must be independent')
    return edit.plan(type_capacity=capacity + len(ids), dispatch_tables_unchanged=True)


def _compare(first, second, hidden_prefix, constructor_prefix):
    require(hidden_prefix and set(hidden_prefix.splitlines()).isdisjoint(constructor_prefix.splitlines()),
            'Overlapping declarations in dispatch extensions')
    require(first.startswith(hidden_prefix + constructor_prefix)
            and second.startswith(constructor_prefix + hidden_prefix)
            and first[len(hidden_prefix + constructor_prefix):] == second[len(hidden_prefix + constructor_prefix):],
            'Constructor and initialization map edits do not commute')


def project(base, current, prior, capacity, slots, constructors, selection):
    require(base['role'] == current['role'] == prior['role'] == ROLE
            and current['previous'] == prior['replaced_object'] == base['object']
            and base['assembly'] == prior['original_assembly']
            and base['complete_COFF_equal'] and current['complete_COFF_equal'],
            'One common verified dispatch owner required')
    ids = [slot['type_id'] for slot in slots]
    require(type(capacity) is int and capacity > 0 and ids
            and all(type(i) is int for i in ids)
            and ids == list(range(capacity, capacity + len(ids))),
            'Fresh contiguous hidden class suffix required')
    old = D.checked(base['assembly']).read_text(encoding='utf8')
    with_constructors = D.checked(current['assembly']).read_text(encoding='utf8')
    with_hidden = D.checked(prior['assembly']).read_text(encoding='utf8')
    old_plan = _append(base, capacity, ids)
    require(old_plan.pop('text') == with_hidden and old_plan == {k: v for k, v in prior.items() if k != 'assembly'},
            'Prior hidden map must reproduce exactly')
    actual, proof = C.project(old, constructors, selection)
    require(actual == with_constructors and C.restore(actual, proof['edits']) == old
            and proof['added_ready_indices'] and proof['changed_indices'] == proof['added_ready_indices'],
            'Unexpected edits in the current constructor directory')
    merged = _append(current, capacity, ids)
    second, other = C.project(with_hidden, constructors, selection)
    require(C.restore(second, other['edits']) == with_hidden and
            all(proof[k] == other[k] for k in ('added_ready_indices', 'changed_indices',
                'retained_disabled_indices', 'retained_ready_indices', 'added_imports',
                'canonical_selection_sha256')), 'Changed constructor selection')
    imports = ''.join(s + '\n' for s in merged['added_externs'])
    ctor_imports = ''.join(e['after'] for e in proof['edits'] if e['at'] == 0 and not e['before'])
    require(merged['added_externs'] == prior['added_externs'] and merged['edits'] == prior['edits'],
            'Map payload or symbol set changed')
    _compare(merged['text'], second, imports, ctor_imports)
    return merged, dict(verified=True, added_type_ids=ids, ready_indices=proof['added_ready_indices'],
                        both_orders_exact=True, source_only=True, linked=False,
                        actual_graph_installed=False, executed=False, full_game_ready=False)

"""Extend method-handle tables from the installed normal method pool and a checked Lambda batch.

The virtual identity directory has a row for every method ID. The normal
reflection pool and the call-target directory both exclude constructors.
Their existing sizes can differ, so read each baseline independently.
"""
import importlib.util
from pathlib import Path
import re


POOL = re.compile(r'^boom_normal_method_pool DWORD 04E4D5448h,1,(\d+),(\d+)$', re.M)


def _need(ok, message):
    if not ok:
        raise ValueError(message)


def _pool(text):
    rows = POOL.findall(text)
    _need(len(rows) == 1, 'One normal method pool header required')
    return tuple(map(int, rows[0]))


def _declarations(record):
    """Keep private serialization hooks out of the ordinary three-method shape."""
    methods, plan = record['methods'], record['contract']
    if plan.get('rule') == 'serializable-comparator-static-function-v1':
        spec = importlib.util.spec_from_file_location(
            'table_comparator', Path(__file__).with_name('serializable-comparator-source.py'))
        comparator = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(comparator)
        comparator.check_contract(plan)
        actual = [(m['access'], m['name'], m['descriptor']) for m in methods]
        _need(actual == comparator.declarations(plan['factory_descriptor']),
              'Constructor, factory, compare and private writeReplace must match the comparator')
    else:
        _need(len(methods) == 3 and methods[0]['name'] == '<init>'
              and methods[1]['name'] == '$capture' and methods[2]['name'] == plan['sam_name'],
              'Expected one constructor, factory and implementation in declaration order')
    return methods


def project(namespace, members, virtual, targets, before, after, exports):
    """Project a validated Lambda cohort without changing the input tables."""
    baseline = members['baseline']
    cid, uid = namespace['old_type_capacity'], namespace['old_method_capacity']
    old_types, old_rows = _pool(before)
    records = namespace['new_normal_additions']
    _need(records and members['constructors_excluded_from_NMTH_and_MHCT'] is True,
          'Expected generated Lambdas with separate constructor metadata')
    _need(old_types == cid == baseline['type_capacity'] and old_rows == baseline['normal_method_rows']
          and uid == baseline['method_capacity'] == len(virtual['rows'])
          and baseline['MHCT_rows'] == len(targets['rows']), 'Member inventory differs from current tables')
    for table in (virtual, targets):
        _need(table['original_Class_count'] == cid and table['original_method_capacity'] == uid,
              'Stale class or method capacity')
    _need(0 <= virtual['normal_method_rows'] <= old_rows, 'Inconsistent virtual method count')
    _need(not targets['rows'] or targets['rows'][-1][0] < uid, 'Overlapping call-target IDs')
    virtual_rows, target_rows, declarations = [], [], []
    for record in records:
        _need(record['type_id'] == cid, 'Generated classes must be contiguous')
        methods = _declarations(record)
        for slot, method in enumerate(methods):
            _need(method['id'] == uid and method['class_id'] == cid
                  and bool(method['access'] & 8) == (slot == 1), 'Generated method identity or static flag differs')
            declarations.append(dict(type_id=cid, declared_slot=slot, name=method['name'],
                                     descriptor=method['descriptor'], access=method['access'],
                                     Code_SHA256=method['code_sha256']))
            # Additional identities preserve the existing selector set.
            virtual_rows.append([uid, cid, slot, 0, 0, 0])
            if slot:
                index = len(target_rows)
                _need(index < len(members['NMTH_rows']), 'Missing normal method')
                normal = members['NMTH_rows'][index]
                _need((normal['ordinal'], normal['owner'], normal['slot'], normal['name'], normal['modifiers'])
                      == (old_rows + index, cid, slot, method['name'], method['access']),
                      'Normal method row differs from its generated declaration')
                label = f'boom_m{uid}'
                _need(label in exports, 'Normal method requires its compiled entry')
                target_rows.append([uid, cid, method['access'] & 0x1dff, 1, label, None])
            uid += 1
        cid += 1
    _need(members['members'] == declarations, 'Member source or declaration order differs')
    keys = ('UID', 'holder', 'modifiers', 'state', 'entry', 'pending')
    _need([[row[k] for k in keys] for row in members['MHCT_rows']] == target_rows
          and [row[4] for row in target_rows] == members['required_new_compiled_raw_entries'],
          'Call targets differ from the generated entry points')
    size = old_rows + len(target_rows)
    _need(len(members['NMTH_rows']) == len(target_rows) and _pool(after) == (cid, size)
          and cid == namespace['type_capacity'] == members['new_type_capacity']
          and uid == namespace['method_capacity'] == members['new_method_capacity'],
          'Incomplete generated member table extension')
    capacity = dict(original_method_capacity=uid, original_Class_count=cid)
    counts = targets['row_counts']
    return dict(virtual, **capacity, rows=virtual['rows'] + virtual_rows, normal_method_rows=size), dict(
        targets, **capacity, rows=targets['rows'] + target_rows,
        row_counts=dict(counts, ready=counts['ready'] + len(target_rows)))

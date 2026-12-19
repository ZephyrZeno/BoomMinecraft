"""Prepare the constructor and dispatch changes for a serializable Comparator.

These operations work on the checked assembly inputs. They return a replacement
plan for the linker and never modify the currently running image.
"""
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('comparator_tables_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


A = load('serializable-comparator-assembly')
B = load('original-ready-batch')
TABLES = load('normal-lambda-bound-supplier-tables')
require = A.require


def dispatch(record, original, selection, changes, inherited, before, after):
    """Verify the physical table prefixes, including Comparator's abstract equals."""
    plan = record['contract']
    A.S.check_contract(plan)
    cid = record['type_id']
    compare = record['methods'][2]
    require([(m['access'], m['name'], m['descriptor']) for m in record['methods']]
            == A.S.declarations(plan['factory_descriptor'])
            and all(m['class_id'] == cid for m in record['methods']), 'Unexpected comparator members')
    original_sam = original['per_record'][str(cid)]['SAM_original_UID']
    selected = selection['selected_dispatch_tables']
    wanted = {t['id'] for t in selected.values() if t['resolved_method'] == original_sam}
    resolutions = {}
    counts = Counter()
    for case in inherited:
        target = case['selected_target']
        uid = case['resolved_UID']
        require(case['type_id'] == cid and case['host'] == plan['host']['class_id']
                and case['CP'] == plan['constant'] and uid != original_sam
                and case['entry'] == 'boom_m' + str(target['UID'])
                and not target['access'] & (2 | 8 | 0x400), 'Invalid inherited target')
        if case['selection']['kind'] == 'original-Object-superclass':
            require(target['holder'] == record['object_constructor']['class_id'], 'Wrong superclass')
            if uid != target['UID']:
                member = plan['object_equals']
                require(target['UID'] == member['method'] and target['Code_SHA256'] == member['code_sha256']
                        and target['name'] == 'equals' and target['descriptor'] == '(Ljava/lang/Object;)Z',
                        'Only the original Object.equals can satisfy a redeclaration')
        else:
            require(case['selection']['kind'] == 'original-maximally-specific-interface'
                    and target['holder'] == plan['interface']['class_id'] and target['UID'] == uid
                    and target['Code_SHA256'], 'Wrong default method')
        require(resolutions.setdefault(uid, target['UID']) == target['UID'], 'Ambiguous inherited target')
        counts[uid] += 1
    seen, supplied, tables = set(), set(), []
    for change in changes:
        tid, uid = change['id'], change['resolved_method']
        old, new = change['old_rows'], change['new_rows']
        row = selected[str(tid)]
        require(tid not in seen and row['id'] == tid and row['resolved_method'] == uid
                and change['appended_receiver_types'] == [cid] and new == old + 1,
                'Physical receiver range changed')
        seen.add(tid)
        if uid == original_sam:
            require(row['interface'], 'Comparator.compare must be an interface entry')
            supplied.add(tid)
            target = compare['id']
        else:
            require(counts[uid] > 0, 'Missing inherited resolution')
            counts[uid] -= 1
            target = resolutions[uid]
        previous = TABLES.S.table_prefix(before, tid, old)
        expected = previous + f' DWORD {cid},0\n QWORD OFFSET boom_m{target}\n'
        require(TABLES.S.table_prefix(after, tid, new) == expected, 'Changed receiver prefix or comparator target')
        tables.append(dict(id=tid, old_rows=old, new_rows=new, method=uid,
                           appended=[dict(receiver=cid, target=target)],
                           prefix_sha256=hashlib.sha256(previous.encode()).hexdigest()))
    require(wanted and supplied == wanted and not any(counts.values()), 'Incomplete comparator dispatch')
    return dict(receivers=[cid], interface=original_sam, tables=tables)


def payload(record, selection, delta, method, combined, fresh, clone, contract):
    """Admit the exact original constructor and its one Object[] clone call."""
    member = record['contract']['serialization_constructor']
    uid, label = member['method'], contract['label']
    added = delta['source_map_additions']
    require(delta['new_method_ids'] == [uid] and method['UID'] == uid
            and member['owner'] == A.S.PAYLOAD and method['Class'] == member['class_id']
            and method['name'] == member['name'] == '<init>'
            and method['descriptor'] == member['descriptor'] == A.S.PAYLOAD_CTOR
            and method['Class_SHA256'] == member['class_sha256']
            and method['Code_SHA256'] == member['code_sha256']
            and method['access'] == member['access'] == 1, 'Wrong payload constructor')
    require(delta['original_numeric_namespaces_unchanged'] and not delta['new_Class_states']
            and not delta['new_diagnostic_symbols'] and not delta['removed_diagnostic_symbols']
            and not delta['new_static_reference_fields'] and not delta['new_static_scalar_fields']
            and delta['ordinary_root_cells_before'] == delta['ordinary_root_cells_after'],
            'Payload has additional dependencies')
    require({k for k, values in added.items() if values} == {
                'selected_methods', 'selected_function_sha256', 'selected_array_clone_contracts'}
            and added['selected_function_sha256'] == delta['new_original_function_sha256']
            and added['selected_methods'] == {str(uid): selection['selected_methods'][str(uid)]}
            and added['selected_array_clone_contracts'] == {label: contract}
            and selection['selected_array_clone_contracts'][label] == contract
            and contract['caller_methods'] == [uid] and clone == {label: combined[label]},
            'Unrelated original code or clone contract')
    result = B.REPLAY.verify(delta, [method], {uid: fresh}, combined)
    require(result['array_clones'] == 1 and result['procedures'] == 3, 'Expected one constructor and typed clone')
    return result


def retire_factory(record, stop, diagnostics, exports):
    """Remove just the observed pending symbol, keeping a byte-exact inverse."""
    label = record['contract']['binding_label']
    observed = stop['diagnostic']
    require(stop['verified'] and not stop['factory_installed'] and stop['binding_label'] == label
            and observed['canonical_symbol'] == label and label in exports
            and all('boom_m' + str(m['id']) in exports for m in record['methods']),
            'Missing comparator or incorrect diagnostic owner')
    text, proof = B.DIAGNOSTICS.retire(diagnostics, [label], factories={label}, allowed_missing=set())
    row, = proof['retired']
    require(row['row'] == observed['row'] and row['old_Source'] == observed['canonical_stop']
            and B.DIAGNOSTICS.restore(text, proof) == diagnostics, 'Changed pending comparator implementation')
    return text, proof

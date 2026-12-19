"""Verify a batch of instance methods reached through a retained dispatch table."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('method_batch_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PATHS = _load('original-call-path-linked')
DIRECTORY = _load('original-method-group-linked')
ENTRIES = _load('original-dispatch-entries-linked')
STEPS = _load('original-method-steps-linked')
DISPATCH = _load('original-dispatch-batch')
HANDLERS = _load('original-handler-linked')
IR = PATHS.INCOMING.INVOCATION.C.IR
require = PATHS.require


def check_source(methods, plans, selected, handlers):
    """Bind every invoke and ordered exception range to the selected class files."""
    ids = [m['UID'] for m in methods]
    require(ids and all(type(uid) is int and uid >= 0 for uid in ids) and len(set(ids)) == len(ids)
            and set(plans) == set(selected) == {str(uid) for uid in ids}, 'Different instance method batch')
    tables = {m['UID']: m['handlers'] for m in handlers}
    require(len(tables) == len(handlers) and set(tables) == {m['UID'] for m in methods if m['original_handlers']},
            'Incomplete handler coverage')
    for m in methods:
        uid = m['UID']
        code = bytes.fromhex(m['Code_hex'])
        item = selected[str(uid)]
        require(not m['access'] & (0x0008 | 0x0100 | 0x0400) and m['name'] not in ('<init>', '<clinit>')
                and (item['class_id'], item['source_sha256'], item['name'], item['descriptor']) ==
                (m['Class'], m['Class_SHA256'], m['name'], m['descriptor'])
                and item['code_sha256'] == m['Code_SHA256'] == sha256(code).hexdigest(),
                'Expected selected original instance Code')
        ops = list(IR.stream(code))
        require([op['pc'] for op in ops] == m['emitted_PCs'], 'Incomplete emitted PC trace')
        calls = [(uid, op['pc'], op['next'], op['opcode'], int.from_bytes(code[op['pc']+1:op['pc']+3], 'big'))
                 for op in ops if 182 <= op['opcode'] <= 186]
        require(calls and all(opcode != 186 for _, _, _, opcode, _ in calls)
                and calls == [(r['caller'], r['PC'], r['end_PC'], r['opcode'], r['constant'])
                              for r in plans[str(uid)]], 'Incomplete or unsupported instance call plan')
        keys = ('start', 'end', 'target', 'catch_type')
        require([{k: h[k] for k in keys} for h in tables.get(uid, [])] == m['original_handlers'],
                'Original handler range, target, type or order differs')
    return ids


def join(calls, paths, ids, binding, tables, target):
    """Require the previous stop to enter this batch and match every emitted dispatch."""
    linked = {(r['caller'], r['PC']): r for r in calls}
    require(len(linked) == len(calls) == len({r['call_RVA'] for r in calls}),
            'Duplicate bytecode position or linked call')
    outgoing = {key for key, r in linked.items() if r['kind'] in PATHS.CALLS.KINDS}
    seen = set()
    prior = binding['linked_invoke']
    root = prior['caller'], prior['PC']
    table = binding['runtime_table']
    require(binding['verified'] and prior['caller'] not in ids and target in ids
            and table == tables[str(table['id'])]
            and any(row['target'] == target and row['error'] == 0 for row in table['rows']),
            'Missing retained receiver target')
    entry = None
    for row in paths:
        key = row['caller'], row['PC']
        require(key not in seen and row['outgoing'] == (row['caller'] in ids)
                and (row['incoming'] or row['outgoing']), 'Duplicate or misclassified dispatch path')
        seen.add(key)
        if row['outgoing']:
            require(key in outgoing and all(row[k] == linked[key][k]
                    for k in ('label', 'call_RVA', 'adapter_RVA', 'end_PC')), 'Different linked dispatch call')
            outgoing.remove(key)
        if key == root:
            require(row['incoming'] and row['table'] == table['id']
                    and all(row[k] == prior[k] for k in ('label', 'end_PC')), 'Retained caller changed')
            entry = row
    require(entry and not outgoing, 'Missing retained caller or outgoing dispatch')
    return entry


def verify(image, symbols, materialized, frames, assembly, *, methods, changes, directory, dispatch,
           handlers, throwable_id, plans, path_plan, binding, target):
    """Check source, method directory and linked code in the same executable."""
    selected = changes['selected_methods']
    ids = check_source(methods, plans, selected, handlers)
    rows = DIRECTORY.verify(image, symbols, directory, ids, selected)
    tables = DISPATCH.verify_linked(image, symbols, dispatch, changes)
    handler_ids = sorted(map(int, changes['selected_handler_data_sha256']))
    require(set(handler_ids) == {m['UID'] for m in handlers}, 'Different handler table inventory')
    count = HANDLERS.verify(image, symbols, handlers, selected, expected_uids=handler_ids,
                            throwable_id=throwable_id) if handler_ids else 0
    entries, calls = {}, []
    for method in methods:
        uid = method['UID']
        entries[uid] = ENTRIES.instance_entry(image, symbols, uid, method['access'], frames)
        calls.extend(STEPS.verify(image, symbols, materialized, method, assembly, plans[str(uid)]))
    paths = PATHS.verify(image, symbols, path_plan, materialized)
    entry = join(calls, paths['calls'], ids, binding, path_plan['tables'], target)
    return dict(directory=rows, entries=entries, calls=calls, paths=paths, dispatch=tables,
                handlers=count, retained_call=entry, execution_inferred=False)

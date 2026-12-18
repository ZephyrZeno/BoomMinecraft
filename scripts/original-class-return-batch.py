"""Group original Class or String literal returns sharing a retained dispatch table.

Discovery supplies additional compiler requests only. Actual selection, literal
admission, receiver verification and machine-code checks are independent.
"""
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location('class_return_calls', Path(__file__).with_name('original-entry-call-batch.py'))
CALLS = importlib.util.module_from_spec(spec)
spec.loader.exec_module(CALLS)
require = CALLS.require
DESCRIPTOR = '()Ljava/lang/Class;'
STRING_DESCRIPTOR = '()Ljava/lang/String;'


def literal(raw, body, *, descriptor=DESCRIPTOR):
    """Match an ldc or ldc_w of the declared reference type followed by areturn."""
    if not body or body.get('handlers') or body.get('exceptions'):
        return None
    code = body['bytes']
    if not ((len(code) == 3 and code[0] == 18) or (len(code) == 4 and code[0] == 19)) or code[-1] != 176:
        return None
    index = int.from_bytes(code[1:-1], 'big')
    if not 0 < index < len(raw.cp) or raw.cp[index] is None:
        return None
    tag = raw.cp[index][0]
    if descriptor == DESCRIPTOR and tag == 7:
        return dict(constant=index, opcode=code[0], name=raw.class_name(index))
    if descriptor == STRING_DESCRIPTOR and tag == 8:
        return dict(constant=index, opcode=code[0], utf16=raw.symbol(index)['StringUtf16'])
    return None


def discover(sources, selection, observed, *, max_methods=64, table_id=None):
    """Expand only along tables containing the observed unselected method."""
    require(type(max_methods) is int and max_methods > 0, 'Positive batch size required')
    uid = observed['UID']
    descriptor = observed['descriptor']
    selected = selection['selected_methods']
    require(type(uid) is int and uid >= 0 and str(uid) not in selected
            and descriptor in (DESCRIPTOR, STRING_DESCRIPTOR) and not observed['already_selected_Code']
            and selection['dispatch_rows_pruned'] is False, 'Expected an unselected literal return')
    candidates = set()
    tables = []
    retained = selection['selected_dispatch_tables']
    if table_id is not None:
        require(type(table_id) is int and str(table_id) in retained, 'Missing observed dispatch table')
        retained = {str(table_id): retained[str(table_id)]}
    for key, table in retained.items():
        rows = table['rows']
        if not any(r['target'] == uid for r in rows):
            continue
        require(key == str(table['id']) and table['diagnostic'] is None
                and all(not r['error'] for r in rows if r['target'] == uid), 'Invalid observed receiver')
        tables.append(table['id'])
        candidates.update(r['target'] for r in rows if not r['error'] and r['target'] is not None)
    require(uid in candidates, 'No retained table contains the observed method')
    pending = {i for i in candidates if str(i) not in selected}
    slots = {}
    for state in selection['selected_classes']:
        cls = sources.classes[state['class_id']]
        for i in pending.intersection(cls['method_ids']):
            require(i not in slots and cls['method_ids'].count(i) == 1, 'Duplicate original method ID')
            require(cls['origin']['sha256'] == state['source_sha256'] and cls['name'] == state['name'],
                    'Class state differs from the original method owner')
            slots[i] = (cls, cls['method_ids'].index(i))
    targets, literals = [], []
    for i in [uid, *sorted(pending - {uid})]:
        if i not in slots or len(targets) == max_methods:
            continue
        cls, index = slots[i]
        if cls['origin'].get('generated'):
            continue
        method, raw, code = CALLS._method(sources, cls, index, selected)
        if method['name'] != observed['name'] or method['descriptor'] != descriptor or method['access'] & 0x528:
            continue
        site = literal(raw, code, descriptor=descriptor)
        if site is None:
            continue
        targets.append(method)
        literals.append(dict(site, UID=i, caller_class=cls['id'], Code_SHA256=method['Code_SHA256']))
    require(targets and targets[0] == observed, 'Original literal return differs from observed target')
    result = CALLS.discover_roots(sources, selection, targets, max_methods=max_methods)
    require(not result['calls'] and not result['deferred_UIDs'], 'Unexpected dependency in a literal return')
    result['class_returns' if descriptor == DESCRIPTOR else 'string_returns'] = literals
    return dict(result, retained_tables=sorted(tables),
                already_selected_targets=sorted(candidates - pending),
                untouched_targets=sorted(pending - {t['UID'] for t in targets}),
                dispatch_rows_pruned=False, execution_inferred=False, virtual_sites=[], dispatch_sources=[])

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
    if not code or code[-1] != 176:
        return None
    return _constant(raw, code[:-1], descriptor)


def _constant(raw, code, descriptor):
    if not ((len(code) == 2 and code[0] == 18) or (len(code) == 3 and code[0] == 19)):
        return None
    index = int.from_bytes(code[1:], 'big')
    if not 0 < index < len(raw.cp) or raw.cp[index] is None:
        return None
    tag = raw.cp[index][0]
    if descriptor == DESCRIPTOR and tag == 7:
        return dict(constant=index, opcode=code[0], name=raw.class_name(index))
    if descriptor == STRING_DESCRIPTOR and tag == 8:
        return dict(constant=index, opcode=code[0], utf16=raw.symbol(index)['StringUtf16'])
    return None


def enum_string_choice(raw, body):
    """Recognize this == CONSTANT ? literal : literal with either branch polarity."""
    if not body or body.get('handlers') or body.get('exceptions') or not raw.access & 0x4000:
        return None
    code = body['bytes']
    if (len(code) not in (15, 16, 17) or code[:2] != b'\x2a\xb2'
            or code[4] not in (165, 166) or code[-1] != 176):
        return None
    # Both jumps are relative to their opcode. Neither may land inside a wide ldc.
    other = 4 + int.from_bytes(code[5:7], 'big', signed=True)
    skip = other - 3
    if (other not in (12, 13) or code[skip] != 167
            or skip + int.from_bytes(code[skip+1:other], 'big', signed=True) != len(code) - 1):
        return None
    first = _constant(raw, code[7:skip], STRING_DESCRIPTOR)
    second = _constant(raw, code[other:-1], STRING_DESCRIPTOR)
    field = int.from_bytes(code[2:4], 'big')
    if (first is None or second is None or not 0 < field < len(raw.cp)
            or not raw.cp[field] or raw.cp[field][0] != 9):
        return None
    ref = raw.member(field)
    if ref['owner'] != raw.name or ref['descriptor'] != f'L{raw.name};':
        return None
    slots = [i for i, member in enumerate(raw.fields) if member['access'] == 0x4019
             and member['name'] == ref['name'] and member['descriptor'] == ref['descriptor']]
    if len(slots) != 1:
        return None
    return dict(field=field, slot=slots[0], equal_PC=other if code[4] == 165 else 7,
                loads=[dict(first, PC=7), dict(second, PC=other)])


def discover(sources, selection, observed, *, max_methods=64, table_id=None, enum_receivers=None):
    """Expand only along tables containing the observed unselected method."""
    require(type(max_methods) is int and max_methods > 0, 'Positive batch size required')
    uid = observed['UID']
    descriptor = observed['descriptor']
    selected = selection['selected_methods']
    require(type(uid) is int and uid >= 0 and str(uid) not in selected
            and descriptor in (DESCRIPTOR, STRING_DESCRIPTOR) and not observed['already_selected_Code']
            and selection['dispatch_rows_pruned'] is False, 'Expected an unselected literal return')
    if enum_receivers is not None:
        require(descriptor == STRING_DESCRIPTOR and table_id is not None,
                'Enum string choices require one retained table')
        table = selection['selected_dispatch_tables'].get(str(table_id))
        require(table and table['interface'] and (observed['ClassID'], uid) in enum_receivers
                and enum_receivers <= {(r['receiver'], r['target']) for r in table['rows'] if not r['error']},
                'Enum receiver does not match the interface table')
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
        if enum_receivers is not None and (cls['id'], i) not in enum_receivers:
            continue
        if cls['origin'].get('generated'):
            continue
        method, raw, code = CALLS._method(sources, cls, index, selected)
        if method['name'] != observed['name'] or method['descriptor'] != descriptor or method['access'] & 0x528:
            continue
        if enum_receivers is None:
            site = literal(raw, code, descriptor=descriptor)
        else:
            if method['access'] != 1 or cls['origin'].get('transformed'):
                continue
            site = enum_string_choice(raw, code)
        if site is None:
            continue
        targets.append(method)
        literals.append(dict(site, UID=i, caller_class=cls['id'], Code_SHA256=method['Code_SHA256']))
    require(targets and targets[0] == observed, 'Original literal return differs from observed target')
    result = CALLS.discover_roots(sources, selection, targets, max_methods=max_methods)
    require(not result['calls'] and not result['deferred_UIDs'], 'Unexpected dependency in a literal return')
    kind = 'class_returns' if descriptor == DESCRIPTOR else 'string_returns'
    result['enum_string_choices' if enum_receivers is not None else kind] = literals
    return dict(result, retained_tables=sorted(tables),
                already_selected_targets=sorted(candidates - pending),
                untouched_targets=sorted(pending - {t['UID'] for t in targets}),
                dispatch_rows_pruned=False, execution_inferred=False, virtual_sites=[], dispatch_sources=[])

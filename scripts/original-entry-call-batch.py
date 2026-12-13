"""Collect unselected original Java dependencies from a verified native entry stop.

This builds an input batch for the existing compiler. It does not change Java
dispatch or grant executable status. Unresolved, polymorphic and native edges
are recorded separately and remain subject to the usual resolution checks.
"""
from collections import deque
from pathlib import Path
import hashlib
import importlib.util


def _load_reader():
    path = Path(__file__).with_name('verify-translation-ir.py')
    spec = importlib.util.spec_from_file_location('original_entry_ir', path)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    return reader


IR = _load_reader()


def require(value, message):
    if not value:
        raise ValueError(message)


def _method(sources, cls, index, selected):
    origin = cls['origin']
    require(not origin.get('generated') and origin['loader'] in
            ('bootstrap', 'platform', 'vanilla-application'), 'Locked original class required')
    raw = sources.raw(cls)
    require(raw.name == cls['name'] and raw.access == cls['access'] and
            len(raw.methods) == len(cls['method_ids']), 'Class inventory mismatch')
    method = raw.methods[index]
    uid = cls['method_ids'][index]
    code = raw.code(method)
    require((code is None) == bool(method['access'] & 0x500), 'Invalid original Code availability')
    digest = None if code is None else hashlib.sha256(code['bytes']).hexdigest()
    already = str(uid) in selected
    if already:
        require(selected[str(uid)] == dict(class_id=cls['id'], name=method['name'],
                descriptor=method['descriptor'], code_sha256=digest, source_sha256=origin['sha256']),
                'Existing method selection differs from original Class or Code')
    item = dict(UID=uid, ClassID=cls['id'], Class=cls['name'], origin=origin,
                name=method['name'], descriptor=method['descriptor'], access=method['access'],
                Code_length=None if code is None else len(code['bytes']), Code_SHA256=digest,
                already_selected_Code=already)
    return item, raw, code


def _resolve(sources, selected, caller, raw, op):
    opcode = op['opcode']
    edge = dict(PC=op['pc'], opcode=opcode)
    if opcode == 186:
        return dict(edge, kind='invokedynamic', operand=op['operand']), None
    index = op['operand']['Interface']['constant'] if opcode == 185 else op['operand']['Constant']
    ref = raw.member(index)
    edge.update(constant=index, member=ref)
    if opcode == 185:
        return dict(edge, kind='interface-dispatch'), None
    cls = sources.lookup(caller['origin']['loader'], ref['owner'])
    if cls is None or cls['origin'].get('generated'):
        return dict(edge, kind='unresolved-owner'), None
    methods = sources.raw(cls).methods
    slots = [i for i, m in enumerate(methods)
             if (m['name'], m['descriptor']) == (ref['name'], ref['descriptor'])]
    require(len(slots) <= 1, 'Multiple matching method declarations')
    if not slots:
        return dict(edge, kind='inherited-or-special-resolution'), None
    item, _, code = _method(sources, cls, slots[0], selected)
    edge.update(target=item['UID'], defining_class=item['ClassID'])
    flags = item['access']
    if bool(flags & 8) != (opcode == 184):
        return dict(edge, kind='incompatible-invocation'), None
    if opcode == 182 and not (flags & (2 | 16) or cls['access'] & 16):
        return dict(edge, kind='virtual-dispatch'), None
    if opcode == 183 and item['name'] != '<init>' and not flags & 2:
        # JVMS 6.5 invokespecial. When the direct superclass itself declares
        # the referenced instance method, lookup starts and ends there.
        # Other special calls still need a separate resolution decision.
        same_package = (caller['origin']['loader'] == cls['origin']['loader']
                        and raw.name.rpartition('/')[0] == cls['name'].rpartition('/')[0])
        if not (raw.access & 0x20 and not (raw.access | cls['access']) & 0x200
                and ref.get('interface') is False and raw.parent == cls['name'] != raw.name
                and (flags & 5 or same_package)):
            return dict(edge, kind='special-resolution'), None
        edge['direct_superclass'] = cls['id']
    if code is None:
        return dict(edge, kind='native' if flags & 0x100 else 'abstract'), None
    if item['already_selected_Code']:
        return dict(edge, kind='selected'), None
    return dict(edge, kind='original-code'), (cls, slots[0])


def discover(sources, selection, stop, *, max_methods=None):
    """Traverse direct dependencies once per UID and preserve all original call sites."""
    require(max_methods is None or type(max_methods) is int and max_methods > 0,
            'Positive batch size required')
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True,
            'Verified original Java stop required')
    target = stop['target']
    uid = target['UID']
    require(type(uid) is int and uid >= 0 and stop['diagnostic']['canonical_symbol'] == 'boom_m' + str(uid),
            'Diagnostic entry and original target differ')
    return discover_roots(sources, selection, [target], max_methods=max_methods)


def discover_roots(sources, selection, targets, *, max_methods=None):
    """Validate all original roots before walking shared dependencies in breadth-first order."""
    require(max_methods is None or type(max_methods) is int and max_methods > 0,
            'Positive batch size required')
    selected = selection['selected_methods']
    queue, seen = deque(), {}
    for target in targets:
        uid = target['UID']
        require(type(uid) is int and uid >= 0 and uid not in seen, 'Distinct original method IDs required')
        cls = sources.lookup(target['origin']['loader'], target['Class'])
        require(cls is not None and cls['id'] == target['ClassID'] and cls['method_ids'].count(uid) == 1,
                'Original root owner or method differs')
        start = cls['method_ids'].index(uid)
        root, _, body = _method(sources, cls, start, selected)
        require(root == target and body is not None and not root['already_selected_Code'],
                'Unselected original root identity required')
        queue.append((cls, start))
        seen[uid] = (cls['id'], start)
    require(queue, 'At least one original method required')
    roots = []
    calls = []
    while queue and (max_methods is None or len(roots) < max_methods):
        owner, slot = queue.popleft()
        item, raw, code = _method(sources, owner, slot, selected)
        roots.append(dict(item, loader=item['origin']['loader'], owner=item['Class']))
        for op in IR.stream(code['bytes']):
            if op['opcode'] not in (182, 183, 184, 185, 186):
                continue
            edge, next_method = _resolve(sources, selected, item, raw, op)
            calls.append(dict(edge, caller=item['UID']))
            if next_method is not None:
                dest, index = next_method
                ident = (dest['id'], index)
                if edge['target'] in seen:
                    require(seen[edge['target']] == ident, 'Ambiguous original method UID')
                else:
                    seen[edge['target']] = ident
                    queue.append(next_method)
    return dict(verified=True, original_method_roots=roots, calls=calls,
                deferred_UIDs=[owner['method_ids'][slot] for owner, slot in queue],
                source_only=True, compiled=False, linked=False, executed=False, full_game_ready=False)

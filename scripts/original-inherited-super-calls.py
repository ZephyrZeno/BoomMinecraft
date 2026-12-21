"""Resolve original invokespecial calls inherited by the direct superclass.

Recheck the walker's selected and pending calls using the original hierarchy.
Keep the complete lookup path from the symbolic owner to the declaration.
Interface selection and constructors have separate rules.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path
import re


spec = importlib.util.spec_from_file_location(
    'super_original_calls', Path(__file__).with_name('original-entry-call-batch.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
require = B.require


def _resolve(sources, selected, caller, raw, member):
    name, desc = member['name'], member['descriptor']
    require(raw.access & 0x20 and not raw.access & 0x200 and raw.parent == member['owner']
            and member['interface'] is False and not name.startswith('<'),
            'Direct class superclass Methodref required')
    visited = {caller['id']}
    chain = []
    current = caller
    while raw.parent:
        parent = sources.lookup(current['origin']['loader'], raw.parent)
        require(parent and parent['name'] == raw.parent and parent['id'] not in visited
                and not parent['origin'].get('generated') and not parent['access'] & (0x200 | 0x10),
                'Invalid original superclass path')
        visited.add(parent['id'])
        raw = sources.raw(parent)
        require(raw.name == parent['name'] and raw.access == parent['access']
                and len(raw.methods) == len(parent['method_ids']), 'Different superclass inventory')
        chain.append(dict(class_id=parent['id'], name=raw.name, origin=parent['origin']))
        slots = [i for i, m in enumerate(raw.methods) if (m['name'], m['descriptor']) == (name, desc)]
        if slots:
            require(len(chain) > 1 and len(slots) == 1, 'Expected one inherited declaration')
            target, _, code = B._method(sources, parent, slots[0], selected)
            flags = target['access']
            same_package = (parent['origin']['loader'] == caller['origin']['loader']
                            and parent['name'].rpartition('/')[0] == caller['name'].rpartition('/')[0])
            require(code and not flags & (2 | 8) and (flags & 5 or same_package),
                    'Accessible original instance Code required')
            return target, chain
        current = parent
    raise ValueError('Missing inherited superclass method')


def is_inherited_special(edge):
    return edge['opcode'] == 183 and (edge['kind'] == 'inherited-or-special-resolution'
            or 'superclass_chain' in edge and edge['kind'] in ('selected', 'original-code'))


def discover(sources, selection, batch):
    """Return all inherited super call PCs and any missing Java roots, once per UID."""
    require(batch['verified'] and not batch['deferred_UIDs'] and not batch['dispatch_rows_pruned'],
            'Complete original method batch required')
    roots = {m['UID']: m for m in batch['original_method_roots']}
    require(roots and len(roots) == len(batch['original_method_roots']), 'Duplicate or absent caller')
    edges = {}
    for edge in batch['calls']:
        if is_inherited_special(edge):
            key = edge['caller'], edge['PC']
            require(key not in edges and key[0] in roots, 'Invalid superclass call position')
            edges[key] = edge
    selected = selection['selected_methods']
    calls, missing = [], {}
    for uid, method in roots.items():
        cls = sources.lookup(method['loader'], method['owner'])
        require(cls and cls['id'] == method['ClassID'] and cls['method_ids'].count(uid) == 1,
                'Wrong original caller identity')
        slot = cls['method_ids'].index(uid)
        original, raw, body = B._method(sources, cls, slot, selected)
        require(body and not original['already_selected_Code']
                and method == dict(original, loader=cls['origin']['loader'], owner=cls['name']),
                'Different original caller')
        for op in B.IR.stream(body['bytes']):
            if op['opcode'] != 183:
                continue
            resolved, _ = B._resolve(sources, selected, original, raw, op)
            if not is_inherited_special(resolved):
                continue
            pc = op['pc']
            require(edges.pop((uid, pc), None) == dict(resolved, caller=uid),
                    'Different original invokespecial')
            target, chain = _resolve(sources, selected, cls, raw, resolved['member'])
            tid = target['UID']
            if 'superclass_chain' in resolved:
                require(resolved['superclass_chain'] == [step['class_id'] for step in chain]
                        and resolved['target'] == tid and resolved['defining_class'] == target['ClassID']
                        and resolved['direct_superclass'] == chain[0]['class_id']
                        and (resolved['kind'] == 'selected') == target['already_selected_Code'],
                        'Superclass binding differs from original hierarchy')
            if tid in roots:
                require(roots[tid] == dict(target, loader=target['origin']['loader'], owner=target['Class']),
                        'Conflicting batch target')
            elif not target['already_selected_Code']:
                require(missing.setdefault(tid, target) == target, 'Conflicting inherited target')
            calls.append(dict(caller=uid, PC=pc, end_PC=op['next'], constant=resolved['constant'],
                              label=f'boom_m{tid}', target=tid, chain=chain,
                              caller_SHA256=original['Code_SHA256'], target_SHA256=target['Code_SHA256']))
    require(not edges, 'Unmatched invokespecial position')
    return dict(calls=calls, additional_roots=list(missing.values()), execution_inferred=False)


def qualify(plan, methods, read_assembly):
    """Bind each selected super call to the corresponding compiler output PC span."""
    require(not plan['additional_roots'], 'Missing inherited Code must join the batch first')
    compiled = {m['UID']: m for m in methods}
    require(len(compiled) == len(methods), 'Duplicate compiled method')
    texts = {}
    for row in plan['calls']:
        uid = row['caller']
        require(uid in compiled, 'Missing compiled caller')
        method = compiled[uid]
        if uid not in texts:
            text = read_assembly(method)
            require(sha256(text.encode()).hexdigest() == method['assembly_SHA256'], 'Assembly digest differs')
            texts[uid] = text
        pc, end = row['PC'], row['end_PC']
        require(method['Code_SHA256'] == row['caller_SHA256'] and {pc, end} <= set(method['emitted_PCs']),
                'Missing original invokespecial Code or PC')
        start, finish = (f'boom_m{uid}_body_L{k}:\n' for k in (pc, end))
        text = texts[uid]
        require(text.count(start) == text.count(finish) == 1 and text.index(start) < text.index(finish),
                'Ambiguous super call span')
        span = text.split(start, 1)[1].split(finish, 1)[0]
        require(re.findall(r'(?im)^[ \t]*call[ \t]+([^\s;]+)', span) == [row['label']],
                'Expected one direct call to the selected superclass method')
    return plan['calls']

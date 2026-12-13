"""Batch original declarations reached from a verified same-class virtual call.

This is a compilation plan only. Traversing a declaration gives the compiler
more original Code to emit. It never turns a virtual invoke into a direct call.
"""
from collections import deque
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location('entry_dependencies', Path(__file__).with_name('original-entry-call-batch.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
require = B.require


def discover(sources, selection, stop, *, max_methods=None):
    """Follow original sibling calls, then expand the combined direct dependencies."""
    require(stop.get('verified') is True and stop.get('next_is_original_Java_Code_gap') is True,
            'Verified Java Code stop required')
    target = stop['target']
    uid, cid = target['UID'], target['ClassID']
    require(type(uid) is int and uid >= 0 and stop['diagnostic']['canonical_symbol'] == f'boom_m{uid}',
            'Wrong diagnostic method')
    cls = sources.lookup(target['origin']['loader'], target['Class'])
    require(cls and cls['id'] == cid and cls['method_ids'].count(uid) == 1, 'Missing original owner')
    slots = {u: i for i, u in enumerate(cls['method_ids'])}
    require(len(slots) == len(cls['method_ids']), 'Duplicate method ID in original class')
    selected = selection['selected_methods']
    original, _, body = B._method(sources, cls, slots[uid], selected)
    require(original == target and body and not original['already_selected_Code']
            and not original['access'] & 8, 'Unselected original virtual declaration required')

    # Check every selected incoming caller against the class file. The dispatch
    # inventory can also list callers that have not been selected yet.
    incoming = {}
    for label, site in selection['selected_dispatch_sites'].items():
        if site['caller_class'] != cid or site['resolved_method'] != uid or site['opcode'] != 182:
            continue
        d = site['dispatch']
        if d['symbolic_owner'] != cid:
            continue
        cp = site['constant']
        require(label == site['label'] == f'boom_batch_call_{cid}_{cp}_182'
                and site['class_sha256'] == cls['origin']['sha256'] and site['descriptor'] == original['descriptor']
                and not site['diagnostic'] and not d['interface'] and d['resolved_owner'] == cid
                and d['resolved_index'] == slots[uid], 'Invalid virtual call identity')
        table = selection['selected_dispatch_tables'][str(site['table'])]
        require(table['id'] == site['table'] and table['resolved_method'] == uid
                and any(r['target'] == uid and r['error'] == 0 for r in table['rows']),
                'No matching concrete receiver in the original dispatch table')
        for caller in site['caller_methods']:
            if str(caller) not in selected:
                continue
            require(caller in slots and (caller, cp) not in incoming, 'Wrong or repeated selected caller')
            incoming[caller, cp] = label
    require(incoming, 'No selected same-owner virtual call')

    queue = deque(dict.fromkeys(caller for caller, _ in incoming))
    seen = set(queue)
    roots = {uid: target}
    walked, edges, evidence = [], [], []
    while queue:
        caller = queue.popleft()
        item, raw, code = B._method(sources, cls, slots[caller], selected)
        require(code, 'An original caller must have Code')
        walked.append(caller)
        if not item['already_selected_Code']:
            roots[caller] = item
        for op in B.IR.stream(code['bytes']):
            if op['opcode'] not in (182, 183, 184):
                continue
            ref = raw.member(op['operand']['Constant'])
            if ref['owner'] != cls['name']:
                continue
            edge, _ = B._resolve(sources, selected, item, raw, op)
            if edge['kind'] not in ('virtual-dispatch', 'selected', 'original-code'):
                continue
            dest = edge['target']
            require(edge['defining_class'] == cid and dest in slots, 'Different declaring class')
            callee, _, callee_body = B._method(sources, cls, slots[dest], selected)
            edges.append(dict(edge, caller=caller, has_Code=callee_body is not None))
            key = (caller, edge['constant'])
            if op['opcode'] == 182 and key in incoming:
                require(dest == uid, 'Virtual reference does not name the observed declaration')
                evidence.append(dict(label=incoming[key], caller=caller, PC=edge['PC'], CP=key[1],
                                     Code_SHA256=item['Code_SHA256']))
            if callee_body is not None and callee['UID'] not in seen:
                seen.add(dest)
                queue.append(dest)
    require({(e['caller'], e['CP']) for e in evidence} == set(incoming), 'Missing original invokevirtual')
    plan = B.discover_roots(sources, selection, list(roots.values()), max_methods=max_methods)
    return dict(plan, owner_id=cid, incoming_invocations=evidence, owner_code_uids=walked,
                owner_root_uids=list(roots), owner_calls=edges, receiver_pruning=False,
                direct_call_substitution=False, execution_inferred=False)

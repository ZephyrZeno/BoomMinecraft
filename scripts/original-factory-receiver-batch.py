"""Queue original methods of a newly allocated interface implementation.

A method returning a fresh object and a selected caller of the same interface
identify possible compiler inputs. They do not prove data flow or execution.
All original receiver rows and dispatch instructions stay in the program.
"""
from collections import deque
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'factory_invocations', Path(__file__).with_name('original-invocation-batch.py'))
J = importlib.util.module_from_spec(spec)
spec.loader.exec_module(J)
C, require = J.C, J.require


def _original(sources, selected, cls, uid):
    require(cls and cls['method_ids'].count(uid) == 1, 'Method must belong to the original class')
    return C._method(sources, cls, cls['method_ids'].index(uid), selected)


def _allocation(sources, selected, root):
    """Recognize a zero-argument construction returned directly as an interface."""
    loader = root['origin']['loader']
    cls = sources.lookup(loader, root['Class'])
    factory, raw, code = _original(sources, selected, cls, root['UID'])
    result = C.IR.descriptor(factory['descriptor'])['result']
    if not isinstance(result, dict) or 'Object' not in result:
        return None
    ops = list(C.IR.stream(code['bytes']))
    if [o['opcode'] for o in ops] != [187, 89, 183, 176]:
        return None
    name = raw.class_name(ops[0]['operand']['Constant'])
    member = raw.member(ops[2]['operand']['Constant'])
    require((member['owner'], member['name'], member['descriptor']) == (name, '<init>', '()V')
            and not member['interface'], 'Constructor does not match allocation')
    api = sources.lookup(loader, result['Object'])
    if not api or not api['access'] & 0x200:
        return None
    cls = sources.lookup(loader, name)
    require(cls and not cls['access'] & 0x600 and not cls['origin'].get('generated'),
            'Concrete original receiver required')
    edge, _ = C._resolve(sources, selected, factory, raw, ops[2])
    require(edge['kind'] in ('selected', 'original-code') and edge['defining_class'] == cls['id'],
            'Original constructor body required')
    return dict(factory=factory['UID'], interface=api['id'], receiver=cls['id'],
                constructor=edge['target'], allocation_PC=ops[0]['pc'], constructor_PC=ops[2]['pc'])


def discover(sources, selection, stop, caller_ids, *, max_methods=512):
    """Extend a verified direct batch through retained interfaces and same-class virtual calls."""
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and max_methods > 0,
            'Unpruned tables and a positive batch limit required')
    selected = selection['selected_methods']
    callers = list(caller_ids)
    require(len(callers) == len(set(callers)) and all(type(uid) is int and str(uid) in selected for uid in callers),
            'Distinct selected callers required')
    base = C.discover(sources, selection, stop, max_methods=max_methods)
    require(not base['deferred_UIDs'], 'Direct batch exceeds limit')
    allocations = [a for row in base['original_method_roots'] if (a := _allocation(sources, selected, row))]
    classes = {cls['id']: cls for cls in sources.classes}
    require(len(classes) == len(sources.classes), 'Duplicate original class')
    cache = J.V.I._cache(sources) if allocations else None
    requests, witnesses, scanned = {}, [], set()
    pending = deque()

    def visit(site, receiver, interface):
        targets = [uid for uid, ids in site['groups'].items() if receiver in ids]
        if not targets:
            return
        require(len(targets) == 1, 'Ambiguous receiver')
        uid, = targets
        cls = classes[receiver]
        # Inherited implementations need a separate declaring-class proof.
        if uid not in cls['method_ids']:
            return
        target, raw, body = _original(sources, selected, cls, uid)
        member = site['member']
        require((target['name'], target['descriptor']) == (member['name'], member['descriptor'])
                and not target['access'] & 0x40a and (not interface or target['access'] & 1),
                'Original implementation signature or access differs')
        state = 'selected' if target['already_selected_Code'] else 'native' if body is None else 'request'
        witnesses.append(dict(caller=site['caller'], PC=site['PC'], label=site['site'], table=site['table'],
                              receiver=receiver, target=uid, state=state, interface=interface))
        if state == 'request' and uid not in requests:
            require(len(requests) < max_methods, 'Receiver batch exceeds limit')
            requests[uid] = target
            pending.append((target, raw, body))

    pairs = sorted({(a['interface'], a['receiver']) for a in allocations})
    for uid in (callers if pairs else ()):
        cls = classes[selected[str(uid)]['class_id']]
        caller, raw, body = _original(sources, selected, cls, uid)
        require(body and caller['already_selected_Code'], 'Original selected caller required')
        for op in C.IR.stream(body['bytes']):
            if op['opcode'] != 185:
                continue
            member = raw.member(op['operand']['Interface']['constant'])
            owner = sources.lookup(caller['origin']['loader'], member['owner'])
            receivers = [r for api, r in pairs if owner and owner['id'] == api]
            if not receivers:
                continue
            site = J._interface_site(sources, selection, cache, caller, raw, op)
            require(site['site_selected'] and site['table_selected'], 'Retained interface evidence required')
            for receiver in receivers:
                visit(site, receiver, True)

    while pending:
        caller, raw, body = pending.popleft()
        scanned.add(caller['UID'])
        for op in C.IR.stream(body['bytes']):
            if op['opcode'] != 182:
                continue
            edge, _ = C._resolve(sources, selected, caller, raw, op)
            if edge['kind'] == 'virtual-dispatch' and edge['defining_class'] == caller['ClassID']:
                site = J.V._site(sources, selection, cache, caller, raw, op)
                visit(site, caller['ClassID'], False)

    require(scanned == requests.keys(), 'Incomplete receiver traversal')
    roots = [stop['target'], *(v for k, v in requests.items() if k != stop['target']['UID'])]
    result = C.discover_roots(sources, selection, roots, max_methods=max_methods)
    require(not result['deferred_UIDs'], 'Combined batch exceeds limit')
    direct = [r['UID'] for r in base['original_method_roots']]
    return dict(result, direct_method_ids=direct, additional_virtual_ids=[uid for uid in requests if uid not in direct],
                selected_callers=callers, allocations=allocations, dispatch_sources=witnesses,
                dispatch_rows_pruned=False, direct_call_substitution=False, execution_inferred=False,
                actual_graph_installed=False)

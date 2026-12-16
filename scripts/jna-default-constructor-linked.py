"""Check linked JNA constructor calls, including super(pointer) and inherited calls."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location('defaults_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FAMILY = load('original-constructor-family-linked')
CALLS = load('original-dispatch-callers-linked')
BATCH = load('jna-default-constructor-batch')
require = FAMILY.require


def _literal(method, pc, key):
    uid, cid = method['UID'], method['Class']
    label = f'boom_batch_literal_load_{cid}_{key}'
    refs = [r for r in method['bindings'] if r['kind'] == 'string_literal_resolution']
    require(key > 0 and len(refs) == 1 and refs[0]['constant'] == key and refs[0]['label'] == label
            and refs[0]['caller_method'] == uid and refs[0]['caller_class'] == cid,
            'String literal load differs from the original method')
    return dict(caller=uid, PC=pc, end_PC=pc + 2, label=label)


def plan(request, replay, selection, directory, update, dispatch):
    """Join the independent compiler output and constructor selection by UID, not list order."""
    ids = request['direct_method_ids']
    roots = {m['UID']: m for m in request['original_method_roots']}
    methods = {m['UID']: m for m in replay['original_methods']}
    require(request['verified'] and replay['verified'] and dispatch['verified']
            and not request['execution_inferred'] and not request['dispatch_rows_pruned']
            and not request['deferred_UIDs'] and not replay['failed_methods']
            and ids and ids[0] == request['observed_method_id']
            and len(ids) == len(set(ids)) == len(request['original_method_roots']) == len(replay['original_methods'])
            and set(ids) == roots.keys() == methods.keys(), 'Incomplete constructor replay')
    selected = selection['selected_methods']
    family = FAMILY.plan(directory, update, selected, update['covered_UIDs'])
    require(set(update['covered_UIDs']) == set(ids) and family == update['linked'], 'Unexpected CINV projection')
    signature = roots[ids[0]]['descriptor']
    pointer = signature == BATCH.POINTER.SIGNATURE
    require(signature == BATCH.DEFAULT or pointer, 'Unknown constructor family')
    if pointer:
        cid = request.get('pointer_class_id')
        require(type(cid) is int and cid >= 0 and all(
            site['row']['parameters'] == [dict(kind=8, type_id=cid)] for site in family['sites']),
            'Wrong reflected Pointer parameter')
    super_pc = 2 if pointer else 1
    edges = {(r['caller'], r['PC']): r for r in request['calls']}
    inherited = {(r['caller'], r['PC']): r for r in dispatch['qualified']}
    virtual = {(r['caller'], r['PC']): r for r in request['virtual_sites']}
    require(len(edges) == len(request['calls']) and inherited.keys() == virtual.keys()
            and len(inherited) == len(dispatch['qualified']) == len(request['virtual_sites']),
            'Duplicate constructor call')
    calls, parents = [], {}
    for uid in ids:
        root, method = roots[uid], methods[uid]
        code = bytes.fromhex(method['Code_hex'])
        cid = root['ClassID']
        require(method['name'] == root['name'] == '<init>' and method['Class'] == cid
                and method['descriptor'] == root['descriptor'] == signature
                and method['Class_SHA256'] == root['origin']['sha256']
                and method['Code_SHA256'] == sha256(code).hexdigest() == root['Code_SHA256']
                and selected[str(uid)] == dict(class_id=cid, name='<init>', descriptor=signature,
                    code_sha256=method['Code_SHA256'], source_sha256=method['Class_SHA256'])
                and not method['original_handlers'] and root['Code_length'] == len(code)
                and (len(code) in (6, 16) and code[:3] == b'\x2a\x2b\xb7' if pointer
                     else len(code) in (5, 9, 11) and code[:2] == b'\x2a\xb7')
                and code[-1] == 177, 'Changed forwarding constructor')
        edge = edges.pop((uid, super_pc), None)
        require(edge and edge['opcode'] == 183 and edge['member']['name'] == '<init>'
                and edge['member']['descriptor'] == signature and not edge['member']['interface']
                and edge['constant'] == int.from_bytes(code[super_pc+1:super_pc+3], 'big') > 0,
                'Wrong super call')
        target = edge['target']
        dest = selected[str(target)]
        require(dest['name'] == '<init>' and dest['descriptor'] == signature
                and dest['class_id'] == edge['defining_class'] != cid
                and edge['kind'] == ('original-code' if target in roots else 'selected'),
                'Wrong parent constructor target')
        parents[uid] = target
        calls.append(dict(caller=uid, PC=super_pc, end_PC=super_pc + 3, label=f'boom_m{target}'))
        positions = [0, 1, 2, 5] if pointer else [0, 1, 4]
        dispatch_pcs = []
        if pointer and len(code) == 16:
            require(edge['member']['owner'] == BATCH.POINTER.UNION and code[5:7] == b'\x2a\x12'
                    and code[11] == 42, 'Wrong union construction sequence')
            calls.append(_literal(method, 6, code[7]))
            positions.append(6)
            dispatch_pcs = [8, 12]
        elif not pointer and len(code) > 5:
            require(code[4] == 42, 'Missing constructor receiver')
            if len(code) == 11:
                require(code[5] == 18, 'Expected original field name')
                calls.append(_literal(method, 5, code[6]))
                positions.append(5)
            dispatch_pcs = [len(code) - 4]
        for pc in dispatch_pcs:
            site = inherited.pop((uid, pc), None)
            op = edges.pop((uid, pc), None)
            key = int.from_bytes(code[pc+1:pc+3], 'big')
            name, desc = ('setType', BATCH.SET_TYPE) if pc in (7, 8) else ('read', BATCH.DEFAULT)
            require(code[pc] == 182 and site and op and op['opcode'] == 182
                    and op['constant'] == key > 0 and op['kind'] == 'inherited-or-special-resolution'
                    and op['member'] == dict(owner=root['owner'], name=name, descriptor=desc, interface=False)
                    and (site['PC'], site['end_PC'], site['label']) == (pc, pc + 3, f'boom_batch_call_{cid}_{key}_182')
                    and site['inherited']['selected'], 'Wrong inherited call')
            original = virtual[uid, pc]
            target = original['inherited']['resolved_method']
            require(original['member'] == op['member'] and original['site'] == site['label']
                    and original['table_selected'] and original['table'] == site['table']
                    and original['inherited']['symbolic_owner'] == cid
                    and original['inherited']['resolved_owner'] == site['inherited']['owner']
                    and target == site['inherited']['method'] and str(target) in selected,
                    'Different inherited declaration or table')
            calls.append(site)
            positions.extend((pc, pc + 3))
        require(method['emitted_PCs'] == positions, 'Wrong constructor PC sequence')
    require(not edges and not inherited and {int(k): v for k, v in request['direct_targets'].items()} == parents,
            'Unexpected or unaccounted constructor edge')
    order = BATCH.closed_order(ids[0], parents, set(parents.values()) - roots.keys(), len(ids))
    require(set(order) == set(ids), 'Unclosed parent call graph')
    return dict(family=family, calls=calls)


def verify(image, symbols, materialization, model):
    entries = FAMILY.verify(image, symbols, model['family'])
    calls = CALLS.verify(image, symbols, materialization, model['calls'])
    return dict(verified=True, entries=entries, calls=calls, execution_inferred=False)

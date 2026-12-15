"""Link the actual super(), literal and inherited call sites of a default constructor batch."""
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
    edges = {(r['caller'], r['PC']): r for r in request['calls']}
    inherited = {r['caller']: r for r in dispatch['qualified']}
    require(len(edges) == len(request['calls']) and len(inherited) == len(dispatch['qualified']),
            'Duplicate constructor call')
    calls, parents = [], {}
    for uid in ids:
        root, method = roots[uid], methods[uid]
        code = bytes.fromhex(method['Code_hex'])
        cid = root['ClassID']
        require(method['name'] == root['name'] == '<init>' and method['Class'] == cid
                and method['descriptor'] == root['descriptor'] == '()V'
                and method['Class_SHA256'] == root['origin']['sha256']
                and method['Code_SHA256'] == sha256(code).hexdigest() == root['Code_SHA256']
                and selected[str(uid)] == dict(class_id=cid, name='<init>', descriptor='()V',
                    code_sha256=method['Code_SHA256'], source_sha256=method['Class_SHA256'])
                and not method['original_handlers'] and root['Code_length'] == len(code)
                and len(code) in (5, 9, 11) and code[:2] == b'\x2a\xb7' and code[-1] == 177,
                'Changed default constructor')
        edge = edges.pop((uid, 1), None)
        require(edge and edge['opcode'] == 183 and edge['member']['name'] == '<init>'
                and edge['member']['descriptor'] == '()V' and not edge['member']['interface']
                and edge['constant'] == int.from_bytes(code[2:4], 'big') > 0, 'Wrong super call')
        target = edge['target']
        dest = selected[str(target)]
        require(dest['name'] == '<init>' and dest['descriptor'] == '()V'
                and dest['class_id'] == edge['defining_class'] != cid
                and edge['kind'] == ('original-code' if target in roots else 'selected'),
                'Wrong parent constructor target')
        parents[uid] = target
        calls.append(dict(caller=uid, PC=1, end_PC=4, label=f'boom_m{target}'))
        positions = [0, 1, 4]
        if len(code) > 5:
            pc = len(code) - 4
            site = inherited.pop(uid, None)
            op = edges.pop((uid, pc), None)
            key = int.from_bytes(code[pc+1:pc+3], 'big')
            require(code[4] == 42 and code[pc] == 182 and site and op and op['opcode'] == 182
                    and op['constant'] == key > 0 and op['kind'] == 'inherited-or-special-resolution'
                    and (site['PC'], site['end_PC'], site['label']) == (pc, pc + 3, f'boom_batch_call_{cid}_{key}_182')
                    and site['inherited']['selected'], 'Wrong inherited call')
            if len(code) == 11:
                literal = f'boom_batch_literal_load_{cid}_{code[6]}'
                refs = [r for r in method['bindings'] if r['kind'] == 'string_literal_resolution']
                require(code[5] == 18 and code[6] > 0 and len(refs) == 1
                        and refs[0]['constant'] == code[6] and refs[0]['label'] == literal
                        and refs[0]['caller_method'] == uid and refs[0]['caller_class'] == cid,
                        'String literal load differs from the original method')
                calls.append(dict(caller=uid, PC=5, end_PC=7, label=literal))
                positions.append(5)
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

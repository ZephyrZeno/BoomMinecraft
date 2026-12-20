"""Verify original calls behind static lambda factories in a linked x64 image."""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location('lambda_impl_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FACTORY = _load('original-static-lambda-linked')
PATH = _load('original-call-path-linked')
STEPS = _load('original-method-steps-linked')
CALLS = _load('original-method-call-plan')
CONCAT = _load('original-concat-linked')
require = STEPS.require


def project(methods, selection, request, factory):
    """Bind a batch of original implementation bodies to its factory and invocations."""
    return _project(methods, selection, request, factory, {})


def project_concat(sources, methods, previous, selection, request, factory, delta, machine, proof):
    """Rebuild concat sites in callback bodies from their original bootstrap and Code."""
    changes = delta['source_map_additions']
    sites = changes['selected_String_concat_sites']
    require(sites and proof['sites'] == sorted(sites) and proof['complete_cached_data_replay']
            and proof['original_recipe_and_conversions_replayed'] and not proof['writable_data']
            and sites.keys() == changes['selected_concat_data_sha256'].keys()
            and all(selection['selected_String_concat_sites'].get(k) == row for k, row in sites.items()),
            'Different callback concat data')
    replay = CALLS.replay(sources, request, methods, previous, selection, delta, machine, {})
    positions = {}
    for uid, calls in replay.items():
        for call in calls:
            if call['opcode'] == 186:
                label = call['label']
                require(label in sites, 'Expected new concat pool for this callback')
                positions.setdefault((uid, label), []).append(call['PC'])
    callers = {(r['UID'], r['label']): r for r in proof['original_callers']}
    require(len(callers) == len(proof['original_callers']) and {label for _, label in positions} == sites.keys(),
            'Duplicate caller or unused concat site')
    steps = {}
    for (uid, label), pcs in positions.items():
        caller = callers.pop((uid, label), None)
        require(caller and caller['PCs'] == pcs
                and caller['Code_SHA256'] == selection['selected_methods'][str(uid)]['code_sha256'],
                'Different original concat caller or bytecode positions')
        for pc in pcs:
            steps[uid, pc] = label
    require(not any(uid in replay for uid, _ in callers), 'Unexpected callback concat caller')
    plan = _project(methods, selection, request, factory, steps)
    contract = sources.summary['string_concat']
    plan['concat'] = dict(
        proof={k: proof[k] for k in ('sites', 'exports', 'complete_cached_data_replay',
                                    'original_recipe_and_conversions_replayed', 'writable_data')},
        changes={k: changes[k] for k in ('selected_String_concat_sites', 'selected_concat_data_sha256')},
        contract={k: contract[k] for k in ('abi', 'pool_bytes', 'context_bytes', 'source_layout')})
    return plan


def _project(methods, selection, request, factory, concat):
    ids = [method['UID'] for method in methods]
    edges = factory['edges']
    require(ids and len(ids) == len(set(ids)) and ids == request['implementation_ids']
            and len(edges) == 3 * len(factory['receivers'])
            and {target for _, target in edges[2::3]} == set(ids),
            'Factory implementations differ from the original batch')
    require(not request['deferred_UIDs'] and request['dispatch_rows_pruned'] is False
            and selection['dispatch_rows_pruned'] is False, 'Incomplete invocation inventory')
    selected = selection['selected_methods']
    expected = {}
    for method in methods:
        uid, code = method['UID'], bytes.fromhex(method['Code_hex'])
        actual = selected[str(uid)]
        require(method['access'] & 8 and not method['access'] & 0x500
                and actual['class_id'] == method['Class'] and actual['source_sha256'] == method['Class_SHA256']
                and actual['code_sha256'] == method['Code_SHA256'] == sha256(code).hexdigest()
                and (actual['name'], actual['descriptor']) == (method['name'], method['descriptor']),
                'Expected original static implementation')
        pcs = method['emitted_PCs']
        require(pcs and pcs[0] == 0 and pcs == sorted(set(pcs)) and pcs[-1] < len(code),
                'Invalid implementation trace positions')
        for index, pc in enumerate(pcs):
            op = code[pc]
            if op not in range(182, 187):
                continue
            end = pc + (5 if op in (185, 186) else 3)
            require(index + 1 < len(pcs) and pcs[index + 1] == end
                    and (op != 186 or (uid, pc) in concat),
                    'Missing successor or unsupported nested factory')
            expected[uid, pc] = op, int.from_bytes(code[pc+1:pc+3], 'big'), end

    calls = [op for op in request['calls'] if op['caller'] in ids]
    finals = [f for f in request['inherited_final_calls'] if f['caller'] in ids]
    proofs = {(f['caller'], f['PC']): f for f in finals}
    require(len(proofs) == len(finals), 'Duplicate inherited target')
    virtual = PATH.CALLS.qualify(methods, selection, calls) if any(
        op['kind'] in PATH.CALLS.KINDS for op in calls) else []
    labels = {(row['caller'], row['PC']): row for row in virtual}
    steps = []
    for op in calls:
        uid, pc = op['caller'], op['PC']
        key = uid, pc
        require(key in expected, 'Unknown or repeated invocation')
        opcode, cp, end = expected.pop(key)
        if opcode == 186:
            require(op['kind'] == 'invokedynamic' and op['opcode'] == opcode and op['operand']['Constant'] == cp,
                    'Different concat operand')
            steps.append(dict(caller=uid, PC=pc, end_PC=end, label=concat.pop(key)))
            continue
        target = op['target']
        require((opcode, cp) == (op['opcode'], op['constant']), 'Different invocation operand')
        if key in labels:
            label = labels.pop(key)['label']
            require(selection['selected_dispatch_sites'][label]['resolved_method'] == target,
                    'Selected virtual target differs')
        else:
            label = f'boom_m{target}'
            callee = selected[str(target)]
            member = op['member']
            require(op['kind'] == 'selected' and callee['class_id'] == op['defining_class']
                    and (callee['name'], callee['descriptor']) == (member['name'], member['descriptor']),
                    'Direct target differs from the selected declaration')
            if op.get('inherited_final'):
                final = proofs.pop(key, None)
                require(opcode == 182 and final and final['constant'] == cp and final['end_PC'] == end
                        and final['resolved_method'] == target and final['resolved_owner'] == callee['class_id']
                        and final['label'] == label and final['class_sha256'] == callee['source_sha256']
                        and final['code_sha256'] == callee['code_sha256'], 'Unproven inherited final target')
            else:
                require(opcode in (183, 184), 'Direct virtual call needs a final target proof')
        steps.append(dict(caller=uid, PC=pc, end_PC=end, label=label, target=target))
    require(not expected and not proofs and not labels and not concat, 'Incomplete implementation coverage')
    incoming = dict(sites={}, tables={}, selected_calls=[], unselected_calls=[], execution_inferred=False)
    dispatch = PATH.project(selection, incoming, virtual) if virtual else None
    return dict(factory=factory, dispatch=dispatch, steps=sorted(steps, key=lambda x: (x['caller'], x['PC'])))


def verify(image, symbols, plan, methods, assembly, *, factory_object, implementation_object):
    """Check both PE unwind views and every implementation call at its original PC."""
    factory = FACTORY.verify(image, symbols, plan['factory'], factory_object)
    dispatch = PATH.verify(image, symbols, plan['dispatch'], implementation_object) if plan['dispatch'] else None
    linked = []
    for method in methods:
        rows = [r for r in plan['steps'] if r['caller'] == method['UID']]
        if rows:
            linked.extend(STEPS.verify(image, symbols, implementation_object, method, assembly, rows))
    require(len(linked) == len(plan['steps']), 'Missing linked method')
    if dispatch:
        by_site = {(r['caller'], r['PC']): r['call_RVA'] for r in linked}
        require(all(by_site.get((r['caller'], r['PC'])) == r['call_RVA'] for r in dispatch['calls']),
                'Virtual call and trace locations differ')
    result = dict(verified=True, factory=factory, dispatch=dispatch, implementations=linked, execution_inferred=False)
    if 'concat' in plan:
        result['concat'] = CONCAT.verify(image, symbols, **plan['concat'])
    return result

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
ENTRIES = _load('original-mixed-call-path')
require = STEPS.require


def captured_int_factory(callback):
    """Adapt a replayed callback projection to the static implementation batch.

    Only the factory edges must be direct. Calls inside the implementation
    still go through the usual resolution and dispatch checks.
    """
    specs = callback.get('captured_to_int', [])
    receivers = callback['receivers']
    require(specs and not callback.get('dispatch') and not callback.get('package_dispatch')
            and [s['record']['type_id'] for s in specs] == receivers
            and len(receivers) == len(set(receivers)), 'Expected distinct captured ToIntFunction receivers')
    edges = []
    for spec in specs:
        record = spec['record']
        p = record['contract']
        ctor, factory, bridge = record['methods']
        target = p['implementation_member']
        require(p['interface']['name'] == 'java/util/function/ToIntFunction' and p['captures'] == ['I']
                and p['implementation']['reference_kind'] == 6 and target['access'] & 0x508 == 8
                and all(m['class_id'] == record['type_id'] for m in (ctor, factory, bridge)),
                'Expected a direct static int capture')
        edges.extend([(ctor['id'], record['object_constructor']['method']),
                      (factory['id'], ctor['id']), (bridge['id'], target['method'])])
    require(len({uid for uid, _ in edges}) == len(edges)
            and [list(row) for row in callback['targets']] == [[uid, f'boom_m{dest}'] for uid, dest in edges],
            'Generated calls differ from the original callback projection')
    return dict(receivers=receivers, edges=edges, sites=callback['sites'], tables=callback['tables'],
                captured_to_int=specs)


def _verify_int_bridges(image, symbols, factory, linked):
    """Verify the stored int and erased reference cast against the linked method bodies."""
    bridge = _load('linked-consumer-bridge')
    reports = []
    for spec in factory['captured_to_int']:
        proof = bridge.verify_captured_to_int(image, symbols, spec['record'], spec['bindings'], linked)
        require(proof['type_id'] == spec['argument_type'], 'Linked callback cast type changed')
        reports.append(proof)
    return reports


def project(methods, selection, request, factory):
    """Bind a batch of original implementation bodies to its factory and invocations."""
    return _project(methods, selection, request, factory, {})


def project_replayed(sources, previous, methods, selection, request, factory):
    """Resolve static callback calls against the original classes before linking.

    A single implementation can invoke an inherited virtual method and then
    call a final class directly. Only a fresh member lookup can distinguish
    these two uses of invokevirtual. A static call may also introduce a new
    method in the same batch. Verify its Code and its path from a factory
    before using its local symbol.
    """
    old = previous['selected_methods']
    require(previous['dispatch_rows_pruned'] is False and methods
            and all(str(m['UID']) not in old for m in methods), 'Expected fresh callback methods')
    calls = CALLS._original_calls(sources, request, methods, old)
    require(calls == request['calls'], 'Replayed callback calls differ')
    for call in calls:
        if call['kind'] == 'selected':
            key = str(call['target'])
            require(key in old and selection['selected_methods'].get(key) == old[key],
                    'Replayed callback target changed')
    return _project(methods, selection, request, factory, {}, sources=sources, resolved=calls)


def _static_closure(implementations, calls):
    """Follow replayed invokestatic edges, including shared and recursive helpers."""
    children = {}
    for call in calls:
        if call['kind'] == 'original-code':
            require(call['opcode'] == 184, 'Expected a static callback dependency')
            children.setdefault(call['caller'], set()).add(call['target'])
    reached = set(implementations)
    pending = list(reached)
    while pending:
        for target in children.get(pending.pop(), ()):
            if target not in reached:
                reached.add(target)
                pending.append(target)
    return reached


def project_retained(methods, previous, selection, request, factory, machine, *, code, constraints):
    """Bind a static callback batch to existing invokevirtual tables before linking.

    The compiler emits one binding per instruction. Grouping the methods can
    replace several identical imports with one local adapter. Reconcile both
    representations before accepting the grouped code and its constraint data.
    """
    retained = _load('original-retained-virtual-imports')
    imports = retained.plan(request, methods, previous, machine)
    plan = project(methods, selection, request, factory)
    path = plan['dispatch']
    require(path and imports['adapters'] and not imports['other_missing'],
            'Expected a static callback with missing adapters and no other unresolved imports')
    require(path['tables'] == imports['tables'], 'Callback receiver tables changed during grouping')
    for table in path['tables'].values():
        for row in table['rows']:
            if row['target'] is not None:
                uid = str(row['target'])
                require(selection['selected_methods'].get(uid) == previous['selected_methods'][uid],
                        'Retained callback receiver target changed')
    group = retained.verify_group(imports, path, code, constraints)
    for label in group['reused']:
        require(path['sites'][label] == previous['selected_dispatch_sites'][label],
                'Retained callback adapter changed')

    bodies = {f"boom_m{m['UID']}{suffix}" for m in methods for suffix in ('', '_body')}
    supplied = bodies | set(group['emitted'])
    require(set(code['exports']) == supplied, 'Unexpected grouped callback definitions')
    external = {name for unit in machine['units'] for name in unit['imports']} - supplied
    dependencies = set(group['constraint_records']) | set(group['table_imports'])
    require(set(code['imports']) == external | dependencies | {'boom_batch_virtual_invoke'},
            'Grouped callback dependencies differ from the standalone methods')
    owners = {'boom_t' + str(adapter['dispatch'][field]) for adapter in imports['adapters']
              for field in ('symbolic_owner', 'receiver_constraint')}
    require(set(constraints['imports']) == owners, 'Different callback receiver type dependencies')
    return dict(plan, retained_group=group)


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


def _project(methods, selection, request, factory, concat, *, sources=None, resolved=None):
    ids = [method['UID'] for method in methods]
    edges = factory['edges']
    roots = request['implementation_ids']
    require(roots and len(set(roots)) == len(roots) and len(ids) == len(set(ids))
            and len(edges) == 3 * len(factory['receivers'])
            and {target for _, target in edges[2::3]} == set(roots),
            'Factory implementations differ from the original batch')
    if resolved is None:
        require(ids == roots, 'Additional callback bodies require source replay')
    else:
        require(_static_closure(roots, resolved) == set(ids),
                'Missing or unreachable static callback dependency')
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
    direct = CALLS._direct(resolved) if resolved is not None else set()
    has_dispatch = any(op['kind'] in PATH.CALLS.KINDS or (
        op['kind'] == 'inherited-or-special-resolution' and op['opcode'] == 182) for op in calls)
    virtual = PATH.CALLS.qualify(methods, selection, calls, sources=sources) if has_dispatch else []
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
        require((opcode, cp) == (op['opcode'], op['constant']), 'Different invocation operand')
        if key in labels:
            site = labels.pop(key)
            label = site['label']
            if 'inherited' in site:
                target = site['inherited']['method']
                require(resolved is not None and op.get('target', target) == target,
                        'Inherited callback target differs')
            else:
                target = op['target']
            require(selection['selected_dispatch_sites'][label]['resolved_method'] == target,
                    'Selected virtual target differs')
        else:
            target = op['target']
            label = f'boom_m{target}'
            callee = selected[str(target)]
            member = op['member']
            local = resolved is not None and opcode == 184 and target in ids
            require(op['kind'] == ('original-code' if local else 'selected')
                    and callee['class_id'] == op['defining_class']
                    and (callee['name'], callee['descriptor']) == (member['name'], member['descriptor']),
                    'Direct target differs from the selected declaration')
            if op.get('inherited_final'):
                final = proofs.pop(key, None)
                require(opcode == 182 and final and final['constant'] == cp and final['end_PC'] == end
                        and final['resolved_method'] == target and final['resolved_owner'] == callee['class_id']
                        and final['label'] == label and final['class_sha256'] == callee['source_sha256']
                        and final['code_sha256'] == callee['code_sha256'], 'Unproven inherited final target')
            else:
                require(opcode in (183, 184) or (opcode == 182 and key in direct),
                        'Direct virtual call needs a final target proof')
        steps.append(dict(caller=uid, PC=pc, end_PC=end, label=label, target=target))
    require(not expected and not proofs and not labels and not concat, 'Incomplete implementation coverage')
    incoming = dict(sites={}, tables={}, selected_calls=[], unselected_calls=[], execution_inferred=False)
    dispatch = PATH.project(selection, incoming, virtual) if virtual else None
    return dict(factory=factory, dispatch=dispatch, bodies=[_body(m) for m in methods],
                steps=sorted(steps, key=lambda x: (x['caller'], x['PC'])))


def _body(method):
    facts = {key: method[key] for key in ('UID', 'Class', 'Class_SHA256', 'name', 'descriptor', 'access')}
    return dict(facts, code=sha256(bytes.fromhex(method['Code_hex'])).hexdigest(),
                pcs=list(method['emitted_PCs']))


def qualify_call_offsets(plan, methods, *, originals, packed, guarded):
    """Bind callback invokes to the final object before checking their linked addresses.

    Each input is (assembly text, object, canonical object). Packing must
    preserve body offsets. Stack guards may move them, so qualify both guarded
    objects independently. Repeated calls to one adapter keep distinct PCs.
    """
    bodies = [_body(m) for m in methods]
    by_uid = {m['UID']: m for m in methods}
    require(bodies and bodies == plan['bodies'] and len(by_uid) == len(methods)
            and set(originals) == set(by_uid), 'Callback object inventory differs')
    expected = []
    for uid, method in sorted(by_uid.items()):
        code = bytes.fromhex(method['Code_hex'])
        expected.extend((uid, pc) for pc in method['emitted_PCs'] if 182 <= code[pc] <= 186)
    require([(r['caller'], r['PC']) for r in plan['steps']] == expected,
            'Missing or reordered callback invocation')

    def offsets(pair, method, rows, group):
        assembly, actual, canonical = pair
        local = {r['label'] for r in rows if r.get('target') in group and r['label'] == f"boom_m{r['target']}"}
        left = STEPS.qualify_relocations(actual, method, assembly, rows, local_targets=local)
        right = STEPS.qualify_relocations(canonical, method, assembly, rows, local_targets=local)
        require(left == right, 'Callback call offsets differ between paired objects')
        return left

    raw, final = [], []
    for uid, method in sorted(by_uid.items()):
        rows = [r for r in plan['steps'] if r['caller'] == uid]
        if not rows:
            continue
        before = offsets(originals[uid], method, rows, {uid})
        require(before == offsets(packed, method, rows, by_uid), 'Packing moved a callback call')
        raw.extend(before)
        final.extend(offsets(guarded, method, rows, by_uid))
    return dict(plan, steps=final, original_steps=raw)


def qualify_replayed_batch(sources, previous, methods, selection, request, factory, *,
                           originals, packed, guarded, positions):
    """Carry previously assembled callback calls through grouping and guard insertion.

    The standalone pass records a table number for dispatched calls and a
    symbol for every call. Resolve the original methods again, then compare
    each instruction against that inventory before using the guarded offsets.
    """
    plan = project_replayed(sources, previous, methods, selection, request, factory)
    result = qualify_call_offsets(plan, methods, originals=originals, packed=packed, guarded=guarded)
    sites = plan['dispatch']['sites'] if plan['dispatch'] else {}
    expected = []
    for step in result['original_steps']:
        row = {key: step[key] for key in ('caller', 'PC', 'end_PC', 'label', 'body_offset')}
        if step['label'] in sites:
            row['table'] = sites[step['label']]['table']
        expected.append(row)
    require(positions == expected, 'Standalone callback call positions changed')
    return result


def _verify_bodies(image, symbols, plan, methods, assembly, materialized):
    """Check the class initialization wrapper and the trace even if Code has no invokes."""
    require(plan['bodies'] and [_body(m) for m in methods] == plan['bodies'],
            'Static implementations changed after projection')
    ranges = materialized['runtime_functions']
    frames = {start: end for start, end, _ in ranges}
    require(len(frames) == len(ranges), 'Duplicate implementation frame')
    linked = []
    for method in methods:
        uid = method['UID']
        entry = ENTRIES.static_entry(image, symbols, frames,
                                     dict(target=uid, label=f'boom_m{uid}', owner=method['Class']))
        start = entry['body']
        size = frames[start] - start
        require(0 < size and image.virtual_section(start, size)['flags'] & 0xa0000000 == 0x20000000,
                'Expected an executable static implementation body')
        # STEPS.verify checks the full trace when it verifies a call. A leaf
        # has no call positions, but still has the same per-PC trace stores.
        if not any(step['caller'] == uid for step in plan['steps']):
            STEPS._trace(image.at(start, size), uid, method['emitted_PCs'], assembly)
        linked.append(dict(entry, UID=uid, trace_count=len(method['emitted_PCs'])))
    return linked


def _verify_dispatch_calls(linked, dispatch):
    """Match both PE views by instruction, including repeated calls to a shared adapter."""
    fields = ('caller', 'PC', 'end_PC', 'label', 'call_RVA', 'adapter_RVA')
    expected = [tuple(row[k] for k in fields) for row in linked
                if 'target' in row and row['label'] != f"boom_m{row['target']}"]
    actual = [tuple(row[k] for k in fields) for row in dispatch['calls']] if dispatch else []
    require(sorted(expected) == sorted(actual), 'Virtual calls differ between dispatch and trace')


def verify(image, symbols, plan, methods, assembly, *, factory_object, implementation_object):
    """Check both PE unwind views and every implementation call at its original PC."""
    factory = FACTORY.verify(image, symbols, plan['factory'], factory_object)
    if 'captured_to_int' in plan['factory']:
        factory['captured_to_int'] = _verify_int_bridges(image, symbols, plan['factory'], factory)
    bodies = _verify_bodies(image, symbols, plan, methods, assembly, implementation_object)
    dispatch = PATH.verify(image, symbols, plan['dispatch'], implementation_object) if plan['dispatch'] else None
    linked = []
    for method in methods:
        rows = [r for r in plan['steps'] if r['caller'] == method['UID']]
        if rows:
            linked.extend(STEPS.verify(image, symbols, implementation_object, method, assembly, rows))
    require(len(linked) == len(plan['steps']), 'Missing linked method')
    _verify_dispatch_calls(linked, dispatch)
    result = dict(verified=True, factory=factory, dispatch=dispatch, bodies=bodies,
                  implementations=linked, execution_inferred=False)
    if 'concat' in plan:
        result['concat'] = CONCAT.verify(image, symbols, **plan['concat'])
    return result

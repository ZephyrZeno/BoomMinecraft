"""Recognize original Record operations in compiled callers and at a Main stop.

The normal Java caller keeps its trace/exception envelope. Only canonical
unresolved invokedynamic adapters for its own Record are eligible here.
"""
from importlib.util import module_from_spec, spec_from_file_location
from hashlib import sha256
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('entry_record_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-next-batch')
CALLS = _load('original-entry-lambda-batch')
RECORD = _load('normal-record-assembly')
RETIRE = _load('original-diagnostic-retirement-source')
require = ENTRY.require


def _reports(runs, argc):
    identity = None
    receipts = {}
    for tag, receipt, obs, report in ENTRY._entries(runs, 86, argc):
        fields = ENTRY.DIAG.ROUTE.rows(report)
        require(not fields['distinct'] and fields['main'] == obs['first_diagnostic_row']
                == obs['main_source_row'] and fields['context'] == obs['original_Context'],
                'Record diagnostic and Main disagree')
        failures = ENTRY._failures(obs, 0xb001)
        require(len(failures) == obs['class_failures']['failed']
                and len({r['class_id'] for r in failures}) == len(failures),
                'Conflicting initialization failures')
        current = obs['actual_build'], obs['actual_PE'], fields, failures
        if identity is None:
            identity = current
        require(identity == current, 'Different Record stops across executions')
        receipts[tag] = receipt
    build, image, fields, failures = identity
    context = fields['context']
    if failures:
        depth = max(r['depth'] for r in failures)
        deepest = [r for r in failures if r['depth'] == depth]
        require(len(deepest) == 1 and depth > context['depth'], 'Ambiguous nested Record caller')
        site = deepest[0]
    else:
        site = context
    return dict(verified=True, actual_build=build, actual_PE=image, original_Context=context,
                site=site, failures=failures, routing=fields, corroboration=receipts,
                before_main=False, implementation_observed=False, full_game_ready=False)


def _selected(selected, method, cid, digest):
    item = selected.get(str(method['method']))
    return (item is not None and item['class_id'] == cid and item['source_sha256'] == digest
            and all(item[key] == method[key] for key in ('name', 'descriptor', 'code_sha256')))


def _qualify(plan, selection):
    host = plan['host']
    selected = selection['selected_methods']
    require(all(_selected(selected, call, host['class_id'], host['origin']['sha256'])
                for call in plan['source_instructions']), 'Unselected or changed original Record caller')
    required = [plan['bootstrap_member']]
    if any(RECORD.F.C.reference(f['descriptor']) for f in plan['components']):
        required.append(plan['reference_targets'][plan['name']])
    active = {host['class_id']}
    for method in required:
        require(_selected(selected, method, method['class_id'], method['class_sha256']),
                'Unselected or changed JDK Record dependency')
        active.add(method['class_id'])
    states = [r for r in selection['selected_classes'] if r['class_id'] in active]
    require(len(states) == len(active) and {r['class_id'] for r in states} == active
            and all(r['diagnostic'] is None for r in states), 'Missing Record initialization state')
    for state in states:
        init = state.get('initializer')
        if init is not None:
            body = selected.get(str(init['method']))
            require(body and body['class_id'] == state['class_id']
                    and body['code_sha256'] == init['code_sha256'], 'Unselected class initializer')


def project_calls(sources, selection, methods, units, names):
    """Qualify newly emitted call sites without retiring an installed diagnostic."""
    labels = set(names)
    objects = {u['UID']: u for u in units}
    require(labels and len(labels) == len(names) and len(objects) == len(units) == len(methods)
            and objects.keys() == {m['UID'] for m in methods}, 'Distinct Record sites and callers required')
    require(labels.isdisjoint(selection['selected_function_sha256'])
            and labels.isdisjoint(selection['unprovided_diagnostic_symbols']),
            'An existing Record entry needs its original owner and retirement evidence')
    plans, positions = {}, {}
    for method in methods:
        uid, cid = method['UID'], method['Class']
        obj = objects[uid]
        calls = {}
        for call in method['bindings']:
            if call['label'] in labels:
                calls.setdefault(call['label'], []).append(call)
        require(calls.keys() == labels.intersection(obj['imports']), 'Record imports and bindings differ')
        if not calls:
            continue
        host = sources.classes[cid]
        require(obj['complete_COFF_equal'] and obj['assembly']['digest']['sha256'] == method['assembly_SHA256']
                and host['origin']['sha256'] == method['Class_SHA256']
                and sha256(bytes.fromhex(method['Code_hex'])).hexdigest() == method['Code_SHA256'],
                'Record caller assembly or original Code changed')
        for label, bindings in calls.items():
            cp = bindings[0]['constant']
            if label not in plans:
                plans[label] = RECORD.F.site(sources, host, cp)
                _qualify(plans[label], selection)
            plan = plans[label]
            require(plan['binding_label'] == label and plan['host']['class_id'] == cid
                    and all(b['caller_method'] == uid and b['caller_class'] == cid and b['opcode'] == 186
                            and b['constant'] == plan['constant'] == cp and b['kind'] == 'invokedynamic'
                            and b['descriptor'] == plan['source']['descriptor'] for b in bindings),
                    'Different original Record bootstrap or binding')
            hits = [r for r in plan['source_instructions'] if r['method'] == uid]
            require(len(hits) == len(bindings) and all(r['code_sha256'] == method['Code_SHA256']
                    and r['pc'] in method['emitted_PCs'] for r in hits), 'Incomplete Record caller positions')
            positions.setdefault(label, []).extend(hits)
    require(plans.keys() == labels and all(sorted(positions[k], key=lambda p: (p['method'], p['pc'])) ==
            sorted(plan['source_instructions'], key=lambda p: (p['method'], p['pc'])) for k, plan in plans.items()),
            'Every original Record occurrence must have a compiled caller')
    contracts = [plans[k] for k in sorted(plans)]
    return dict(RECORD.render(sources, contracts), contracts=contracts, positions=positions,
                original_stop_observed=False, linked=False, executed=False)


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1):
    """Verify the observed instruction independently of any shared CP row origin."""
    stop = _reports(runs, argc)
    site = stop['site']
    caller = selection['selected_methods'].get(str(site['UID']))
    require(caller is not None, 'Expected an already selected Record method')
    cid = caller['class_id']
    host = sources.classes[cid]
    position = dict(site, class_id=cid)
    where = ENTRY._locations(sources.classes, selection, [position], read_class)[cid]
    op = where['operation']
    require(op['opcode'] == 186 and op['pc'] == site['PC'] and op['next'] == op['pc'] + 5,
            'Expected the reported Record invokedynamic instruction')
    cp = op['operand']['Constant']
    raw = sources.raw(host)
    pending = set(selection['unprovided_diagnostic_symbols'])
    # Prefer the original CP order. Companion operations are never marked observed.
    plans = []
    for index, item in enumerate(raw.cp):
        if item is None or item[0] != 18 or f'boom_batch_call_{cid}_{index}_186' not in pending:
            continue
        symbol = raw.symbol(index)['InvokeDynamic']
        if symbol['bootstrap']['owner'] != RECORD.F.OWNER:
            continue
        plan = RECORD.F.site(sources, host, index)
        _qualify(plan, selection)
        plans.append(plan)
    observed = [p for p in plans if p['constant'] == cp]
    require(len(observed) == 1, 'Observed Record site is missing or already provided')
    trigger = observed[0]
    require(sum(call['method'] == site['UID'] and call['pc'] == site['PC']
                for call in trigger['source_instructions']) == 1, 'Wrong original Record instruction')
    labels = {p['binding_label']: [cid, p['source_instructions'][0]['method'], p['constant']] for p in plans}
    origins = {p['binding_label']: {r['method'] for r in p['source_instructions']} for p in plans}
    rows = CALLS._diagnostics(assembly, owner, labels, origins=origins)
    hit = rows[trigger['binding_label']]
    require(hit['row'] == stop['routing']['main'], 'Diagnostic identifies a different Record operation')
    stop.update(caller=where, diagnostic=hit, next_source_kind='original-record-object-methods',
                observed_symbol=trigger['binding_label'])
    request = dict(verified=True, contracts=plans, diagnostics=rows, observed_symbol=trigger['binding_label'],
                   original_method_roots=[], new_Java_IDs=0, linked=False, executed=False, full_game_ready=False)
    return dict(kind='record-object-methods', stop=stop, request=request, routing=stop['routing'], native=None)


def project(sources, selection, runs, owner, assembly, read_class, batch, *, argc=1):
    """Rebuild the complete evidence and retire only the generated exports."""
    expected = prepare(sources, selection, runs, owner, assembly, read_class, argc=argc)
    require(batch == expected, 'Record source or execution evidence changed')
    request = expected['request']
    unit = RECORD.render(sources, request['contracts'])
    labels = unit['exports']
    pending = selection['unprovided_diagnostic_symbols']
    require(len(labels) == len(set(labels)) and set(labels) == set(request['diagnostics'])
            and all(pending.count(x) == 1 for x in labels), 'Duplicate or missing Record diagnostic')
    require(not set(unit['imports']).intersection(pending), 'Unresolved Record service')
    after, undo = RETIRE.retire(assembly, labels, factories=set(), allowed_missing=set())
    require(all(row['row'] == request['diagnostics'][row['symbol']]['row'] for row in undo['retired'])
            and RETIRE.restore(after, undo) == assembly, 'Record retirement inverse differs')
    removed = set(labels)
    updated = dict(selection, unprovided_diagnostic_symbols=[x for x in pending if x not in removed])
    delta = RECORD.F.A.source_difference(selection, updated)
    require(delta['removed_diagnostic_symbols'] == sorted(labels) and not delta['new_method_ids']
            and not delta['new_Class_states'] and not any(delta['source_map_added_counts'].values()),
            'Unexpected change to the original selection')
    return updated, after, undo, delta, unit

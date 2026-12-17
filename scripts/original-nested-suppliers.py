"""Discover static Supplier dependencies of a receiver-bound factory.

Only the outer factory comes from a native execution report. Follow original
Code to find inner factories, verify their generated classes and collect the
Java method requests. Receiver tables remain a separate linking obligation.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CAPTURED = _load('original-captured-supplier-source')
STATIC = _load('normal-lambda-long-supplier-source')
CODE = CAPTURED.CODE
DISPATCH = CAPTURED.LAMBDA.Q
require = CAPTURED.require


def receiver_bound(sources, selection, context):
    """Choose a resolver from the original instruction, before resolving its implementation."""
    uid, pc = context['UID'], context['PC']
    selected = selection['selected_methods']
    require(str(uid) in selected, 'Expected a selected factory caller')
    host = sources.classes[selected[str(uid)]['class_id']]
    require(host['method_ids'].count(uid) == 1, 'Ambiguous factory caller')
    _, raw, code = CODE._method(sources, host, host['method_ids'].index(uid), selected)
    require(code, 'Expected original caller Code')
    ops = [op for op in CODE.IR.stream(code['bytes']) if op['pc'] == pc and op['opcode'] == 186]
    require(len(ops) == 1, 'Expected invokedynamic in original caller')
    site = raw.symbol(ops[0]['operand']['Constant'])['InvokeDynamic']
    if site['name'] != 'get' or site['descriptor'] != f"(L{host['name']};)Ljava/util/function/Supplier;":
        return False
    require(len(site['arguments']) == 3, 'Expected three metafactory arguments')
    handle = STATIC.C.handle(raw, site['arguments'][1])
    return handle['reference_kind'] in (5, 7)


def _target(sources, selected, member):
    host = sources.classes[member['class_id']]
    uid = member['method']
    require(host['method_ids'].count(uid) == 1, 'Missing or duplicated Supplier target')
    item, _, code = CODE._method(sources, host, host['method_ids'].index(uid), selected)
    require(code and item['access'] & 8 and item['Code_SHA256'] == member['code_sha256']
            and item['origin']['sha256'] == member['class_sha256']
            and (item['Class'], item['name'], item['descriptor']) ==
            (member['owner'], member['name'], member['descriptor']), 'Different static implementation')
    return item


def _factory(sources, caller, edge):
    host = sources.classes[caller['ClassID']]
    cp = edge['operand']['Constant']
    site = sources.raw(host).symbol(cp)['InvokeDynamic']
    if (site['name'], site['descriptor']) != ('get', '()Ljava/util/function/Supplier;'):
        return None
    plan = STATIC.site(sources, host, cp)
    STATIC.verify_contract(sources, plan)
    instruction = dict(method=caller['UID'], name=caller['name'], descriptor=caller['descriptor'],
                       pc=edge['PC'], code_sha256=caller['Code_SHA256'])
    require(plan['binding_label'] == f"boom_batch_call_{host['id']}_{cp}_186"
            and plan['constant'] == cp and instruction in STATIC.instructions(plan)
            and not plan['captures'] and plan['sam_descriptor'] == '()Ljava/lang/Object;'
            and plan['implementation']['reference_kind'] == 6, 'Supplier instruction or shape changed')
    blob = STATIC.generated_class(plan)
    STATIC.semantics(blob, plan)
    return dict(contract=plan, generated_sha256=sha256(blob).hexdigest(), generated_size=len(blob),
                observed=False, installed=False)


def _expand(sources, selection, target, limit):
    selected = selection['selected_methods']
    roots = {target['UID']: target}
    scanned, factories, initializers, other = set(), {}, set(), []
    while True:
        batch = CODE.discover_roots(sources, selection, list(roots.values()), max_methods=limit)
        require(not batch['deferred_UIDs'], 'Incomplete original Supplier dependencies')
        callers = {m['UID']: m for m in batch['original_method_roots']}
        require(scanned <= callers.keys(), 'A prior Supplier dependency disappeared')
        for edge in batch['calls']:
            if edge['kind'] != 'invokedynamic' or edge['caller'] in scanned:
                continue
            caller = callers[edge['caller']]
            factory = _factory(sources, caller, edge)
            if factory is None:
                other.append(edge)
                continue
            plan = factory['contract']
            require(factories.setdefault(plan['binding_label'], factory) == factory,
                    'Conflicting Supplier factory for one constant')
            for key in ('implementation_member', 'boxing_member'):
                if key not in plan:
                    continue
                item = _target(sources, selected, plan[key])
                if not item['already_selected_Code']:
                    require(roots.setdefault(item['UID'], item) == item, 'Conflicting static method identity')
            host = sources.classes[caller['ClassID']]
            raw = sources.raw(host)
            slots = [i for i, method in enumerate(raw.methods) if method['name'] == '<clinit>']
            require(len(slots) <= 1, 'Ambiguous factory host initializer')
            for slot in slots:
                item, _, code = CODE._method(sources, host, slot, selected)
                require(code and item['descriptor'] == '()V' and item['access'] & 8,
                        'Invalid factory host initializer')
                if not item['already_selected_Code']:
                    require(roots.setdefault(item['UID'], item) == item, 'Conflicting initializer')
                    initializers.add(item['UID'])
        require(len(roots) <= limit, 'Supplier roots exceed method budget')
        if roots.keys() <= callers.keys():
            return batch, list(factories.values()), sorted(initializers), other
        scanned.update(callers)


def prepare(sources, selection, runs, owner, assembly, *, argc=1, max_methods=512):
    """Bind the native reports and return an offline batch without installing factories."""
    require(type(max_methods) is int and 1 <= max_methods <= 4096 and selection['dispatch_rows_pruned'] is False,
            'Full dispatch and a positive method budget required')
    stop = CAPTURED.resolve(sources, selection, runs, owner, assembly, argc=argc)
    failures = [CAPTURED.ENTRY._failures(run['observation'], 0xb001) for run in runs.values()]
    require(all(rows == failures[0] for rows in failures), 'Different initializer failures')
    target = stop['implementation']
    require(not target['already_selected_Code'], 'Expected an unselected captured implementation')
    _, generated = CAPTURED.generate(stop['contract'])
    batch, factories, initializers, other = _expand(sources, selection, target, max_methods)
    methods = batch['original_method_roots']
    ids = [m['UID'] for m in methods]
    sites, receivers = DISPATCH._dispatch_layer(sources, selection, DISPATCH.V.I._cache(sources),
                                                methods, True, True)
    require(all(not s['site_selected'] or s['table_selected'] for s in sites),
            'Installed call without its receiver table')
    pending = sorted(uid for uid, (m, _) in receivers.items() if uid not in ids and not m['already_selected_Code'])
    request = dict(batch, actual_build=stop['actual_build'], actual_PE=stop['actual_PE'],
                   entry=stop['actual_observation'], execution_inferred=False, implementation_observed=False,
                   dispatch_rows_pruned=False, actual_graph_installed=False, factory_installed=False,
                   observed_factory=stop['contract']['binding_label'], generated_candidate=generated,
                   implementation_ids=[target['UID']], direct_method_ids=ids, additional_virtual_ids=[],
                   virtual_sites=sites, unselected_receiver_targets=pending,
                   required_sites=sorted({s['site'] for s in sites if not s['site_selected']}),
                   required_tables=sorted({s['table'] for s in sites if not s['table_selected']}),
                   nested_factories=factories, host_initializers=initializers, other_dynamic_calls=other)
    request['compiler_requests'] = CAPTURED.ENTRY.DIAG.REPLAY._verified_rows(stop, request)
    return dict(kind='captured-supplier', stop=stop, routing=stop['routing'], request=request, native=None)

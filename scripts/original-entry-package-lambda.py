"""Resolve package-access method references in original initializers and helpers."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('package_entry_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPORT = _load('original-entry-record-batch')
ENTRY, LAMBDA = REPORT.ENTRY, REPORT.CALLS
RUNTIME = _load('normal-lambda-package-runtime')
PACKAGE, SHARED = RUNTIME.PACKAGE, RUNTIME.PUBLIC.F
require = ENTRY.require


def _initializer_caller(raw, host, row):
    if row['name'] == '<clinit>':
        return row['descriptor'] == '()V'
    # javac can move a reference into a private static synthetic lambda
    # body. Its name need not survive obfuscation. The exact failure UID,
    # PC and caller bytes are checked separately before admitting a site.
    method = raw.methods[host['method_ids'].index(row['method'])]
    return not row['name'].startswith('<') and method['access'] & 0x150f == 0x100a


def matches(sources, host, cp, *, bound=False):
    """Identify same-package REF_invokeVirtual candidates before checking module access."""
    raw = sources.raw(host)
    entry = raw.symbol(cp)['InvokeDynamic']
    args = entry['arguments']
    if (len(args) != 3 or entry['bootstrap']['owner'] != PACKAGE.C.BOOTSTRAP
            or entry['bootstrap']['name'] != 'metafactory'):
        return False
    target = PACKAGE.C.handle(raw, args[1])
    if (target['reference_kind'] != 5 or target['interface']
            or target['owner'].rpartition('/')[0] != host['name'].rpartition('/')[0]):
        return False
    cls = sources.lookup(host['origin']['loader'], target['owner'])
    if not cls or cls['origin']['loader'] != host['origin']['loader']:
        return False
    if not any((m['name'], m['descriptor']) == (target['name'], target['descriptor'])
               for m in sources.raw(cls).methods):
        return False
    member = PACKAGE.C.source_member(sources, cls, target['name'], target['descriptor'])
    if bound:
        eligible = not member['access'] & 0x50b or PACKAGE.bound_public_member(cls['access'], member['access'])
        return eligible and entry['descriptor'].startswith('(L')
    return not member['access'] & 0x50b and any(
        _initializer_caller(raw, host, row) for row in SHARED.occurrences(sources, host, cp))


def _callers(sources, selection, host, contract, uid, pc):
    rows = SHARED.occurrences(sources, host, contract['constant'])
    require(rows == contract.get('source_instructions', [contract['source_instruction']])
            and rows[0] == contract['source_instruction'],
            'Different shared method reference occurrences')
    hits = []
    for row in rows:
        selected = selection['selected_methods'].get(str(row['method']))
        require(selected == dict(class_id=host['id'], source_sha256=host['origin']['sha256'],
                                 **{k: row[k] for k in ('name', 'descriptor', 'code_sha256')}),
                'Missing or changed original factory caller')
        if (row['method'], row['pc']) == (uid, pc):
            hits.append(row)
    require(len(hits) == 1 and _initializer_caller(sources.raw(host), host, hits[0]),
            'Expected the stopped initializer instruction')
    return rows


def _factory(sources, selection, host, cp, uid, pc):
    rows = SHARED.occurrences(sources, host, cp)
    resolve = PACKAGE.shared_site if len(rows) > 1 else PACKAGE.site
    contract = resolve(sources, host, cp)
    occurrences = _callers(sources, selection, host, contract, uid, pc)
    member = contract['implementation_member']
    cls = sources.classes[member['class_id']]
    require(cls['name'] == contract['implementation']['owner'] and cls['method_ids'].count(member['method']) == 1,
            'Different package method owner or slot')
    impl, _, body = ENTRY.DIAG.CODE._method(sources, cls, cls['method_ids'].index(member['method']),
                                           selection['selected_methods'])
    require(body and impl['Code_SHA256'] == member['code_sha256']
            and impl['origin']['sha256'] == member['class_sha256'], 'Changed virtual implementation')
    return contract, occurrences, impl


def _candidates(sources, selection, host, cp, failure):
    """Collect unbound peers of the same functional type without claiming they ran."""
    uid = failure['UID']
    first = _factory(sources, selection, host, cp, uid, failure['PC'])
    yield first
    contract = first[0]
    if contract['captures']:
        return
    raw = sources.raw(host)
    code = raw.code(raw.methods[host['method_ids'].index(uid)])['bytes']
    seen = {cp}
    for op in PACKAGE.I.stream(code):
        if op['opcode'] != 186:
            continue
        index = op['operand']['Constant']
        if index in seen:
            continue
        seen.add(index)
        symbol = raw.symbol(index)['InvokeDynamic']
        label = f"boom_batch_call_{host['id']}_{index}_186"
        if (symbol['descriptor'] != contract['factory_descriptor']
                or label not in selection['unprovided_diagnostic_symbols']
                or not matches(sources, host, index)):
            continue
        peer = _factory(sources, selection, host, index, uid, op['pc'])
        if (not peer[2]['already_selected_Code'] and peer[0]['interface'] == contract['interface']
                and peer[0]['sam_descriptor'] == contract['sam_descriptor']
                and peer[0]['sam_name'] == contract['sam_name']):
            yield peer


def _include_overrides(sources, selection, tables, targets):
    """Select real overriding bodies, including compiler-generated covariant bridges."""
    for projection in tables.values():
        for member in projection['targets']:
            uid = member['method']
            cls = sources.classes[member['class_id']]
            method, _, body = ENTRY.DIAG.CODE._method(
                sources, cls, cls['method_ids'].index(uid), selection['selected_methods'])
            require(body and method['Code_SHA256'] == member['code_sha256']
                    and method['origin']['sha256'] == member['class_sha256']
                    and method['name'] == member['name'] and method['descriptor'] == member['descriptor'],
                    'Changed package virtual receiver method')
            if not method['already_selected_Code']:
                require(targets.setdefault(uid, method) == method, 'Conflicting package virtual receiver')


def _dependencies(sources, selection, targets, limit):
    """Include the first receiver tables. Further calls remain visible to normal selection."""
    code, direct = ENTRY.DIAG.CODE, LAMBDA.Q
    batch = code.discover_roots(sources, selection, targets, max_methods=limit)
    require(not batch['deferred_UIDs'], 'Incomplete factory implementation dependencies')
    ids = [item['UID'] for item in batch['original_method_roots']]
    selected, evidence, finals = {}, [], {}
    pending = set(selection['unprovided_diagnostic_symbols'])
    sites, methods = direct._dispatch_layer(sources, selection, direct.V.I._cache(sources),
                                            batch['original_method_roots'], True, True, final_calls=finals)
    for site in sites:
        for uid, receivers in site.pop('groups').items():
            method, body = methods[uid]
            require(all(method[k] == site['member'][k] for k in ('name', 'descriptor'))
                    and not method['access'] & 0x40a and (not site['member']['interface'] or method['access'] & 1),
                    'Wrong implementation dependency')
            if method['already_selected_Code']:
                status = 'selected'
            elif not body:
                status = 'native'
            elif uid in ids:
                status = 'direct'
            elif (site['member']['interface'] and site['table_selected']
                  and f'boom_m{uid}' in pending and uid not in selected):
                # Keep the installed interface rows and their explicit diagnostics.
                # A generated factory's own virtual targets are always selected above.
                status = 'retained'
            else:
                status = 'request'
                selected[uid] = method
            evidence.append(dict(caller=site['caller'], PC=site['PC'], UID=uid, receivers=receivers,
                                 table=site['table'], site=site['site'], status=status))
    if selected:
        batch = code.discover_roots(sources, selection, [*targets, *selected.values()], max_methods=limit)
    require(not batch['deferred_UIDs'], 'Incomplete virtual dependencies of factory implementation')
    bound = direct.bind_inherited_finals(batch['calls'], finals)
    return dict(batch, direct_method_ids=ids, additional_virtual_ids=list(selected), dispatch_sources=evidence,
                virtual_sites=sites, inherited_final_calls=bound, dispatch_rows_pruned=False,
                implementation_observed=False, factories_installed=False, actual_graph_installed=False,
                execution_inferred=False)


def operator_batch(sources, selection, stop, read_class, *, max_methods=512):
    """Expand a stopped, unbound package operator over the entire layout domain.

    The declaration seen during lookahead can already have Code. A bridge on a
    subclass may still need its own entry and a second virtual call. Always
    reconstruct both the factory and the table before consulting the cache.
    """
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int
            and 1 <= max_methods <= ENTRY.DIAG.REPLAY.MAX_REQUESTS, 'Full operator dispatch and budget required')
    require(stop['next_source_kind'] == LAMBDA.OPERATOR_KIND and len(stop['factories']) == 1
            and stop['factories'][0]['observed'] and stop['implementation_observed'] is False,
            'Expected one observed operator factory')
    targets = LAMBDA._implementations(sources, selection, stop)
    observed = stop['factories'][0]['contract']
    host = sources.classes[stop['caller']['original']['ClassID']]
    plan = RUNTIME.site(sources, host, observed['constant'])
    member = plan['implementation_member']
    require(plan['host']['class_id'] == host['id'] and not plan['captures']
            and plan['invocation']['receiver_source'] == 'SAM0'
            and plan['interface']['name'] == observed['interface']['name']
            and all(plan[k] == observed[k] for k in (
                'constant', 'binding_label', 'bootstrap', 'factory_descriptor', 'sam_name', 'sam_descriptor',
                'instantiated_arguments', 'instantiated_result', 'implementation'))
            and all(member[k] == v for k, v in observed['implementation_member'].items())
            and RUNTIME.F.instructions(plan) == observed['instructions'],
            'Different package operator or original instruction')
    return _virtual_batch(sources, selection, stop, plan, targets, read_class, max_methods)


def _virtual_batch(sources, selection, stop, plan, targets, read_class, max_methods):
    """Preserve every receiver even when the declaration was compiled earlier."""
    uid = plan['implementation_member']['method']
    RUNTIME.selected_callers(sources, plan, selection)
    tables = RUNTIME.receiver_tables(sources, [plan], read_class)
    _include_overrides(sources, selection, tables, targets)
    require(len(targets) <= max_methods, 'Virtual receiver set exceeds compiler budget')
    projection = tables[uid]['table']
    result = dict(actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                  factory_labels=[plan['binding_label']], factory_contracts=[plan],
                  factory_dispatch_tables=[projection], virtual_factory_dispatch_required=True,
                  retained_implementation_ids=[uid] if uid not in targets else [],
                  implementation_ids=[uid] if uid in targets else [],
                  override_ids=sorted(i for i in targets if i != uid), dispatch_emitted=False)
    if not targets:
        return dict(result, verified=True, factory_only=True, original_method_roots=[], compiler_requests=[],
                    dispatch_rows_pruned=False, implementation_observed=False, factories_installed=False,
                    actual_graph_installed=False, execution_inferred=False)
    batch = _dependencies(sources, selection, [targets[i] for i in sorted(targets)], max_methods)
    result.update(batch)
    rows = ENTRY.DIAG.REPLAY._verified_rows(stop, result)
    require(len(rows) <= max_methods and targets.keys() <= {r['method_id'] for r in rows},
            'Incomplete virtual implementation batch')
    return dict(result, compiler_requests=rows,
                required_sites=sorted({s['site'] for s in batch['virtual_sites'] if not s['site_selected']}),
                required_tables=sorted({s['table'] for s in batch['virtual_sites'] if not s['table_selected']}))


def prepare_bound(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512):
    """Resolve a captured virtual receiver inside a failing initializer's call tree."""
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int
            and 1 <= max_methods <= ENTRY.DIAG.REPLAY.MAX_REQUESTS, 'Full receiver dispatch and budget required')
    stop = REPORT._reports(runs, argc)
    require(stop['failures'], 'Expected a class initialization failure')
    failure = stop['site']
    # The class being initialized can differ from the owner of the constructor.
    locations = ENTRY._locations(sources.classes, selection, stop['failures'], read_class)
    loc = locations[failure['class_id']]
    caller, op = loc['original'], loc['operation']
    require(caller['UID'] == failure['UID'] and op['pc'] == failure['PC']
            and op['opcode'] == 186 and op['next'] == op['pc'] + 5, 'Expected original bound factory instruction')
    host = sources.classes[caller['ClassID']]
    cp = op['operand']['Constant']
    plan = RUNTIME.site(sources, host, cp)
    label = plan['binding_label']
    rows = RUNTIME.F.instructions(plan)
    require(plan['captures'] and plan['invocation']['receiver_source'] == 'capture0'
            and sum((r['method'], r['pc']) == (failure['UID'], failure['PC']) for r in rows) == 1
            and label in selection['unprovided_diagnostic_symbols']
            and label not in selection.get('selected_function_sha256', {}), 'Wrong bound factory or caller')
    diagnostic = LAMBDA._diagnostics(assembly, owner, {label: (host['id'], caller['UID'], cp)},
                                     origins={label: {r['method'] for r in rows}})[label]
    require(diagnostic['row'] == stop['routing']['main'], 'Wrong bound factory diagnostic')
    member = plan['implementation_member']
    cls, uid = sources.classes[member['class_id']], member['method']
    impl, _, code = ENTRY.DIAG.CODE._method(sources, cls, cls['method_ids'].index(uid), selection['selected_methods'])
    require(code and impl['Code_SHA256'] == member['code_sha256']
            and impl['origin']['sha256'] == member['class_sha256'], 'Changed bound implementation')
    factory = dict(contract=plan, diagnostic=diagnostic, operation=op, observed=True)
    stop.update(diagnostic=diagnostic, caller=loc, class_failure_locations=locations, contract=plan,
                factories=[factory], actual_observation=next(iter(stop['corroboration'].values())), target=None,
                next_source_kind='original-bound-package-factory', next_is_original_Java_Code_gap=False,
                direct_caller_inferred=False)
    targets = {} if impl['already_selected_Code'] else {uid: impl}
    request = _virtual_batch(sources, selection, stop, plan, targets, read_class, max_methods)
    return dict(kind='bound-package-factory', stop=stop, routing=stop['routing'], request=request, native=None)


def prepare(sources, selection, runs, owner, assembly, read_class, *, argc=1, max_methods=512):
    require(selection['dispatch_rows_pruned'] is False and type(max_methods) is int and 1 <= max_methods <= 4096,
            'Full dispatch and a positive compiler budget required')
    stop = REPORT._reports(runs, argc)
    require(stop['failures'], 'Expected a failed class initialization')
    failure = stop['site']
    cid = failure['class_id']
    locations = ENTRY._locations(sources.classes, selection, stop['failures'], read_class)
    loc = locations[cid]
    op, caller = loc['operation'], loc['original']
    require(caller['ClassID'] == cid and caller['UID'] == failure['UID'] and op['opcode'] == 186
            and op['pc'] == failure['PC'] and op['next'] == op['pc'] + 5, 'Expected original invokedynamic')
    cp = op['operand']['Constant']
    host = sources.classes[cid]
    require(matches(sources, host, cp), 'Expected package-visible instance handle')
    candidates = list(_candidates(sources, selection, host, cp, failure))
    contract, _, impl = candidates[0]
    require(not impl['already_selected_Code'], 'Expected an unselected Java implementation')
    label = contract['binding_label']
    labels, origins, targets = {}, {}, {}
    for site, rows, method in candidates:
        name = site['binding_label']
        require(name not in labels and name in selection['unprovided_diagnostic_symbols']
                and targets.setdefault(method['UID'], method) == method, 'Conflicting package method reference')
        labels[name] = cid, caller['UID'], site['constant']
        origins[name] = {r['method'] for r in rows}
    diagnostics = LAMBDA._diagnostics(assembly, owner, labels, origins=origins)
    require(diagnostics[label]['row'] == stop['routing']['main'], 'Wrong package factory stop')
    factories = [dict(contract=site, diagnostic=diagnostics[site['binding_label']],
                      observed=site['binding_label'] == label) for site, _, _ in candidates]
    stop.update(diagnostic=diagnostics[label], caller=loc, class_failure_locations=locations, contract=contract,
                factories=factories, actual_observation=next(iter(stop['corroboration'].values())), target=None,
                next_source_kind='original-package-instance-factory', next_is_original_Java_Code_gap=False,
                direct_caller_inferred=False)
    declarations = list(targets)
    tables = RUNTIME.receiver_tables(sources, [row['contract'] for row in factories], read_class)
    _include_overrides(sources, selection, tables, targets)
    request = dict(_dependencies(sources, selection, list(targets.values()), max_methods),
                   actual_build=stop['actual_build'], actual_PE=stop['actual_PE'], entry=stop['actual_observation'],
                   factory_label=label, factory_labels=list(labels), implementation_ids=declarations,
                   override_ids=[uid for uid in targets if uid not in declarations],
                   factory_dispatch_tables=[row['table'] for row in tables.values()],
                   virtual_factory_dispatch_required=True)
    request['compiler_requests'] = ENTRY.DIAG.REPLAY._verified_rows(stop, request)
    return dict(kind='package-instance-factory', stop=stop, routing=stop['routing'], request=request, native=None)

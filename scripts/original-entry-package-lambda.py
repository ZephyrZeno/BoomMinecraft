"""Resolve package-access method references in original class initializers."""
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


def matches(sources, host, cp):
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
    return not member['access'] & 0x50b and any(
        row['name'] == '<clinit>' for row in SHARED.occurrences(sources, host, cp))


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
    require(len(hits) == 1 and hits[0]['name'] == '<clinit>' and hits[0]['descriptor'] == '()V',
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

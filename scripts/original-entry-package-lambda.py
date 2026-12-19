"""Select a shared virtual method reference stopped in an original class initializer."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('package_entry_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPORT = _load('original-entry-record-batch')
ENTRY, LAMBDA = REPORT.ENTRY, REPORT.CALLS
PACKAGE = _load('normal-lambda-package-instance-source')
SHARED = _load('normal-lambda-shared-cp-source')
require = ENTRY.require


def matches(sources, host, cp):
    """Select same-host nonpublic REF_invokeVirtual calls with shared constants."""
    raw = sources.raw(host)
    entry = raw.symbol(cp)['InvokeDynamic']
    args = entry['arguments']
    if (len(args) != 3 or entry['bootstrap']['owner'] != PACKAGE.C.BOOTSTRAP
            or entry['bootstrap']['name'] != 'metafactory'):
        return False
    target = PACKAGE.C.handle(raw, args[1])
    if target['reference_kind'] != 5 or target['owner'] != host['name']:
        return False
    member = PACKAGE.C.source_member(sources, host, target['name'], target['descriptor'])
    return not member['access'] & 0x50b and len(SHARED.occurrences(sources, host, cp)) > 1


def _callers(sources, selection, host, contract, failure):
    rows = SHARED.occurrences(sources, host, contract['constant'])
    require(rows == contract['source_instructions'] and rows[0] == contract['source_instruction'],
            'Different shared method reference occurrences')
    hits = []
    for row in rows:
        selected = selection['selected_methods'].get(str(row['method']))
        require(selected == dict(class_id=host['id'], source_sha256=host['origin']['sha256'],
                                 **{k: row[k] for k in ('name', 'descriptor', 'code_sha256')}),
                'Missing or changed original factory caller')
        if (row['method'], row['pc']) == (failure['UID'], failure['PC']):
            hits.append(row)
    require(len(hits) == 1 and hits[0]['name'] == '<clinit>' and hits[0]['descriptor'] == '()V',
            'Expected the stopped initializer instruction')
    return rows


def _dependencies(sources, selection, target, limit):
    """Include the first receiver tables. Further calls remain visible to normal selection."""
    code, direct = ENTRY.DIAG.CODE, LAMBDA.Q
    batch = code.discover_roots(sources, selection, [target], max_methods=limit)
    require(not batch['deferred_UIDs'], 'Incomplete factory implementation dependencies')
    ids = [item['UID'] for item in batch['original_method_roots']]
    selected, evidence, finals = {}, [], {}
    sites, methods = direct._dispatch_layer(sources, selection, direct.V.I._cache(sources),
                                            batch['original_method_roots'], True, True, final_calls=finals)
    for site in sites:
        for uid, receivers in site.pop('groups').items():
            method, body = methods[uid]
            require(all(method[k] == site['member'][k] for k in ('name', 'descriptor'))
                    and not method['access'] & 0x40a, 'Wrong implementation dependency')
            if method['already_selected_Code']:
                status = 'selected'
            elif not body:
                status = 'native'
            elif uid in ids:
                status = 'direct'
            else:
                status = 'request'
                selected[uid] = method
            evidence.append(dict(caller=site['caller'], PC=site['PC'], UID=uid, receivers=receivers,
                                 table=site['table'], site=site['site'], status=status))
    if selected:
        batch = code.discover_roots(sources, selection, [target, *selected.values()], max_methods=limit)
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
    require(matches(sources, host, cp), 'Expected shared package-visible instance handle')
    contract = PACKAGE.shared_site(sources, host, cp)
    occurrences = _callers(sources, selection, host, contract, failure)
    label = contract['binding_label']
    diagnostics = LAMBDA._diagnostics(assembly, owner, {label: (cid, caller['UID'], cp)},
                                      origins={label: {r['method'] for r in occurrences}})
    require(diagnostics[label]['row'] == stop['routing']['main']
            and label in selection['unprovided_diagnostic_symbols'], 'Wrong shared factory stop')
    member = contract['implementation_member']
    impl, _, body = ENTRY.DIAG.CODE._method(sources, host, host['method_ids'].index(member['method']),
                                           selection['selected_methods'])
    require(body and not impl['already_selected_Code'] and impl['Code_SHA256'] == member['code_sha256']
            and impl['origin']['sha256'] == member['class_sha256'], 'Expected an unselected Java implementation')
    stop.update(diagnostic=diagnostics[label], caller=loc, class_failure_locations=locations, contract=contract,
                actual_observation=next(iter(stop['corroboration'].values())), target=None,
                next_source_kind='original-package-instance-factory', next_is_original_Java_Code_gap=False,
                direct_caller_inferred=False)
    request = dict(_dependencies(sources, selection, impl, max_methods), actual_build=stop['actual_build'],
                   actual_PE=stop['actual_PE'], entry=stop['actual_observation'], factory_label=label,
                   implementation_ids=[impl['UID']], virtual_factory_dispatch_required=True)
    request['compiler_requests'] = ENTRY.DIAG.REPLAY._verified_rows(stop, request)
    return dict(kind='package-instance-factory', stop=stop, routing=stop['routing'], request=request, native=None)

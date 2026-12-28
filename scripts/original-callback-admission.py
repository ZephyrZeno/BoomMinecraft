"""Admit original callback methods without treating deferred receivers as executable Code."""
import json


def _selection(require, previous, proposal, roots, factories):
    """Extend only the selected original methods, call sites and full receiver tables."""
    facts = proposal['facts']
    entries = [dict(loader=r['loader'], owner=r['owner'], name=r['name'], descriptor=r['descriptor'],
                    method=r['UID'], symbol='boom_m' + str(r['UID'])) for r in roots]
    require(entries and len(entries) == len(facts) and {str(row['method']) for row in entries} == facts.keys()
            and previous['selected_methods'].keys().isdisjoint(facts), 'Unexpected callback selection')
    retired = set(factories)
    pending = set(proposal['pending'])
    original = set(previous['unprovided_diagnostic_symbols'])
    require(retired and len(retired) == len(factories) and retired <= original
            and len(original) == len(previous['unprovided_diagnostic_symbols'])
            and len(pending) == len(proposal['pending']) and retired.isdisjoint(pending),
            'Ambiguous factory or deferred receiver')
    method_symbols = {r['symbol'] for r in entries}
    require(method_symbols.isdisjoint(previous['exports']) and method_symbols.isdisjoint(original | pending)
            and method_symbols.isdisjoint(retired), 'Method already provided or deferred')
    changes = proposal['additions']
    require(changes.keys() == {'selected_dispatch_sites', 'selected_dispatch_tables',
                               'selected_dispatch_data_sha256', 'selected_function_sha256'},
            'Unexpected callback map')
    functions = proposal['bundle']['procedure_hashes']
    require(not proposal['bundle']['handler_sha256']
            and functions.keys() == method_symbols | {s + '_body' for s in method_symbols}
            and functions.keys().isdisjoint(changes['selected_function_sha256'])
            and set(proposal['adapters']['exports']) == changes['selected_function_sha256'].keys(),
            'Unexpected method or dispatch procedure')
    changes = dict(changes, selected_methods=facts,
                   selected_function_sha256={**functions, **changes['selected_function_sha256']})
    current = dict(previous)
    for key, rows in changes.items():
        require(previous[key].keys().isdisjoint(rows), 'Would change an installed binding')
        current[key] = {**previous[key], **rows}
    current['exports'] = previous['exports'] + [r['symbol'] for r in entries]
    current['requested_method_roots'] = previous['requested_method_roots'] + entries
    current['unprovided_diagnostic_symbols'] = sorted((original - retired) | pending)
    return current


def _providers(require, proposal, records, factory_units, known, diagnostic_symbols):
    """A deferred receiver may appear only in the nominal data, never as a direct call."""
    code, storage = factory_units
    methods, adapters, data = (proposal[k] for k in ('bundle', 'adapters', 'data'))
    pending = set(proposal['pending'])
    traces = {'boom_trace_method' + str(m['id']) for record in records for m in record['methods']}
    retired = {r['contract']['binding_label'] for r in records}
    components = [methods, adapters, data, code, storage]
    provided = set()
    for component in components:
        labels = set(component['exports'])
        require(len(labels) == len(component['exports']) and labels.isdisjoint(known | provided),
                'Duplicate executable callback symbol')
        provided.update(labels)
    require(known.isdisjoint(diagnostic_symbols) and not (pending | traces) & (known | provided)
            and not traces & diagnostic_symbols and retired <= diagnostic_symbols & set(code['exports']),
            'Inconsistent physical callback providers')
    require(set(methods['imports']) - known == set(adapters['exports'])
            and set(adapters['imports']) <= known | set(data['exports'])
            and set(data['imports']) - known - set(methods['exports']) == pending
            and set(code['imports']) - known - set(methods['exports']) - set(storage['exports']) == traces
            and not storage['imports'], 'Missing direct provider or hidden deferred target')
    return provided, sorted(traces)


def _procedures(source, spans):
    return {name: source[start:end] for name, (start, end) in spans(source).items()}


def project(entry, sources, previous, stop, diagnostics, projection, methods, units, *, known,
            diagnostic_symbols, namespace, records, factory_units, failure_symbol, checked, symbols,
            save_data):
    """Rebuild from the observed stop, then check the original and generated code together."""
    require = entry.require
    require(json.loads(json.dumps(stop)) == projection['stop'], 'Callback stop changed since projection')
    priority = entry._load('original-callback-priority')
    callbacks = entry._load('original-callback-imports')
    install = entry._load('original-interface-callback-install')
    lazy = entry._load('original-lazy-dispatch-batch')
    proposal = priority.project(entry, sources, previous, projection, methods, units,
                                read_assembly=lambda ref: checked(ref).read_bytes(),
                                known=known, save_data=save_data)
    ids = proposal['priority']['methods']
    roots, facts = callbacks._originals(entry, sources, previous, methods, units, ids)
    require(facts == proposal['facts'] and entry._requests(roots) == proposal['requests'],
            'Different executable cohort')
    labels = [r['contract']['binding_label'] for r in records]
    current = _selection(require, previous, proposal, roots, labels)
    delta = install.PATCH.SOURCE.source_difference(previous, current)
    require(delta['new_method_ids'] == sorted(ids) and not delta['new_Class_states']
            and delta['removed_diagnostic_symbols'] == sorted(labels), 'Incomplete original admission')
    spans = install.READY.BATCH_SOURCE.procedure_spans
    original = {uid: _procedures(checked(units[uid]['assembly']).read_text('ascii'), spans) for uid in ids}
    combined = {}
    for part in (proposal['bundle'], proposal['adapters']):
        body = _procedures(part['assembly'], spans)
        require(body.keys() == set(part['exports']) and combined.keys().isdisjoint(body),
                'Callback unit has missing or duplicated Code')
        combined.update(body)
    replay = install.READY.REPLAY.verify(delta, [methods[i] for i in ids], original, combined)
    span = install.factory_group(sources, current, stop, namespace, records, factory_units, failure_symbol,
                                 checked, symbols)
    supplied, traces = _providers(require, proposal, records, factory_units, known, diagnostic_symbols)
    constructors = {'boom_m' + str(i) for i in ids if methods[i]['name'] == '<init>'}
    require(supplied & diagnostic_symbols == set(labels) | constructors,
            'Additional diagnostic owner or missing constructor bank')
    data = proposal['data']
    nominal = dict(data, verified=True, assembly=save_data(data['assembly'].encode('ascii')))
    edits = lazy.project(sources, previous, current, delta, nominal, nominal, proposal['pending'],
                         diagnostics, supplied, factories=labels)
    rows = {r['symbol']: r for r in edits['retirement']['retired']}
    for factory in stop['factories']:
        actual = factory['diagnostic']
        row = rows[actual['canonical_symbol']]
        require(row['ordinary_factory'] and row['row'] == actual['row']
                and row['old_Source'] == actual['canonical_stop'], 'Factory retirement differs from stopped source')
    require(edits['diagnostic_only'] and edits['provided_methods_added'] == 0
            and not edits['receiver_pruning'] and set(edits['added']) == set(delta['new_diagnostic_symbols']),
            'Deferred receiver changed the executable selection')
    return dict(selection=current, projection=proposal, replay=replay, diagnostics=edits, required_traces=traces,
                constructors=sorted(constructors), failure_root_span=span, linked=False, executed=False,
                actual_graph_installed=False, full_game_ready=False)

"""Admit package method references after selecting all virtual implementations."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-package-lambda')
RETIRE = _load('original-diagnostic-retirement-source')
RUNTIME = ENTRY.RUNTIME
require = ENTRY.require


def _exports(record):
    plan, cid = record['contract'], record['type_id']
    methods, fields = record['methods'], record['layout']['fields']
    ids = {m['id'] for m in methods}
    require(cid == record['class_id'] and len(ids) == 3
            and [(m['name'], m['descriptor']) for m in methods] == [
                ('<init>', '(' + ''.join(plan['captures']) + ')V'),
                ('$capture', plan['factory_descriptor']), (plan['sam_name'], plan['sam_descriptor'])]
            and [f['descriptor'] for f in fields] == plan['captures']
            and len({f['id'] for f in fields}) == len(fields)
            and all(f['reference'] for f in fields), 'Different instance capture layout or methods')
    exported = {f'boom_m{uid}{suffix}' for uid in ids for suffix in ('', '_body')}
    exported.update([plan['binding_label'], f'boom_t{cid}', f'boom_class{cid}', f'boom_layout{cid}'])
    for field in fields:
        exported.update([f"boom_batch_field_record{field['id']}", f"boom_field_map{field['id']}"])
    return exported


def _check_units(records, units, traces, dispatches, failure_symbol):
    """Several factories may share a thunk, but never bypass it."""
    require(records and dispatches and len(units) == 2 + len(dispatches)
            and all(u['complete_COFF_equal'] is True for u in units),
            'Expected paired factories, failure storage and one object per virtual table')
    code, storage, *thunks = units
    exported, roots, expected_traces = set(), set(), set()
    for record in records:
        symbols = _exports(record)
        require(exported.isdisjoint(symbols), 'Duplicate generated factory identity')
        exported.update(symbols)
        roots.add(f"boom_lambda_failure_root{record['type_id']}")
        expected_traces.update(f"boom_trace_method{m['id']}" for m in record['methods'])
    imports = set(code['imports'])
    require(len(traces) == len(expected_traces) and set(traces) == expected_traces
            and expected_traces | roots | dispatches.keys() <= imports
            and ('boom_field_address' in imports) == any(r['layout']['fields'] for r in records)
            and not any(name.endswith('_body') for name in imports) and not storage['imports'],
            'Missing capture, root, trace or virtual receiver dependency')
    definitions = [exported, roots | {failure_symbol}]
    for (label, dispatch), thunk in zip(dispatches.items(), thunks, strict=True):
        names, table = dispatch['names'], dispatch['table']
        targets = {'boom_m' + str(row['target']) for row in table['rows'] if row['target'] is not None}
        types = {'boom_t' + str(table[k]) for k in ('symbolic_owner', 'receiver_constraint')}
        require(names['label'] == label and not dispatch['receiver_pruning']
                and not targets.intersection(imports | exported)
                and set(thunk['imports']) == targets | types | {'boom_batch_virtual_invoke'},
                'Incomplete virtual receiver dependency or direct implementation call')
        definitions.append({label, names['table']})
    for unit, expected in zip(units, definitions, strict=True):
        require(len(unit['exports']) == len(expected) and set(unit['exports']) == expected,
                'Missing or repeated factory export')


def _materialized(records, units, traces, emitted, failure_symbol, checked, symbols):
    dispatches = emitted['dispatches']
    _check_units(records, units, traces, dispatches, failure_symbol)
    texts = [emitted['code'], emitted['failure_storage'], *(d['assembly'] for d in dispatches.values())]
    for unit, text in zip(units, texts, strict=True):
        require(checked(unit['assembly']).read_bytes() == text.encode('ascii')
                and unit['projected_sha256'] == sha256(text.encode('ascii')).hexdigest()
                and unit['object'] != unit['canonical_object']
                and symbols(unit['object']) == symbols(unit['canonical_object']) ==
                (set(unit['exports']), set(unit['imports'])), 'Different factory materialization')


def project(sources, selection, runs, owner, assembly, request, record, blob, units, traces,
            read_class, *, prefix, prior, failure_symbol, checked, symbols, argc=1):
    """Reopen the observed instruction and replay all shared callers before retiring its one stop."""
    require(sha256(assembly.encode('ascii')).hexdigest() == owner['assembly_sha256'],
            'Changed assembly for pending factories')
    result = ENTRY.prepare_bound(sources, selection, runs, owner, assembly, read_class, argc=argc)
    stop, demand = result['stop'], result['request']
    require(demand == request and demand.get('factory_only') and not demand['compiler_requests']
            and not demand['implementation_ids'] and not demand['override_ids'],
            'Incomplete or stale retained virtual factory')
    plan = stop['contract']
    require(record['contract'] == plan and plan['captures'] and plan['invocation']['receiver_source'] == 'capture0'
            and blob == RUNTIME.F.generated_class(plan), 'Different generated receiver capture')
    label = plan['binding_label']
    emitted = RUNTIME.render_batch([record], sources, failure_symbol, selection,
                                   set(selection['selected_function_sha256']), read_class, prefix=prefix, prior=prior)
    dispatch = emitted['dispatches'][emitted['bindings'][label]]
    require([dispatch['table']] == demand['factory_dispatch_tables'], 'Different virtual dispatch domain')
    _materialized([record], units, traces, emitted, failure_symbol, checked, symbols)
    pending = selection['unprovided_diagnostic_symbols']
    require(pending.count(label) == 1 and len(set(pending)) == len(pending), 'Ambiguous pending factory')
    text, inverse = RETIRE.retire(assembly, [label], factories={label}, allowed_missing=set())
    diagnostic = stop['diagnostic']
    require(inverse['retired'] == [dict(symbol=label, row=diagnostic['row'], ordinary_factory=True,
                                        old_Source=diagnostic['canonical_stop'])], 'Different factory stop retired')
    return dict(selection, unprovided_diagnostic_symbols=sorted(set(pending) - {label})), text, inverse


def _select_implementations(sources, selection, request, packed):
    """Extend the selection only with the verified original method pack for this request."""
    methods = selection['selected_methods'].copy()
    functions = selection['selected_function_sha256']
    hashes = packed['procedure_hashes']
    roots, labels = [], set()
    for row in request['compiler_requests']:
        uid, cid = row['method_id'], row['class_id']
        cls = sources.classes[cid]
        symbol = f'boom_m{uid}'
        require(str(uid) not in methods and uid in cls['method_ids']
                and cls['origin']['sha256'] == row['class_sha256'], 'Duplicate or stale original method')
        methods[str(uid)] = dict(class_id=cid, name=row['name'], descriptor=row['descriptor'],
                                 code_sha256=row['code_sha256'], source_sha256=row['class_sha256'])
        roots.append(dict(loader=cls['origin']['loader'], owner=cls['name'], name=row['name'],
                          descriptor=row['descriptor'], method=uid, symbol=symbol))
        labels.update((symbol, symbol + '_body'))
    require(roots and labels == hashes.keys() == set(packed['exports'])
            and len(packed['exports']) == len(labels) and labels.isdisjoint(functions)
            and labels.isdisjoint(selection['unprovided_diagnostic_symbols'])
            and all(re.fullmatch('[0-9a-f]{64}', digest) for digest in hashes.values()),
            'Expected a complete pack of new entries and bodies with no pending method replacements')
    return dict(selection, selected_methods=methods, selected_function_sha256={**functions, **hashes},
                requested_method_roots=selection['requested_method_roots'] + roots,
                exports=selection['exports'] + [r['symbol'] for r in roots])


def project_unbound(sources, selection, runs, owner, assembly, request, packed, records, blobs, units,
                    traces, read_class, *, prefix, prior, failure_symbol, checked, symbols, argc=1):
    """Replay the original initializer and its peers before retiring any unbound reference.

    The method pack must come from independently assembled Code pairs. Rebuild
    the receiver tables against the pre-installation view, then render them
    against the extended view. Public or previously installed peers stay intact.
    """
    require(sha256(assembly.encode('ascii')).hexdigest() == owner['assembly_sha256'],
            'Changed assembly for pending factories')
    result = ENTRY.prepare(sources, selection, runs, owner, assembly, read_class, argc=argc)
    stop = result['stop']
    require(result['request'] == request and not request['dispatch_rows_pruned']
            and request['virtual_factory_dispatch_required'], 'Changed factory request')
    sites = {f['contract']['binding_label']: f for f in stop['factories']}
    labels = request['factory_labels']
    require(labels == list(sites) and len(records) == len(blobs) == len(sites)
            and {r['contract']['binding_label'] for r in records} == sites.keys(),
            'Incomplete package factory cohort')
    for record in records:
        plan = record['contract']
        require(plan == sites[plan['binding_label']]['contract'] and not plan['captures']
                and plan['invocation']['receiver_source'] == 'SAM0'
                and blobs.get(record['type_id']) == RUNTIME.F.generated_class(plan),
                'Different unbound factory or generated Class')
    proposed = _select_implementations(sources, selection, request, packed)
    emitted = RUNTIME.render_batch(records, sources, failure_symbol, proposed,
                                   set(proposed['selected_function_sha256']), read_class,
                                   prefix=prefix, prior=prior)
    tables = {t['resolved_method']: t for t in request['factory_dispatch_tables']}
    require(len(tables) == len(request['factory_dispatch_tables']) == len(emitted['dispatches'])
            and emitted['bindings'].keys() == sites.keys(), 'Different dispatch count or bindings')
    for label, site in sites.items():
        uid = site['contract']['implementation_member']['method']
        dispatch = emitted['dispatches'][emitted['bindings'][label]]
        require(dispatch['table'] == tables.get(uid), 'Different virtual dispatch domain')
    _materialized(records, units, traces, emitted, failure_symbol, checked, symbols)
    pending = selection['unprovided_diagnostic_symbols']
    require(len(set(pending)) == len(pending) and sites.keys() <= set(pending),
            'Ambiguous pending factory')
    text, inverse = RETIRE.retire(assembly, labels, factories=set(labels), allowed_missing=set())
    require(inverse['retired'] == [
        dict(symbol=label, row=site['diagnostic']['row'], ordinary_factory=True,
             old_Source=site['diagnostic']['canonical_stop']) for label, site in sites.items()],
        'Different factory stop retired')
    proposed['unprovided_diagnostic_symbols'] = sorted(set(pending) - sites.keys())
    return proposed, text, inverse

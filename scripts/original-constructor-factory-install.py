"""Replace a constructor factory diagnostic while retaining the original Java selection."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('constructor_install_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTE = _load('original-entry-constructor-factory')
RETIRE = _load('original-diagnostic-retirement-source')
CAPTURED, require = ROUTE.CAPTURED, ROUTE.require


def _check_request(stop, request, record):
    plan = record['contract']
    member = plan['implementation_member']
    label = plan['binding_label']
    require(stop['verified'] and request['verified'] and request['factory_only']
            and not request['original_method_roots'] and not request['compiler_requests']
            and not request['dispatch_rows_pruned'] and not request['factories_installed']
            and not request['linked'] and not request['executed']
            and request['actual_build'] == stop['actual_build'] and request['actual_PE'] == stop['actual_PE']
            and request['entry'] == stop['actual_observation']
            and stop['contract'] == plan and request['factory_labels'] == [label]
            and request['retained_implementation_ids'] == ROUTE.retained_methods(plan)
            and request['binding']['original_member'] == member, 'Different constructor factory request')
    _check_record(record)


def _check_record(record):
    plan = record['contract']
    require(CAPTURED.reference_constructor(plan), 'Expected a reference constructor')
    receiver = record['type_id']
    methods = record['methods']
    require(receiver == record['class_id'] and len(methods) == 3
            and len({m['id'] for m in methods}) == 3
            and [(m['name'], m['descriptor']) for m in methods] == [
                ('<init>', '()V'), ('$capture', plan['factory_descriptor']),
                (plan['sam_name'], plan['sam_descriptor'])], 'Wrong generated constructor factory methods')


def _check_bundle(records, code, storage, traces):
    """Check the entire shared object. No two factories may own the same method or cell."""
    expected, required, targets, roots = set(), set(), set(), set()
    for record in records:
        plan, cid = record['contract'], record['type_id']
        ids = [m['id'] for m in record['methods']]
        names = {f'boom_m{uid}{suffix}' for uid in ids for suffix in ('', '_body')}
        names.update({plan['binding_label'], f'boom_class{cid}', f'boom_layout{cid}', f'boom_t{cid}'})
        require(len(names) == 10 and expected.isdisjoint(names), 'Aliased constructor callback symbols')
        expected.update(names)
        required.update(f'boom_trace_method{uid}' for uid in ids)
        targets.add('boom_m' + str(plan['implementation_member']['method']))
        roots.add(f'boom_lambda_failure_root{cid}')
    imports = set(code['imports'])
    require(records and set(code['exports']) == expected and len(code['exports']) == len(expected)
            and targets.isdisjoint(expected) and required | roots | targets <= imports
            and all(target + '_body' not in imports for target in targets)
            and roots <= set(storage['exports']) and expected.isdisjoint(storage['exports'])
            and len(storage['exports']) == len(set(storage['exports']))
            and len(traces) == len(required) and set(traces) == required
            and code['complete_COFF_equal'] and storage['complete_COFF_equal'],
            'Missing or conflicting constructor callback machine symbols')


def _check_exports(record, code, storage, traces):
    _check_bundle([record], code, storage, traces)


def project_initializers(sources, selection, assembly, stop, request, namespace, batch, records,
                         read_class, units, traces, *, max_methods):
    """Retire a whole verified initializer batch in one pass over the original diagnostics."""
    require(len(units) == 2 and len(records) > 0 and not selection['dispatch_rows_pruned'],
            'Expected a complete shared constructor object and failure storage')
    code, storage = units
    # JSON converts integer keys in the class failure directory to strings.
    locations = stop['class_failure_locations']
    numeric = {int(k): value for k, value in locations.items()}
    require(len(numeric) == len(locations), 'Ambiguous class failure directory')
    original = dict(stop, class_failure_locations=numeric)
    replay = ROUTE.initializer_batch(sources, selection, original, assembly, namespace,
                                     max_methods=max_methods, include_single=True)
    require(replay and all(batch.get(key) == value for key, value in replay.items()),
            'Initializer group differs from the original allocations')
    items = replay['factories']
    labels = {item['contract']['binding_label']: item for item in items}
    generated = {r['contract']['binding_label']: r for r in records}
    require(len(labels) == len(items) == len(records) == len(generated) and labels.keys() == generated.keys(),
            'Missing, extra or repeated initializer factory')
    first = items[0]
    require(first['observed'] and first['diagnostic'] == stop['diagnostic']
            and first['diagnostic']['row'] == stop['routing']['main']
            and first['binding'] == request['binding'], 'Different observed constructor request')
    _check_request(stop, request, generated[first['contract']['binding_label']])
    _check_bundle(records, code, storage, traces)
    for index, record in enumerate(records):
        _check_record(record)
        item = labels[record['contract']['binding_label']]
        start = namespace['method_capacity'] + 3 * index
        require(record['contract'] == item['contract'] and record['type_id'] == namespace['type_capacity'] + index
                and [m['id'] for m in record['methods']] == [start, start + 1, start + 2],
                'Different generated class, method range or constructor contract')
        CAPTURED.replay_factory(sources, selection, record, read_class(record), code)
    pending = selection['unprovided_diagnostic_symbols']
    require(len(pending) == len(set(pending)) and labels.keys() <= set(pending),
            'Initializer factories must still be unresolved')
    ordered = sorted(labels)
    text, inverse = RETIRE.retire(assembly, ordered, factories=set(ordered), allowed_missing=set())
    expected = [dict(symbol=name, row=labels[name]['diagnostic']['row'], ordinary_factory=True,
                     old_Source=labels[name]['diagnostic']['canonical_stop']) for name in ordered]
    require(inverse['retired'] == expected, 'Retired a different initializer diagnostic')
    updated = dict(selection, unprovided_diagnostic_symbols=sorted(set(pending) - labels.keys()))
    return updated, text, inverse


def _replace(selection, assembly, stop, occurrences):
    plan = stop['contract']
    label = plan['binding_label']
    host = plan['host']['class_id']
    site, diag = stop['site'], stop['diagnostic']
    owner = diag['actual_owner']
    if site['class_id'] != host:
        require(ROUTE.helper_site(stop, host), 'Expected an original static constructor helper')
    require(not selection['dispatch_rows_pruned']
            and sha256(assembly.encode('utf8')).hexdigest() == owner['assembly_sha256']
            and any((r['method'], r['pc']) == (site['UID'], site['PC']) for r in occurrences),
            'Diagnostic source or constructor occurrence changed')
    found = ROUTE.LAMBDA._diagnostics(assembly, owner, {label: (host, site['UID'], plan['constant'])},
                                      origins={label: {r['method'] for r in occurrences}})
    require(found[label] == diag and diag['row'] == stop['routing']['main'],
            'Constructor diagnostic differs from the observed stop')
    pending = selection['unprovided_diagnostic_symbols']
    require(pending.count(label) == 1 and len(pending) == len(set(pending)),
            'Expected exactly one pending constructor factory')
    text, inverse = RETIRE.retire(assembly, [label], factories={label}, allowed_missing=set())
    require(inverse['retired'] == [dict(symbol=label, row=diag['row'], old_Source=diag['canonical_stop'],
                                        ordinary_factory=True)], 'Different constructor factory removed')
    updated = dict(selection, unprovided_diagnostic_symbols=sorted(set(pending) - {label}))
    return updated, text, inverse


def project(sources, selection, assembly, stop, request, record, blob, units, traces):
    """Replay the original class and generated code before removing just the observed stop."""
    _check_request(stop, request, record)
    require(len(units) == 2, 'Expected callback code and failure storage')
    code, storage = units
    _check_exports(record, code, storage, traces)
    plan = record['contract']
    occurrences = CAPTURED.CTOR.F.verify_contract(sources, plan)
    require(CAPTURED._target(sources, plan, selection) == request['binding'],
            'Retained constructor entry or body changed')
    CAPTURED.replay_factory(sources, selection, record, blob, code)
    return _replace(selection, assembly, stop, occurrences)

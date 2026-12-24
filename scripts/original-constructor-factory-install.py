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
    require(CAPTURED.reference_constructor(plan), 'Expected a reference constructor')
    receiver = record['type_id']
    methods = record['methods']
    require(receiver == record['class_id'] and len(methods) == 3
            and len({m['id'] for m in methods}) == 3
            and [(m['name'], m['descriptor']) for m in methods] == [
                ('<init>', '()V'), ('$capture', plan['factory_descriptor']),
                (plan['sam_name'], plan['sam_descriptor'])], 'Wrong generated constructor factory methods')


def _check_exports(record, code, storage, traces):
    """Require one real entry and body per generated method and a distinct failure cell."""
    plan = record['contract']
    label, cid = plan['binding_label'], record['type_id']
    ids = [m['id'] for m in record['methods']]
    target = 'boom_m' + str(plan['implementation_member']['method'])
    root = 'boom_lambda_failure_root' + str(cid)
    expected = {f'boom_m{uid}{suffix}' for uid in ids for suffix in ('', '_body')}
    expected.update({label, 'boom_class' + str(cid), 'boom_layout' + str(cid), 'boom_t' + str(cid)})
    required = {f'boom_trace_method{uid}' for uid in ids}
    require(set(code['exports']) == expected and len(code['exports']) == len(expected)
            and required | {root, target} <= set(code['imports']) and target + '_body' not in code['imports']
            and root in storage['exports'] and not expected.intersection(storage['exports'])
            and len(traces) == len(required) and set(traces) == required
            and code['complete_COFF_equal'] and storage['complete_COFF_equal'],
            'Missing or conflicting constructor callback machine symbols')


def _replace(selection, assembly, stop, occurrences):
    plan = stop['contract']
    label = plan['binding_label']
    host = plan['host']['class_id']
    site, diag = stop['site'], stop['diagnostic']
    owner = diag['actual_owner']
    require(site['class_id'] == host and not selection['dispatch_rows_pruned']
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

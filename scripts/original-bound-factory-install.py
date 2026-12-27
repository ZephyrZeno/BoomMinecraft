"""Install a captured package method reference whose virtual targets are already selected."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRY = _load('original-entry-package-lambda')
RETIRE = _load('original-diagnostic-retirement-source')
RUNTIME = ENTRY.RUNTIME
require = ENTRY.require


def _check_units(record, units, traces, dispatch, failure_symbol):
    """The instance bridge must call the virtual thunk even for a single target."""
    require(len(units) == 3 and all(u['complete_COFF_equal'] for u in units),
            'Expected paired factory, failure storage and virtual dispatch objects')
    code, storage, thunk = units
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
    root = f'boom_lambda_failure_root{cid}'
    names, table = dispatch['names'], dispatch['table']
    targets = {'boom_m' + str(row['target']) for row in table['rows'] if row['target'] is not None}
    types = {'boom_t' + str(table[k]) for k in ('symbolic_owner', 'receiver_constraint')}
    expected_traces = {f'boom_trace_method{uid}' for uid in ids}
    imports = set(code['imports'])
    for unit, expected in zip(units, (exported, {root, failure_symbol}, {names['label'], names['table']}), strict=True):
        require(len(unit['exports']) == len(expected) and set(unit['exports']) == expected,
                'Missing or repeated bound factory export')
    require(len(traces) == len(expected_traces) and set(traces) == expected_traces
            and expected_traces | {root, names['label'], 'boom_field_address'} <= imports
            and not targets.intersection(imports | exported)
            and not any(name.endswith('_body') for name in imports)
            and not storage['imports'] and not dispatch['receiver_pruning']
            and set(thunk['imports']) == targets | types | {'boom_batch_virtual_invoke'},
            'Missing capture, root, trace or virtual receiver dependency')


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
    _check_units(record, units, traces, dispatch, failure_symbol)
    for unit, text in zip(units, (emitted['code'], emitted['failure_storage'], dispatch['assembly']), strict=True):
        require(checked(unit['assembly']).read_bytes() == text.encode('ascii')
                and unit['projected_sha256'] == sha256(text.encode('ascii')).hexdigest()
                and symbols(unit['object']) == symbols(unit['canonical_object']) ==
                (set(unit['exports']), set(unit['imports'])), 'Different bound factory materialization')
    pending = selection['unprovided_diagnostic_symbols']
    require(pending.count(label) == 1 and len(set(pending)) == len(pending), 'Ambiguous pending factory')
    text, inverse = RETIRE.retire(assembly, [label], factories={label}, allowed_missing=set())
    diagnostic = stop['diagnostic']
    require(inverse['retired'] == [dict(symbol=label, row=diagnostic['row'], ordinary_factory=True,
                                        old_Source=diagnostic['canonical_stop'])], 'Different factory stop retired')
    return dict(selection, unprovided_diagnostic_symbols=sorted(set(pending) - {label})), text, inverse

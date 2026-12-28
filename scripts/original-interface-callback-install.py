"""Install a static interface callback together with its original class dependencies.

The caller supplies the verified, unmodified parent selection and paired COFF
objects. The returned projection is still unlinked. The original initializer
runs through its normal class thunk and never at translation time.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import os
import re


def _load(name):
    spec = spec_from_file_location('interface_callback_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AUTO = _load('original-entry-auto-batch')
COFF = _load('compact-assembly-pair')
PATCH = _load('original-selection-patch')
PACK = _load('original-method-pack')
READY = _load('original-ready-batch')
STATIC = _load('original-static-lambda-consumers')
STORAGE = _load('original-class-state-batch-delta')
require = READY.require


def _roots(request, methods, machine, previous):
    """Match the compiler requests, original Code, and the two object assemblies by UID."""
    roots = {m['UID']: m for m in request['original_method_roots']}
    objects = {u['UID']: u for u in machine['units']}
    compiled = {m['UID']: m for m in methods}
    require(roots and len(roots) == len(request['original_method_roots']) == len(methods)
            == len(machine['units']) == machine['assembly_emitted']
            and roots.keys() == compiled.keys() == objects.keys()
            and request['compiler_requests'] == AUTO.LAMBDA._requests(list(roots.values())),
            'Different callback method batch')
    classes = previous['selected_classes'] + request.get('required_class_states', [])
    owners = {c['class_id']: c for c in classes}
    require(len(owners) == len(classes), 'Repeated callback class state')
    selected, entries = {}, []
    for uid, row in roots.items():
        method = compiled[uid]
        fact = READY.ENTRY_CLOSURE._paired_method(method, objects[uid])
        owner = owners.get(fact['class_id'])
        require(owner and not owner['diagnostic'] and owner['class_id'] == row['ClassID']
                and owner['name'] == row['Class'] == row['owner']
                and owner['source_sha256'] == row['origin']['sha256'] == fact['source_sha256']
                and row['origin']['loader'] == row['loader']
                and not any(row['origin'].get(k) for k in ('generated', 'transformed'))
                and not row['already_selected_Code'] and str(uid) not in previous['selected_methods']
                and all(method[k] == row[k] for k in ('name', 'descriptor', 'access', 'Code_SHA256')),
                'Different or already selected callback dependency')
        selected[str(uid)] = fact
        entries.append(dict(loader=row['loader'], owner=row['owner'], name=row['name'],
                            descriptor=row['descriptor'], method=uid, symbol=f'boom_m{uid}'))
    return selected, entries


def _retire(text, diagnostic, thunks, pending):
    """A class thunk and the observed factory have different diagnostic record kinds."""
    label = diagnostic['canonical_symbol']
    symbols = {label, *thunks}
    require(len(symbols) == len(thunks) + 1 and symbols <= set(pending) and len(pending) == len(set(pending)),
            'Missing or ambiguous callback diagnostics')
    after, inverse = READY.DIAGNOSTICS.retire(text, symbols, factories={label}, allowed_missing=set())
    rows = {r['symbol']: r for r in inverse['retired']}
    require(rows[label]['row'] == diagnostic['row'] and rows[label]['old_Source'] == diagnostic['canonical_stop'],
            'Factory diagnostic differs from the observed instruction')
    expected = {rows[name]['row']: cid for name, cid in thunks.items()}
    require(len(expected) == len(thunks) and diagnostic['row'] not in expected,
            'Shared class or factory diagnostic row')
    expected = {row: [row, 5, cid, 0, 0, 0] for row, cid in expected.items()}
    expected[diagnostic['row']] = diagnostic['DWORDs']
    seen = set()
    for match in re.finditer(r'^boom_diagnostic_row(\d+) DWORD ', text, re.M):
        row = int(match[1])
        if row in expected:
            body = AUTO.LAMBDA.D.ROW.match(text, match.start())
            require(row not in seen and body and body[2] == ','.join(map(str, expected[row]))
                    and body[3] == f'OFFSET boom_diagnostic_label{row},OFFSET boom_diagnostic_source{row},0',
                    'Changed or repeated callback diagnostic record')
            seen.add(row)
    require(seen == expected.keys() and READY.DIAGNOSTICS.restore(after, inverse) == text,
            'Incomplete class diagnostics or source inverse')
    return after, inverse


def _factory(sources, selection, stop, namespace, record, factory_units, failure_symbol, checked, symbols):
    require(len(stop['factories']) == 1, 'Expected a single observed callback')
    return factory_group(sources, selection, stop, namespace, [record], factory_units,
                         failure_symbol, checked, symbols)


def factory_group(sources, selection, stop, namespace, records, factory_units, failure_symbol, checked, symbols):
    """Bind a whole class-initializer sequence, with exactly one observed instruction."""
    require(records and len(records) == len(stop['factories']), 'Incomplete callback family')
    failures, labels, implementations = set(), set(), set()
    for offset, (factory, record) in enumerate(zip(stop['factories'], records, strict=True)):
        plan = factory['contract']
        require(factory['observed'] is (offset == 0) and record['contract'] == plan and plan.get('host_initializer')
                and STATIC.M.C.reference(plan['sam_result']) and not plan['captures']
                and STATIC.M.verify_contract(sources, plan), 'Expected an exact reference callback in its own interface')
        ids = [m['id'] for m in record['methods']]
        start = namespace['method_capacity'] + 3 * offset
        require(record['type_id'] == namespace['type_capacity'] + offset and ids == list(range(start, start + 3))
                and not record['layout']['fields']
                and checked(record['class_file']).read_bytes() == STATIC.M.generated_class(plan),
                'Callback class or namespace tail differs')
        STATIC.M.selected_callers(sources, plan, selection)
        STATIC.M.selected_initializer(plan['host_initializer'], selection)
        for key in ('implementation_member', 'host_factory'):
            if key in plan:
                STATIC.M.selected_member(plan[key], selection)
        STATIC.M.selected_member(record['object_constructor'], selection)
        failures.add('boom_lambda_failure_root' + str(record['type_id']))
        labels.add(plan['binding_label'])
        implementations.add('boom_m' + str(plan['implementation_member']['method']))
    require(len(labels) == len(records), 'Duplicate factory binding')
    emitted = STATIC.M.STATIC.render(records, sources, failure_symbol)
    code, storage = factory_units
    for unit, key in zip(factory_units, ('code', 'failure_storage'), strict=True):
        raw = emitted[key].encode('ascii')
        actual, canonical = checked(unit['object']), checked(unit['canonical_object'])
        pair = json.loads(checked(unit['pair']).read_bytes())
        require(unit['complete_COFF_equal'] and not os.path.samefile(actual, canonical)
                and COFF._normalized(actual) == COFF._normalized(canonical)
                == pair['normalized_sha256'] == pair['paired_sha256']
                and sha256(raw).hexdigest() == unit['projected_sha256'] == pair['projected_sha256']
                and checked(unit['assembly']).read_bytes() == raw
                and symbols(unit['object']) == symbols(unit['canonical_object'])
                == (set(unit['exports']), set(unit['imports'])), 'Changed interface callback object')
    require(labels <= set(code['exports']) and failures | implementations <= set(code['imports'])
            and set(storage['exports']) == {failure_symbol, *failures} and not storage['imports']
            and emitted['new_persistent_root_cells'] == len(records) and emitted['new_persistent_root_spans'] == 1,
            'Missing callback provider, failure cell or original implementation')
    return emitted['failure_root_span']


def project(sources, previous, runs, owner, diagnostics, read_class, request, methods, machine, *,
            namespace, record, factory_units, failure_symbol, physical, root_count, defined,
            checked, symbols, max_methods=512):
    """Rebuild one observed callback request, including new classes and static storage."""
    require(sha256(diagnostics.encode('ascii')).hexdigest() == owner['assembly_sha256'],
            'Changed callback diagnostic source')
    route = AUTO.prepare(sources, previous, runs, owner, diagnostics, read_class,
                         namespace=namespace, max_methods=max_methods)
    stop = route['stop']
    require(route['kind'] == 'static-lambda' and not stop['implementation_observed']
            and json.loads(json.dumps(route['request'])) == request and request.get('required_class_states')
            and not request['virtual_sites'] and not request.get('nested_factories'),
            'Different callback request or additional dispatch required')
    require(machine['verified'] and machine['complete_COFF_equal'] and not machine['executed']
            and not machine['linked'] and not machine['diagnostic_imports']
            and not machine['diagnostic_replacements_required']
            and all(machine[k] == stop[k] for k in ('actual_build', 'actual_PE')),
            'Expected fresh callback objects without method replacements')
    selected, entries = _roots(request, methods, machine, previous)
    units = machine['units']
    spans = READY.BATCH_SOURCE.procedure_spans
    read = lambda ref: checked(ref).read_text('ascii')
    pack = PACK.pack(methods, units, read, spans, sources=sources)
    require(not pack['handler_sha256'] and set(pack['imports']) ==
            set(machine['available_imports']) | set(machine['absent_imports']),
            'Unaccounted callback handler or import')
    states = request['required_class_states']
    cache = STORAGE.B.Sources()
    thunks, bodies = {}, {}
    for state in states:
        cid = state['class_id']
        label = f'boom_batch_initialize_{cid}'
        source = sources.summary['class_state']['units'][state['assembly_unit']]['assembly']
        thunks[label] = cid
        bodies[label] = cache.function(checked(source), label)
    after, edits = _retire(diagnostics, stop['diagnostic'], thunks, previous[PATCH.DIAGNOSTICS])
    removed = {r['symbol'] for r in edits['retired']}
    hashes = {**pack['procedure_hashes'], **{k: sha256(v.encode('ascii')).hexdigest() for k, v in bodies.items()}}
    require(hashes.keys().isdisjoint(previous['selected_function_sha256'])
            and set(pack['exports']).isdisjoint(previous[PATCH.DIAGNOSTICS]),
            'Callback methods would replace existing symbols')
    current = dict(previous, selected_methods={**previous['selected_methods'], **selected},
                   selected_classes=previous['selected_classes'] + states,
                   requested_method_roots=previous['requested_method_roots'] + entries,
                   exports=previous['exports'] + [r['symbol'] for r in entries],
                   selected_function_sha256={**previous['selected_function_sha256'], **hashes},
                   unprovided_diagnostic_symbols=sorted(set(previous[PATCH.DIAGNOSTICS]) - removed))
    delta = PATCH.SOURCE.source_difference(previous, current)
    require(delta['new_Class_states'] == states and not delta['new_diagnostic_symbols']
            and set(delta['removed_diagnostic_symbols']) == removed, 'Changed callback selection')
    compiled = {}
    for unit in units:
        text = read(unit['assembly'])
        compiled[unit['UID']] = {k: text[a:b] for k, (a, b) in spans(text).items()}
    text = pack['assembly']
    combined = {k: text[a:b] for k, (a, b) in spans(text).items()}
    replay = READY.REPLAY.verify(delta, methods, compiled, {**combined, **bodies},
                                 explicit_initializer_ids=request['required_initializers'])
    declarations, evidence = STORAGE.cached_declarations(states, sources.summary, checked)
    updated, projection = STORAGE.class_state_delta(physical, previous, current, declarations,
                                                     root_count=root_count, defined=defined)
    require(STORAGE.restore(updated, projection['edits']) == physical, 'Class storage inverse differs')
    hidden, provided, cells, dependencies = READY._implicit_classes(delta, methods, projection)
    require(provided == thunks.keys() and hidden == {f'boom_m{i}' for i in request['required_initializers']}
            and set(machine['absent_imports']) == cells & set(pack['imports'])
            and not set(machine['available_imports']) & cells, 'Missing class data or initializer provider')
    span = _factory(sources, current, stop, namespace, record, factory_units, failure_symbol, checked, symbols)
    return dict(selection=current, methods=pack, initializer_bodies=bodies, dependencies=sorted(dependencies),
                storage=updated, projection=projection, declarations=evidence, diagnostics=after,
                retirement=edits, failure_root_span=span, replay=replay, linked=False, executed=False)

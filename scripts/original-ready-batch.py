"""Build incremental MASM sources for original methods with resolved dependencies."""
from hashlib import sha256
import importlib.util
import re
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'ready_batch_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REPLAY = load('original-selected-method-replay')
DIRECTORY = load('original-method-readiness-source')
DIAGNOSTICS = load('original-diagnostic-retirement-source')
FRAMES = load('original-stack-trace-delta-source')
DISPATCH = load('select-batch-dispatch')
IR = load('verify-translation-ir')
CINV = load('original-constructor-selection-source')
CONSTRUCTORS = load('original-constructor-family-linked')
PENDING = load('original-constructor-pending-retirement-batch-source')
RUNTIME = load('original-runtime-dispatch-source')
CONCAT = load('original-concat-data-source')
ADAPTERS = load('original-call-adapter-selection')
ENTRY_CLOSURE = load('original-entry-closure')
BATCH_SOURCE = load('batch-source')
require = DIRECTORY.need


def _check_literal_imports(sites, proof, methods, units):
    """Join original-class-literal-admission-source evidence to the replayed COFF imports."""
    if not sites:
        require(proof is None, 'Unexpected retained literal proof')
        return
    require(proof and proof['verified'] and proof['Source_only']
            and proof['requires_actual_retained_Class_owner_PE']
            and proof['new_functions'] == proof['new_Class_rows'] == proof['new_namespace_IDs'] == 0
            and proof['selected_original_sites'] == len(proof['sites']) == len(sites),
            'Qualified retained Class-literal sites required')
    qualified = {r['site']['label']: r for r in proof['sites']}
    require(qualified.keys() == sites.keys(), 'Literal cohort differs')
    imports = {u['UID']: set(u['imports']) for u in units}
    for label, site in sites.items():
        row = qualified[label]
        owner, cp, target = site['caller_class'], site['constant'], site['type_id']
        require(site == row['site'] and label == f'boom_batch_literal_load_{owner}_{cp}'
                and site['diagnostic'] is None and row['represented_type']['id'] == target
                and row['original_Class_row']['type_id'] == target
                and row['original_Class']['sha256'] == site['class_sha256'],
                'Retained Class literal differs from its original type or caller')
        callers = set()
        for method in methods:
            uid = method['UID']
            bindings = [b for b in method['bindings'] if b['label'] == label]
            require(bool(bindings) == (label in imports[uid]), 'Literal binding and COFF import differ')
            for binding in bindings:
                require(binding['kind'] == 'literal_resolution' and binding['opcode'] in (18, 19)
                        and binding['caller_class'] == method['Class'] == owner
                        and binding['caller_method'] == uid and uid in site['caller_methods']
                        and binding['constant'] == cp and binding['literal_type'] == target
                        and binding['descriptor'] == 'Ljava/lang/Class;'
                        and method['Class_SHA256'] == site['class_sha256']
                        and any(i['UID'] == uid and i['PCs'] and i['Code_SHA256'] == method['Code_SHA256']
                                for i in row['original_instructions']), 'Wrong original literal binding')
                callers.add(uid)
        require(callers and callers == set(row['selected_callers']), 'Incomplete literal caller coverage')


def _check_inline_handlers(digests, evidence, methods, units):
    """Match original-handler-data-source output to each assembled method's private table."""
    owners = {m['UID']: m for m in methods if m.get('original_handlers')}
    require({str(uid) for uid in owners} == digests.keys(), 'Incomplete exception table selection')
    if not owners:
        require(evidence is None, 'Unexpected exception table evidence')
        return
    require(evidence is not None, 'Original exception tables and assembled sources required')
    projection, texts = evidence['projection'], evidence['assemblies']
    require(projection['original_handler_order_preserved'] and projection['complete_cached_data_replay']
            and not projection['writable_data'] and not projection['Code_emitted']
            and [r['UID'] for r in projection['methods']] == sorted(owners)
            and texts.keys() == owners.keys(), 'Wrong exception table cohort')
    by_id = {unit['UID']: unit for unit in units}
    for row in projection['methods']:
        uid = row['UID']
        method, unit, text = owners[uid], by_id[uid], texts[uid]
        original = [{k: h[k] for k in ('start', 'end', 'target', 'catch_type')} for h in row['handlers']]
        require(row['original_Class']['sha256'] == method['Class_SHA256']
                and row['Code_SHA256'] == method['Code_SHA256'] and original == method['original_handlers'],
                'Original exception handlers differ from replay')
        digest = sha256(text.encode()).hexdigest()
        require(digest == method['assembly_SHA256'] == unit['assembly']['digest']['sha256'],
                'Exception table source differs from assembled input')
        symbol = f'boom_handlers{uid}'
        prefix = f'.const\nALIGN 8\n{symbol} DWORD '
        require(symbol not in unit['imports'] and symbol not in unit['exports']
                and text.count(prefix) == 1 and text.count('.const\n') == 1,
                'Expected a single private exception table')
        start = text.index(prefix)
        end = text.find('.code\n', start)
        require(end > start and sha256(text[start:end].encode()).hexdigest() == digests[str(uid)]
                and projection['assembly'].count(text[start:end]) == 1,
                'Private exception table differs from original data')


def _separate_handlers(external, evidence, methods, units):
    """Move only data-only dependencies out of the combined procedure object."""
    if not evidence or not evidence.get('separate_object'):
        return
    model = evidence['projection']
    symbols = {f"boom_handlers{row['UID']}" for row in model['methods']}
    require(sorted(symbols) == sorted(model['exports']) and set(model['imports']) <= external,
            'Exception object must supply exactly the projected tables')
    dependencies = set()
    for unit in units:
        uid = unit['UID']
        if uid not in evidence['assemblies']:
            dependencies.update(unit['imports'])
            continue
        text = evidence['assemblies'][uid]
        start = text.index('.const\n')
        body = text[:start] + text[text.index('.code\n', start):]
        # EXTERN declarations alone cannot make a data-only import a code dependency.
        body = '\n'.join(line.split(';', 1)[0] for line in body.splitlines()
                         if not line.lstrip().startswith('EXTERN '))
        names = set(re.findall(r'\bboom_\w+\b', body))
        require(f'boom_handlers{uid}' in names, 'Method must use its own exception table')
        dependencies.update(names & set(unit['imports']))
    require({m['UID'] for m in methods if m.get('original_handlers')} == evidence['assemblies'].keys(),
            'Incomplete method assembly evidence')
    external.difference_update(set(model['imports']) - dependencies)
    external.update(symbols)


def _wrapper_imports(delta, methods, units, explicit, sources):
    """Find imports used only by <clinit> wrappers omitted from the linked code."""
    if sources is None:
        return set()
    implicit = {m['UID']: m for m in methods if m['name'] == '<clinit>'
                and f"boom_m{m['UID']}" not in explicit}
    require(sources.keys() == implicit.keys(), 'Incomplete implicit initializer assembly')
    removed, retained = set(), set()
    for unit in units:
        uid = unit['UID']
        imports = set(unit['imports'])
        if uid not in implicit:
            retained.update(imports)
            continue
        method, text = implicit[uid], sources[uid]
        require(sha256(text.encode()).hexdigest() == method['assembly_SHA256'] == unit['assembly']['digest']['sha256'],
                'Initializer source differs from assembled input')
        entry, body = f'boom_m{uid}', f'boom_m{uid}_body'
        spans = BATCH_SOURCE.procedure_spans(text)
        require(spans.keys() == {entry, body}, 'Expected one initializer wrapper and its body')
        start, end = spans[body]
        require(sha256(text[start:end].encode()).hexdigest() == delta['new_original_function_sha256'][body],
                'Initializer body differs from selected source')
        start, end = spans[entry]
        wrapper = text[start:end]
        owner = f"boom_class{method['Class']}"
        require(wrapper.count(f'    lea rcx, {owner}\n') == 1
                and wrapper.count('    call boom_class_ensure32\n') == 1
                and wrapper.count(f'    call {body}\n') == 1
                and {owner, 'boom_class_ensure32'} <= imports, 'Unexpected initializer wrapper')
        # Keep references from the body and any private exception data.
        remaining = '\n'.join(line.split(';', 1)[0] for line in (text[:start] + text[end:]).splitlines()
                              if not line.lstrip().startswith('EXTERN '))
        used = set(re.findall(r'\bboom_\w+\b', remaining))
        omitted = {owner, 'boom_class_ensure32'} - used
        removed.update(omitted)
        retained.update(imports - omitted)
    return removed - retained


def _observed_replacement(stop, machine, methods):
    """Identify a lazy dispatch diagnostic omitted from the ordinary source delta."""
    require(stop['verified'] and stop['next_is_original_Java_Code_gap']
            and stop['actual_build'] == machine['actual_build']
            and stop['actual_PE'] == machine['actual_PE'], 'Wrong observed diagnostic build')
    target, diagnostic = stop['target'], stop['diagnostic']
    matches = [m for m in methods if m['UID'] == target['UID']]
    require(len(matches) == 1 and not target['already_selected_Code'], 'Unexpected diagnostic target')
    method = matches[0]
    require((target['ClassID'], target['origin']['sha256'], target['Code_SHA256'],
             target['name'], target['descriptor']) ==
            (method['Class'], method['Class_SHA256'], method['Code_SHA256'],
             method['name'], method['descriptor']), 'Observed method source differs')
    name = f"boom_m{method['UID']}"
    match = DIAGNOSTICS.STUB.fullmatch(diagnostic['canonical_stop'])
    require(match and match[1] == name == diagnostic['canonical_symbol']
            and int(match[2]) == diagnostic['row']
            and diagnostic['actual_owner']['role'] == 'remaining-original-diagnostics',
            'Expected the observed canonical Java diagnostic')
    return name


def _dispatch_index(sites, rows, methods, units):
    """Index a whole replay once, including methods not listed as callers."""
    by_id = {m['UID']: m for m in methods}
    imports = {u['UID']: {s for s in u['imports'] if s in sites} for u in units}
    require(by_id.keys() == imports.keys() and len(by_id) == len(methods) == len(units),
            'Distinct original methods and corresponding objects required')
    callers, bindings = {}, {}
    for row in rows:
        callers.setdefault(row['label'], []).append(row)
    require(callers.keys() == sites.keys(), 'Wrong original caller evidence')
    for uid, method in by_id.items():
        seen = set()
        for binding in method['bindings']:
            label = binding['label']
            if label in sites:
                seen.add(label)
                bindings.setdefault(label, {}).setdefault(uid, []).append(binding)
        require(seen == imports[uid], 'Dispatch binding and object import must belong to the same method')
    return by_id, callers, bindings


def _check_callers(label, site, callers, by_id, by_caller):
    """Cross-check the original invocation offsets, replay bindings and per-object imports."""
    caller_ids = [r['UID'] for r in callers]
    require(caller_ids == site['caller_methods'] and len(caller_ids) == len(set(caller_ids)),
            'Retained dispatch caller list differs')
    selected = set(caller_ids) & by_id.keys()
    require(selected, 'Missing original caller in this batch')
    require(selected == by_caller.keys(), 'Dispatch binding and object import must belong to the same method')
    for row in callers:
        uid = row['UID']
        if uid not in selected:
            continue
        method, bindings = by_id[uid], by_caller[uid]
        code = bytes.fromhex(method['Code_hex'])
        require(method['Class'] == site['caller_class'] and method['Class_SHA256'] == site['class_sha256']
                and sha256(code).hexdigest() == row['Code_SHA256'] == method['Code_SHA256'],
                'Mismatched original dispatch caller')
        pcs = []
        for op in IR.stream(code):
            if op['opcode'] != site['opcode']:
                continue
            operand = op['operand']['Interface'] if op['opcode'] == 185 else op['operand']
            index = operand['constant'] if op['opcode'] == 185 else operand['Constant']
            if index == site['constant']:
                pcs.append(op['pc'])
        require(pcs and pcs == row['PCs'], 'Dispatch positions differ from original Code')
        for binding in bindings:
            require(binding['kind'] == 'virtual_dispatch' and binding['caller_method'] == uid
                    and all(binding[k] == site[k] for k in
                            ('caller_class', 'constant', 'opcode', 'descriptor', 'resolved_method', 'dispatch')),
                    'Dispatch binding differs from selected site')


def _dispatch_imports(additions, proof, methods, units):
    """Check source, current receiver rows and all emitted data before admitting the calls."""
    sites = additions.get('selected_dispatch_sites', {})
    new = additions.get('selected_dispatch_tables', {})
    if not sites:
        require(proof is None and not new, 'Unexpected dispatch evidence')
        return set()
    require(proof and proof['verified'] and proof['complete_cached_data_replay']
            and not proof['receiver_pruning'] and not proof['writable_data'] and not proof['Code_emitted']
            and proof['tables'] == sorted(new) and proof['new_tables'] == len(new)
            and proof['sites'] == sorted(sites), 'Complete dispatch proof required')
    records = proof['retained_tables']
    tables = {r['table_id']: r['original_table'] for r in records}
    needed = {site['table'] for site in sites.values()}
    if records:
        require(proof['complete_retained_table_Source_replayed'] and proof['retained_whole_owner_PE_required'],
                'Existing tables need complete source replay and linked owner checks')
    else:
        require(new and proof.get('mode') == 'new' and not proof.get('retained_sites')
                and proof.get('retained_whole_owner_PE_required') is False,
                'Expected only newly emitted dispatch tables')
    require(len(tables) == len(records) and set(new) == {str(k) for k in needed - tables.keys()}
            and tables.keys() <= needed, 'Missing, extra or duplicate retained table')
    for record in records:
        key, table = record['table_id'], record['original_table']
        symbol = f'boom_batch_vtable{key}'
        prefix = f'.const\nALIGN 8\nPUBLIC {symbol}\n'
        body = DISPATCH.table_source(table).removeprefix(prefix)
        require(table['id'] == key and record['symbol'] == symbol and table['diagnostic'] is None
                and sha256(body.encode()).hexdigest() == record['complete_original_table_Source_SHA256'],
                'Retained receiver rows or array fallback differ')
    fragments = additions['selected_dispatch_data_sha256']
    labels = {'boom_batch_vconstraints_' + name for name in sites} | {'boom_batch_vtable' + k for k in new}
    require(sorted(fragments) == sorted(proof['exports']) and set(fragments) == labels,
            'Expected one constraint per site and one definition per new table')
    if new or any('extension_rows' in record for record in records):
        require(proof.get('linked_receiver_check_required') and
                proof['generated_receiver_count'] == sum(len(r['extension_rows']) for r in records),
                'Runtime receiver count differs')
        RUNTIME.runtime_tables(new, records)
    if new:
        retained = {name for name, site in sites.items() if site['table'] in tables}
        require(proof['mode'] == ('mixed' if records else 'new')
                and sorted(proof['retained_sites']) == sorted(retained)
                and not proof['unselected_target_UIDs'], 'Unqualified dispatch sites')
        targets = set()
        for key, table in new.items():
            label = 'boom_batch_vtable' + key
            text = DISPATCH.table_source(table)
            require(str(table['id']) == key and table['diagnostic'] is None
                    and sha256(text.encode()).hexdigest() == fragments[label] and proof['assembly'].count(text) == 1,
                    'New receiver table differs from its selected source')
            tables[table['id']] = table
            targets.update(uid for uid in [table['array_target'], *(row['target'] for row in table['rows'])]
                           if uid is not None)
        require(proof['target_Code_selection'] == [dict(UID=uid, original_Code_selected=True)
                                                  for uid in sorted(targets)]
                and {f'boom_m{uid}' for uid in targets} <= set(proof['imports']),
                'New receiver targets must have selected Code and matching imports')
    by_id, callers, bindings = _dispatch_index(sites, proof['original_callers'], methods, units)
    for label, site in sites.items():
        opcode, key = site['opcode'], site['table']
        table = tables[key]
        require(label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_{opcode}"
                and site['diagnostic'] is None and opcode in (182, 185)
                and site['dispatch']['interface'] is (opcode == 185) and table['interface'] is (opcode == 185)
                and table['resolved_method'] == site['resolved_method'], 'Wrong dispatch target')
        constraint = 'boom_batch_vconstraints_' + label
        data = DISPATCH.constraint_source(site)
        require(sha256(data.encode()).hexdigest() == fragments[constraint]
                and proof['assembly'].count(data.replace(constraint, f'PUBLIC {constraint}\n{constraint}', 1)) == 1,
                'Wrong receiver constraints')
        _check_callers(label, site, callers[label], by_id, bindings.get(label, {}))
    return set(fragments) | {r['symbol'] for r in records} | {'boom_batch_virtual_invoke'}


def _concat_imports(additions, proof, contract, methods, units):
    """Match each invokedynamic to its caller object, original bytecode and read-only pool."""
    sites = additions.get('selected_String_concat_sites', {})
    data = additions.get('selected_concat_data_sha256', {})
    require(sites.keys() == data.keys(), 'Concat sites and data differ')
    if not sites:
        require(proof is None, 'Unexpected concat data')
        return set()
    require(contract and (contract['abi'], contract['context_bytes'], contract['pool_bytes']) == (1, 32, 80)
            and proof and proof['complete_cached_data_replay'] and proof['original_recipe_and_conversions_replayed']
            and not proof['writable_data'] and not proof['Code_emitted'] and proof['sites'] == sorted(sites),
            'Expected complete read-only concat evidence')
    # Most methods do not concatenate strings. Index each input once so
    # adding more bootstrap sites does not rescan the entire program.
    rows_by_site = {name: [] for name in sites}
    for row in proof['original_callers']:
        require(row['label'] in sites, 'Unexpected concat callers')
        rows_by_site[row['label']].append(row)
    by_method = {m['UID']: m for m in methods}
    compiled = {u['UID'] for u in units}
    require(len(by_method) == len(methods) == len(compiled) == len(units)
            and compiled == by_method.keys(), 'Different concat caller inventory')
    imported = {name: set() for name in sites}
    for unit in units:
        for name in unit['imports']:
            if name in imported:
                imported[name].add(unit['UID'])
    bound = {name: {} for name in sites}
    for method in methods:
        for call in method['bindings']:
            name = call['label']
            if name in bound:
                bound[name].setdefault(method['UID'], []).append(call)
    bootstrap = contract['bootstrap']['class_id']
    required = {'boom_java_concat', 'boom_class_ensure32', f'boom_class{bootstrap}'}
    parts, pools = [], []
    for label, site in sorted(sites.items()):
        rows = rows_by_site[label]
        by_uid = {r['UID']: r for r in rows}
        require(label == site['label'] == f"boom_batch_call_{site['caller_class']}_{site['constant']}_186"
                and site['opcode'] == 186 and site['diagnostic'] is None
                and len(rows) == len(by_uid) and list(by_uid) == site['caller_methods']
                and by_uid.keys() & compiled, 'Incomplete concat caller list')
        require(by_uid.keys() & compiled == bound[label].keys() == imported[label],
                'Concat binding and object import differ')
        for uid, calls in bound[label].items():
            method = by_method[uid]
            code = bytes.fromhex(method['Code_hex'])
            pcs = [op['pc'] for op in IR.stream(code) if op['opcode'] == 186
                   and op['operand']['Constant'] == site['constant']]
            require(method['Class'] == site['caller_class'] and method['Class_SHA256'] == site['class_sha256']
                    and sha256(code).hexdigest() == by_uid[uid]['Code_SHA256'] == method['Code_SHA256']
                    and pcs and pcs == by_uid[uid]['PCs'], 'Concat caller or bytecode position differs')
            for call in calls:
                require(call['kind'] == 'invokedynamic' and call['caller_method'] == uid
                        and all(call[k] == site[k] for k in ('caller_class', 'opcode', 'constant', 'descriptor')),
                        'Unexpected concat binding')
        plan = site['plan']
        pool, code = CONCAT.V.body(label, plan, bootstrap, contract['source_layout']).split('.code\n')
        require(sha256(pool.encode('ascii')).hexdigest() == data[label]
                and sha256(code.encode('ascii')).hexdigest() == additions['selected_function_sha256'].get(label),
                'Selected concat data or code differs from the recipe')
        parts.append(pool)
        pools.append(label + '_pool')
        required.update(f"boom_m{item['method']}" for item in plan['conversions'])
    expected = CONCAT.render(parts, pools)
    require(all(proof[key] == value for key, value in expected.items()), 'Concat pool assembly or symbols differ')
    return required | set(pools)


def clone_requests(sources, selection, methods, missing):
    """Collect uncompiled callers of the same array clone constant before assembly."""
    wanted = set(missing)
    names = {b['label'] for m in methods for b in m['bindings']
             if b['kind'] == 'array_clone' and b['label'] in wanted}
    if not names:
        return dict(requests=[], origins={}, inputs=[])
    rows, _ = ADAPTERS.requests(methods, sorted(names))
    inputs, origins, requests = [], {}, {}
    sites = ADAPTERS._clone_sites(sources, selection, names, inputs)
    for label in sorted(names):
        row, site = rows[label], sites[label]
        require(site['label'] == label and row['class_sha256'] == site['class_sha256']
                and all(site[k] == v for k, v in row['identity'].items()),
                'Different original clone binding')
        host = sources.classes[site['caller_class']]
        raw, callers = sources.raw(host), site['caller_methods']
        require(not host['origin'].get('generated') and len(callers) == len(set(callers))
                and row['callers'] <= set(callers), 'Missing or duplicate array clone caller')
        projected = {}
        for uid, method in zip(host['method_ids'], raw.methods, strict=True):
            if uid not in callers:
                continue
            code = raw.code(method)
            require(code and code['bytes'] and not method['access'] & 0x500, 'Original array clone Code required')
            item = dict(class_id=host['id'], name=method['name'], descriptor=method['descriptor'],
                        source_sha256=host['origin']['sha256'], code_sha256=sha256(code['bytes']).hexdigest())
            projected[str(uid)] = item
            if uid in row['callers']:
                require(selection['selected_methods'].get(str(uid)) == item, 'Selected array clone caller changed')
            else:
                require(str(uid) not in selection['selected_methods'], 'Selected clone caller absent from batch')
                request = ENTRY_CLOSURE._request(uid, item)
                require(requests.setdefault(uid, request) == request, 'Conflicting array clone caller identities')
        # Re-scan the entire original class. The index cannot hide a caller or
        # create a request for a method that never uses this constant.
        ADAPTERS._verify_clone(sources, dict(selected_methods=projected), site, dict(callers=set(callers)))
        origins[label] = dict(callers=callers, missing=sorted(set(callers) - row['callers']))
    return dict(requests=[requests[k] for k in sorted(requests)], origins=origins, inputs=inputs)


def _pending_dispatch(adapters, selected):
    """Defer every site sharing a table with a missing receiver or array target."""
    data = adapters['dispatch_data']
    if data is None:
        return {}
    additions = adapters['additions']
    sites = additions['selected_dispatch_sites']
    tables = additions.get('selected_dispatch_tables', {})
    require(data['complete_cached_data_replay'] and data['receiver_pruning'] is False
            and data['tables'] == sorted(tables) and data['sites'] == sorted(sites),
            'Expected complete original receiver tables and call sites')
    absent = {}
    for key, table in tables.items():
        require(key == str(table['id']), 'Mismatched original receiver table')
        missing = set()
        for row in [*table['rows'], dict(target=table['array_target'], error=table['array_error'])]:
            uid = row['target']
            if uid is not None:
                require(type(uid) is int and uid >= 0 and not row['error'], 'Inconsistent receiver target')
                if str(uid) not in selected:
                    missing.add(uid)
        if missing:
            absent[key] = sorted(missing)
    deferred = {label: dict(table=site['table'], absent=absent[str(site['table'])])
                for label, site in sites.items() if str(site['table']) in absent}
    require({str(site['table']) for site in deferred.values()} == absent.keys()
            and sorted({i for values in absent.values() for i in values}) == data['unselected_target_UIDs'],
            'Incomplete deferred receiver inventory')
    return deferred


def prepare_adapters(sources, previous, methods, units, names):
    """Emit whole, closed call sites while keeping all deferred dependency evidence."""
    proposed = ADAPTERS.select(sources, previous, methods, names)
    deferred = _pending_dispatch(proposed, previous['selected_methods'])
    by_uid = {m['UID']: m for m in methods}
    require(len(by_uid) == len(methods) == len(units) and by_uid.keys() == {u['UID'] for u in units},
            'Expected one object per original caller')
    callers = {name: set() for name in names}
    for pos in proposed['positions']:
        callers[pos['label']].add(pos['caller'])
    actual = {name: set() for name in names}
    for unit in units:
        uid = unit['UID']
        require(unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == by_uid[uid]['assembly_SHA256'],
                'Unverified original caller assembly')
        for name in actual.keys() & set(unit['imports']):
            actual[name].add(uid)
    require(callers == actual and all(callers.values()), 'Original call positions and object imports differ')
    ready = proposed
    if deferred:
        # Rebuild from the original input, so a deferred table cannot leak a
        # constraint, procedure or relocation into the ready assembly.
        labels = sorted(set(names) - deferred.keys())
        ready = ADAPTERS.select(sources, previous, methods, labels) if labels else None
        if ready is not None:
            require(ready['positions'] == [p for p in proposed['positions'] if p['label'] not in deferred]
                    and ready['procedures'] == {k: proposed['procedures'][k] for k in labels}
                    and not _pending_dispatch(ready, previous['selected_methods']),
                    'Different ready call sites after deferring whole tables')
            for key, entries in ready['additions'].items():
                require(all(proposed['additions'][key][name] == row for name, row in entries.items()),
                        'Original call or receiver data changed during selection')
    unit = adapter_assembly(ready, methods, units, concat_contract=sources.summary['string_concat']) if ready else None
    return dict(ready=ready, unit=unit, deferred_whole_sites=deferred,
                deferred_positions=[p for p in proposed['positions'] if p['label'] in deferred],
                unselected_for_deferred=sorted({uid for row in deferred.values() for uid in row['absent']}),
                inputs=proposed['inputs'], linked=False, executed=False)


def adapter_assembly(adapters, methods, units, *, concat_contract=None):
    """Render selected call entries as a separate MASM unit with explicit external data."""
    return _adapter_assembly(adapters, methods, units, concat_contract, ())


def retained_adapter_assembly(adapters, methods, units, *, selected, pending):
    """Render a development batch that reuses verified, non-executable diagnostic entries.

    The ordinary ready path must continue to reject all unresolved receiver
    targets. Here every such target needs a distinct, pre-existing stop row.
    """
    proof = adapters['dispatch_data']
    require(proof and not proof['writable_data'] and not proof['Code_emitted']
            and pending['verified'] and pending['diagnostic_only'] and pending['whole_source_inverse']
            and not pending['receiver_pruning'] and not pending['provided_methods_added']
            and not pending['added'] and not pending['append'], 'Existing diagnostic rows required')
    deferred = _pending_dispatch(adapters, selected)
    uids = proof['unselected_target_UIDs']
    names = {f'boom_m{uid}' for uid in uids}
    rows = pending['retained']
    require(deferred and rows.keys() == names and len(set(rows.values())) == len(rows)
            and all(type(i) is int and i >= 0 for i in rows.values())
            and names <= set(proof['imports']) and not names.intersection(pending['retired']),
            'Different retained dispatch targets or diagnostic rows')
    targets = {r['target'] for table in adapters['additions']['selected_dispatch_tables'].values()
               for r in [*table['rows'], dict(target=table['array_target'])] if r['target'] is not None}
    require(proof['target_Code_selection'] == [dict(UID=i, original_Code_selected=str(i) in selected)
                                                for i in sorted(targets)],
            'Dispatch target Code selection differs')
    result = _adapter_assembly(adapters, methods, units, None, uids)
    return dict(result, retained_diagnostics=dict(rows), pending_sites=sorted(deferred),
                full_game_ready=False, receiver_pruning=False)


def _adapter_assembly(adapters, methods, units, concat_contract, retained):
    additions = adapters['additions']
    virtual = additions.get('selected_dispatch_sites', {})
    clones = additions.get('selected_array_clone_contracts', {})
    concat = additions.get('selected_String_concat_sites', {})
    special = adapters.get('special', {})
    labels = set(virtual) | set(clones) | set(concat) | set(special)
    bodies = adapters['procedures']
    require(labels and len(labels) == len(virtual) + len(clones) + len(concat) + len(special)
            and labels == bodies.keys() == additions['selected_function_sha256'].keys(),
            'Expected one checked procedure per original call adapter')
    rows, positions = ADAPTERS.requests(methods, sorted(labels))
    require(positions == adapters['positions'], 'Original adapter positions differ')
    callers = {name: set() for name in labels}
    require(len(methods) == len(units) == len({m['UID'] for m in methods})
            and {u['UID'] for u in units} == {m['UID'] for m in methods},
            'Caller object inventory differs from original methods')
    for unit in units:
        require(unit['complete_COFF_equal'], 'Unverified adapter caller object')
        for label in labels.intersection(unit['imports']):
            callers[label].add(unit['UID'])
    for name, site in (virtual | clones | concat | special).items():
        row = rows[name]
        require(site['label'] == name and row['class_sha256'] == site['class_sha256']
                and all(site.get(k) == value for k, value in row['identity'].items())
                and callers[name] == row['callers'] <= set(site['caller_methods'])
                and sha256(bodies[name].encode('ascii')).hexdigest() == additions['selected_function_sha256'][name],
                'Adapter assembly, source or caller object mismatch')
    functions, data = set(), set()
    for label, site in special.items():
        require(bodies[label] == ADAPTERS.SPECIAL.body(site),
                'Special call must propagate the verified JVM exception kind')
    if virtual:
        tables = additions.get('selected_dispatch_tables', {})
        used = {str(site['table']) for site in virtual.values()}
        require(tables.keys() <= used and sorted(used - tables.keys()) == adapters['retained_tables'],
                'Unexpected new or retained dispatch table')
        expected = {'boom_batch_vconstraints_' + label for label in virtual}
        expected.update('boom_batch_vtable' + key for key in tables)
        proof = adapters['dispatch_data']
        require(proof and proof['complete_cached_data_replay'] and not proof['receiver_pruning']
                and proof['unselected_target_UIDs'] == list(retained) and set(proof['tables']) == tables.keys()
                and set(proof['sites']) == virtual.keys() and set(proof['exports']) == expected,
                'Incomplete receiver tables or dispatch data')
        for label, site in virtual.items():
            require(site['diagnostic'] is None and bodies[label] == ADAPTERS._dispatch_body(label, site['table']),
                    'Dispatch entry must use its original table and constraints')
        functions.add('boom_batch_virtual_invoke')
        data.update(expected)
        data.update('boom_batch_vtable' + key for key in adapters['retained_tables'])
    if clones:
        for label, site in clones.items():
            require(bodies[label] == ADAPTERS._clone_body(label, site['array_type']),
                    'Array clone entry uses a different type')
        functions.add('boom_array_clone')
        data.update(ADAPTERS.clone_imports(clones, methods, units) - functions)
    needed = _concat_imports(additions, adapters['concat_data'], concat_contract, methods, units)
    if concat:
        pools = {name + '_pool' for name in concat}
        pools.add('boom_class' + str(concat_contract['bootstrap']['class_id']))
        require(pools <= needed, 'Missing concat bootstrap or pool')
        data.update(pools)
        functions.update(needed - pools)
    require(not functions & data and not labels & (functions | data), 'Conflicting adapter symbol roles')
    text = ('option casemap:none\n' + ''.join(f'EXTERN {n}:BYTE\n' for n in sorted(data))
            + ''.join(f'EXTERN {n}:PROC\n' for n in sorted(functions))
            + ''.join(f'PUBLIC {n}\n' for n in sorted(labels))
            + '.code\n' + '\n'.join(bodies[n] for n in sorted(labels)) + '\nEND\n')
    return dict(assembly=text, imports=sorted(functions | data), exports=sorted(labels),
                positions=positions, linked=False, executed=False)


def _method_procedures(selection, combined, proof, new):
    """Keep call stubs out of the method directory and check their complete dispatch sequence."""
    if proof is None:
        return combined
    for record in proof['retained_tables']:
        key = str(record['table_id'])
        require(selection['selected_dispatch_tables'].get(key) == record['original_table'],
                'Selected table differs from retained table')
    for key, table in new.items():
        require(selection['selected_dispatch_tables'].get(key) == table, 'Selected new table differs')
    for target in proof.get('target_Code_selection', []):
        require(str(target['UID']) in selection['selected_methods'], 'Unselected receiver target')
    for label in proof['sites']:
        site = selection['selected_dispatch_sites'][label]
        expected = [label + ' PROC', ' lea r8,boom_batch_vtable' + str(site['table']),
                    ' lea r9,boom_batch_vconstraints_' + label, ' jmp boom_batch_virtual_invoke', label + ' ENDP']
        require(combined[label].splitlines() == expected, 'Expected complete receiver dispatch procedure')
    return {k: v for k, v in combined.items() if k not in proof['sites']}


def project_constructors(selection, methods, *, directory_source, directory, pending_source, pending,
                         new_owners=(), diagnostics=None):
    """Promote original constructors in CINV while retaining the separate ordinary MHCT directory."""
    constructors = {m['UID']: m for m in methods if m['name'] == '<init>'}
    require(constructors and len(constructors) == sum(m['name'] == '<init>' for m in methods),
            'Expected distinct original constructors')
    classes = {row['class_id'] for row in selection['selected_classes']}
    require(len(classes) == len(selection['selected_classes'])
            and all(m['Class'] in classes for m in constructors.values()),
            'Constructor owner requires a selected Class state')
    fresh = {uid for uid, method in constructors.items() if method['Class'] in new_owners}
    bank = {row['UID'] for row in pending['rows']}
    require(not fresh.intersection(bank),
            'New class constructor already appears in the pending bank')
    # Directly referenced constructors may already have a normal diagnostic
    # instead of an entry in the separate bank of reflection-only stops.
    direct = constructors.keys() - fresh - bank
    ordinary = {f'boom_m{uid}': constructors[uid] for uid in direct}
    if ordinary:
        require(diagnostics is not None, 'Missing constructor diagnostic source')
        _check_diagnostic_rows(diagnostics, selection['selected_methods'], ordinary, ordinary.keys())
    symbols = sorted(f'boom_m{uid}' for uid in constructors.keys() & bank)
    remaining, removal = PENDING.retire(pending_source, pending, symbols)
    require(PENDING.restore(remaining, removal) == pending_source
            and sorted(r['symbol'] for r in removal['retired']) == symbols, 'Wrong constructor stop cohort')
    source, update = CINV.project(directory_source, directory, selection)
    require(CINV.restore(source, update['edits']) == directory_source
            and update['changed_indices'] == update['added_ready_indices'], 'Unexpected CINV changes')
    linked = CONSTRUCTORS.plan(directory, update, selection['selected_methods'], sorted(constructors))
    slots = {item['row']['method']: item['row'] for item in linked['sites']}
    for uid in fresh | direct:
        method, site = constructors[uid], slots[uid]
        require(method['Class'] == site['owner'] and method['access'] == site['modifiers']
                and not method['access'] & 0x508 and method['descriptor'].endswith(')V')
                and method['descriptor'] == site['descriptor']
                and method['Class_SHA256'] == site['source_sha256']
                and method['Code_SHA256'] == site['code_sha256'],
                'New constructor differs from the original declaration')
    for row in removal['retired']:
        uid = row['UID']
        method, site = constructors[uid], slots[uid]
        require(row['slot'] == site['slot'] and method['access'] == site['modifiers']
                and not method['access'] & 0x508 and method['descriptor'].endswith(')V')
                and row['Class'] == method['Class'] == site['owner']
                and row['descriptor'] == method['descriptor'] == site['descriptor']
                and row['original_Class_SHA256'] == method['Class_SHA256'] == site['source_sha256']
                and row['original_Code_SHA256'] == method['Code_SHA256'] == site['code_sha256'],
                'Constructor source differs from pending and selected records')
    return dict(directory_source=source, update=update, linked=linked, pending_source=remaining,
                retirement=removal, ordinary_stops=sorted(ordinary))


def _retained_replacements(selection, delta, machine, methods, diagnostics, incoming, pending=frozenset()):
    """Validate retained dispatch stops and return only those absent from the source frontier."""
    require(incoming['verified'] and not incoming['execution_inferred']
            and incoming['actual_parent'] == machine['actual_build'], 'Incorrect incoming dispatch source')
    selected = selection['selected_methods']
    old = set(delta['removed_diagnostic_symbols'])
    required = set(machine['diagnostic_replacements_required']) - pending
    extra = required - old
    by_name = {'boom_m' + str(m['UID']): m for m in methods if m['name'] != '<init>'}
    require(extra <= by_name.keys(), 'Expected ordinary method stops')
    tables = selection['selected_dispatch_tables']
    new = delta['source_map_additions'].get('selected_dispatch_tables', {})
    hits = set()
    for hit in incoming['targets']:
        key = str(hit['table'])
        if key in new:
            continue
        table = incoming['tables'][key]
        require(tables.get(key) == table and table['id'] == hit['table'] and table['diagnostic'] is None,
                'Wrong retained dispatch table')
        if hit['receiver'] is None:
            require(table['array_target'] == hit['target'] and table['array_error'] == 0, 'Invalid array target')
        else:
            require(any(row['receiver'] == hit['receiver'] and row['target'] == hit['target']
                        and row['error'] == 0 for row in table['rows']), 'Invalid retained receiver')
        hits.add('boom_m' + str(hit['target']))
    require(extra <= hits, 'Missing retained receiver for diagnostic')
    # A method can already be on the source frontier and still be referenced by
    # a retained table. Verify its canonical row even when no extra stop exists.
    covered = hits & required & by_name.keys()
    require(covered, 'No retained receiver for a replaced ordinary method')
    _check_diagnostic_rows(diagnostics, selected, by_name, covered)
    return sorted(extra)


def _check_diagnostic_rows(diagnostics, selected, by_name, covered):
    """Bind each retained entry to a distinct original method and owner."""
    entries = {}
    for stub in DIAGNOSTICS.STUB.finditer(diagnostics):
        if stub[1] in covered:
            require(stub[1] not in entries, 'Duplicate retained diagnostic')
            entries[stub[1]] = int(stub[2])
    require(entries.keys() == covered and len(set(entries.values())) == len(covered), 'Missing or shared retained stop')
    rows = {row: name for name, row in entries.items()}
    found = set()
    for match in re.finditer(r'^boom_diagnostic_row(\d+) DWORD (.*)$', diagnostics, re.M):
        row = int(match[1])
        if row not in rows:
            continue
        method = by_name[rows[row]]
        uid, cid = method['UID'], method['Class']
        state = selected[str(uid)]
        require((state['class_id'], state['name'], state['descriptor']) == (cid, method['name'], method['descriptor'])
                and row not in found and match[2] == f'{row},1,{cid},{uid},0,0', 'Wrong retained diagnostic identity')
        found.add(row)
    require(found == rows.keys(), 'Missing retained diagnostic metadata')


def _implicit_classes(delta, methods, storage, *, pending_initializers=()):
    """Bind initializer bodies and static storage. Only a dependency scan
    may supply pending declarations, which remain explicit body imports.
    The linker calls this without any pending declarations.
    """
    states = delta['new_Class_states']
    initializers = {m['UID']: m for m in methods if m['name'] == '<clinit>'}
    pending = {r['method_id']: r for r in pending_initializers}
    require(len(pending) == len(pending_initializers) and pending.keys().isdisjoint(initializers),
            'Duplicate or already selected pending initializer')
    if not states:
        require(storage is None and not initializers and not pending and not delta['new_static_reference_fields']
                and not delta['new_static_scalar_fields']
                and delta['ordinary_root_cells_before'] == delta['ordinary_root_cells_after'],
                'Unexpected class initializer or static storage')
        return set(), set(), set(), set()
    require(storage and storage['complete_source_inverse'] and storage['original_root_prefix_preserved']
            and not storage['original_Field_Type_Method_namespace_changed'],
            'New classes require a reversible storage projection')
    owners = [s['class_id'] for s in states]
    require(owners == storage['added_class_ids'] and len(set(owners)) == len(owners),
            'Different projected classes')
    roots, references, scalars = [], [], []
    cells, thunks, dependencies, hidden = set(), set(), set(), set()
    for state in states:
        cid, init = state['class_id'], state['initializer']
        require(state['diagnostic'] is None and not state.get('vm_post_initializer'),
                'Unsupported class initialization')
        if init is None:
            # The generated thunk still initializes dependencies and assigns
            # ConstantValue fields. REPLAY checks its entire instruction sequence.
            require(state['dependencies'] or any(f['constant'] is not None for f in state['fields']),
                    'Missing implicit original initializer')
        elif init['method'] in pending:
            uid = init['method']
            require(init['assembly_emitted'] is False and init['code_sha256']
                    and pending.pop(uid) == dict(method_id=uid, class_id=cid, name='<clinit>', descriptor='()V',
                                                class_sha256=state['source_sha256'], code_sha256=init['code_sha256']),
                    'Pending initializer must match its original declaration')
            dependencies.add(f'boom_m{uid}_body')
        else:
            require(init and init['assembly_emitted'] is True and init['method'] in initializers,
                    'Missing implicit original initializer')
            method = initializers[init['method']]
            require(method['Class'] == cid and method['access'] & 8 and method['descriptor'] == '()V'
                    and method['Class_SHA256'] == state['source_sha256']
                    and method['Code_SHA256'] == init['code_sha256'], 'Different initializer source')
            hidden.add(f"boom_m{init['method']}")
        thunks.add(f'boom_batch_initialize_{cid}')
        cells.add(f'boom_class{cid}')
        for dep in state['dependencies']:
            dependencies.update((f'boom_class{dep}', 'boom_class_ensure32'))
        for field in state['fields']:
            label = f"boom_s{cid}_{field['index']}"
            require(field['access'] & 8 and label not in cells, 'Expected unique static storage')
            cells.add(label)
            # ConstantValue assignments belong to the class thunk, so their
            # imports need not occur in any separately compiled method.
            if field['constant'] is not None:
                dependencies.add(label)
                if field['string_constant'] is not None:
                    dependencies.add(f"boom_batch_literal_load_{cid}_{field['string_constant']}")
            if field['reference']:
                roots.append(label)
            (references if field['reference'] else scalars).append(dict(class_id=cid, field=field))
        roots.append(f'boom_batch_class_failure_root{cid}')
    require(not pending and len(hidden) == len(initializers)
            and references == delta['new_static_reference_fields'] and scalars == delta['new_static_scalar_fields']
            and roots == storage['root_symbols'] and sorted(cells | set(roots)) == storage['provided_data_symbols']
            and len(roots) == storage['ordinary_roots_after'] - storage['ordinary_roots_before']
            == delta['ordinary_root_cells_after'] - delta['ordinary_root_cells_before'],
            'Static cells or class failure roots differ')
    return hidden, thunks, cells, dependencies


def _factory_imports(methods, units, bindings):
    """Check every original factory call against its instruction and caller object."""
    if not bindings:
        return set()
    labels = {b['label'] for b in bindings.values()}
    imports = {u['UID']: set(u['imports']) for u in units}
    seen = set()
    for method in methods:
        uid, cid = method['UID'], method['Class']
        calls = [b for b in method['bindings'] if b['label'] in labels]
        require(uid in imports and {b['label'] for b in calls} == imports[uid] & labels,
                'Callback factory imported by the wrong object')
        if not calls:
            continue
        code = bytes.fromhex(method['Code_hex'])
        require(sha256(code).hexdigest() == method['Code_SHA256'], 'Original factory caller changed')
        for op in IR.stream(code):
            if op['opcode'] != 186:
                continue
            cp = op['operand']['Constant']
            label = f'boom_batch_call_{cid}_{cp}_186'
            if label not in labels:
                continue
            key = uid, op['pc']
            expected = bindings.get(key)
            require(expected and expected['label'] == label and expected in calls
                    and expected['caller_method'] == uid and expected['caller_class'] == cid
                    and expected['opcode'] == 186 and expected['constant'] == cp
                    and expected['kind'] == 'invokedynamic' and not expected['implemented']
                    and code[op['pc'] + 3:op['pc'] + 5] == bytes(2),
                    'Different generated factory or caller position')
            calls.remove(expected)
            seen.add(key)
        require(not calls, 'Unused factory binding')
    require(seen == bindings.keys(), 'Missing assembled factory caller')
    return labels


def plan(delta, machine, methods, *, retained_literals=None, inline_handlers=None,
         observed_stop=None, retained_dispatch=None, constructors=None, incoming_context=None,
         concat_data=None, concat_contract=None, class_storage=None, factory_bindings=None,
         explicit_initializer_ids=(), initializer_assemblies=None):
    """Separate internal calls, existing imports, pending entries and new definitions."""
    ids = delta['new_method_ids']
    require(ids and all(type(uid) is int and uid >= 0 for uid in ids)
            and ids == sorted(set(ids)) and sorted(m['UID'] for m in methods) == ids,
            'Unique original method group required')
    require(delta['verified_unchanged_prefix_and_explicit_additions']
            and delta['original_numeric_namespaces_unchanged']
            and not delta['new_diagnostic_symbols'], 'Unresolved dependency needs a separate projection')
    initializers, thunks, cells, dependencies = _implicit_classes(delta, methods, class_storage)
    # A compiler root can retain a <clinit> wrapper. It is still private to
    # initialization and must never become an ordinary method-handle target.
    explicit = {f'boom_m{uid}' for uid in explicit_initializer_ids}
    require(len(explicit) == len(explicit_initializer_ids) and explicit <= initializers
            and all(type(uid) is int for uid in explicit_initializer_ids),
            'Expected distinct initializer roots from the new classes')
    additions = delta['source_map_additions']
    literals = additions.get('selected_Class_literals', {})
    handlers = additions.get('selected_handler_data_sha256', {})
    allowed = {'selected_methods', 'selected_function_sha256'}
    sites = additions.get('selected_dispatch_sites', {})
    concat = additions.get('selected_String_concat_sites', {})
    if concat:
        allowed.update(('selected_String_concat_sites', 'selected_concat_data_sha256'))
    clones = additions.get('selected_array_clone_contracts', {})
    if clones:
        allowed.add('selected_array_clone_contracts')
        require(clones.keys().isdisjoint(sites) and clones.keys().isdisjoint(concat),
                'An array clone cannot share a dispatch or concat procedure')
    adapters = sites.keys() | concat.keys() | clones.keys()
    if sites:
        allowed.update(('selected_dispatch_sites', 'selected_dispatch_data_sha256'))
    if sites and additions.get('selected_dispatch_tables'):
        allowed.add('selected_dispatch_tables')
    if handlers:
        allowed.add('selected_handler_data_sha256')
    if literals:
        allowed.add('selected_Class_literals')
    require({k for k, v in additions.items() if v} == allowed
            and {str(uid) for uid in ids} == additions['selected_methods'].keys()
            and additions['selected_function_sha256'] == delta['new_original_function_sha256'],
            'Expected only original method and assembly additions')
    ctor = sorted(f"boom_m{m['UID']}" for m in methods if m['name'] == '<init>')
    owners = {s['class_id'] for s in delta['new_Class_states']}
    existing = {f"boom_m{m['UID']}" for m in methods if m['name'] == '<init>' and m['Class'] not in owners}
    direct = constructors.get('ordinary_stops', []) if constructors else []
    require(direct == sorted(set(direct)) and set(direct) <= existing
            and set(direct) <= set(delta['removed_diagnostic_symbols']),
            'Missing or duplicate direct constructor diagnostic')
    pending = sorted(existing - set(direct))
    require(all(not m['access'] & 0x500 for m in methods)
            and bool(ctor) == (constructors is not None), 'Unexpected initializer or missing constructor evidence')
    if ctor:
        require(constructors['retirement']['verified'] and constructors['update']['verified']
                and sorted(r['symbol'] for r in constructors['retirement']['retired']) == pending
                and sorted(f"boom_m{s['row']['method']}" for s in constructors['linked']['sites']) == ctor,
                'Wrong constructor evidence')
    factories = _factory_imports(methods, machine['units'], factory_bindings)
    require(factories.isdisjoint(adapters | additions['selected_function_sha256'].keys()),
            'Factory conflicts with original code or concat data')
    missing = adapters | factories | (cells & {s for u in machine['units'] for s in u['imports']})
    require(machine['verified'] and machine['complete_COFF_equal'] and not machine['diagnostic_imports']
            and machine['all_imports_resolved'] is (not missing)
            and sorted(machine['absent_imports']) == sorted(missing)
            and machine['assembly_emitted'] == len(ids)
            and sorted(u['UID'] for u in machine['units']) == ids, 'Incomplete machine evidence')
    entries = {f'boom_m{uid}' for uid in ids}
    exports = (entries - initializers) | explicit | {name + '_body' for name in entries} | adapters | thunks
    require(exports == delta['new_original_function_sha256'].keys(), 'Unexpected code outside the batch')
    imports = set()
    for unit in machine['units']:
        name = 'boom_m' + str(unit['UID'])
        require(unit['complete_COFF_equal'] and sorted(unit['exports']) == [name, name + '_body'],
                'Expected an independently assembled entry and body')
        imports.update(unit['imports'])
    external = imports - exports
    guarded = initializers | {name + '_body' for name in initializers} | thunks
    require(not imports & guarded and sorted(external - cells - factories) == sorted(machine['available_imports']),
            'Incomplete external imports or direct initializer call')
    external.difference_update(_wrapper_imports(delta, methods, machine['units'], explicit, initializer_assemblies))
    external.update(dependencies)
    needed = _concat_imports(additions, concat_data, concat_contract, methods, machine['units'])
    imports.update(needed)
    external.update(needed - exports)
    external.update(_dispatch_imports(additions, retained_dispatch, methods, machine['units']))
    external.update(ADAPTERS.clone_imports(clones, methods, machine['units']))
    _check_literal_imports(literals, retained_literals, methods, machine['units'])
    _check_inline_handlers(handlers, inline_handlers, methods, machine['units'])
    _separate_handlers(external, inline_handlers, methods, machine['units'])
    replaced = machine['diagnostic_replacements_required']
    retired = sorted(set(replaced) - set(pending))
    require(sorted(replaced) == sorted(retired + pending) and not set(retired) & initializers
            and set(replaced).intersection(ctor) == existing,
            'Missing or duplicate constructor replacement')
    retired = sorted(set(retired) | thunks)
    # Only subtract stops proven to live in the separate constructor bank.
    removed = delta['removed_diagnostic_symbols']
    require(len(set(removed)) == len(removed), 'Duplicate source diagnostic removal')
    pending_set = set(pending)
    expected = [name for name in removed if name not in pending_set]
    if observed_stop is not None:
        expected.append(_observed_replacement(observed_stop, machine, methods))
    if incoming_context is not None:
        selection, diagnostics, incoming = incoming_context
        expected.extend(_retained_replacements(selection, delta, machine, methods, diagnostics, incoming, pending_set))
    require(retired == sorted(set(retired)) == sorted(expected)
            and set(retired) <= (entries - initializers) | thunks, 'Unexpected diagnostic replacements')
    return dict(methods=ids, exports=sorted(exports), imports=sorted(external),
                internal_calls=sorted(imports & exports), retired=retired,
                new_entries=sorted(entries - initializers - set(replaced)), constructor_retired=pending)


def project(delta, machine, methods, selection, replayed, combined, *,
            directory_source, directory, diagnostics, frame_unit, contracts, retained_literals=None,
            inline_handlers=None, observed_stop=None, retained_dispatch=None, constructor_sources=None,
            incoming_dispatch=None, concat_data=None, concat_contract=None, class_storage=None,
            factory_sources=None, initializer_requests=(), initializer_assemblies=None):
    """Produce one coherent change to the method directory, diagnostic bank and frame data."""
    constructors = None
    states = delta['new_Class_states']
    if states:
        by_id = {s['class_id']: s for s in selection['selected_classes']}
        require(all(by_id.get(s['class_id']) == s for s in states), 'Selected class state differs')
    if constructor_sources is not None:
        constructors = project_constructors(selection, methods, new_owners={s['class_id'] for s in states},
                                             diagnostics=diagnostics,
                                             **constructor_sources)
    factory_bindings = None
    if factory_sources is not None:
        sources, records, unit = factory_sources
        providers = load('original-entry-target-factories')
        factory_bindings = providers.call_bindings(sources, selection, methods, records, unit)
        require(factory_bindings and not {b['label'] for b in factory_bindings.values()}.intersection(
            selection['unprovided_diagnostic_symbols']), 'Unresolved factory in the selected program')
    initializers = {m['UID']: m for m in methods if m['name'] == '<clinit>'}
    explicit = []
    for request in initializer_requests:
        uid = request['method_id']
        method = initializers.get(uid)
        require(method and request == dict(method_id=uid, class_id=method['Class'], name='<clinit>',
                                           descriptor='()V', class_sha256=method['Class_SHA256'],
                                           code_sha256=method['Code_SHA256']),
                'Initializer request differs from original bytecode')
        explicit.append(uid)
    batch = plan(delta, machine, methods, retained_literals=retained_literals,
                 concat_data=concat_data, concat_contract=concat_contract, class_storage=class_storage,
                 factory_bindings=factory_bindings, explicit_initializer_ids=explicit,
                 initializer_assemblies=initializer_assemblies,
                 inline_handlers=inline_handlers, observed_stop=observed_stop, retained_dispatch=retained_dispatch,
                 constructors=constructors, incoming_context=(selection, diagnostics, incoming_dispatch)
                 if incoming_dispatch is not None else None)
    replay = REPLAY.verify(delta, methods, replayed, combined, concat_contract=concat_contract,
                           explicit_initializer_ids=explicit if states else None)
    for label, site in delta['source_map_additions']['selected_dispatch_sites'].items():
        require(selection['selected_dispatch_sites'].get(label) == site, 'Selected dispatch site differs')
    new = delta['source_map_additions'].get('selected_dispatch_tables', {})
    procedures = _method_procedures(selection, combined, retained_dispatch, new)
    clones = delta['source_map_additions'].get('selected_array_clone_contracts', {})
    if clones:
        require(selection.get('selected_array_clone_pool_sha256') == ADAPTERS._digest(ADAPTERS.CLONE_POOL)
                and all(selection['selected_array_clone_contracts'].get(label) == site
                        for label, site in clones.items()), 'Selected array clone contract or pool differs')
        procedures = {k: v for k, v in procedures.items() if k not in clones}
    if concat_data:
        for key in ('selected_String_concat_sites', 'selected_concat_data_sha256'):
            for label, value in delta['source_map_additions'][key].items():
                require(selection[key].get(label) == value, 'Selected concat site or data differs')
        procedures = {k: v for k, v in procedures.items() if k not in concat_data['sites']}
    ordinary = [m for m in methods if m['name'] not in ('<init>', '<clinit>')]
    if states or constructors:
        procedures = dict(procedures)
        for state in states:
            del procedures[f"boom_batch_initialize_{state['class_id']}"]
            if state['initializer'] is not None:
                del procedures[f"boom_m{state['initializer']['method']}_body"]
        for uid in explicit:
            del procedures[f'boom_m{uid}']
        for method in methods:
            if method['name'] == '<init>':
                entry = f"boom_m{method['UID']}"
                del procedures[entry], procedures[entry + '_body']
    if ordinary:
        text, model, promotion = DIRECTORY.project(directory_source, directory, selection, ordinary, procedures)
        require(DIRECTORY.restore(text, model, promotion) == directory_source, 'Directory inverse differs')
    else:
        # Constructors use CINV exclusively. Keep the validated ordinary
        # directory and its existing object without synthesizing an MHCT edit.
        require(constructors and not procedures and batch['retired'] == constructors['ordinary_stops']
                and not batch['new_entries'],
                'Constructor batch must replace only pending constructors')
        DIRECTORY.validated_prefix(directory_source, directory)
        text, model, promotion = directory_source, directory, None
    # The method-handle directory can have an empty row even when an ordinary
    # dispatch table already points at a diagnostic for this method.
    pending = {row['old_row'][5] for row in promotion['promoted'] if row['old_row'][3] == 2} if promotion else set()
    require(pending <= set(batch['retired']), 'Pending call target would retain a diagnostic')
    provided = set(batch['exports'])
    existing = sorted(m[1] for m in DIAGNOSTICS.PUBLIC.finditer(diagnostics) if m[1] in provided)
    require(existing == batch['retired'], 'Diagnostic bank does not match the replacement list')
    remaining, retirement = DIAGNOSTICS.retire(diagnostics, existing, factories=set(), allowed_missing=set())
    if observed_stop is not None:
        observed = observed_stop['diagnostic']
        require(any(row['old_Source'] == observed['canonical_stop'] and row['row'] == observed['row']
                    for row in retirement['retired']), 'Retired diagnostic differs from observed stop')
    require(DIAGNOSTICS.restore(remaining, retirement) == diagnostics, 'Diagnostic inverse differs')
    frame_plan, records = FRAMES.project(frame_unit, contracts)
    require([r['uid'] for r in records] == batch['methods'] and frame_plan['exact_complete_source_inverse']
            and frame_plan['detail']['new_rows'] - frame_plan['detail']['old_rows'] == len(methods),
            'Frame delta does not cover exactly the new methods')
    return dict(batch=batch, replay=replay, constructors=constructors, directory_source=text, directory=model, promotion=promotion,
                diagnostics=remaining, retirement=retirement, frame_plan=frame_plan, records=records)

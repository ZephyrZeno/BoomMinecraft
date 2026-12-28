"""Plan missing invokevirtual adapters for already installed class dispatch tables."""
from collections import Counter, defaultdict
from hashlib import sha256
import importlib.util
from pathlib import Path


spec = importlib.util.spec_from_file_location(
    'retained_virtual_sources', Path(__file__).with_name('original-entry-dispatch-batch.py'))
SOURCE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(SOURCE)
require = SOURCE.require


def _index(rows, key):
    result = {row[key]: row for row in rows}
    require(result and len(result) == len(rows), 'Empty or duplicated caller inventory')
    return result


def _table(site, selection, groups, retained):
    table = selection['selected_dispatch_tables'].get(str(site['table']))
    require(site['table_selected'] and table and table['id'] == site['table']
            and not table['interface'] and not table['diagnostic'] and table['array_target'] is None,
            'Expected a retained class table without an Object array target')
    require([r for r in table['rows'] if r['target'] is None] == site['error_rows'],
            'Virtual error rows changed')
    expected = defaultdict(list)
    for receiver, target in SOURCE._receivers(table).items():
        if target is not None:
            expected[target].append(receiver)
    require(expected and len(groups) == len(expected), 'Wrong number of receiver groups')
    for group in groups:
        uid = group['UID']
        selected = str(uid) in selection['selected_methods']
        # A previously installed adapter may still lead to a diagnostic on
        # one receiver. Never introduce such an edge through a new adapter.
        pending = (site['site_selected'] and not selected and group['status'] == 'retained'
                   and f'boom_m{uid}' in retained)
        require(group['table'] == site['table'] and group['site'] == site['site']
                and (pending or (selected and group['status'] == 'selected'))
                and expected.pop(uid, None) == group['receivers'], 'Different or unresolved receiver group')
    return table


def plan(batch, methods, selection, machine, *, retained_diagnostics=frozenset()):
    """Compare a complete source batch, compiler bindings and COFF imports before linking.

    Each PC needs its own binding. Repeated calls sharing one label need only one
    adapter. Other missing imports remain separate work for the linker.
    """
    require(batch['verified'] and not batch['deferred_UIDs'] and not batch['dispatch_rows_pruned']
            and not selection['dispatch_rows_pruned'] and machine['verified'] and machine['complete_COFF_equal']
            and not machine['linked'] and not machine['executed'], 'Expected an unlinked complete batch')
    roots = _index(batch['original_method_roots'], 'UID')
    units = _index(machine['units'], 'UID')
    compiled = _index(methods, 'UID')
    require(roots.keys() == compiled.keys() == units.keys(), 'Different compiled method set')
    sites, groups = {}, defaultdict(list)
    for site in batch['virtual_sites']:
        key = site['caller'], site['PC']
        require(key not in sites, 'Repeated virtual PC')
        sites[key] = site
    retained = set()
    for group in batch['dispatch_sources']:
        groups[group['caller'], group['PC']].append(group)
        if group['status'] == 'retained':
            retained.add(f"boom_m{group['UID']}")
    if retained:
        require(retained <= retained_diagnostics and retained <= set(selection['unprovided_diagnostic_symbols']),
                'Missing diagnostic evidence for retained receivers')
    require(sites and groups.keys() == sites.keys(), 'Missing or unrelated receiver evidence')
    calls, adapters, tables = [], {}, {}
    available = set(machine['available_imports'])
    absent = set(machine['absent_imports'])
    require(not available.intersection(absent) and not machine['diagnostic_imports'],
            'Ambiguous or diagnostic imports')
    for uid, method in compiled.items():
        root, unit = roots[uid], units[uid]
        code = bytes.fromhex(method['Code_hex'])
        ops = list(SOURCE.CALLS.IR.stream(code))
        require(root['ClassID'] == method['Class'] and root['origin']['sha256'] == method['Class_SHA256']
                and root['Code_SHA256'] == method['Code_SHA256'] == sha256(code).hexdigest()
                and method['emitted_PCs'] == [op['pc'] for op in ops]
                and unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == method['assembly_SHA256'],
                'Different caller code, assembly or PC trace')
        bindings = Counter()
        details = {}
        for b in method['bindings']:
            if b['kind'] != 'virtual_dispatch' or b['opcode'] != 182:
                continue
            label = b['label']
            require(details.setdefault(label, b) == b, 'Conflicting bindings for one virtual symbol')
            bindings[label] += 1
        for op in ops:
            if op['opcode'] != 182:
                continue
            pc, end = op['pc'], op['next']
            site = sites.pop((uid, pc), None)
            cp = int.from_bytes(code[pc + 1:end], 'big')
            label = f"boom_batch_call_{method['Class']}_{cp}_182"
            require(site and site['site'] == label and bindings[label] > 0 and label in unit['imports'],
                    'Missing virtual source, binding or import')
            bindings[label] -= 1
            b = details[label]
            table = _table(site, selection, groups[uid, pc], retained)
            dispatch = b['dispatch']
            require(b['caller_class'] == method['Class'] and b['caller_method'] == uid and b['constant'] == cp
                    and b['descriptor'] == site['member']['descriptor'] and not site['member']['interface']
                    and not dispatch['interface'] and table['resolved_method'] == b['resolved_method'],
                    'Virtual declaration differs')
            if 'inherited' in site:
                require(site['inherited'] == dict(symbolic_owner=dispatch['symbolic_owner'],
                        resolved_owner=dispatch['resolved_owner'], resolved_index=dispatch['resolved_index'],
                        resolved_method=b['resolved_method']) and dispatch['receiver_constraint'] == dispatch['symbolic_owner'],
                        'Inherited receiver or declaration differs')
            installed = selection['selected_dispatch_sites'].get(label)
            require(site['site_selected'] == (installed is not None), 'Wrong adapter selection state')
            if installed is None:
                require(label in absent, 'New adapter must be an unresolved import')
                adapter = dict(label=label, table=table['id'], dispatch=dispatch, member=site['member'])
                require(adapters.setdefault(label, adapter) == adapter, 'Conflicting adapter requests')
            else:
                require(label in available and installed['table'] == table['id'] and installed['dispatch'] == dispatch
                        and uid in installed['caller_methods'], 'Installed adapter differs')
            tables[str(table['id'])] = table
            calls.append(dict(caller=uid, PC=pc, end_PC=end, label=label, table=table['id']))
        require(not +bindings, 'Extra invokevirtual binding')
    require(not sites, 'Virtual source outside original code')
    result = dict(calls=calls, adapters=[adapters[k] for k in sorted(adapters)], tables=tables,
                  other_missing=sorted(absent - adapters.keys()), linked=False, execution_inferred=False)
    if retained:
        result.update(retained_diagnostics=sorted(retained), link_ready=False)
    return result


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _check_providers(request, machine, methods, provided):
    """Check the complete batch before removing any diagnostic entry."""
    entries = {f'boom_m{m["UID"]}' for m in methods}
    exports = entries | {name + '_body' for name in entries}
    labels = {a['label'] for a in request['adapters']}
    available = set(machine['available_imports'])
    imports = {name for unit in machine['units'] for name in unit['imports']}
    targets = {f"boom_m{row['target']}" for table in request['tables'].values()
               for row in table['rows'] if row['target'] is not None}
    require(not request['other_missing'] and not machine['diagnostic_imports']
            and not machine['actual_graph_installed'] and not machine['linked'] and not machine['executed']
            and set(machine['absent_imports']) == labels and imports == available | labels,
            'Unresolved imports outside the virtual adapters')
    require(entries == set(machine['diagnostic_replacements_required'])
            and len(entries) == len(machine['diagnostic_replacements_required'])
            and provided.isdisjoint(exports | labels), 'Different diagnostic entries or existing provider')
    require(available | targets <= provided, 'Missing compiled import or receiver target')
    return sorted(entries)


def _replayed_imports(batch, methods, previous, machine, *, retained_diagnostics=frozenset()):
    """Match the richer declaration evidence returned by the original caller replay."""
    imports = plan(batch, methods, previous, machine, retained_diagnostics=retained_diagnostics)
    declarations = {(s['caller'], s['PC']): s['inherited']
                    for s in batch['virtual_sites'] if 'inherited' in s}
    for call in imports['calls']:
        inherited = declarations.pop((call['caller'], call['PC']), None)
        if inherited is None:
            continue
        uid, owner = inherited['resolved_method'], inherited['resolved_owner']
        method = previous['selected_methods'].get(str(uid))
        # The separate class hierarchy replay must independently prove either
        # the selected Java body or an abstract declaration with no body.
        if method is None:
            call['inherited'] = dict(owner=owner, method=uid, Code_SHA256=None,
                                     selected=False, abstract=True)
        else:
            require(method['class_id'] == owner, 'Different inherited declaration owner')
            call['inherited'] = dict(owner=owner, method=uid, Code_SHA256=method['code_sha256'],
                                     selected=True)
    require(not declarations, 'Unmatched inherited virtual call')
    return imports


def _check_adapters(request, dispatch, provided):
    """Only newly requested sites may introduce code and read-only constraints."""
    expected = {a['label']: a['table'] for a in request['adapters']}
    calls = sorted(request['calls'], key=lambda row: (row['caller'], row['PC']))
    require(calls == [r for r in dispatch['calls'] if 'table' in r]
            and request['tables'] == dispatch['tables'], 'Different planned calls or retained tables')
    if not expected:
        require(not dispatch.get('adapters'), 'Unexpected virtual adapter')
        return
    adapters = dispatch['adapters']
    unit = adapters['unit']
    data = adapters['ready']['dispatch_data']
    constraints = {'boom_batch_vconstraints_' + name for name in expected}
    tables = {'boom_batch_vtable' + str(table) for table in expected.values()}
    require(set(unit['exports']) == expected.keys() and set(data['exports']) == constraints
            and set(unit['imports']) == constraints | tables | {'boom_batch_virtual_invoke'}
            and not data['writable_data'] and not data['receiver_pruning'],
            'Unexpected adapter code or dispatch data')
    types = {'boom_t' + str(a['dispatch'][key]) for a in request['adapters']
             for key in ('symbolic_owner', 'receiver_constraint')}
    require(provided.isdisjoint(constraints) and set(data['imports']) == types
            and tables | types | {'boom_batch_virtual_invoke'} <= provided,
            'Missing runtime dependency or conflicting constraint provider')


def prepare_adapters(batch, methods, previous, machine, *, sources, provided, retained_diagnostics=frozenset()):
    """Stage shared adapters for new callers before factory or method admission.

    A fresh callback may have no diagnostic entry of its own. Rebuild the
    dispatch sites without modifying the old selection or retiring a stop.
    Keep every call position even when one import serves multiple callers.
    For mixed batches, pass the diagnostic symbols from the linked parent
    separately. Only existing sites can retain them. Selection stays strict.
    """
    imports = _replayed_imports(batch, methods, previous, machine, retained_diagnostics=retained_diagnostics)
    names = {row['label'] for row in imports['adapters']}
    require(names and not imports['other_missing'] and names.isdisjoint(provided)
            and not machine['actual_graph_installed'] and set(machine['available_imports']) <= provided,
            'Expected only unresolved dispatch adapters')
    targets = {f"boom_m{row['target']}" for table in imports['tables'].values()
               for row in table['rows'] if row['target'] is not None}
    pending = set(imports.get('retained_diagnostics', ()))
    require(targets - provided == pending, 'Missing retained receiver implementation')
    if pending:
        require(all(f'boom_batch_vtable{key}' in provided for key in imports['tables']),
                'Missing installed dispatch table')
    selected, callers = dict(previous['selected_methods']), {}
    for method in methods:
        uid, slot = method['UID'], method['declared_slot']
        cls = sources.classes[method['Class']]
        require(str(uid) not in selected and cls['id'] == method['Class']
                and not cls['origin'].get('generated') and cls['origin']['sha256'] == method['Class_SHA256']
                and 0 <= slot < len(cls['method_ids']) and cls['method_ids'][slot] == uid,
                'Expected a fresh original dispatch caller')
        raw = sources.raw(cls)
        require(raw.name == cls['name'] and len(raw.methods) == len(cls['method_ids']),
                'Changed original caller class')
        original = raw.methods[slot]
        code = raw.code(original)
        require(code and (original['name'], original['descriptor'], original['access']) ==
                (method['name'], method['descriptor'], method['access'])
                and code['bytes'] == bytes.fromhex(method['Code_hex']),
                'Changed original dispatch caller')
        callers[uid] = raw
        selected[str(uid)] = dict(class_id=cls['id'], name=original['name'], descriptor=original['descriptor'],
                                  source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256'])
    sites = {(s['caller'], s['PC']): s for s in batch['virtual_sites']}
    for edge in batch['calls']:
        site = sites.get((edge['caller'], edge['PC']))
        if site is None:
            continue
        require(callers[edge['caller']].member(edge['constant']) == edge['member'] == site['member'],
                'Dispatch member differs from original constant pool')
        if 'inherited' not in site:
            table = imports['tables'][str(site['table'])]
            require(edge.get('target') == table['resolved_method'], 'Different declared virtual target')
    current = dict(previous, selected_methods=selected)
    direct = _load('original-direct-selection')
    adapters = direct._add_dispatch(sources, current, methods, machine['units'], names, 182)
    caller = _load('original-dispatch-callers-linked')
    calls = caller.qualify(methods, current, batch['calls'], sources=sources)
    expected = [dict(caller=r['caller'], PC=r['PC'], end_PC=r['end_PC'], label=r['label'], opcode=182)
                for r in calls if r['label'] in names]
    require(sorted(adapters['unit']['positions'], key=lambda r: (r['caller'], r['PC'])) == expected,
            'Different adapter call positions')
    tables = {str(r['table']): current['selected_dispatch_tables'][str(r['table'])] for r in calls}
    dispatch = dict(adapters=adapters, calls=calls, tables=tables)
    _check_adapters(imports, dispatch, provided)
    if pending:
        dispatch.update(retained_diagnostics=sorted(pending), link_ready=False)
    return dict(dispatch, linked=False, executed=False, execution_inferred=False)


def prepare_selection(parent, request, machine, *, sources, diagnostics, provided, read, read_assembly):
    """Stage ordinary methods that delegate through already installed class tables.

    Use the verified demand objects and providers from the current image. Replay
    every original call against the parent selection before returning any new
    assembly. Linking, stack guards and actual execution remain separate steps.
    """
    previous = read(parent)
    methods = machine['original_methods']
    units = machine['units']
    imports = _replayed_imports(request, methods, previous, machine)
    retire = _check_providers(imports, machine, methods, provided)
    direct = _load('original-direct-selection')
    packing = _load('original-method-pack')
    spans = _load('batch-source').procedure_spans
    writer = _load('original-diagnostic-retirement-source')
    packed = packing.pack(methods, units, read_assembly, spans)
    code = packed['assembly']
    bodies = {name: code[lo:hi] for name, (lo, hi) in spans(code).items()}
    procedures = {}
    for method in methods:
        uid = method['UID']
        name = f'boom_m{uid}'
        procedures[uid] = {label: bodies[label] for label in (name, name + '_body')}
    remaining, inverse = writer.retire(diagnostics, retire, factories=set(), allowed_missing=set())
    patch, dispatch = direct.create_with_virtuals(
        parent, request, methods, procedures, ordinary=inverse, sources=sources,
        units=units, provided=provided, read=lambda ref: previous if ref == parent else read(ref))
    require(patch['retired'] == retire and not patch['pending'] and not patch['classes']
            and 'selected_dispatch_tables' not in patch['additions'], 'Unexpected selection changes')
    _check_adapters(imports, dispatch, provided)
    return dict(selection=patch, dispatch=dispatch, packed=packed, diagnostics=remaining,
                retirement=inverse, imports=imports, linked=False, executed=False)


def verify_group(request, path, methods, constraints):
    """Match the standalone method imports to a grouped COFF build before PE verification.

    A new adapter moves from the standalone imports to the group's definitions.
    A reused adapter remains external. Only new adapters need constraint records.
    """
    require(not request['other_missing'] and not request['linked'] and not request['execution_inferred']
            and not path['execution_inferred'] and methods['complete_COFF_equal']
            and constraints['complete_COFF_equal'], 'Expected complete, unlinked virtual call inputs')
    keys = ('caller', 'PC', 'end_PC', 'label', 'table')
    outgoing = [r for r in path['calls'] if r['outgoing']]
    expected = {tuple(r[k] for k in keys) for r in request['calls']}
    require(expected and len(expected) == len(request['calls']) == len(outgoing)
            and expected == {tuple(r[k] for k in keys) for r in outgoing},
            'Grouped outgoing calls differ from standalone replay')
    adapters = {a['label']: a for a in request['adapters']}
    labels = {r['label'] for r in outgoing}
    new = set(adapters)
    require(new <= labels and len(new) == len(request['adapters']), 'Unexpected or repeated adapter')
    reused = labels - new
    for row in outgoing:
        name, key = row['label'], str(row['table'])
        site = path['sites'][name]
        require(site['label'] == name and site['opcode'] == 182 and site['caller_methods'].count(row['caller']) == 1
                and site['table'] == row['table'] and path['tables'][key] == request['tables'][key],
                'Grouped virtual site or receiver rows changed')
        if name in adapters:
            adapter = adapters[name]
            require(adapter['table'] == site['table'] and adapter['dispatch'] == site['dispatch']
                    and adapter['member']['descriptor'] == site['descriptor'], 'Different grouped adapter')
    imports, exports = set(methods['imports']), set(methods['exports'])
    require(not imports & exports and {n for n in imports if n.startswith('boom_batch_call_')} == reused
            and {n for n in exports if n.startswith('boom_batch_call_')} == new,
            'Expected external calls for reused adapters and definitions for new ones')
    records = {'boom_batch_vconstraints_' + name for name in new}
    tables = {'boom_batch_vtable' + str(a['table']) for a in adapters.values()}
    require({n for n in imports if n.startswith('boom_batch_vtable')} == tables
            and {n for n in imports if n.startswith('boom_batch_vconstraints_')} == records
            and set(constraints['exports']) == records
            and ('boom_batch_virtual_invoke' in imports) == bool(new), 'Incomplete grouped dispatch data')
    return dict(verified=True, calls=len(outgoing), emitted=sorted(new), reused=sorted(reused),
                constraint_records=sorted(records), table_imports=sorted(tables),
                linked=False, execution_inferred=False)

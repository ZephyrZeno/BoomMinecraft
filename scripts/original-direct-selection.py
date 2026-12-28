"""Build a compact selection for original calls with existing class states.

The caller supplies verified Class/Code replays and assembled entry/body
procedures. This path handles ordinary diagnostic entries and pending
constructors together. New dispatch entries can reuse complete existing tables.
Handlers and class state must already be available.
"""
from hashlib import sha256
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PATCH = _load('original-selection-patch')
REPLAY = _load('original-selected-method-replay')
STRINGS = _load('original-string-literals-linked')
require = PATCH.require


def _index(rows, key):
    result = {row[key]: row for row in rows}
    require(len(result) == len(rows), 'Duplicate ' + key)
    return result


def create(parent, request, methods, procedures, *, ordinary, constructors, read):
    """Join exact retirement proofs to source identities and return a reversible patch.

    read verifies the locked reference. The input selection and the per-method
    procedure maps are read-only. A subsequent link must check both directories.
    """
    return _create(parent, request, methods, procedures, ordinary, constructors, read, set())


def create_with_system_calls(parent, request, methods, procedures, *, ordinary, constructors,
                             read, sources, machine):
    """Select direct callers of registered System natives and plan their linked checks.

    The bytecode compiler labels a native declaration even when its implementation
    is already in the parent image. Require both the original registration and a
    resolved import on the particular caller before admitting that binding.
    """
    system = _load('verify-batch-system')
    calls = _load('original-method-call-plan')
    previous = read(parent)
    classes = _index(previous['selected_classes'], 'class_id')
    units = _index(machine['units'], 'UID')
    require(units.keys() == _index(methods, 'UID').keys() and machine['all_imports_resolved']
            and not machine['absent_imports'] and not machine['diagnostic_imports'],
            'Incomplete System caller objects')
    registered = {(name, desc, access, op) for name, desc, access, op in system.SPECS
                  if op is not None and access == 0x109}
    bound = set()
    for method in methods:
        uid = method['UID']
        unit = units[uid]
        require(unit['complete_COFF_equal'], 'Unpaired System caller')
        for site in method['bindings']:
            require(site['kind'] == 'native_declaration' and site['opcode'] == 184,
                    'Expected a direct static native binding')
            target = site['resolved_method']
            native = previous['selected_native_methods'].get(str(target))
            require(native and native['method'] == target and native['descriptor'] == site['descriptor']
                    and (native['name'], native['descriptor'], native['access'], native['operation']) in registered,
                    'Unknown System registration')
            owner = classes.get(native['class_id'])
            require(owner and owner['name'] == 'java/lang/System' and not owner.get('diagnostic')
                    and owner['source_sha256'] == native['class_sha256'], 'Different System declaration')
            label = f'boom_m{target}'
            require(site['label'] == label and label in unit['imports']
                    and label not in previous[PATCH.DIAGNOSTICS], 'Missing System caller import')
            bound.add(uid)
    require(bound, 'No System calls to replay')
    patch = _create(parent, request, methods, procedures, ordinary, constructors, read, bound)
    current = PATCH.restore(patch, read=read)
    delta = PATCH.SOURCE.source_difference(previous, current)
    positions = calls.replay(sources, request, methods, previous, current, delta, machine, {})
    for rows in positions.values():
        for row in rows:
            if row['kind'] == 'native':
                native = previous['selected_native_methods'][str(row['target'])]
                require(row['defining_class'] == native['class_id'] and row['member']['name'] == native['name'],
                        'Native target differs from original declaration')
    return patch, positions


def create_with_strings(parent, request, methods, procedures, *, ordinary, constructors, read,
                        originals, metadata, index, units):
    """Select direct methods using existing String aliases and return the required PE checks.

    The caller supplies the locked pool index and original class bytes. The
    returned positions must still be verified against the final linked image.
    """
    by_uid = _index(units, 'UID')
    require(by_uid.keys() == _index(methods, 'UID').keys(), 'Different methods and assembled callers')
    for method in methods:
        unit = by_uid[method['UID']]
        require(unit['complete_COFF_equal'] and all(
            b['kind'] == 'string_literal_resolution' for b in method['bindings']),
            'Only String bindings from paired objects are supported')
        labels = {b['label'] for b in method['bindings']}
        imports = {n for n in unit['imports'] if n.startswith('boom_batch_literal_load_')}
        require(labels == imports, 'String bindings differ from caller imports')
    positions = STRINGS.plan(methods, originals, metadata, index)
    patch = _create(parent, request, methods, procedures, ordinary, constructors, read,
                    {site['caller'] for site in positions})
    return patch, positions


def create_with_interfaces(parent, request, methods, procedures, *, ordinary, read, sources, units):
    """Bind each invokeinterface and prepare missing entries for retained tables."""
    require(not request['virtual_sites']
            and all(edge['kind'] == 'interface-dispatch' and edge['opcode'] == 185
                    for edge in request['calls']),
            'Expected only interface calls')
    names = request['required_interface_sites']
    require(len(names) == len(set(names)), 'Repeated interface entry')
    return _with_dispatch(parent, request, methods, procedures, ordinary, read, sources, units,
                          request['verified_interface_calls'], set(names), 185, set())


def create_with_constructor_interfaces(parent, request, methods, procedures, *, ordinary, constructors,
                                       read, sources, machine):
    """Install fresh constructors and their callers with new entries into retained interface tables."""
    require(not request['virtual_sites'], 'Unexpected class dispatch')
    return _with_constructor_dispatch(parent, request, methods, procedures, ordinary, constructors,
                                      read, sources, machine, 185, request['required_interface_sites'],
                                      request['verified_interface_calls'])


def create_with_constructor_virtuals(parent, request, methods, procedures, *, ordinary, constructors,
                                     read, sources, machine, constructor_model=None,
                                     retained_diagnostics=frozenset()):
    """Bind constructors to new and installed entries on existing class tables.

    An installed entry may still refer to an original diagnostic in the parent
    image. Preserve that row and report it separately from the new methods.
    """
    require(request['virtual_sites'] and not request['verified_interface_calls']
            and not request['required_interface_sites'], 'Expected class dispatch only')
    # A shared constant-pool entry can be used at several instructions. Verify
    # the full receiver set at each instruction before sharing the adapter.
    grouped = {}
    retained = {}
    for row in request['dispatch_sources']:
        key = row['caller'], row['PC'], row['site'], row['table']
        group = grouped.setdefault(key, {})
        require(row['status'] in ('selected', 'retained') and row['UID'] not in group,
                'Unresolved or duplicate class receiver group')
        if row['status'] == 'retained':
            retained.setdefault(key, set()).add(row['UID'])
        group[row['UID']] = row['receivers']
    sites = []
    for site in request['virtual_sites']:
        key = site['caller'], site['PC'], site['site'], site['table']
        groups = grouped.pop(key, None)
        pending = retained.get(key, set())
        require(groups and not site.get('inherited') and site['table_selected']
                and (not pending or (site['site_selected']
                     and all(f'boom_m{uid}' in retained_diagnostics for uid in pending))),
                'Unverified receiver on a retained class table')
        sites.append(dict(site, groups=groups, retained=pending))
    require(not grouped, 'Unmatched class receiver groups')
    entries = sorted({site['site'] for site in sites if not site['site_selected']})
    # A constructor already referenced by Java bytecode can have a regular
    # method diagnostic instead of a pending reflection entry. Check both
    # sources before retiring any such symbol.
    ordinary_ctors = set()
    if constructor_model is not None:
        require(constructor_model['verified'] and constructor_model['diagnostic_only']
                and constructor_model['provided_Java_methods'] == 0, 'Unverified constructor model')
        rows = _index(constructor_model['rows'], 'UID')
        require(all(row['symbol'] == f'boom_m{uid}' for uid, row in rows.items()),
                'Invalid constructor model symbol')
        retired = _index(constructors['retired'], 'UID')
        for method in methods:
            uid = method['UID']
            if method['name'] != '<init>':
                require(uid not in rows, 'Ordinary method in constructor model')
            elif uid in rows:
                require(retired.get(uid) == rows[uid], 'Missing pending constructor')
            else:
                ordinary_ctors.add(uid)
    return _with_constructor_dispatch(parent, request, methods, procedures, ordinary, constructors,
                                      read, sources, machine, 182, entries, sites, ordinary_ctors)


def _with_constructor_dispatch(parent, request, methods, procedures, ordinary, constructors,
                               read, sources, machine, opcode, entries, sites, ordinary_ctors=frozenset()):
    callers = _index(methods, 'UID')
    units = _index(machine['units'], 'UID')
    interface = opcode == 185
    kind = 'interface-dispatch' if interface else 'virtual-dispatch'
    required = set(entries)
    require(machine['verified'] and machine['complete_COFF_equal'] and not machine['linked']
            and not machine['executed'] and machine['original_methods'] == methods
            and callers.keys() == units.keys() and not machine['diagnostic_imports']
            and required and len(entries) == len(required) and required == set(machine['absent_imports'])
            and not request['pending_interface_targets']
            and not request['execution_inferred'], 'Incomplete constructor and dispatch batch')
    pending = {uid for uid, method in callers.items() if method['name'] == '<init>'}
    expected = {f'boom_m{uid}' for uid in callers}
    require(pending and pending < callers.keys() and expected == set(machine['diagnostic_replacements_required']),
            'Expected both method and constructor replacements')
    dispatch = {}
    direct = {}
    for edge in request['calls']:
        uid, pc = edge['caller'], edge['PC']
        key = uid, pc
        require(uid in callers and key not in dispatch and key not in direct, 'Unexpected caller or repeated PC')
        if edge['kind'] == kind:
            require(edge['opcode'] == opcode and edge['member']['interface'] is interface,
                    'Wrong invocation kind')
            dispatch[key] = edge
            continue
        if not interface and edge['opcode'] == 184:
            name = f"boom_m{edge['target']}"
            require(edge['kind'] == 'selected' and not edge['member']['interface']
                    and edge['member']['name'] not in ('<init>', '<clinit>')
                    and name in units[uid]['imports'] and name in machine['available_imports'],
                    'Missing selected static call')
            direct[key] = name
            continue
        require(edge['opcode'] == 183 and edge['member']['name'] == '<init>' and not edge['member']['interface']
                and edge['kind'] in ('original-code', 'selected'), 'Expected an original constructor call')
        target = edge['target']
        name = f'boom_m{target}'
        require(name in units[uid]['imports'] and
                (target in pending if edge['kind'] == 'original-code' else name in machine['available_imports']),
                'Unprovided constructor entry')
        direct[key] = name
    require({r['target'] for r in request['calls'] if r['kind'] == 'original-code'} == pending,
            'Constructor selection differs from original calls')
    for uid, method in callers.items():
        unit = units[uid]
        bindings = method['bindings']
        require(unit['complete_COFF_equal'] and unit['assembly']['digest']['sha256'] == method['assembly_SHA256']
                and all(b['kind'] == 'virtual_dispatch' and b['opcode'] == opcode for b in bindings)
                and {b['label'] for b in bindings} == {n for n in unit['imports'] if n.startswith('boom_batch_call_')},
                'Different dispatch binding or caller object')

    previous = read(parent)
    for site in sites:
        label = site['site']
        require(site['site_selected'] == (label in previous['selected_dispatch_sites']),
                f'Unexpected or missing dispatch entry {label}')
    retained_symbols = {f'boom_m{uid}' for site in sites for uid in site.get('retained', ())}
    if retained_symbols:
        require(retained_symbols <= set(previous[PATCH.DIAGNOSTICS])
                and retained_symbols.isdisjoint(machine['diagnostic_replacements_required'])
                and retained_symbols.isdisjoint(machine['available_imports']),
                'Retained diagnostic is missing, provided or replaced')
    current, combined = _selection(previous, parent, request, methods, procedures, ordinary, constructors,
                                   {uid for uid, _ in dispatch}, required if interface else set(),
                                   ordinary_ctors=ordinary_ctors)
    adapters = _add_dispatch(sources, current, methods, machine['units'], required, opcode)
    combined.update(adapters['ready']['procedures'])
    delta = PATCH.SOURCE.source_difference(previous, current)
    plans = _load('original-method-call-plan').replay(sources, request, methods, previous, current,
                                                       delta, machine, None)
    retained = _load('original-retained-invocations-linked')
    positions = {(uid, r['PC']): r for uid, rows in plans.items() for r in rows}
    require(positions.keys() == dispatch.keys() | direct.keys() and
            all(positions[key]['label'] == name for key, name in direct.items()),
            'Different original call destinations')
    for site in sites:
        key = site['caller'], site['PC']
        edge = dispatch.pop(key, None)
        name, table = site['site'], str(site['table'])
        row = current['selected_dispatch_sites'].get(name)
        target = previous['selected_dispatch_tables'].get(table)
        require(edge and positions[key]['label'] == name and site['member'] == edge['member']
                and site['table_selected']
                and row and row['table'] == site['table'] and not row['diagnostic']
                and target and target['interface'] is interface and not target['diagnostic']
                and target['resolved_method'] == row['resolved_method'],
                'Changed call entry or dispatch table')
        if not interface:
            require(edge['target'] == target['resolved_method']
                    and edge['defining_class'] == row['dispatch']['resolved_owner']
                    and all((str(uid) in previous['selected_methods']) == (uid not in site['retained'])
                            for uid in site['groups']),
                    'Different class declaration or receiver selection')
        retained.check_receivers(target, site['groups'], site['error_rows'])

    def position(row):
        return row['caller'], row['PC'], row['end_PC'], row['label']

    require(not dispatch and sorted(position(r) for r in positions.values() if r['label'] in required)
            == sorted(position(r) for r in adapters['unit']['positions']), 'Incomplete adapter coverage')
    REPLAY.verify(delta, methods, procedures, combined)
    patch = PATCH.create(parent, current, read=lambda ref: previous if ref == parent else read(ref))
    proof = dict(adapters=adapters, calls=[positions[k] for k in sorted(positions)], execution_inferred=False)
    if retained_symbols:
        proof.update(retained_diagnostics=sorted(retained_symbols), link_ready=False)
    return patch, proof


def _class_call(edge):
    if edge['opcode'] == 182:
        return edge['kind'] in ('virtual-dispatch', 'inherited-or-special-resolution', 'selected')
    # A constructor has no receiver table. retained.plan re-resolves its original
    # invokespecial and checks the selected Code and provider independently.
    return (edge['opcode'] == 183 and edge['kind'] == 'selected'
            and edge['member']['name'] == '<init>' and edge['member']['interface'] is False)


def create_with_virtuals(parent, request, methods, procedures, *, ordinary, read, sources, units, provided):
    """Reuse class dispatch tables alongside selected final methods and constructors."""
    sites = request['virtual_sites']
    require(sites and not request['verified_interface_calls'] and not request['required_interface_sites']
            and all(_class_call(edge) for edge in request['calls']),
            'Expected class invokevirtual calls or selected constructors')
    missing = {site['site'] for site in sites if not site['site_selected']}
    return _with_dispatch(parent, request, methods, procedures, ordinary, read, sources, units,
                          sites, missing, 182, provided)


def _with_dispatch(parent, request, methods, procedures, ordinary, read, sources, units,
                   calls, required, opcode, provided):
    retained = _load('original-retained-invocations-linked')
    callers = _index(methods, 'UID')
    machine = _index(units, 'UID')
    require(callers and callers.keys() == machine.keys() and request['calls']
            and not request['pending_interface_targets']
            and all(edge['caller'] in callers for edge in request['calls']),
            'Missing or unrelated dispatch caller')
    previous = read(parent)
    sites = previous['selected_dispatch_sites']
    require(required.isdisjoint(sites), 'Already selected dispatch entry')
    missing = set()
    classes = {}
    for uid, method in callers.items():
        unit = machine[uid]
        bindings = method['bindings']
        require(bindings and all(b['kind'] == 'virtual_dispatch' and b['opcode'] == opcode
                                 for b in bindings), 'Unexpected dispatch caller binding')
        names = {b['label'] for b in bindings}
        imports = {n for n in unit['imports'] if n.startswith('boom_batch_call_')}
        require(unit['complete_COFF_equal'] and names == imports,
                'Dispatch bindings differ from caller imports')
        missing.update(names - sites.keys())
        cls = sources.classes[method['Class']]
        require(cls['origin']['sha256'] == method['Class_SHA256']
                and cls['method_ids'][method['declared_slot']] == uid,
                'Original dispatch caller changed')
        classes[uid] = sources.raw(cls)
    require(missing == required, 'Requested dispatch entries differ from missing caller imports')
    for edge in request['calls']:
        uid = edge['caller']
        require(classes[uid].member(edge['constant']) == edge['member'],
                'Dispatch member differs from the original constant pool')
        if edge['kind'] == 'selected':
            require(f"boom_m{edge['target']}" in machine[uid]['imports'],
                    'Direct call missing from caller object')
    current, combined = _selection(previous, parent, request, methods, procedures, ordinary,
                                   dict(verified=True, retired=[]), callers.keys(),
                                   required if opcode == 185 else set())
    adapters = None
    if required:
        adapters = _add_dispatch(sources, current, methods, units, required, opcode)
        combined.update(adapters['ready']['procedures'])
    for call in calls:
        site = current['selected_dispatch_sites'].get(call['site'])
        table = previous['selected_dispatch_tables'].get(str(call['table']))
        require(site and table and not site['diagnostic'] and not table['diagnostic']
                and site['table'] == table['id'] == call['table'] and table['interface'] is (opcode == 185)
                and site['resolved_method'] == table['resolved_method'],
                'Missing or changed retained dispatch target')
    positions = retained.CALLS.qualify(methods, current, request['calls'], sources=sources)
    proof = retained.plan(sources, previous, current, request, methods, positions, provided)
    if adapters:
        expected = [(r['caller'], r['PC'], r['end_PC'], r['label'])
                    for r in positions if r['label'] in required]
        actual = [(r['caller'], r['PC'], r['end_PC'], r['label']) for r in adapters['unit']['positions']]
        require(sorted(expected) == sorted(actual), 'Different original dispatch positions')
        proof['adapters'] = adapters
    REPLAY.verify(PATCH.SOURCE.source_difference(previous, current), methods, procedures, combined)
    return PATCH.create(parent, current, read=lambda ref: previous if ref == parent else read(ref)), proof


def _add_dispatch(sources, current, methods, units, required, opcode):
    """Emit one adapter and read-only receiver constraints per new call site."""
    ready = _load('original-ready-batch')
    result = ready.prepare_adapters(sources, current, methods, units, sorted(required))
    selected = result['ready']
    require(selected and result['unit'] and not result['deferred_whole_sites']
            and not result['deferred_positions'] and not result['unselected_for_deferred'],
            'Dispatch adapter has unresolved receiver targets')
    additions = selected['additions']
    require(additions.keys() == {'selected_dispatch_sites', 'selected_dispatch_data_sha256',
                                 'selected_function_sha256'}
            and additions['selected_dispatch_sites'].keys() == required
            and additions['selected_dispatch_data_sha256'].keys() ==
            {'boom_batch_vconstraints_' + name for name in required}
            and selected['procedures'].keys() == additions['selected_function_sha256'].keys() == required
            and all(s['opcode'] == opcode and str(s['table']) in current['selected_dispatch_tables']
                    for s in additions['selected_dispatch_sites'].values()),
            'Expected only dispatch entries and constraints for retained tables')
    for key, rows in additions.items():
        require(current[key].keys().isdisjoint(rows), 'Existing dispatch selection changed')
        current[key] = {**current[key], **rows}
    return result


def _create(parent, request, methods, procedures, ordinary, constructors, read, bound_callers):
    previous = read(parent)
    selection, combined = _selection(previous, parent, request, methods, procedures,
                                     ordinary, constructors, bound_callers, set())
    delta = PATCH.SOURCE.source_difference(previous, selection)
    REPLAY.verify(delta, methods, procedures, combined)
    return PATCH.create(parent, selection, read=read)


def _selection(previous, parent, request, methods, procedures, ordinary, constructors, bound_callers, sites,
               *, new_virtual_targets=frozenset(), new_direct_targets=frozenset(), ordinary_ctors=frozenset()):
    require(request['verified'] and request['selection'] == parent and not request['dispatch_rows_pruned']
            and not request['deferred_UIDs'] and set(request['required_interface_sites']) == sites
            and not request['required_interface_tables'], 'Unresolved dispatch or different parent')
    states = _index(previous['selected_classes'], 'class_id')
    roots = _index(request['original_method_roots'], 'UID')
    replay = _index(methods, 'UID')
    require(roots and roots.keys() == replay.keys() == procedures.keys()
            and all(type(uid) is int and 0 <= uid <= 0xffffffff for uid in roots),
            'Expected exactly the requested original methods')
    require(ordinary['verified'] and constructors['verified'], 'Unverified diagnostic retirement')
    stubs = _index(ordinary['retired'], 'symbol')
    pending = _index(constructors['retired'], 'UID')
    # A new table or a call within this group can introduce a target with
    # no previous diagnostic. The caller verifies every edge and provider.
    fresh = new_virtual_targets | new_direct_targets
    require(new_virtual_targets.isdisjoint(new_direct_targets)
            and fresh <= roots.keys() and fresh.isdisjoint(pending)
            and ordinary_ctors.isdisjoint(pending.keys() | fresh)
            and pending.keys() | ordinary_ctors == {uid for uid, m in replay.items() if m['name'] == '<init>'}
            and set(stubs) == {f'boom_m{uid}' for uid in roots.keys() - pending.keys() - fresh},
            'Wrong retirement bank or incomplete replacements')
    selection = dict(previous)
    selected = selection['selected_methods'] = previous['selected_methods'].copy()
    hashes = selection['selected_function_sha256'] = previous['selected_function_sha256'].copy()
    exports = selection['exports'] = previous['exports'].copy()
    entries = selection['requested_method_roots'] = previous['requested_method_roots'].copy()
    missing = set(previous[PATCH.DIAGNOSTICS])
    require(set(stubs) <= missing and not any(f'boom_m{n}' in missing for n in pending.keys() | fresh),
            'Retired diagnostics are inconsistent with the parent')
    selection[PATCH.DIAGNOSTICS] = sorted(missing - stubs.keys())
    combined = {}
    for uid, original in roots.items():
        m = replay[uid]
        cid, symbol = m['Class'], f'boom_m{uid}'
        state = states.get(cid)
        require(state and not state.get('diagnostic') and cid == original['ClassID']
                and state['name'] == original['owner'] == original['Class']
                and state['source_sha256'] == original['origin']['sha256'] == m['Class_SHA256']
                and original['origin']['loader'] == original['loader']
                and all(not original['origin'].get(k) for k in ('generated', 'transformed')),
                'Unknown, changed or generated declaring class')
        require(not original['already_selected_Code'] and str(uid) not in selected
                and symbol not in exports and m['name'] != '<clinit>' and not m['access'] & 0x500
                and all(original[k] == m[k] for k in ('name', 'descriptor', 'access', 'Code_SHA256'))
                and (not m['bindings'] or uid in bound_callers)
                and not m['deferred_types'] and not m['original_handlers'],
                'Expected fresh direct Code without additional runtime data')
        if uid in pending:
            row = pending[uid]
            require(row['symbol'] == symbol and row['Class'] == cid and row['slot'] == m['declared_slot']
                    and row['descriptor'] == m['descriptor'] and row['original_Class_SHA256'] == m['Class_SHA256']
                    and row['original_Code_SHA256'] == m['Code_SHA256']
                    and row['Java_implementation_supplied'] is False and not m['access'] & 8,
                    'Pending constructor differs from original Code')
        elif uid not in fresh:
            require(not stubs[symbol]['ordinary_factory'], 'Expected an original method diagnostic')
            if uid in ordinary_ctors:
                require(not m['access'] & 8 and m['descriptor'].endswith(')V'),
                        'Invalid constructor in ordinary method diagnostics')
        pair = procedures[uid]
        require(set(pair) == {symbol, symbol + '_body'} and hashes.keys().isdisjoint(pair),
                'Missing method body or existing definition')
        selected[str(uid)] = dict(class_id=cid, name=m['name'], descriptor=m['descriptor'],
                                  source_sha256=m['Class_SHA256'], code_sha256=m['Code_SHA256'])
        entries.append(dict(loader=original['loader'], owner=original['owner'], name=m['name'],
                            descriptor=m['descriptor'], method=uid, symbol=symbol))
        exports.append(symbol)
        hashes.update({name: sha256(body.encode('ascii')).hexdigest() for name, body in pair.items()})
        combined.update(pair)
    return selection, combined

"""Build a compact selection for original calls with existing class states.

The caller supplies verified Class/Code replays and assembled entry/body
procedures. This path handles ordinary diagnostic entries and pending
constructors together. New interface entries can reuse complete existing tables.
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
    """Bind each invocation and prepare any missing entries for retained tables."""
    retained = _load('original-retained-invocations-linked')
    callers = _index(methods, 'UID')
    machine = _index(units, 'UID')
    require(callers and callers.keys() == machine.keys() and request['calls']
            and not request['pending_interface_targets'] and not request['virtual_sites']
            and all(edge['kind'] == 'interface-dispatch' and edge['caller'] in callers
                    for edge in request['calls']), 'Expected only interface calls')
    previous = read(parent)
    required = set(request['required_interface_sites'])
    sites = previous['selected_dispatch_sites']
    require(len(required) == len(request['required_interface_sites']) and required.isdisjoint(sites),
            'Repeated or already selected interface entry')
    missing = set()
    classes = {}
    for uid, method in callers.items():
        unit = machine[uid]
        bindings = method['bindings']
        require(bindings and all(b['kind'] == 'virtual_dispatch' and b['opcode'] == 185
                                 for b in bindings), 'Unexpected interface caller binding')
        names = {b['label'] for b in bindings}
        imports = {n for n in unit['imports'] if n.startswith('boom_batch_call_')}
        require(unit['complete_COFF_equal'] and names == imports,
                'Interface bindings differ from caller imports')
        missing.update(names - sites.keys())
        cls = sources.classes[method['Class']]
        require(cls['origin']['sha256'] == method['Class_SHA256']
                and cls['method_ids'][method['declared_slot']] == uid,
                'Original interface caller changed')
        classes[uid] = sources.raw(cls)
    require(missing == required, 'Requested interface entries differ from missing caller imports')
    for edge in request['calls']:
        require(classes[edge['caller']].member(edge['constant']) == edge['member'],
                'Interface member differs from the original constant pool')
    current, combined = _selection(previous, parent, request, methods, procedures, ordinary,
                                   dict(verified=True, retired=[]), callers.keys(), required)
    adapters = None
    if required:
        adapters = _add_interfaces(sources, current, methods, units, required)
        combined.update(adapters['ready']['procedures'])
    for call in request['verified_interface_calls']:
        site = current['selected_dispatch_sites'].get(call['site'])
        table = previous['selected_dispatch_tables'].get(str(call['table']))
        require(site and table and not site['diagnostic'] and not table['diagnostic']
                and site['table'] == table['id'] == call['table'] and table['interface'] is True
                and site['resolved_method'] == table['resolved_method'],
                'Missing or changed retained interface target')
    positions = retained.CALLS.qualify(methods, current, request['calls'])
    proof = retained.plan(sources, previous, current, request, methods, positions, set())
    if adapters:
        expected = [(r['caller'], r['PC'], r['end_PC'], r['label'])
                    for r in positions if r['label'] in required]
        actual = [(r['caller'], r['PC'], r['end_PC'], r['label']) for r in adapters['unit']['positions']]
        require(sorted(expected) == sorted(actual), 'Different original interface positions')
        proof['adapters'] = adapters
    REPLAY.verify(PATCH.SOURCE.source_difference(previous, current), methods, procedures, combined)
    return PATCH.create(parent, current, read=lambda ref: previous if ref == parent else read(ref)), proof


def _add_interfaces(sources, current, methods, units, required):
    """Emit one adapter and read-only receiver constraints per new call site."""
    ready = _load('original-ready-batch')
    result = ready.prepare_adapters(sources, current, methods, units, sorted(required))
    selected = result['ready']
    require(selected and result['unit'] and not result['deferred_whole_sites']
            and not result['deferred_positions'] and not result['unselected_for_deferred'],
            'Interface adapter has unresolved receiver targets')
    additions = selected['additions']
    require(additions.keys() == {'selected_dispatch_sites', 'selected_dispatch_data_sha256',
                                 'selected_function_sha256'}
            and additions['selected_dispatch_sites'].keys() == required
            and additions['selected_dispatch_data_sha256'].keys() ==
            {'boom_batch_vconstraints_' + name for name in required}
            and selected['procedures'].keys() == additions['selected_function_sha256'].keys() == required
            and all(s['opcode'] == 185 and str(s['table']) in current['selected_dispatch_tables']
                    for s in additions['selected_dispatch_sites'].values()),
            'Expected only interface entries and constraints for retained tables')
    for key, rows in additions.items():
        require(current[key].keys().isdisjoint(rows), 'Existing interface selection changed')
        current[key] = {**current[key], **rows}
    return result


def _create(parent, request, methods, procedures, ordinary, constructors, read, bound_callers):
    previous = read(parent)
    selection, combined = _selection(previous, parent, request, methods, procedures,
                                     ordinary, constructors, bound_callers, set())
    delta = PATCH.SOURCE.source_difference(previous, selection)
    REPLAY.verify(delta, methods, procedures, combined)
    return PATCH.create(parent, selection, read=read)


def _selection(previous, parent, request, methods, procedures, ordinary, constructors, bound_callers, sites):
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
    require(set(pending) == {uid for uid, m in replay.items() if m['name'] == '<init>'}
            and set(stubs) == {f'boom_m{uid}' for uid in roots.keys() - pending.keys()},
            'Wrong retirement bank or incomplete replacements')
    selection = dict(previous)
    selected = selection['selected_methods'] = previous['selected_methods'].copy()
    hashes = selection['selected_function_sha256'] = previous['selected_function_sha256'].copy()
    exports = selection['exports'] = previous['exports'].copy()
    entries = selection['requested_method_roots'] = previous['requested_method_roots'].copy()
    missing = set(previous[PATCH.DIAGNOSTICS])
    require(set(stubs) <= missing and not any(f'boom_m{n}' in missing for n in pending),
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
        else:
            require(not stubs[symbol]['ordinary_factory'], 'Expected an original method diagnostic')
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

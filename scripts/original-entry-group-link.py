"""Join disjoint original Code batches from separate stops of one native image.

The caller supplies a digest-checking reader. Keep the source of each batch
intact and reject any change in the imports that still need call adapters.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('stop_groups', Path(__file__).with_name('original-entry-observation-groups.py'))
OBS = module_from_spec(_spec)
_spec.loader.exec_module(OBS)


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _index(rows, field):
    indexed = {r[field]: r for r in rows}
    _require(indexed and len(indexed) == len(rows)
             and all(type(i) is int and i >= 0 for i in indexed), 'Invalid or repeated method ID')
    return indexed


def _methods(request, replay, machine):
    roots = _index(request['original_method_roots'], 'UID')
    requests = _index(request['compiler_requests'], 'method_id')
    methods = _index(replay['original_methods'], 'UID')
    units = _index(machine['units'], 'UID')
    _require(roots.keys() == requests.keys() == methods.keys() == units.keys()
             and list(roots) == request['direct_method_ids']
             and len(roots) == machine['assembly_emitted'], 'Partial method group')
    _require(all(c['caller'] in roots for c in request['calls']), 'Unrelated call')
    for uid, root in roots.items():
        cr, m, unit = requests[uid], methods[uid], units[uid]
        code = bytes.fromhex(m['Code_hex'])
        _require(code and len(code) == root['Code_length']
                 and root['ClassID'] == m['Class'] == cr['class_id']
                 and root['origin']['sha256'] == m['Class_SHA256'] == cr['class_sha256']
                 and sha256(code).hexdigest() == root['Code_SHA256'] == m['Code_SHA256'] == cr['code_sha256']
                 and all(root[k] == m[k] == cr[k] for k in ('name', 'descriptor'))
                 and not m['deferred_types'] and not root['already_selected_Code'], 'Different original Code')
        _require(unit['complete_COFF_equal']
                 and unit['assembly']['digest']['sha256'] == unit['canonical_assembly']['digest']['sha256']
                 == m['assembly_SHA256'] and 'boom_m' + str(uid) in unit['exports'], 'Unverified method pair')
    _require(sum(len(m['emitted_PCs']) for m in methods.values()) == machine['original_PCs']
             and sum(r['Code_length'] for r in roots.values()) == machine['Code_bytes'], 'Incomplete Code totals')
    return methods, units


def join(parts, read):
    """Collect fully replayed direct method groups before selection and linking."""
    _require(len(parts) >= 2, 'Multiple observations required')
    methods, units, observations, status = {}, {}, {}, {}
    expected_groups, inputs, stops = [], [], []
    fields = ('original_method_roots', 'compiler_requests', 'direct_method_ids', 'calls',
              'virtual_sites', 'verified_interface_calls', 'dispatch_sources')
    request = {k: [] for k in fields}
    image = None
    exports, replacements = set(), set()
    for plan_ref, replay_ref, machine_ref in parts:
        plan, replay, machine = map(read, (plan_ref, replay_ref, machine_ref))
        stop = read(plan['stop'])
        key = plan['actual_build'], plan['actual_PE'], plan['selection'], replay['compiler']
        if image is None:
            image = key
        _require(image == key and all(key) and replay['plan'] == plan_ref
                 and machine['qualified_source'] == replay_ref and replay['observed_source'] == plan['stop']
                 and all(x['verified'] and (x['actual_build'], x['actual_PE']) == key[:2]
                         for x in (stop, plan, replay, machine)), 'Mixed build, compiler or source')
        _require(not any(x[k] for x in (plan, replay, machine)
                         for k in ('linked', 'executed', 'full_game_ready', 'actual_graph_installed'))
                 and not any(plan[k] for k in ('deferred_UIDs', 'dispatch_rows_pruned', 'additional_virtual_ids',
                                              'required_interface_tables', 'pending_interface_targets'))
                 and not replay['failed_methods'] and machine['complete_COFF_equal']
                 and not machine['diagnostic_imports'], 'Unqualified source or machine group')
        group = replay['observations']
        _require(group and group == stop['corroboration'] and plan['entry'] in group.values()
                 and observations.keys().isdisjoint(group), 'Missing or reused observations')
        for tag, ref in group.items():
            obs = read(ref)
            _require((obs['actual_build'], obs['actual_PE']) == image[:2]
                     and obs['first_diagnostic_row'] == stop['diagnostic']['row'], 'Different observed stop')
            observations[tag] = obs
        expected_groups.append(list(group))
        stops.append(plan['stop'])
        batch, paired = _methods(plan, replay, machine)
        _require(stop['target']['UID'] in batch and methods.keys().isdisjoint(batch), 'Unrelated or overlapping roots')
        methods.update(batch)
        units.update(paired)
        for field in fields:
            request[field].extend(plan[field])
        for unit in paired.values():
            _require(exports.isdisjoint(unit['exports']), 'Duplicate public symbol')
            exports.update(unit['exports'])
        known, absent = set(machine['available_imports']), set(machine['absent_imports'])
        _require(known.isdisjoint(absent) and machine['all_imports_resolved'] == (not absent)
                 and known | absent == {s for u in paired.values() for s in u['imports']}, 'Inconsistent imports')
        for symbol in known | absent:
            _require(status.setdefault(symbol, symbol in known) == (symbol in known), 'Conflicting symbol ownership')
        retired = set(machine['diagnostic_replacements_required'])
        _require(retired <= {'boom_m' + str(i) for i in batch}, 'Unrelated diagnostic replacement')
        replacements.update(retired)
        inputs.extend([plan_ref, replay_ref, machine_ref, plan['stop'], *group.values()])
    _require(OBS.partition(observations) == expected_groups, 'Observation partition changed')
    _require(exports.isdisjoint(status), 'Import now provided by a peer')
    base = dict(verified=True, actual_build=image[0], actual_PE=image[1], components=parts, inputs=inputs,
                linked=False, executed=False, full_game_ready=False, actual_graph_installed=False)
    ids = sorted(methods)
    request.update(base, selection=image[2], stops=stops, deferred_UIDs=[], dispatch_rows_pruned=False)
    replay = dict(base, compiler=image[3], failed_methods=[], original_methods=[methods[i] for i in ids])
    machine = dict(base, complete_COFF_equal=True, assembly_emitted=len(ids), units=[units[i] for i in ids],
                   Code_bytes=sum(r['Code_length'] for r in request['original_method_roots']),
                   original_PCs=sum(len(m['emitted_PCs']) for m in methods.values()),
                   available_imports=sorted(s for s in status if status[s]),
                   absent_imports=sorted(s for s in status if not status[s]), diagnostic_imports=[],
                   diagnostic_replacements_required=sorted(replacements), all_imports_resolved=all(status.values()))
    return request, replay, machine

"""Complete a Main callback batch using the last full runtime component layout.

The initial prelink proof selects the newly translated Java bodies. Later
producers can replace existing tables but cannot introduce more code owners.
All objects must come from independently verified producers. This module plans
inputs only. The caller still verifies the native symbol closure and linked PE.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


_spec = spec_from_file_location('entry_guarded_inputs', Path(__file__).with_name('guarded-link-inputs.py'))
GUARD = module_from_spec(_spec)
_spec.loader.exec_module(GUARD)
require = GUARD.require
key = GUARD.SELECT.key
_patch = spec_from_file_location('entry_selection_patch', Path(__file__).with_name('original-selection-patch.py'))
PATCH = module_from_spec(_patch)
_patch.loader.exec_module(PATCH)


def _index(objects):
    result = {key(obj): i for i, obj in enumerate(objects)}
    require(len(result) == len(objects), 'Duplicate physical input')
    return result


def _current_roles(bank, updates):
    """Carry required slots through intervening method-only builds."""
    objects = bank['objects']
    require(bank['verified'] is True and objects, 'Missing prior runtime build')
    slots = _index(objects)
    roles = {}
    for unit in bank['changed_units']:
        if unit.get('previous') is None:
            # Already installed method and factory objects stay in the image.
            continue
        role = unit['role']
        slot = slots.get(key(unit['object']))
        require(slot is not None and slot < len(objects) - 1 and objects[slot] == unit['object']
                and slot not in roles and role not in roles.values(), 'Invalid runtime bank slot')
        roles[slot] = role
    require(roles, 'Empty runtime bank')

    for build in updates:
        after = build['objects']
        require(build['verified'] is True and len(after) >= len(objects) and after[-1] == objects[-1],
                'Unexpected runtime layout or stack helper')
        replaced, added = set(), []
        for unit in build['changed_units']:
            previous = unit.get('previous')
            if previous is None:
                added.append(unit['object'])
                continue
            slot = slots.get(key(previous))
            require(slot is not None and slot < len(objects) - 1 and slot not in replaced
                    and objects[slot] == previous and after[slot] == unit['object']
                    and (slot not in roles or roles[slot] == unit['role']),
                    'Runtime replacement changed owner or slot')
            replaced.add(slot)
        require(after[len(objects) - 1:-1] == added
                and replaced == {i for i, obj in enumerate(objects[:-1]) if obj != after[i]},
                'Undeclared object change in runtime history')
        objects, slots = after, _index(after)
    return objects, {role: objects[i] for i, role in roles.items()}


def _verify_report(report, parent, pe, namespace, selection):
    require(report['verified'] is True and report['actual_parent'] == parent
            and report['actual_PE'] == pe and report['namespace'] == namespace
            and report.get('selection', selection) == selection and report['units']
            and report['linked'] is False and report['executed'] is False,
            'Component proof belongs to a different Main batch')


def _initializer_selection(dispatch, prepared, selection, read):
    """Reuse table projections across a patch retiring just the generated initializer sites."""
    owners, source, machine = dispatch
    previous = source['selected']
    require(read is not None and machine['selection'] == previous and read(machine['source']) == source
            and owners['source'] == source['receiver_source'] and owners['normal'] == source['metadata'],
            'Unbound initializer dispatch evidence')
    emission = read(source['receiver_source'])
    batch = emission['initializer_batch']
    parent, pe = prepared['actual_parent'], prepared['actual_PE']
    require(emission['actual_parent'] == batch['actual_build'] == parent
            and emission['actual_PE'] == batch['actual_PE'] == pe
            and emission['namespace'] == prepared['namespace'] and emission['selection'] == previous
            and all(r['verified'] is True and r['linked'] is False and r['executed'] is False
                    for r in (emission, batch)) and not batch['original_method_roots']
            and not batch['compiler_requests'] and batch['execution_inferred'] is False,
            'Different initializer batch or original roots')

    plan = source['linked_plan']
    sites = {s['label']: s for s in plan['sites']}
    records = [read(ref) for ref in emission['records']]
    receivers = {r['contract']['binding_label']: r for r in records}
    require(sites and sites.keys() == receivers.keys()
            and len(sites) == len(plan['sites']) == len(records) == len(batch['factories'])
            and sorted(r['type_id'] for r in records) == sorted(plan['receivers'])
            and len(set(plan['receivers'])) == len(records), 'Different initializer receivers')
    for entry in batch['factories']:
        contract, diagnostic = entry['contract'], entry['diagnostic']
        label = contract['binding_label']
        record = receivers.pop(label, None)
        caller = entry['callback_method']['UID']
        instruction = contract['source_instruction']
        pc = instruction['pc']
        host, constant = contract['host']['class_id'], contract['constant']
        require(record is not None and record['contract'] == contract
                and instruction['method'] == caller and label == diagnostic['canonical_symbol']
                and diagnostic['DWORDs'] == [diagnostic['row'], 3, host, caller, constant, 186],
                'Different initializer callback')
        factory = record['methods'][1]['id']
        require(sites[label] == dict(label=label, caller=caller, PC=pc, end_PC=pc + 5, factory=factory)
                and label in prepared['exported']
                and prepared['exported'][label] == prepared['exported'].get('boom_m' + str(factory)),
                'Unbound initializer site or factory')

    patch = read(selection)
    require(patch['previous_source'] == previous and not patch['additions'] and not patch['classes']
            and not any(patch['tails'].values()) and not patch['pending']
            and patch['retired'] == sorted(sites), 'Expected only initializer diagnostic retirements')
    # Restore also checks that the labels existed, and verifies the full selection digest.
    PATCH.restore(patch, read=read)
    return previous


def _dispatch_slots(dispatch, objects, required, early, parent, pe, selection):
    """Admit data tables outside the main runtime bank using their current physical owners."""
    owners, source, machine = dispatch
    require(owners['verified'] and owners['actual_build'] == parent and owners['actual_PE'] == pe
            and source['selected'] == selection and machine['selection'] == selection
            and all(r['verified'] and r['actual_parent'] == parent and r['actual_PE'] == pe
                    and r['linked'] is False and r['executed'] is False for r in (source, machine)),
            'Dispatch evidence belongs to another build')
    require(all(machine[k] is True for k in ('all_original_prefixes_equal',
                'all_original_prefix_relocations_equal', 'all_new_receivers_matched',
                'all_new_targets_matched')), 'Incomplete dispatch row verification')
    auxiliary = machine['auxiliary']
    parts = [p for p in source['parts'] if 'machine' in p]
    require(auxiliary and auxiliary == [p['machine'] for p in parts],
            'Different auxiliary dispatch objects')
    changed = [r for p in source['parts'] for r in p['changes']]
    seen = {r['id'] for r in changed}
    require(len(seen) == len(changed) and sorted(seen) == machine['tables']
            and sum(r['old_rows'] for r in changed) == machine['old_rows']
            and sum(r['new_rows'] - r['old_rows'] for r in changed) == machine['added_rows'],
            'Inconsistent dispatch table coverage')
    result = {}
    for part in parts:
        unit, previous = part['machine'], part['unit']
        name, old = unit['role'], previous['object']
        require(name == previous['role'] and name not in required and name not in result
                and old not in required.values() and old in objects[:-1] and unit['previous'] == old
                and unit in early and unit['object'] not in objects and unit['complete_COFF_equal'] is True
                and part['proof']['exact_complete_source_inverse'] is True
                and part['proof']['replaced_object'] == old and part['changes'],
                'Wrong auxiliary dispatch predecessor')
        for row in part['changes']:
            label = 'boom_batch_vtable' + str(row['id'])
            receivers = row['appended_receiver_types']
            require(owners['owners'].get(label) == old
                    and owners['tables'][label]['resolved_method'] == row['resolved_method']
                    and receivers and receivers == sorted(set(receivers))
                    and row['new_rows'] == row['old_rows'] + len(receivers),
                    'Wrong auxiliary table owner or receiver range')
        required[name] = old
        result[name] = unit['object']
    return result


def compose(bank, updates, guard, prepared, provisional, reports, *, parent, pe, namespace, selection, runtime,
            trace_symbols=(), dispatch=None, read=None):
    """Resolve all physical slots in one pass without hard-coded role counts or IDs."""
    objects, required = _current_roles(bank, updates)
    require(guard['objects'] == objects, 'Runtime history does not reach the guarded parent')
    _verify_report(prepared, parent, pe, namespace, selection)
    require(not prepared['missing'] and not prepared['duplicates'] and prepared['owners'],
            'Incomplete provisional symbol ownership')
    additions = provisional['selection']['added_roles']
    early = prepared['units']
    replay = GUARD.compose(guard, early, required_roles={r['role'] for r in early}, additions=additions)
    require(replay == provisional, 'Provisional link inputs changed')
    # A table outside the runtime bank only needs rebuilding when it gains receivers.
    for name, installed in bank.get('auxiliary_dispatch', {}).items():
        require(required.pop(name, None) == installed and installed in objects[:-1],
                'Installed auxiliary dispatch slot changed')
    projected = selection
    if dispatch is not None and dispatch[1]['selected'] != selection:
        projected = _initializer_selection(dispatch, prepared, selection, read)
    auxiliary = {} if dispatch is None else _dispatch_slots(
        dispatch, objects, required, early, parent, pe, projected)

    units = {}
    for group in [prepared, *reports]:
        if group is not prepared:
            _verify_report(group, parent, pe, namespace, selection)
        for row in group['units']:
            role = row['role']
            require(role not in units and row.get('complete_COFF_equal') is True,
                    'Duplicate or unqualified component: ' + role)
            if row.get('previous') is None:
                require(group is prepared and role in additions and role not in required,
                        'Unexpected new code owner: ' + role)
            else:
                require(row['previous'] == required.get(role), 'Wrong runtime predecessor: ' + role)
            if role == 'ConstantPool-ROM':
                require(row['object']['digest'] == row['object_digest']
                        and row.get('complete_byte_stream_digest_equal') is True,
                        'Constant pool differs from the verified byte stream')
            units[role] = row
    missing = required.keys() - units.keys()
    require(not missing, 'Missing runtime components: ' + ', '.join(sorted(missing)))
    plan = GUARD.compose(guard, list(units.values()), required_roles=set(required).union(additions),
                         additions=additions)
    require(plan['sites'] == provisional['sites'], 'Late runtime components changed the guard total')

    # Rebind existing imports by physical slot. The subsequent symbol pass must
    # verify that each replacement actually provides every required definition.
    positions = _index(provisional['objects'])
    owners, imports = {}, {}
    requests = set(prepared['imports']).union(prepared['exported'])
    # The original caller plan can require symbols that the added objects never
    # import, including an enclosing <clinit> body with no separate entry.
    traced = set(trace_symbols)
    required_symbols = requests | traced
    require(required_symbols <= prepared['owners'].keys()
            and set(prepared['runtime']) <= set(prepared['imports']) - set(prepared['exported']),
            'Provisional ownership coverage changed')
    for name in prepared['owners'].keys() - requests:
        method = name.removesuffix('_body')
        if name in traced and (method == name or method not in required_symbols):
            continue
        # A retained Java entry and its guarded implementation must still
        # resolve to the same object, including when both are trace symbols.
        require(method != name and method.startswith('boom_m') and method[6:].isdecimal()
                and method in required_symbols and method not in prepared['runtime']
                and prepared['owners'][method] == prepared['owners'][name],
                'Invalid retained method body owner')
    for name, matches in prepared['owners'].items():
        require(isinstance(matches, list) and len(matches) == 1, 'Expected exactly one symbol owner')
        owner = matches[0]
        if name in prepared['runtime']:
            binding = prepared['runtime'][name]
            prior = binding['prior_import']
            require(owner == runtime and key(owner) not in positions and binding['export'] > 0
                    and prior['module'] == 'boom-runtime.dll' and prior['iat'] and prior['thunk'],
                    'Different assembly runtime binding')
            imports[name] = binding
            continue
        slot = positions.get(key(owner))
        require(slot is not None and provisional['objects'][slot] == owner,
                'Symbol owner absent from provisional inputs')
        if name in prepared['exported']:
            require(prepared['exported'][name] == owner, 'Changed provisional export owner')
        owners[name] = plan['objects'][slot]
    result = dict(slots=plan, owners=owners, runtime=imports, units=units, added=list(additions))
    if auxiliary:
        result['auxiliary_dispatch'] = auxiliary
    return result

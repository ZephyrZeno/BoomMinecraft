"""Verify ThreadLocal bridges, allocations, side effects and synchronized entry points in one image."""
import importlib.util
from pathlib import Path
import struct


def _load(name):
    spec = importlib.util.spec_from_file_location('initializers_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ENTRIES = _load('original-dispatch-entries-linked')
BRIDGES = _load('original-virtual-bridge-linked')
CALLS = _load('original-dispatch-callers-linked')
STEPS = _load('original-method-steps-linked')
require = CALLS.require


def plan(family, replay, selection, qualified):
    """Derive the call order from each original bridge and its typed implementation."""
    require(family['verified'] and not family['execution_inferred'] and not family['dispatch_rows_pruned']
            and not selection['dispatch_rows_pruned'] and replay['verified'] and not replay['failed_methods'],
            'Complete original initializer input required')
    selected = selection['selected_methods']
    methods = {m['UID']: m for m in replay['original_methods']}
    edges = {(e['caller'], e['PC']): e for e in family['calls']}
    virtual = {(s['caller'], s['PC']): s for s in qualified}
    require(len(methods) == len(replay['original_methods']) == len(family['pairs']) * 2
            and len(edges) == len(family['calls']) and len(virtual) == len(qualified)
            and len(virtual) == len(family['virtual_sites'])
            and (not qualified or CALLS.qualify(replay['original_methods'], selection, family['calls']) == qualified),
            'Changed initializer invocations')
    incoming = family['incoming_site']
    label = incoming['label']
    require(selection['selected_dispatch_sites'][label] == incoming
            and family['incoming_call']['label'] == label, 'Different ThreadLocal adapter')
    sites, tables = {label: incoming}, {}
    incoming_table = selection['selected_dispatch_tables'][str(incoming['table'])]
    steps, allocations = {}, {}

    def direct(uid, pc, target, opcode):
        edge = edges.pop((uid, pc), None)
        require(edge and edge['opcode'] == opcode and edge['target'] == target
                and edge['kind'] == ('original-code' if target in methods else 'selected')
                and edge['defining_class'] == selected[str(target)]['class_id']
                and (edge['member']['name'], edge['member']['descriptor']) ==
                (selected[str(target)]['name'], selected[str(target)]['descriptor']),
                'Wrong initializer dependency')
        return dict(caller=uid, PC=pc, end_PC=pc + 3, label=f'boom_m{target}')

    for pair in family['pairs']:
        bridge, typed = pair['bridge'], pair['implementation']
        uid, impl, receiver = bridge['UID'], typed['UID'], bridge['ClassID']
        require(receiver == typed['ClassID'] and uid != impl and {uid, impl}.isdisjoint(steps)
                and [r for r in incoming_table['rows'] if r['receiver'] == receiver]
                == [dict(receiver=receiver, target=uid, error=0)], 'Missing or ambiguous bridge receiver')
        for row in (bridge, typed):
            method = methods[row['UID']]
            require(method['Class'] == receiver and method['Code_SHA256'] == row['Code_SHA256']
                    and method['Class_SHA256'] == row['origin']['sha256'] and method['access'] == row['access']
                    and method['name'] == row['name'] == 'initialValue' and method['descriptor'] == row['descriptor']
                    and selected[str(row['UID'])]['class_id'] == receiver, 'Different initializer declaration')
        steps[uid] = [direct(uid, 1, impl, 182)]
        ctor = pair['constructor']
        require(selected[str(ctor)]['name'] == '<init>', 'Expected original allocation constructor')
        allocations[impl] = selected[str(ctor)]['class_id']
        steps[impl] = [dict(caller=impl, PC=0, end_PC=3, label=symbol)
                       for symbol in ('boom_class_ensure32', 'boom_object_new')]
        steps[impl].append(direct(impl, pair['constructor_PC'], ctor, 183))
        if pair['virtual_PC'] is not None:
            key = impl, pair['virtual_PC']
            edge, call = edges.pop(key, None), virtual.pop(key, None)
            require(edge and call and edge['kind'] == 'virtual-dispatch' and edge['opcode'] == 182,
                    'Missing virtual action after construction')
            steps[impl].append(call)
            sites[call['label']] = selection['selected_dispatch_sites'][call['label']]
    require(steps.keys() == methods.keys() and not edges and not virtual, 'Unaccounted initializer call')
    for site in sites.values():
        key = str(site['table'])
        tables[key] = selection['selected_dispatch_tables'][key]
    return dict(steps=steps, allocations=allocations, sites=sites, tables=tables,
                incoming=family['incoming_call'], execution_inferred=False)


def allocation_references(image, symbols, calls, cid):
    """Check the RIP-relative class and layout addresses passed to the two allocation helpers."""
    for call, helper, prefix, register, context in (
            (calls[0], 'boom_class_ensure32', 'boom_class', 0x0d, b'\x48\x8b\x54\x24'),
            (calls[1], 'boom_object_new', 'boom_layout', 0x15, b'\x4c\x8b\x44\x24')):
        address = call['call_RVA']
        code = image.at(address - 12, 12)
        require(call['PC'] == 0 and call['label'] == helper and code[:3] == bytes((0x48, 0x8d, register))
                and address - 5 + struct.unpack_from('<i', code, 3)[0] == symbols[prefix + str(cid)]
                and code[7:11] == context and code[11] == 48, 'Wrong allocation class, layout or context')


def verify(image, symbols, material, incoming_material, directory, selection, methods, assemblies, batch):
    """Check both sides of the retained invocation, including the monitor envelope."""
    selected = selection['selected_methods']
    dispatch = ENTRIES.TABLES.verify_linked(image, symbols, batch['tables'], batch['sites'])
    bridges = BRIDGES.verify(image, symbols, batch['sites'])
    incoming = CALLS.verify(image, symbols, incoming_material, [batch['incoming']])
    entries = ENTRIES.DIRECTORY.verify(image, symbols, directory, sorted(batch['steps']), selected)
    frames = {start for start, end, _ in material['runtime_functions'] if 0 < start < end}
    calls = []
    for entry in entries:
        uid = entry['UID']
        flags = directory['rows'][entry['index']][2]
        require(flags == methods[uid]['access'] & 0x1dff, 'Method flags differ from source')
        entry['route'] = ENTRIES.instance_entry(image, symbols, uid, flags, frames)
        actual = STEPS.verify(image, symbols, material, methods[uid], assemblies[uid], batch['steps'][uid])
        if uid in batch['allocations']:
            allocation_references(image, symbols, actual, batch['allocations'][uid])
        calls.extend(actual)
    require(len({x['call_RVA'] for x in incoming + calls}) == len(calls) + 1, 'Overlapping calls')
    return dict(verified=True, calls=calls, entries=entries, incoming=incoming, dispatch=dispatch,
                bridges=bridges, new_ordinary_methods=sorted(batch['steps']), execution_inferred=False)

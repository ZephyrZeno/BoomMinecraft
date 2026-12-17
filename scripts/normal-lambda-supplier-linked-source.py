"""Bind generated supplier dispatch rows to the actual Win64 program."""
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path
import re
import struct


def require(ok, message):
    if not ok:
        raise ValueError(message)


def table_prefix(text, tid, rows):
    """Return the original header tail and exactly the declared receiver rows."""
    label = f'boom_batch_vtable{tid} DWORD 056445350h,1,'
    require(text.count('\n' + label) == 1, 'Expected one dispatch table definition')
    start = text.index('\n' + label) + 1
    header = label + str(rows) + ',0\n'
    require(text.startswith(header, start), 'Dispatch table length differs')
    start += len(header)
    marker = f'boom_batch_vrows{tid} LABEL BYTE\n'
    pos = text.index(marker, start) + len(marker)
    require(text.startswith(f' QWORD OFFSET boom_batch_vrows{tid},', start)
            and text.count('\n', start, pos) == 3, 'Expected contiguous receiver table')
    for _ in range(rows):
        require(text.startswith(' DWORD ', pos), 'Expected receiver and error')
        pos = text.index('\n', pos) + 1
        require(text.startswith(' QWORD ', pos), 'Expected original target or error address')
        pos = text.index('\n', pos) + 1
    require(not text.startswith(' DWORD ', pos), 'Undeclared receiver row')
    return text[start:pos]


def project(record, normal, changes, inherited, selection, before, after):
    plan = record['contract']
    return _project(record, normal, changes, inherited, selection, before, after,
                    (plan['implementation_member'], plan['boxing_member']))


def project_static_reference(record, normal, changes, inherited, selection, before, after):
    """Bind a zero-argument static reference factory to its exact selected Java body."""
    plan = record['contract']
    host, target = plan['host'], plan['implementation_member']
    handle = plan['implementation']
    result = plan['implementation_result']
    require(plan['rule'] == 'normal-lambda-static-reference-v1' and 'boxing_member' not in plan
            and plan['factory_descriptor'] == '()Ljava/util/function/Supplier;'
            and plan['sam_name'] == 'get' and plan['sam_descriptor'] == '()Ljava/lang/Object;'
            and plan['sam_result'] == 'Ljava/lang/Object;'
            and plan['captures'] == plan['sam_arguments'] == plan['implementation_arguments']
            == plan['instantiated_arguments'] == [] and record['layout']['fields'] == [],
            'Expected an uncaptured static reference Supplier')
    require(result == plan['instantiated_result'] and isinstance(result, str)
            and re.fullmatch(r'\[*(?:L[^.;\[\s]+;)|\[+[BCDFIJSZ]', result)
            and plan['instantiated_descriptor'] == handle['descriptor'] == target['descriptor'] == '()' + result
            and handle['reference_kind'] == 6 and handle['name'] == target['name']
            and handle['owner'] == target['owner'] == host['name'] and target['class_id'] == host['class_id']
            and target['access'] & 0x508 == 8 and target['name'] not in ('<init>', '<clinit>')
            and plan['binding_label'] == f"boom_batch_call_{host['class_id']}_{plan['constant']}_186",
            'Static implementation must match its original host and result type')
    uid = target['method']
    expected = dict(class_id=target['class_id'], name=target['name'], descriptor=target['descriptor'],
                    source_sha256=target['class_sha256'], code_sha256=target['code_sha256'])
    require(selection['selected_methods'].get(str(uid)) == expected
            and all(f'boom_m{uid}{suffix}' in selection['selected_function_sha256'] for suffix in ('', '_body')),
            'Missing or different original static implementation')
    require([(m['name'], m['descriptor']) for m in record['methods']] ==
            [('<init>', '()V'), ('$capture', plan['factory_descriptor']), ('get', plan['sam_descriptor'])],
            'Expected the exact generated constructor, factory and reference method')
    return _project(record, normal, changes, inherited, selection, before, after, (target,))


def project_private(record, normal, changes, inherited, selection, before, after):
    """An exact private reference result does not go through a boxing method."""
    spec = importlib.util.spec_from_file_location(
        'private_supplier_runtime', Path(__file__).with_name('normal-lambda-private-supplier-runtime.py'))
    runtime = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runtime)
    plan = record['contract']
    runtime.check(plan)
    require('boxing_member' not in plan, 'Unexpected boxing method in private reference Supplier')
    return _project(record, normal, changes, inherited, selection, before, after,
                    (plan['implementation_member'],))


def _project(record, normal, changes, inherited, selection, before, after, members):
    """Check the old prefixes and resolve every new target without using linker addresses."""
    cid = record['type_id']
    plan = record['contract']
    facts = normal['per_record'][str(cid)]
    require(facts['host_type_id'] == plan['host']['class_id']
            and facts['interface_type_id'] == plan['interface']['class_id']
            and plan['interface']['name'] == 'java/util/function/Supplier',
            'Supplier host and interface must match original type identities')
    sam = record['methods'][2]
    require((sam['name'], sam['descriptor']) == ('get', '()Ljava/lang/Object;'),
            'Expected erased Supplier.get method')
    interface = facts['SAM_original_UID']
    selected = selection['selected_dispatch_tables']
    expected = {int(k) for k, v in selected.items() if v['resolved_method'] == interface}
    seen, tables, inherited_targets = set(), [], []
    for row in changes:
        tid, method = row['id'], row['resolved_method']
        require(tid not in seen and selected[str(tid)]['id'] == tid
                and selected[str(tid)]['resolved_method'] == method
                and row['appended_receiver_types'] == [cid] and row['new_rows'] == row['old_rows'] + 1,
                'Each original table must gain exactly the new receiver')
        seen.add(tid)
        if method == interface:
            require(selected[str(tid)]['interface'], 'Original Supplier interface table required')
            target = sam['id']
        else:
            # Both invokevirtual and invokeinterface can resolve to an Object method.
            target = method
            inherited_targets.append((method, 'boom_m' + str(method)))
        old = table_prefix(before, tid, row['old_rows'])
        new = table_prefix(after, tid, row['new_rows'])
        require(new == old + f' DWORD {cid},0\n QWORD OFFSET boom_m{target}\n',
                'Retained dispatch bytes or generated target differ')
        tables.append(dict(id=tid, old_rows=row['old_rows'], new_rows=row['new_rows'],
                           method=method, target=target, prefix_sha256=hashlib.sha256(old.encode()).hexdigest()))
    require(expected and expected == {t['id'] for t in tables if t['method'] == interface},
            'Every selected Supplier.get table must include the new implementation')
    require(all(row['type_id'] == cid and row['host'] == facts['host_type_id']
                and row['CP'] == plan['constant'] and row['normal_entry_not_body']
                and row['selected_target']['UID'] == row['resolved_UID']
                and row['selected_target']['holder'] == record['object_constructor']['class_id']
                and row['selection']['kind'] == 'original-Object-superclass' for row in inherited)
            and Counter(inherited_targets) == Counter((row['resolved_UID'], row['entry']) for row in inherited),
            'Inherited dispatch targets must resolve to the original Object entries')
    sites = {}
    for label, site in selection['selected_dispatch_sites'].items():
        if site['table'] not in expected:
            continue
        require(site['label'] == label and site['opcode'] == 185 and site['resolved_method'] == interface
                and site['descriptor'] == sam['descriptor'] and site['dispatch']['interface']
                and site['dispatch']['resolved_owner'] == facts['interface_type_id'] and site['diagnostic'] is None,
                'Expected selected invokeinterface for the original Supplier')
        sites[label] = {k: site['dispatch'][k] for k in ('symbolic_owner', 'receiver_constraint')}
    require(sites, 'Selected Supplier call sites required')
    names = {f"boom_batch_vtable{t['id']}" for t in tables} | {f"boom_m{t['target']}" for t in tables}
    names.update('boom_batch_vconstraints_' + k for k in sites)
    names.update('boom_t' + str(v) for row in sites.values() for v in row.values())
    entries = {plan['binding_label'], 'boom_m' + str(record['methods'][1]['id']), 'boom_m' + str(sam['id'])}
    for member in members:
        name = 'boom_m' + str(member['method'])
        entries.update((name, name + '_body'))
    return dict(receiver=cid, method=sam['id'], interface=interface, tables=tables, sites=sites,
                symbols=sorted(names | entries), entries=sorted(entries))


def verify(image, symbols, plan):
    """Resolve pointers in the new image. Addresses from the prior link are never reused."""
    checked = []
    addresses = set()
    for entry in plan['entries']:
        address = symbols[entry]
        require(address > 0 and image.virtual_section(address, 1)['flags'] & 0x20000000,
                'Expected executable factory or method')
    for table in plan['tables']:
        start = symbols['boom_batch_vtable' + str(table['id'])]
        n = table['new_rows']
        require(start > 0 and start % 8 == 0 and start not in addresses
                and not image.virtual_section(start, 40 + n * 16)['flags'] & 0xa0000000,
                'Expected distinct read-only dispatch table')
        addresses.add(start)
        header = struct.unpack('<4IQ', image.at(start, 24))
        require(header == (0x56445350, 1, n, 0, image.base + start + 40), 'Incorrect dispatch row directory')
        at = start + 40 + 16 * (n - 1)
        expected = symbols['boom_m' + str(table['target'])]
        require(struct.unpack('<2IQ', image.at(at, 16)) == (plan['receiver'], 0, image.base + expected),
                'Wrong generated receiver, error or entry')
        checked.append(dict(table=table['id'], header_RVA=start, row_RVA=at, target_RVA=expected))
    for label, row in plan['sites'].items():
        at = symbols['boom_batch_vconstraints_' + label]
        require(at > 0 and at % 8 == 0 and at not in addresses
                and not image.virtual_section(at, 16)['flags'] & 0xa0000000,
                'Expected distinct read-only receiver constraints')
        addresses.add(at)
        wanted = tuple(image.base + symbols['boom_t' + str(row[key])]
                       for key in ('symbolic_owner', 'receiver_constraint'))
        require(struct.unpack('<2Q', image.at(at, 16)) == wanted, 'Wrong linked Supplier receiver constraints')
    return checked

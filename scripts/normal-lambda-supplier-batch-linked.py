"""Check a batch of Supplier receivers in source and linked Win64 dispatch tables."""
from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


S = _load('normal-lambda-nested-supplier-runtime')
L = _load('normal-lambda-supplier-linked-source')
require = L.require


def _receiver(record, normal, selection):
    plan = record['contract']
    S.check(plan)
    cid = record['type_id']
    host, cp, iface = plan['host']['class_id'], plan['constant'], plan['interface']
    facts = normal['per_record'][str(cid)]
    factory = plan['binding_label']
    require(facts['host_type_id'] == host and facts['interface_type_id'] == iface['class_id']
            and iface['name'] == S.STATIC.SUPPLIER and factory == f'boom_batch_call_{host}_{cp}_186',
            'Supplier identity differs from the original site')
    captures = plan['captures']
    prefix = '(' + ''.join(captures) + ')'
    require(plan['factory_descriptor'] == prefix + 'Ljava/util/function/Supplier;'
            and [f['descriptor'] for f in record['layout']['fields']] == captures,
            'Captured fields differ from the factory signature')
    methods = record['methods']
    require([(m['name'], m['descriptor']) for m in methods] ==
            [('<init>', prefix + 'V'), ('$capture', plan['factory_descriptor']), ('get', '()Ljava/lang/Object;')]
            and all(m['class_id'] == cid for m in methods), 'Wrong generated class or method order')
    target = plan['implementation_member']
    handle = plan['implementation']
    require(target['class_id'] == host and target['owner'] == plan['host']['name']
            and all(handle[k] == target[k] for k in ('descriptor', 'owner', 'name'))
            and target['descriptor'] == '()' + plan['implementation_result']
            and target['name'] not in ('<init>', '<clinit>'), 'Implementation differs from the original handle')
    if plan['rule'] == S.C.RULE:
        require(handle['reference_kind'] == 6 and target['access'] & 0x508 == 8
                and plan['instantiated_descriptor'] == target['descriptor'], 'Expected exact static implementation')
    S.M.selected_member(target, selection)
    originals = [target['method']]
    if 'boxing_member' in plan:
        S.LONG.selected_box(plan, selection)
        originals.append(plan['boxing_member']['method'])
    return dict(receiver=cid, interface=iface['class_id'], resolved=facts['SAM_original_UID'],
                host=host, constant=cp, factory=factory, method=methods[2]['id'],
                generated=[m['id'] for m in methods], originals=originals,
                superclass=record['object_constructor']['class_id'])


def project(records, normal, changes, inherited, selection, before, after):
    """Read each old table once and require its complete ordered receiver suffix."""
    receivers = [_receiver(g, normal, selection) for g in records]
    ids = [r['receiver'] for r in receivers]
    generated = [m for r in receivers for m in r['generated']]
    originals = {m for r in receivers for m in r['originals']}
    factories = {r['factory'] for r in receivers}
    require(ids and ids == sorted(set(ids)) and len(factories) == len(ids)
            and len(generated) == len(set(generated)) and not originals.intersection(generated),
            'Distinct ordered receiver types, factories and generated methods required')
    iface, method = receivers[0]['interface'], receivers[0]['resolved']
    require(all((r['interface'], r['resolved']) == (iface, method) for r in receivers),
            'Expected the same original Supplier.get declaration')
    selected = selection['selected_dispatch_tables']
    interface_tables = {int(k) for k, v in selected.items() if v['resolved_method'] == method}
    seen, tables, expected = set(), [], Counter()
    entries = factories | {f'boom_m{uid}{suffix}' for uid in set(generated) | originals for suffix in ('', '_body')}
    symbols = set(entries)
    for change in changes:
        tid, uid = change['id'], change['resolved_method']
        first, count = change['old_rows'], change['new_rows']
        row = selected.get(str(tid))
        require(row and row['id'] == tid and tid not in seen and row['resolved_method'] == uid
                and change['appended_receiver_types'] == ids and count == first + len(ids),
                'Unexpected table, row count or receiver order')
        seen.add(tid)
        old = L.table_prefix(before, tid, first)
        new = L.table_prefix(after, tid, count)
        if uid == method:
            require(row['interface'], 'Expected an interface call to Supplier.get')
            targets = [r['method'] for r in receivers]
        else:
            targets = [uid] * len(ids)
            for r in receivers:
                expected[(r['receiver'], r['host'], r['constant'], uid, r['superclass'])] += 1
        suffix = ''.join(f' DWORD {cid},0\n QWORD OFFSET boom_m{target}\n'
                         for cid, target in zip(ids, targets, strict=True))
        require(new == old + suffix, 'Changed receiver prefix or incorrect appended target')
        symbols.add(f'boom_batch_vtable{tid}')
        symbols.update(f'boom_m{target}' for target in targets)
        tables.append(dict(id=tid, old_rows=first, new_rows=count, method=uid, targets=targets,
                           prefix_sha256=sha256(old.encode()).hexdigest()))
    require(interface_tables and interface_tables <= seen, 'Missing selected Supplier.get table')
    actual = Counter()
    for proof in inherited:
        uid, target = proof['resolved_UID'], proof['selected_target']
        require(proof['normal_entry_not_body'] and target['UID'] == uid and proof['entry'] == f'boom_m{uid}'
                and proof['selection']['kind'] == 'original-Object-superclass', 'Unexpected inherited entry')
        actual[(proof['type_id'], proof['host'], proof['CP'], uid, target['holder'])] += 1
    require(actual == expected, 'Incomplete or duplicated inherited dispatch evidence')
    sites = {}
    for name, site in selection['selected_dispatch_sites'].items():
        if site['table'] not in interface_tables:
            continue
        dispatch = site['dispatch']
        require(site['label'] == name and site['opcode'] == 185 and site['resolved_method'] == method
                and site['descriptor'] == '()Ljava/lang/Object;' and site['diagnostic'] is None
                and dispatch['interface'] and dispatch['resolved_owner'] == iface,
                'Expected the selected original Supplier invokeinterface')
        sites[name] = {key: dispatch[key] for key in ('symbolic_owner', 'receiver_constraint')}
        symbols.add('boom_batch_vconstraints_' + name)
        symbols.update(f'boom_t{x}' for x in sites[name].values())
    require(sites, 'No selected Supplier.get callers')
    return dict(receivers=receivers, tables=tables, sites=sites, symbols=sorted(symbols), entries=sorted(entries))


def verify(image, symbols, plan):
    """Verify every appended row and the receiver constraints at relocated addresses."""
    addresses, checked = set(), []

    def readonly(name, size):
        at = symbols[name]
        require(at > 0 and at % 8 == 0 and at not in addresses
                and not image.virtual_section(at, size)['flags'] & 0xa0000000,
                'Expected distinct read-only dispatch data')
        addresses.add(at)
        return at

    for entry in plan['entries']:
        address = symbols[entry]
        require(address > 0 and image.virtual_section(address, 1)['flags'] & 0x20000000,
                'Expected an executable factory, method or body')
    receivers = plan['receivers']
    for table in plan['tables']:
        count, start = table['new_rows'], table['old_rows']
        require(count == start + len(receivers) and len(table['targets']) == len(receivers),
                'Incomplete dispatch row plan')
        at = readonly(f"boom_batch_vtable{table['id']}", 40 + count * 16)
        header = struct.unpack('<4IQ', image.at(at, 24))
        require(header == (0x56445350, 1, count, 0, image.base + at + 40), 'Wrong receiver table header')
        for i, (receiver, uid) in enumerate(zip(receivers, table['targets'], strict=True)):
            rva = at + 40 + (start + i) * 16
            expected = receiver['method'] if table['method'] == receiver['resolved'] else table['method']
            target = symbols[f'boom_m{uid}']
            require(uid == expected and target > 0 and image.virtual_section(target, 1)['flags'] & 0x20000000
                    and struct.unpack('<2IQ', image.at(rva, 16)) == (receiver['receiver'], 0, image.base + target),
                    'Wrong linked receiver, error or method address')
            checked.append(dict(table=table['id'], receiver=receiver['receiver'], header_RVA=at,
                                row_RVA=rva, target_RVA=target))
    for label, row in plan['sites'].items():
        at = readonly('boom_batch_vconstraints_' + label, 16)
        wanted = tuple(image.base + symbols['boom_t' + str(row[key])]
                       for key in ('symbolic_owner', 'receiver_constraint'))
        require(struct.unpack('<2Q', image.at(at, 16)) == wanted, 'Wrong linked Supplier receiver constraints')
    return checked

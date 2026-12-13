"""Verify captured Supplier layouts and virtual dispatch against the linked PE."""
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location(
    'bound_supplier_dispatch_rows', Path(__file__).with_name('normal-lambda-bound-supplier-tables.py'))
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
require = B.require


def project(records, dispatch, virtual, selection):
    """Match original call sites, the generated classes and the virtual receiver tables."""
    require(records and [g['type_id'] for g in records] == dispatch['receivers'],
            'All generated Supplier receivers required in order')
    interface = dispatch['interface']
    tables = {t['id'] for t in dispatch['tables'] if t['method'] == interface}
    interfaces = {r['contract']['interface']['class_id'] for r in records}
    require(tables and len(interfaces) == 1, 'One original Supplier class required')
    sites = {}
    for label, site in selection['selected_dispatch_sites'].items():
        if site['table'] not in tables:
            continue
        require(site['label'] == label and site['opcode'] == 185 and site['resolved_method'] == interface
                and site['descriptor'] == '()Ljava/lang/Object;' and site['dispatch']['interface']
                and site['dispatch']['resolved_owner'] in interfaces and site['diagnostic'] is None,
                'Original Supplier invokeinterface site required')
        sites[label] = [site['dispatch'][key] for key in ('symbolic_owner', 'receiver_constraint')]
    require(sites, 'No selected Supplier calls')
    names = {'boom_batch_vtable' + str(t['id']) for t in dispatch['tables']}
    names.update('boom_m' + str(row['target']) for t in dispatch['tables'] for row in t['appended'])
    names.update('boom_batch_vconstraints_' + label for label in sites)
    names.update('boom_t' + str(t) for pair in sites.values() for t in pair)
    declarations = {g['contract']['implementation_member']['method']: g['contract']['implementation_member']
                    for g in records}
    require([t['member']['uid'] for t in virtual] == sorted(declarations),
            'Exactly one virtual table per original declaration required')
    entries = {'boom_batch_virtual_invoke'}
    for table in virtual:
        member = table['member']
        uid = member['uid']
        require(member == dict(declarations[uid], uid=uid, interface=False)
                and table['label'] == f'boom_handle_vtable_{uid}_0'
                and table['invocation'] == f'boom_handle_invoke_{uid}_0'
                and table['array_target'] is None and table['array_error'] == 13,
                'Original protected receiver dispatch required')
        names.update([table['label'], 'boom_t' + str(member['class_id'])])
        entries.add(table['invocation'])
        for target in table['targets']:
            name = 'boom_m' + str(target['method'])
            entries.update([name, name + '_body'])
    layouts = []
    for g in records:
        cid = g['type_id']
        field, = g['layout']['fields']
        require(g['layout']['payload_bytes'] == field['storage_bytes'] == 8 and field['reference']
                and field['offset'] == 0 and g['layout']['reference_prefix'] == 1,
                'One captured object reference required')
        layouts.append(dict(receiver=cid, field=field['id']))
        names.update(['boom_layout' + str(cid), 'boom_class' + str(cid), 'boom_lambda_failure_root' + str(cid),
                      'boom_batch_field_record' + str(field['id'])])
        entries.add(g['contract']['binding_label'])
        entries.add('boom_field_map' + str(field['id']))
        for method in g['methods']:
            name = 'boom_m' + str(method['id'])
            entries.update([name, name + '_body'])
    names.add('boom_batch_field_records')
    return dict(dispatch=dispatch, sites=sites, virtual=virtual, layouts=layouts,
                entries=sorted(entries), symbols=sorted(names | entries))


def _readonly(image, at, length):
    require(at > 0 and at % 8 == 0 and not image.virtual_section(at, length)['flags'] & 0xa0000000,
            'Expected aligned read-only data')
    return image.at(at, length)


def verify_virtual(image, symbols, table):
    """Verify Dispatch40, all Row16 entries, and both receiver constraints."""
    at = symbols[table['label']]
    rows = table['rows']
    owners = [r['receiver'] for r in rows]
    require(owners and owners == sorted(set(owners)), 'Ordered distinct receiver list required')
    length = 40 + len(rows) * 16
    raw = _readonly(image, at, length + 16)
    require(struct.unpack_from('<4I2Q2I', raw) == (0x56445350, 1, len(rows), 0, image.base + at + 40, 0, 13, 0),
            'Invalid virtual table header or array error')
    host = image.base + symbols['boom_t' + str(table['member']['class_id'])]
    require(struct.unpack_from('<2Q', raw, length) == (host, host), 'Wrong protected receiver constraints')
    targets = {t['method'] for t in table['targets']}
    require(targets and targets == {r['target'] for r in rows if r['target'] is not None},
            'Complete virtual target list required')
    for index, row in enumerate(rows):
        uid = row['target']
        error = 14 if uid is None else 0
        address = 0 if uid is None else image.base + symbols['boom_m' + str(uid)]
        require(row['error'] == error and struct.unpack_from('<2IQ', raw, 40 + index * 16)
                == (row['receiver'], error, address), 'Wrong concrete entry or abstract error')
    return dict(start=at, size=length + 16, rows=len(rows), targets=len(targets))


def verify_layout(image, symbols, row):
    cid, fid = row['receiver'], row['field']
    layout = symbols['boom_layout' + str(cid)]
    require(struct.unpack('<IIQII', _readonly(image, layout, 24)) == (0x4f424a43, 2, 8, 1, 1),
            'Wrong captured object layout')
    field = symbols['boom_batch_field_record' + str(fid)]
    slot = symbols['boom_batch_field_records'] + 8 * fid
    require(struct.unpack('<Q', _readonly(image, slot, 8)) == (image.base + field,)
            and struct.unpack('<6IQ2I', _readonly(image, field, 40))
            == (0x464d4150, 1, 1, 8, 1, 0, image.base + field + 32, cid, 0),
            'Capture field does not resolve to its generated owner')
    cls = symbols['boom_class' + str(cid)]
    failure = symbols['boom_lambda_failure_root' + str(cid)]
    data = struct.unpack('<4IQ2I4Q', image.at(cls, 64))
    require(data[:4] == (0x434c4153, 2, 0, 0) and data[5:] == (cid, 0, 0, 0, 0, image.base + failure)
            and data[4] > image.base and image.virtual_section(data[4] - image.base, 1)['flags'] & 0x20000000,
            'Class state, initializer or failure root differs')
    return dict(layout=layout, field=field, slot=slot, descriptor=cls)


def verify(image, symbols, plan):
    for label in plan['entries']:
        at = symbols[label]
        require(at > 0 and image.virtual_section(at, 1)['flags'] & 0x20000000,
                'Original and generated methods need executable entries')
    rows = B.verify(image, symbols, plan['dispatch'])
    sites = set()
    for label, types in plan['sites'].items():
        at = symbols['boom_batch_vconstraints_' + label]
        require(at not in sites and struct.unpack('<2Q', _readonly(image, at, 16)) ==
                tuple(image.base + symbols['boom_t' + str(t)] for t in types),
                'Wrong invokeinterface receiver constraint')
        sites.add(at)
    virtual = [verify_virtual(image, symbols, t) for t in plan['virtual']]
    layouts = [verify_layout(image, symbols, r) for r in plan['layouts']]
    require(len({t['start'] for t in virtual}) == len(virtual), 'Repeated protected virtual table')
    return dict(supplier=rows, constraints=sorted(sites), virtual=virtual, layouts=layouts)

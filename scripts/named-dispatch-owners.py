"""Find named-class receiver tables outside the original dispatch object.

Original bytecode batches may install additional interface tables. Route each
table by the actual defining COFF owner and validate the old rows before
appending the receiver selected by the original class hierarchy.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def _load(name):
    spec = spec_from_file_location('named_dispatch_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


N = _load('named-generated-dispatch-source')
D = _load('original-mixed-dispatch-source')
R = _load('normal-lambda-runtime-append-source')
need = N.need


def group_owners(tables, owners, objects, model):
    """Resolve every applicable numeric table exactly once, including empty tables."""
    wanted = {}
    for key, table in tables.items():
        need(str(table['id']) == key, 'Table key differs from its selected ID')
        if table['resolved_method'] in model.inventory:
            wanted[D.TABLE + key] = key
    groups = {}
    found = set()
    for role, unit in owners.items():
        labels = set(unit.get('exports', ())).intersection(wanted)
        if not labels:
            continue
        need(role == unit['role'] and objects.count(unit['object']) == 1 and not found.intersection(labels),
             'Each applicable table must have one installed owner')
        groups[role] = sorted((wanted[label] for label in labels), key=int)
        found.update(labels)
    need(found == wanted.keys(), 'A selected receiver table has no installed owner')
    return groups


def with_linked_exports(tables, owners, objects, model, checked):
    """Recover omitted numeric table exports from the two installed COFF inputs.

    Compact build histories can omit the exports list. A name in a string
    table may also be an import. Only matching public definitions in both
    assembler outputs establish an owner. Leave supplied exports unchanged.
    """
    wanted = {D.TABLE + key for key, table in tables.items()
              if table['resolved_method'] in model.inventory}
    labels = [name.encode('ascii') + b'\0' for name in wanted]
    complete, recovered = owners.copy(), {}
    reader = _load('verify-batch-assembly')
    for role, unit in owners.items():
        if not wanted or 'exports' in unit:
            continue
        path = checked(unit['object'])
        data = path.read_bytes()
        if not any(label in data for label in labels):
            continue
        del data
        symbols, _ = reader.coff_symbols(path)
        matched = symbols & wanted
        if not matched:
            continue
        need(role == unit['role'] and objects.count(unit['object']) == 1
             and unit.get('complete_COFF_equal') is True and unit.get('canonical_object')
             and unit['canonical_object'] != unit['object'],
             'Missing paired installed table owner')
        other, _ = reader.coff_symbols(checked(unit['canonical_object']))
        need(symbols == other, 'Paired table exports differ')
        complete[role] = dict(unit, exports=sorted(symbols))
        recovered[role] = sorted(matched)
    group_owners(tables, complete, objects, model)
    return complete, recovered


def supplement(selection, owners, objects, record, model, primary_rows):
    """Return additional ASM units and the corresponding original call-site joins."""
    tables = selection['selected_dispatch_tables']
    groups = group_owners(tables, owners, objects, model)
    covered = {str(row['table_id']) for row in primary_rows}
    need(covered == set(groups.pop('selected-dispatch', [])) and len(primary_rows) == len(covered),
         'Primary dispatch coverage differs from its owner')
    receiver = record['type_id']
    for row in primary_rows:
        table = tables[str(row['table_id'])]
        uid = table['resolved_method']
        need(row['receiver'] == receiver and row['resolved_method'] == uid and
             row['interface'] is table['interface'] and
             (row['target'], row['error']) == model.select(receiver, uid, table['interface']),
             'Primary receiver selection differs')
    plans, updated = [], {}
    for role, keys in groups.items():
        edit = R.Edit(owners[role])
        additions = N.append_receiver(edit, record, list(tables.values()), model)
        need([str(row['table_id']) for row in additions] == keys, 'Additional table ownership differs')
        for row in additions:
            key = str(row['table_id'])
            old = tables[key]
            need(row['old_rows'] == len(old['rows']) and
                 all(v['receiver'] < receiver for v in old['rows']),
                 'Unaccounted receiver in a supplementary table')
            change = dict(receiver=receiver, target=row['target'], error=row['error'])
            updated[key] = dict(old, rows=[*old['rows'], change])
        plans.append(edit.plan(dispatch_tables=additions))
    sites = {k: v for k, v in selection['selected_dispatch_sites'].items() if str(v['table']) in updated}
    need(set(updated) == {str(v['table']) for v in sites.values()}, 'Each supplementary table needs a real caller')
    for label, site in sites.items():
        table = updated[str(site['table'])]
        need(site['label'] == label and site['resolved_method'] == table['resolved_method'] and
             site['dispatch']['interface'] is table['interface'] and
             site['opcode'] == (185 if table['interface'] else 182) and not site['diagnostic'],
             'Original caller and additional table differ')
    return plans, dict(tables=updated, sites=sites, receiver=receiver, primary=sorted(covered, key=int))


def verify(image, symbols, model, *, appended):
    """Compare the live table bytes in the parent or the newly linked image."""
    tables = {}
    for key, table in model['tables'].items():
        row = table['rows'][-1]
        need(row['receiver'] == model['receiver'], 'Missing final receiver')
        if appended and row['target'] is not None:
            addr = symbols['boom_m' + str(row['target'])]
            need(addr > 0 and image.virtual_section(addr, 1)['flags'] & 0x20000000, 'Non-executable dispatch target')
        tables[key] = table if appended else dict(table, rows=table['rows'][:-1])
    return D.verify_linked(image, symbols, tables, model['sites'])

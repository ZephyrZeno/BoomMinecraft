"""Project original call sites that use both new and already linked receiver tables."""
import importlib.util
from pathlib import Path
import struct


def _load():
    path = Path(__file__).with_name('original-dispatch-retained-table-source.py')
    spec = importlib.util.spec_from_file_location('original_retained_dispatch', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RETAINED = _load()
T = RETAINED.T
require = T.require
TABLE = 'boom_batch_vtable'
CONSTRAINT = 'boom_batch_vconstraints_'


def partition(delta, table_owners):
    """Only the retained sites need an additional proof of their original table's owner."""
    require(delta.get('verified_unchanged_prefix_and_explicit_additions') is True,
            'Verified original source delta required')
    changes = delta['source_map_additions']
    sites = changes['selected_dispatch_sites']
    tables = changes['selected_dispatch_tables']
    fragments = changes['selected_dispatch_data_sha256']
    requested = set()
    for label, row in sites.items():
        ident = row['table']
        require(label == row['label'] and type(ident) is int and ident >= 0,
                'Each site must identify its original label and receiver table')
        requested.add(str(ident))
    new = set(tables)
    old = requested - new
    require(new and old and new <= requested and set(table_owners) == old,
            'Exact disjoint new and retained receiver table sets required')
    require(all(type(row['id']) is int and str(row['id']) == ident for ident, row in tables.items()),
            'Original table identity mismatch')
    require(set(fragments) == {TABLE + ident for ident in new} | {CONSTRAINT + label for label in sites},
            'One constraint per site and one definition per new table required')
    kept = {label: row for label, row in sites.items() if str(row['table']) in old}
    kept_data = {CONSTRAINT + label: fragments[CONSTRAINT + label] for label in kept}
    return dict(delta, source_map_additions=dict(changes, selected_dispatch_sites=kept,
                selected_dispatch_tables={}, selected_dispatch_data_sha256=kept_data))


def project(sources, current, delta, table_owners, actual_objects):
    retained_delta = partition(delta, table_owners)
    # The original writer checks every call site against Class bytes, CP, loader,
    # descriptor and cache. It emits the new tables and all constraints together.
    emitted = T.project(sources, current, delta)
    old = RETAINED.project(sources, current, retained_delta, table_owners, actual_objects)
    require(old['verified'] and old['complete_retained_table_Source_replayed'] and
            set(old['sites']) < set(emitted['sites']) and not old['tables'],
            'Retained site projection must be a strict subset')
    require(set(emitted['tables']) == set(delta['source_map_additions']['selected_dispatch_tables']) and
            {str(r['table_id']) for r in old['retained_tables']} == set(table_owners),
            'Dispatch table coverage differs')
    require(set(emitted['exports']) == set(delta['source_map_additions']['selected_dispatch_data_sha256'])
            and not any(TABLE + ident in emitted['exports'] for ident in table_owners),
            'Retained table must not be emitted again')
    facts = [r for r in emitted['original_callers'] if r['label'] in old['sites']]
    require(facts == old['original_callers'], 'Original caller or bytecode offset differs')
    inputs = [*emitted['inputs'], *old['inputs'], T.A.artifact(__file__)]
    by_path = {}
    for item in inputs:
        require(by_path.setdefault(item['path'], item) == item, 'Inconsistent dispatch source identity')
    return dict(emitted, verified=True, inputs=list(by_path.values()), new_tables=len(emitted['tables']),
                retained_tables=old['retained_tables'], retained_sites=old['sites'],
                retained_target_Code_selection=old['retained_target_Code_selection'],
                retained_unselected_target_UIDs=old['retained_unselected_target_UIDs'],
                complete_retained_table_Source_replayed=True, retained_whole_owner_PE_required=True,
                source_projection_inverse=old['source_projection_inverse'],
                Source_only=True, actual_runtime_graph_installed=False)


def verify_linked(image, symbols, tables, sites):
    """Compare all receiver and error rows, including array defaults, with the linked PE."""
    require(bool(tables) and bool(sites) and set(tables) == {str(s['table']) for s in sites.values()},
            'All and only referenced tables are required')
    addresses = set()

    def read(name, size):
        rva = symbols[name]
        section = image.virtual_section(rva, size)
        require(rva > 0 and rva % 8 == 0 and not section['flags'] & 0xA0000000,
                'Aligned, read-only, non-executable dispatch data required')
        require(rva not in addresses, 'Aliased dispatch metadata')
        addresses.add(rva)
        return rva, image.at(rva, size)

    def pointer(method):
        return 0 if method is None else image.base + symbols['boom_m' + str(method)]

    entries = 0
    for key, table in tables.items():
        require(str(table['id']) == key, 'Linked table ID mismatch')
        rows = table['rows']
        rva, data = read(TABLE + key, 40 + 16 * len(rows))
        expected = (0x56445350, 1, len(rows), 0, image.base + rva + 40,
                    pointer(table['array_target']), table['array_error'], 0)
        require(struct.unpack_from('<4I2Q2I', data) == expected, 'Linked table header or array fallback differs')
        for i, row in enumerate(rows):
            actual = struct.unpack_from('<2IQ', data, 40 + 16 * i)
            require(actual == (row['receiver'], row['error'], pointer(row['target'])),
                    'Linked receiver, error or target differs')
        entries += len(rows)
    for label, site in sites.items():
        require(label == site['label'], 'Linked receiver constraint label mismatch')
        _, data = read(CONSTRAINT + label, 16)
        expected = tuple(image.base + symbols['boom_t' + str(site['dispatch'][key])]
                         for key in ('symbolic_owner', 'receiver_constraint'))
        require(struct.unpack('<2Q', data) == expected, 'Linked receiver constraints differ')
    return dict(tables=len(tables), sites=len(sites), rows=entries)

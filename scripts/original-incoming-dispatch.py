"""Find existing virtual call sites affected by newly linked original methods."""
import importlib.util
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        'incoming_' + name.replace('-', '_'), Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DISPATCH = load('original-mixed-dispatch-source')
DIRECTORY = load('original-method-group-linked')
require = DIRECTORY.require


def collect(selection, method_ids):
    """Use the complete selected tables, including any qualified receiver expansions."""
    ids = list(method_ids)
    require(ids and all(type(i) is int and i >= 0 for i in ids) and len(ids) == len(set(ids)),
            'Distinct original target IDs required')
    selected = selection['selected_methods']
    require(all(str(i) in selected for i in ids), 'Expected selected original targets')
    targets = set(ids)
    affected, sites, matches = {}, {}, []
    for key, table in selection['selected_dispatch_tables'].items():
        hits = [(row['receiver'], row['target'], row['error']) for row in table['rows']
                if row['target'] in targets]
        if table['array_target'] in targets:
            hits.append((None, table['array_target'], table['array_error']))
        if not hits:
            continue
        require(key == str(table['id']) and table['diagnostic'] is None and all(e == 0 for _, _, e in hits),
                'Expected executable dispatch rows')
        affected[key] = table
        matches.extend(dict(table=table['id'], receiver=r, target=t) for r, t, _ in hits)

    descriptors = {key: set() for key in affected}
    for hit in matches:
        descriptors[str(hit['table'])].add(selected[str(hit['target'])]['descriptor'])
    for label, site in selection['selected_dispatch_sites'].items():
        key = str(site['table'])
        if key not in affected:
            continue
        table = affected[key]
        require(label == site['label'] and site['diagnostic'] is None
                and site['resolved_method'] == table['resolved_method']
                and site['dispatch']['interface'] == table['interface']
                and site['opcode'] == (185 if table['interface'] else 182)
                and descriptors[key] == {site['descriptor']}, 'Incompatible original virtual call')
        require(site['caller_methods'] and all(
            str(uid) in selected and selected[str(uid)]['class_id'] == site['caller_class']
            and selected[str(uid)]['source_sha256'] == site['class_sha256']
            for uid in site['caller_methods']), 'Unqualified original caller')
        sites[label] = site
    require(set(affected) == {str(s['table']) for s in sites.values()}, 'Missing call site for a target table')
    return affected, sites, matches


def verify(image, symbols, selection, directory, method_ids):
    """Check both method-directory and virtual dispatch pointers in the same image."""
    ids = list(method_ids)
    tables, sites, matches = collect(selection, ids)
    entries = DIRECTORY.verify(image, symbols, directory, ids, selection['selected_methods'])
    for entry in entries:
        require(entry['state'] == 1 and entry['diagnostic_RVA'] == 0 and
                image.virtual_section(entry['entry_RVA'], 1)['flags'] & 0x20000000,
                'Expected executable original entry')
    dispatch = DISPATCH.verify_linked(image, symbols, tables, sites) if tables else None
    return dict(entries=entries, dispatch=dispatch, targets=matches,
                callers={label: site['caller_methods'] for label, site in sites.items()})

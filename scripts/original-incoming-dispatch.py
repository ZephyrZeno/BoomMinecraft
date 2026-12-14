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
INVOCATION = load('original-invocation-batch')
require = DIRECTORY.require


def collect(selection, method_ids):
    """Use the complete selected tables, including any qualified receiver expansions."""
    return _collect(selection, method_ids, None)


def _collect(selection, method_ids, check_site):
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
        if check_site is not None:
            check_site(site, table)
        else:
            require(site['caller_methods'] and all(
                str(uid) in selected and selected[str(uid)]['class_id'] == site['caller_class']
                and selected[str(uid)]['source_sha256'] == site['class_sha256']
                for uid in site['caller_methods']), 'Unqualified original caller')
        sites[label] = site
    require(set(affected) == {str(s['table']) for s in sites.values()}, 'Missing call site for a target table')
    return affected, sites, matches


def qualify(sources, selection, method_ids):
    """Replay shared constant-pool calls even when only some callers were compiled.

    The cache describes the entire declaring class. Compare the original
    bytecode for every caller, but count only the selected methods as linked.
    """
    require(selection['dispatch_rows_pruned'] is False, 'Unpruned receiver data required')
    cache = INVOCATION.V.I._cache(sources)
    selected = selection['selected_methods']
    checked, selected_calls, pending_calls = set(), [], []
    hosts = {}

    def check_site(site, table):
        label, key, host_id = site['label'], site['table'], site['caller_class']
        require(cache.site(label) == site, 'Original dispatch site differs')
        if key not in checked:
            require(cache.table(key) == table, 'Original dispatch table differs')
            checked.add(key)
        if host_id not in hosts:
            host = sources.classes[host_id]
            require(host['id'] == host_id, 'Unexpected caller class')
            raw = sources.raw(host)
            calls = {}
            for uid, method in zip(host['method_ids'], raw.methods, strict=True):
                body = raw.code(method)
                if not body:
                    continue
                for op in INVOCATION.C.IR.stream(body['bytes']):
                    opcode = op['opcode']
                    if opcode in (182, 185):
                        constant = (op['operand']['Constant'] if opcode == 182 else
                                    op['operand']['Interface']['constant'])
                        calls.setdefault((opcode, constant), {}).setdefault(uid, []).append(op)
            hosts[host_id] = host, raw, calls
        host, raw, calls = hosts[host_id]
        cp, opcode = site['constant'], site['opcode']
        member = raw.member(cp)
        owner = sources.lookup(host['origin']['loader'], member['owner'])
        require(site['class_sha256'] == host['origin']['sha256'] and owner
                and site['dispatch']['symbolic_owner'] == owner['id']
                and site['descriptor'] == member['descriptor']
                and member['interface'] == (opcode == 185), 'Caller class or symbolic member differs')
        methods = calls.get((opcode, cp), {})
        require(list(methods) == site['caller_methods'] and any(str(i) in selected for i in methods),
                'Complete original caller list and a selected caller required')
        for uid, ops in methods.items():
            item, _, body = INVOCATION.C._method(sources, host, host['method_ids'].index(uid), selected)
            if opcode == 185:
                for op in ops:
                    INVOCATION._interface_operand(op, body['bytes'], member['descriptor'])
            records = selected_calls if item['already_selected_Code'] else pending_calls
            records.append(dict(label=label, UID=uid, PCs=[op['pc'] for op in ops], Code_SHA256=item['Code_SHA256']))

    tables, sites, hits = _collect(selection, method_ids, check_site)
    return dict(tables=tables, sites=sites, targets=hits, selected_calls=selected_calls,
                unselected_calls=pending_calls, execution_inferred=False)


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

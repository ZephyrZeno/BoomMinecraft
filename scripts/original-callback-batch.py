"""Plan direct SAM consumers and their original methods from the dispatch index."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import zipfile


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


BATCH = _load('original-retained-interface-batch')
INSTALL = _load('original-callback-table-install')
require = INSTALL.require


def _sites(index, declarations, selected):
    """Stream the original index once, keeping just the missing empty tables and sites."""
    tables, sites = {}, {}
    path = INSTALL.DATA.A.checked(index)
    with zipfile.ZipFile(path) as archive:
        with archive.open('tables.jsonl') as stream:
            for line in stream:
                table = json.loads(line)
                uid, tid = table['resolved_method'], table['id']
                if uid not in declarations or str(tid) in selected or not table['interface']:
                    continue
                require(tid not in tables and table['diagnostic'] is None and table['assembly_unit'] is not None
                        and table['rows'] == [] and table['array_target'] is None,
                        'Expected a unique empty original callback table')
                tables[tid] = uid
        require(tables and set(tables.values()) == declarations.keys(), 'Missing callback interface table')
        with archive.open('sites.jsonl') as stream:
            for line in stream:
                site = json.loads(line)
                tid = site['table']
                if tid not in tables:
                    continue
                uid = tables[tid]
                label, dispatch = site['label'], site['dispatch']
                decl = declarations[uid]
                require(label not in sites and site['diagnostic'] is None and site['assembly_unit'] is not None
                        and site['opcode'] == 185 and site['resolved_method'] == uid
                        and site['descriptor'] == decl['descriptor'] and dispatch['interface']
                        and dispatch['symbolic_owner'] == dispatch['receiver_constraint']
                        == dispatch['resolved_owner'] == decl['holder'] and site['caller_methods'],
                        'Unexpected callback consumer')
                sites[label] = site
    require(INSTALL.DATA.A.checked(index) == path and {s['table'] for s in sites.values()} == tables.keys(),
            'Missing original consumer or changed dispatch index')
    return sites


def plan(sources, selection, stop, contracts, *, extra_roots=(), max_methods=512):
    """Add original callers and follow implemented targets, including previously retained tables."""
    declarations = {}
    for contract in contracts:
        INSTALL.LINK.META.M.verify_contract(sources, contract)
        proof = INSTALL.LINK.sam_declarations(sources, contract)
        uid = proof['SAM_original_UID']
        rows = proof['SAM_original_declarations']
        require(len(rows) == 1 and rows[0]['holder'] == proof['interface_type_id']
                and declarations.setdefault(uid, rows[0]) == rows[0], 'Inconsistent SAM declaration')
    index = sources.summary['dispatch']['index']
    sites = _sites(index, declarations, selection['selected_dispatch_tables'])
    requested = {}
    for label, site in sorted(sites.items()):
        cls = sources.classes[site['caller_class']]
        raw = sources.raw(cls)
        member = raw.member(site['constant'])
        decl = declarations[site['resolved_method']]
        require(cls['origin']['sha256'] == site['class_sha256'] and member['interface']
                and (member['name'], member['descriptor']) == (decl['name'], decl['descriptor'])
                and sources.lookup(cls['origin']['loader'], member['owner']) == sources.classes[decl['holder']],
                'Callback constant pool or defining class changed')
        key = 185, site['constant']
        callers = INSTALL.DATA._callers(cls, raw, {key})[key]
        require([row[0] for row in callers] == site['caller_methods'], 'Missing original callback caller')
        for uid, _, pcs, digest in callers:
            item, _, code = BATCH.Q.B._method(sources, cls, cls['method_ids'].index(uid),
                                              selection['selected_methods'])
            require(code and pcs and item['Code_SHA256'] == digest and not item['already_selected_Code']
                    and requested.setdefault(uid, item) == item, 'Invalid original callback consumer')
    for root in extra_roots:
        require(requested.setdefault(root['UID'], root) == root, 'Conflicting callback batch root')
    result = BATCH.partition(sources, selection, stop, max_methods=max_methods, extra_roots=list(requested.values()),
                             reuse_virtual_tables=False, reuse_interface_tables=False,
                             include_interfaces=True, follow_final_calls=True)
    actual = {(s['site'], s['caller'], s['table']) for s in result['virtual_sites'] if s['site'] in sites}
    expected = {(label, uid, s['table']) for label, s in sites.items() for uid in s['caller_methods']}
    require(actual == expected and not result['pending_interface_targets'] and not result['deferred_UIDs']
            and not result['dispatch_rows_pruned'], 'Incomplete callback dependency batch')
    available = {item['UID'] for item in result['original_method_roots']}
    require(all(row['UID'] in available or str(row['UID']) in selection['selected_methods']
                for row in result['dispatch_sources'] if row['status'] == 'retained'),
            'Callback batch still reaches an unselected retained method')
    return result

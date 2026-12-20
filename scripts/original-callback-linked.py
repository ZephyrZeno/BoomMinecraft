"""Check mixed callback dispatch tables and generated call targets in a linked image."""
from collections import Counter
import hashlib
import importlib.util
from pathlib import Path


def _load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


META = _load('original-callback-metadata')
LINK = _load('original-static-lambda-linked')
require = META.require


def _declaration(p, proof):
    interface = p['interface']
    declarations = proof['SAM_original_declarations']
    require(len(declarations) == 1, 'Ambiguous callback declaration')
    decl = declarations[0]
    require(decl['holder'] == proof['interface_type_id'] == interface['class_id']
            and decl['original_Class_SHA256'] == interface['source_sha256']
            and decl['UID'] == proof['SAM_original_UID'] and decl['access'] & 0x409 == 0x401
            and (decl['name'], decl['descriptor']) == (p['sam_name'], p['sam_descriptor'])
            and proof['host_type_id'] == p['host']['class_id'], 'Callback declaration changed')
    return decl['UID']


def _tables(records, declarations, changes, inherited, selected, before, after):
    """Project only the receivers implementing each table's declaration."""
    by_id = {g['type_id']: g for g in records}
    require(len(by_id) == len(records) and list(by_id) == sorted(by_id), 'Repeated or unordered receiver')
    expected = Counter()
    virtual = set()
    tables = {}
    for change in changes:
        tid, uid = change['id'], change['resolved_method']
        table = selected[str(tid)]
        start, end = change['old_rows'], change['new_rows']
        ids = change['appended_receiver_types']
        require(tid not in tables and table['id'] == tid and table['resolved_method'] == uid
                and ids and ids == sorted(set(ids)) and set(ids) <= by_id.keys() and end == start + len(ids),
                'Wrong receiver interval or dispatch table')
        if uid in declarations.values():
            require(table['interface'] and ids == [cid for cid in by_id if declarations[cid] == uid],
                    'Functional interface receiver set changed')
        rows = []
        for cid in ids:
            if declarations[cid] == uid:
                target = by_id[cid]['methods'][2]['id']
            else:
                target = uid
                expected[cid, uid] += 1
                if not table['interface']:
                    virtual.add((cid, uid))
            rows.append(dict(receiver=cid, target=target))
        prefix = LINK.TABLES.S.table_prefix(before, tid, start)
        suffix = ''.join(f" DWORD {r['receiver']},0\n QWORD OFFSET boom_m{r['target']}\n" for r in rows)
        require(LINK.TABLES.S.table_prefix(after, tid, end) == prefix + suffix,
                'Dispatch prefix or appended method changed')
        tables[tid] = dict(id=tid, method=uid, old_rows=start, new_rows=end, appended=rows,
                           prefix_sha256=hashlib.sha256(prefix.encode()).hexdigest())
    sam = set(declarations.values())
    require({t['method'] for t in tables.values()} >= sam
            and all(t['id'] in tables for t in selected.values() if t['resolved_method'] in sam),
            'Missing functional interface table')
    actual = Counter()
    for row in inherited:
        cid, uid = row['type_id'], row['resolved_UID']
        require(cid in by_id and uid != declarations[cid], 'Unexpected inherited receiver')
        record = by_id[cid]
        p, target, choice = record['contract'], row['selected_target'], row['selection']
        default = choice['kind'] == 'original-maximally-specific-interface'
        owner = p['interface']['class_id'] if default else record['object_constructor']['class_id']
        # Interface invocation can resolve a public method inherited from Object.
        require((default or choice['kind'] == 'original-Object-superclass')
                and (not default or (cid, uid) not in virtual)
                and (row['host'], row['CP']) == (p['host']['class_id'], p['constant'])
                and choice['maximal'] == [uid] and uid in choice['candidates']
                and target['holder'] == owner and target['UID'] == uid and not target['access'] & 0x408
                and row['entry'] == 'boom_m' + str(uid) and row['normal_entry_not_body'],
                'Wrong inherited receiver target')
        actual[cid, uid] += 1
    require(expected == actual, 'Incomplete inherited receiver selection')
    return list(tables.values())


def project(sources, records, normal, selection, changes, inherited, before, after):
    """Bind private and static implementations to entries and interface handles to adapters."""
    available = set(selection['selected_function_sha256'])
    declarations, targets, sites, dispatch = {}, [], [], {}
    for record in records:
        cid, p = record['type_id'], record['contract']
        META.M.verify_contract(sources, p)
        require(META._supported(p) and cid not in declarations, 'Invalid or repeated callback')
        declarations[cid] = _declaration(p, normal['per_record'][str(cid)])
        ctor, factory, bridge = record['methods']
        member = p['implementation_member']
        if META.CAPTURED.interface(p):
            binding = META.CAPTURED.route(sources, p, selection, available)
            dest = binding['label']
            dispatch[dest] = binding['ordinary_dispatch']
        else:
            META.M.selected_member(member, selection, available)
            dest = 'boom_m' + str(member['method'])
        META.M.selected_member(record['object_constructor'], selection, available)
        targets.extend([(ctor['id'], 'boom_m' + str(record['object_constructor']['method'])),
                        (factory['id'], 'boom_m' + str(ctor['id'])), (bridge['id'], dest)])
        for row in META.M.selected_callers(sources, p, selection):
            if row['selected_original']:
                op = row['source_instruction']
                sites.append(dict(caller=op['method'], PC=op['pc'], end_PC=op['pc'] + 5,
                                  label=p['binding_label'], factory=factory['id']))
    require(records and len({uid for uid, _ in targets}) == 3 * len(records)
            and len({site['label'] for site in sites}) == len(records)
            and len({(site['caller'], site['PC']) for site in sites}) == len(sites),
            'Missing or repeated callback entry')
    tables = _tables(records, declarations, changes, inherited, selection['selected_dispatch_tables'],
                     before, after)
    return dict(receivers=list(declarations), tables=tables, sites=sites, targets=targets, dispatch=dispatch)


def expand_paths(original, plan):
    """Preserve every previously selected receiver and append each new bridge once."""
    tables, sites = original['tables'].copy(), original['sites'].copy()
    symbols = set(original['symbols'])
    for label, dispatch in plan['dispatch'].items():
        site, table = dispatch['site'], dispatch['table']
        key = str(table['id'])
        require(site['label'] == label and site['opcode'] == 185 and site['table'] == table['id']
                and table['interface'] and site['resolved_method'] == table['resolved_method']
                and sites.setdefault(label, site) == site and tables.setdefault(key, table) == table,
                'Interface adapter differs from the original call table')
        symbols.update((label, 'boom_batch_vconstraints_' + label, 'boom_batch_vtable' + key))
        for field in ('symbolic_owner', 'receiver_constraint'):
            symbols.add('boom_t' + str(site['dispatch'][field]))
        symbols.update('boom_m' + str(row['target']) for row in table['rows'] if row['target'] is not None)
        if table['array_target'] is not None:
            symbols.add('boom_m' + str(table['array_target']))
    for change in plan['tables']:
        key = str(change['id'])
        if key not in tables:
            continue
        table = tables[key]
        extra = [dict(row, error=0) for row in change['appended']]
        rows = table['rows'] + extra
        ids = [row['receiver'] for row in rows]
        require(extra and table['resolved_method'] == change['method']
                and len(table['rows']) == change['old_rows'] and len(rows) == change['new_rows']
                and ids == sorted(set(ids)) and all(r['receiver'] in plan['receivers'] for r in extra),
                'Invalid append to existing receiver table')
        tables[key] = dict(table, rows=rows)
        symbols.update('boom_m' + str(row['target']) for row in extra)
    return dict(original, tables=tables, sites=sites, symbols=sorted(symbols))


def verify(image, symbols, plan, calls, materialized):
    """Match resolved callback sites to the already verified original instruction spans."""
    observed = {(r['caller'], r['PC']): r for r in calls}
    require(len(observed) == len(calls), 'Repeated original call site')
    required = []
    for site in plan['sites']:
        call = observed.get((site['caller'], site['PC']))
        require(call and call['label'] == site['label'] and call['end_PC'] == site['end_PC']
                and call['opcode'] == 186 and call['adapter_RVA'] == symbols[site['label']],
                'Original call does not reach the expected generated factory')
        required.append(dict(call, factory=site['factory']))
    rows, starts = [], set()
    for table in plan['tables']:
        start = symbols['boom_batch_vtable' + str(table['id'])]
        require(start not in starts, 'Aliased callback tables')
        starts.add(start)
        ids = [r['receiver'] for r in table['appended']]
        rows.extend(LINK.TABLES.verify(image, symbols, dict(tables=[table], receivers=ids)))
    result = LINK.verify_generated(image, symbols, plan['receivers'], required, plan['targets'], materialized)
    return dict(result, receiver_rows=rows)

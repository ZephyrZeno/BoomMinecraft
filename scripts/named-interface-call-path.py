"""Rebind all original invokeinterface instructions when a named proxy joins a table.

The original selection has no MethodUID for the generated class. Keep it
unchanged and qualify callers by their declaring class and constant pool slot,
including tables that previously had no implementation.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


def _load(name):
    spec = spec_from_file_location('named_interface_' + name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PATH = _load('original-call-path-linked')
CALL = _load('original-invocation-batch')
require = PATH.require


def _callers(sources, selection, sites):
    """Scan a host class once. Preserve every occurrence of a shared constant."""
    selected = selection['selected_methods']
    hosts, active, pending = {}, [], []
    for label, site in sites.items():
        cid, cp = site['caller_class'], site['constant']
        require(label == site['label'] == f'boom_batch_call_{cid}_{cp}_185' and site['opcode'] == 185
                and site['diagnostic'] is None, 'Expected a concrete invokeinterface site')
        if cid not in hosts:
            host = sources.classes[cid]
            raw = sources.raw(host)
            calls = {}
            for uid, method in zip(host['method_ids'], raw.methods, strict=True):
                body = raw.code(method)
                if not body:
                    continue
                code = body['bytes']
                for op in CALL.C.IR.stream(code):
                    if op['opcode'] == 185:
                        constant = op['operand']['Interface']['constant']
                        calls.setdefault(constant, {}).setdefault(uid, []).append((method, code, op))
            hosts[cid] = host, raw, calls
        host, raw, calls = hosts[cid]
        member = raw.member(cp)
        owner = sources.lookup(host['origin']['loader'], member['owner'])
        require(host['id'] == cid and site['class_sha256'] == host['origin']['sha256']
                and owner and owner['id'] == site['dispatch']['symbolic_owner']
                and member['interface'] and member['descriptor'] == site['descriptor'],
                'Original caller or symbolic interface changed')
        methods = calls.get(cp, {})
        require(list(methods) == site['caller_methods'] and any(str(uid) in selected for uid in methods),
                'Callers differ from the original class or none are selected')
        for uid, uses in methods.items():
            method, code, _ = uses[0]
            digest = sha256(code).hexdigest()
            for _, _, op in uses:
                CALL._interface_operand(op, code, member['descriptor'])
            target = pending
            if str(uid) in selected:
                row = selected[str(uid)]
                require(row['class_id'] == cid and row['source_sha256'] == host['origin']['sha256']
                        and row['code_sha256'] == digest and row['name'] == method['name']
                        and row['descriptor'] == method['descriptor'], 'Selected caller differs from original Code')
                target = active
            target.append(dict(label=label, UID=uid, PCs=[op['pc'] for _, _, op in uses], Code_SHA256=digest))
    return active, pending


def _retained(original, updated, receiver, rows, old_asm, new_asm):
    """Tie the resolver's one new receiver to both complete emitted table bodies."""
    key = original['id']
    require(original['interface'] is True and original['diagnostic'] is None and len(rows) == 1
            and rows[0]['receiver'] == receiver and rows[0]['target'] is not None and rows[0]['error'] == 0
            and all(r['receiver'] < receiver for r in original['rows'])
            and updated == dict(original, rows=original['rows'] + rows),
            'The proxy must add exactly its resolved target and preserve the old table')
    render = PATH.EXPANDED.T.D.table_source
    before, after = render(original), render(updated)
    prefix = f'.const\nALIGN 8\nPUBLIC boom_batch_vtable{key}\n'
    for text, table in ((old_asm, before), (new_asm, after)):
        require(table.startswith(prefix) and text.count(prefix) == 1 and text.count(table) == 1,
                'The emitted table does not match the complete dispatch plan')
        tail = text.split(table, 1)[1].lstrip()
        require(not tail.startswith(('DWORD ', 'QWORD ')), 'Unexpected additional receiver data')
    return dict(table_id=key, original_table=original, extension_rows=rows,
                canonical_section_alignment_and_export_prefix=prefix,
                complete_runtime_table_Source_SHA256=sha256(after[len(prefix):].encode()).hexdigest())


def interface_projection(selection, interface, receiver, plans):
    """Find the interface's selected tables even when they live in the primary dispatch unit.

    One unit may also hold Object methods and other interfaces. Keep all
    callers of the relevant tables and leave the original selection intact.
    """
    all_sites = selection['selected_dispatch_sites']
    keys = {str(site['table']) for site in all_sites.values()
            if site['opcode'] == 185 and site['dispatch']['resolved_owner'] == interface}
    require(keys and selection['dispatch_rows_pruned'] is False, 'Missing original interface dispatch')
    sites = {k: site for k, site in all_sites.items() if str(site['table']) in keys}
    tables = {}
    for plan in plans:
        for change in plan['detail']['dispatch_tables']:
            key = str(change['table_id'])
            if key not in keys:
                continue
            original = selection['selected_dispatch_tables'][key]
            require(key not in tables and original['id'] == change['table_id']
                    and original['interface'] is change['interface'] is True
                    and original['resolved_method'] == change['resolved_method']
                    and change['old_rows'] == len(original['rows']) == change['new_rows'] - 1
                    and all(row['receiver'] < receiver for row in original['rows'])
                    and change['receiver'] == receiver and change['target'] is not None and not change['error'],
                    'Unexpected interface table replacement')
            row = dict(receiver=receiver, target=change['target'], error=0)
            tables[key] = dict(original, rows=[*original['rows'], row])
    require(tables.keys() == keys, 'Incomplete interface table coverage')
    return dict(receiver=receiver, tables=tables, sites=sites)


def owner_assemblies(supplement, plans, units, installed, read_text):
    """Bind each added interface row to its own installed and replacement assembly.

    Multiple tables may share an object. Read the pair once per owner, then
    let project() verify the rendered rows and original Java declarations.
    """
    tables = supplement['tables']
    by_role = {unit['role']: unit for unit in units}
    require(tables and len(plans) == len(by_role) == len(units),
            'Expected one paired object per dispatch owner')
    results = {}
    symbols = {'boom_batch_vtable' + key for key in tables}
    for plan in plans:
        role = plan['role']
        unit = by_role.pop(role, None)
        owner = installed.get(role)
        require(unit and owner and plan['exact_complete_source_inverse'] is True
                and unit['complete_COFF_equal'] is True
                and unit['previous'] == plan['replaced_object'] == owner['object']
                and unit['original_assembly'] == plan['original_assembly'] == owner['assembly']
                and unit['assembly']['digest'] == plan['assembly']['digest']
                and unit['object'] != unit['previous'] and unit['assembly'] != unit['original_assembly'],
                'Dispatch owner or assembly replacement changed')
        changes = [change for change in plan['detail']['dispatch_tables']
                   if str(change['table_id']) in tables]
        keys = {str(change['table_id']) for change in changes}
        require(keys and len(keys) == len(changes) and keys <= tables.keys() and keys.isdisjoint(results)
                and {'boom_batch_vtable' + key for key in keys} == symbols.intersection(unit['exports']),
                'Missing, duplicated or misplaced dispatch table')
        for change in changes:
            table = tables[str(change['table_id'])]
            rows = table['rows']
            require(rows and table['id'] == change['table_id']
                    and table['interface'] is change['interface'] is True
                    and table['resolved_method'] == change['resolved_method']
                    and change['old_rows'] + 1 == change['new_rows'] == len(rows)
                    and rows[-1] == {k: change[k] for k in ('receiver', 'target', 'error')}
                    and change['receiver'] == supplement['receiver']
                    and change['target'] is not None and not change['error'],
                    'Replacement does not implement the requested interface row')
        pair = read_text(unit['original_assembly']), read_text(unit['assembly'])
        results.update(dict.fromkeys(keys, pair))
    require(results.keys() == tables.keys(), 'Unbound proxy dispatch table')
    return results


def project(sources, selection, record, supplement, assemblies):
    """Return call paths suitable for checking the parent and candidate PE files separately.

    assemblies maps decimal table IDs to the old and new owner assembly strings.
    The sites can belong to other objects than the table itself.
    """
    receiver = record['type_id']
    tables, sites = supplement['tables'], supplement['sites']
    require(receiver == supplement['receiver'] and tables and tables.keys() == assemblies.keys()
            and selection['dispatch_rows_pruned'] is False, 'Expected a complete proxy dispatch change')
    expected = {k: v for k, v in selection['selected_dispatch_sites'].items() if str(v['table']) in tables}
    require(sites == expected and {str(s['table']) for s in sites.values()} == tables.keys(),
            'Not all original callers of each table were supplied')
    cache = CALL.V.I._cache(sources)
    for label, site in sites.items():
        require(cache.site(label) == site, 'Site differs from original dispatch analysis')
    active, pending = _callers(sources, selection, sites)
    original, retained, inputs = {}, [], {}
    for key, updated in tables.items():
        old = selection['selected_dispatch_tables'][key]
        require(key == str(old['id']) and cache.table(old['id']) == old, 'Receiver table changed')
        rows, refs = PATH.EXPANDED.interface_extension(sources, old, sites, [record])
        for ref in refs:
            require(inputs.setdefault(ref['path'], ref) == ref, 'Conflicting proxy class input')
        original[key] = old
        retained.append(_retained(old, updated, receiver, rows, *assemblies[key]))
    incoming = dict(tables=original, sites=sites, selected_calls=active, unselected_calls=pending,
                    execution_inferred=False)
    parent = PATH.project(selection, incoming, [])
    candidate = PATH.project(selection, incoming, [], retained_tables=retained)
    require(parent['calls'] == candidate['calls'] and candidate['tables'] == tables,
            'A proxy addition must preserve the original invocation positions')
    return dict(parent=parent, candidate=candidate, receiver=receiver, inputs=list(inputs.values()),
                unselected_calls=pending, execution_inferred=False)


def verify(image, symbols, projection, *, appended):
    """Check both the caller instructions and the table reached through their bridges."""
    require(type(appended) is bool and not projection['execution_inferred'], 'Explicit image stage required')
    path = projection['candidate' if appended else 'parent']
    if appended:
        for table in path['tables'].values():
            row = table['rows'][-1]
            require(row['receiver'] == projection['receiver'] and row['target'] is not None and not row['error'],
                    'Missing proxy implementation')
            rva = symbols['boom_m' + str(row['target'])]
            require(rva > 0 and image.virtual_section(rva, 1)['flags'] & 0xa0000000 == 0x20000000,
                    'Proxy target must be read-only executable code')
    return PATH.verify(image, symbols, path, None)

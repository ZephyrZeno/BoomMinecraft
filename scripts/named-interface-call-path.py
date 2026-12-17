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

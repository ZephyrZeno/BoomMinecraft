"""Extend selected virtual and interface tables for one verified batch of generated classes."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import shutil
from types import SimpleNamespace


spec = spec_from_file_location('demand_types', Path(__file__).with_name('boom-aot-demand-types.py'))
D = module_from_spec(spec)
spec.loader.exec_module(D)
B, R, Z, T = D.B, D.R, D.Z, D.T
read, write, checked, require = B.read, B.write, B.checked, B.require


def originals(sources, records):
    """Check original descriptors, flags, method IDs and annotations independently."""
    methods, proofs = {}, {}
    for record in records:
        p = record['contract']
        require(R.CAP.site(sources, sources.classes[p['host']['class_id']], p['constant']) == p,
                'Generated receiver contract changed')
        proofs[str(record['type_id'])] = R.LINK.sam_declarations(sources, p)
    for cid in sorted({cid for r in records for cid in r['type']['ancestors']}):
        cls = sources.classes[cid]
        blob = sources.files.read(cls)
        raw = sources.raw(cls)
        name, frames = R.INHERITED.FRAMES.original_methods(blob)
        require(name == raw.name == cls['name'] and cls['id'] == cid
                and sha256(blob).hexdigest() == cls['origin']['sha256']
                and len(frames) == len(raw.methods) == len(cls['method_ids']), 'Different receiver ancestor')
        for uid, method, frame in zip(cls['method_ids'], raw.methods, frames, strict=True):
            data = {k: method[k] for k in ('name', 'descriptor', 'access')}
            require(uid not in methods and all(frame[k] == v for k, v in data.items()),
                    'Unexpected method in receiver hierarchy')
            code = raw.code(method)
            methods[uid] = dict(data, UID=uid, holder=cid, original_Class_origin=cls['origin'],
                                Code_SHA256=sha256(code['bytes']).hexdigest() if code else None,
                                annotations=sorted(frame['annotations']))
    return SimpleNamespace(types=sources.types, methods=methods, proof=dict(per_record=proofs))


def inherited(record, declaration, resolver, selected, proposal, forward):
    """Honor Object precedence and the most specific concrete interface implementation."""
    receiver = record['type']['ancestors']
    obj = record['object_constructor']['class_id']
    signature = declaration['name'], declaration['descriptor']
    target, choice = R.INHERITED.choose(obj, receiver, signature, resolver.methods, resolver.types)
    uid = target['UID']
    special = {'Ljdk/internal/reflect/CallerSensitive;', 'Ljava/lang/invoke/MethodHandle$PolymorphicSignature;'}
    require(target['holder'] in receiver and not target['access'] & 0x40a
            and special.isdisjoint(target['annotations']), 'Special inherited method is outside ordinary dispatch')
    name = f'boom_m{uid}'
    if target['access'] & 0x100:
        require(target['holder'] == obj and uid == declaration['UID'] and not target['Code_SHA256']
                and target['original_Class_origin']['source_id'] == 'jdk:java.base'
                and target['original_Class_origin']['loader'] == 'bootstrap'
                and target['original_Class_origin']['binary_name'] == 'java.lang.Object',
                'Missing original native Object entry')
    elif name in proposal['symbol_owners']:
        require(proposal['symbol_owners'][name] == proposal['pack']['object']
                and name in proposal['pack']['procedures'] and target['Code_SHA256']
                and name + '_body' in proposal['pack']['procedures'], 'Different candidate method owner')
    else:
        require(target['Code_SHA256'] and selected['selected_methods'].get(str(uid)) == dict(
            class_id=target['holder'], name=target['name'], descriptor=target['descriptor'],
            code_sha256=target['Code_SHA256'], source_sha256=target['original_Class_origin']['sha256']),
            'Unselected inherited method')
    if declaration['access'] & 0x400:
        if target['holder'] == obj:
            R.INHERITED._check_inherited_equals(record, declaration, target, resolver.methods,
                                                selected['selected_methods'].get(str(uid)))
        else:
            require(forward and (forward['method'], forward['class_id'], forward['code_sha256']) ==
                    (uid, target['holder'], target['Code_SHA256']) and choice['maximal'] == [uid]
                    and declaration['access'] == 0x401 and declaration['UID'] != uid,
                    'Unknown implementation of inherited abstract method')
    return uid, choice


def targets(sources, records, prior, additions, proposal):
    resolver = originals(sources, records)
    existing = prior['selected_dispatch_tables']
    new = additions.get('selected_dispatch_tables', {})
    require(existing.keys().isdisjoint(new), 'Reused dispatch table identity')
    tables = {**existing, **new}
    required = R.RECEIVERS.required_tables(records, dict(selected_dispatch_tables=tables), resolver)
    by_id = {r['type_id']: r for r in records}
    forwards = {}
    for cid, record in by_id.items():
        interface = record['contract']['interface']
        if interface['name'] == R.CAP.GETTER.PREDICATE:
            forwards[cid] = R.CAP.GETTER.predicate_default(sources, sources.classes[interface['class_id']])
    rows = []
    for tid, receivers in required.items():
        table = tables[str(tid)]
        uid = table['resolved_method']
        decl = resolver.methods[uid]
        appended = []
        for cid in receivers:
            record = by_id[cid]
            proof = resolver.proof['per_record'][str(cid)]
            if uid in {m['UID'] for m in proof['SAM_original_declarations']}:
                target = record['methods'][2]['id']
                choice = dict(kind='generated-bridge')
                require(table['interface'] and proposal['symbol_owners'][f'boom_m{target}'] ==
                        proposal['symbol_owners'][record['contract']['binding_label']], 'Wrong bridge owner')
            else:
                target, choice = inherited(record, decl, resolver, prior, proposal, forwards.get(cid))
                if resolver.methods[target]['access'] & 0x100:
                    require(any(r['target'] == target and not r['error'] for r in table['rows']),
                            'No previous receiver uses the native entry')
            appended.append(dict(receiver=cid, target=target, selection=choice))
        rows.append(dict(id=tid, method=uid, appended=appended))
    return rows, resolver.proof


def auxiliary(objects, missing, ml):
    """Find split tables only in installed, independently assembled object pairs."""
    labels = {f'boom_batch_vtable{tid}': tid for tid in missing}
    for obj in objects:
        path = Path(obj['path'])
        if path.name != 'actual.obj' or not (path.parent / 'pair.json').is_file():
            continue
        raw = checked(obj).read_bytes()
        if not any(k.encode('ascii') + b'\0' in raw for k in labels):
            continue
        names, _ = B.COFF.link_symbols(path)
        ids = sorted(labels[k] for k in labels.keys() & names)
        if not ids:
            continue
        pair_ref = B.artifact(path.parent / 'pair.json')
        pair = read(pair_ref)
        # An earlier build may have kept the paired source outside its machine directory.
        root = path.parents[2]
        require(root.is_relative_to(B.PAIR.ROOT) and root != B.PAIR.ROOT
                and path.resolve() == path, 'Unexpected split table directory')
        digest = dict(size=pair['source_bytes'], sha256=pair['projected_sha256'])
        matches = [r for p in root.glob('*.asm') if p.is_file() and p.resolve() == p
                   and p.stat().st_size == digest['size'] and (r := B.artifact(p))['digest'] == digest]
        require(len(matches) == 1, 'No unique original assembly for a split table')
        source = dict(role='dispatch-' + str(ids[0]), original_assembly=matches[0], projected_digest=digest,
                      object=obj, pair=pair_ref, canonical_object=B.artifact(path.parent / 'canonical.obj'),
                      projected_sha256=digest['sha256'], complete_COFF_equal=True)
        R.INC.check_pair(source, ml)
        yield source, checked(matches[0]).read_bytes()


def project(data, rows, imports):
    """Edit counts and suffixes once, using offsets in the immutable source."""
    text = data.decode('ascii')
    positions = R.INHERITED.I.header_index(text)
    row_pattern = re.compile(r' DWORD (\d+),\d+\n QWORD (?:0|OFFSET boom_m\d+)\n')
    edits, targets, review = [], set(), []
    for row in rows:
        tid = row['id']
        if tid not in positions:
            continue
        pattern = re.compile(rf'boom_batch_vtable{tid} DWORD 056445350h,1,(\d+),0\n'
                             rf' QWORD OFFSET boom_batch_vrows{tid},(?:0|OFFSET boom_m\d+)\n'
                             rf' DWORD \d+,0\nboom_batch_vrows{tid} LABEL BYTE\n')
        head = pattern.match(text, positions[tid])
        require(head, 'Unexpected virtual dispatch header')
        count = int(head[1])
        start = end = head.end()
        last = -1
        for _ in range(count):
            item = row_pattern.match(text, end)
            require(item and int(item[1]) > last, 'Missing or unordered retained dispatch row')
            last, end = int(item[1]), item.end()
        require(not row_pattern.match(text, end), 'Retained table longer than its declaration')
        extra = []
        for target in row['appended']:
            cid, uid = target['receiver'], target['target']
            require(type(cid) is int and cid > last and type(uid) is int and uid >= 0, 'Wrong new receiver order')
            targets.add(f'boom_m{uid}')
            extra.append(f' DWORD {cid},0\n QWORD OFFSET boom_m{uid}\n')
            last = cid
        require(extra, 'Empty dispatch extension')
        edits.extend([(head.start(1), head.end(1), str(count + len(extra))), (end, end, ''.join(extra))])
        review.append(dict(row, old_rows=count, new_rows=count + len(extra),
                           prefix_sha256=sha256(text[start:end].encode('ascii')).hexdigest()))
    require(review and len({r['id'] for r in review}) == len(review), 'Missing or repeated table')
    added = sorted(targets - imports)
    parts, pos = [f'EXTERN {name}:PROC\n' for name in added], 0
    for start, end, replacement in sorted(edits):
        require(start >= pos, 'Overlapping dispatch edits')
        parts.extend([text[pos:start], replacement])
        pos = end
    parts.append(text[pos:])
    updated = ''.join(parts)
    R.verify_unchanged_procedures(data, updated.encode('ascii'))
    return text, updated, review, added


def verify_rows(previous, current, tables):
    """Verify retained COFF data and every new receiver number and relocation."""
    before = T.dispatch_prefixes(previous, tables, appended=False)
    require(before == T.dispatch_prefixes(current, tables, appended=True),
            'Changed dispatch prefix or retained target')
    pointers = []
    for table in tables:
        tid, count = table['id'], table['old_rows']
        label = f'boom_batch_vtable{tid}'
        require(table['appended'] and count + len(table['appended']) == table['new_rows'],
                'Invalid appended receiver count')
        for i, row in enumerate(table['appended'], count):
            start = 40 + 16 * i
            require(current.data(label, start, 8) == row['receiver'].to_bytes(8, 'little'),
                    'Wrong receiver or nonzero dispatch error')
            pointers.append((label, start + 8, f"boom_m{row['target']}"))
    current.pointers(pointers)
    return before


def combine_storage(source, data, storage, owner):
    unit = storage['unit']
    step = read(storage['transition'])
    require(unit['role'] == R.DISPATCH and unit['previous'] == owner['object']
            and unit['complete_COFF_equal'] and step['base'] == source['projected_digest']
            and step['result']['sha256'] == unit['projected_sha256'], 'Unrelated intermediate assembly')
    original = data.decode('utf8')
    text = R.DELTA.apply(R.DISPATCH, original, step)
    require(R.DELTA.apply(R.DISPATCH, text, step, reverse=True) == original, 'Cannot reverse storage edit')
    combined = dict(source, object=unit['object'], installed=owner['object'], storage_step=storage['transition'])
    return combined, text.encode('utf8')


def sources_for_tables(rows, metadata, record, build, ml, storage):
    owner, = [u for u in metadata['units'] if u['role'] == R.DISPATCH]
    source, = [u for u in record['units'] if u['role'] == R.DISPATCH]
    require(owner['complete_COFF_equal'] and R.DISPATCH not in record['guard_inputs']
            and owner['projected_sha256'] == source['projected_digest']['sha256'], 'Changed dispatch source')
    data = Z.materialize(source)
    needed = {r['id'] for r in rows}
    found = R.INHERITED.I.header_index(data.decode('ascii'))
    # This object also owns the Class initialization map and reflection constructor sites.
    yield combine_storage(source, data, storage, owner)
    missing = needed - found.keys()
    if missing:
        yield from auxiliary(build['objects'], missing, ml)


def prepare(folder, types_ref):
    types = read(types_ref)
    roots = read(types['roots'])
    old = read(roots['previous_namespace'])
    ns = D.D.restore(old, read(roots['namespace_delta']))
    actual = read(roots['observation'])
    build = read(actual['actual_build'])
    audit = read(build['callback_audit'])
    metadata = read(audit['metadata'])
    record = read(metadata['source'])
    proposal = read(roots['proposal'])
    factory = read(proposal['factory'])
    dispatch = read(factory['dispatch'])
    storage = read(read(factory['initializers'])['storage'])
    previous = read(types['guards'])
    ml = proposal['assembler']
    require(all(r['verified'] for r in (types, roots, actual, build, audit, metadata, record,
                                        proposal, factory, previous, storage))
            and not any(r[k] for r in (types, roots, proposal, factory, dispatch) for k in B.FLAGS)
            and storage['metadata'] == audit['metadata'] and storage['dispatch'] == factory['dispatch']
            and storage['checks']['roots_after'] == types['counters']['boom_probe_static_root_count']
            and not types['runtime_metadata_installed'] and build['EXE'] == proposal['previous_image']
            and audit['namespace'] == roots['previous_namespace'] == record['namespace'] == dispatch['namespace']
            and dispatch['status'] == 'dispatch_paired' and not dispatch['receiver_pruning']
            and record['selection'] == dispatch['selection'] and record['assembler'] == ml
            and types['mirror_capacity_applied'] == ns['type_capacity']
            and previous['objects'].count(factory['group']['units'][0]['object']) == 1
            and previous['objects'].count(proposal['pack']['object']) == 1,
            'Unrelated receiver proposal or selected tables')
    D.D.exact_group(factory['group'], proposal, ns)
    reserve = 2 << 30
    if shutil.disk_usage(folder.parent).free < reserve + (8 << 20):
        return dict(deferred='disk_space', required_bytes=reserve + (8 << 20), **B.FLAGS)
    prior = R.Q.PATCH.restore(read(record['selection']), read=lambda ref: R.Q.PATCH.restore(read(ref), read=read))
    inventory = read(read(build['translation'])['inventory'])
    constructors = B._load('boom-aot-demand-constructors')
    sources = R.Q.Sources(inventory)
    try:
        R.original_domain(sources, old, inventory)
        with sources.archive_scope():
            rows, proof = targets(sources, ns['new_normal_additions'], prior, dispatch['plan']['additions'], proposal)
            binding = constructors.bindings(sources, metadata, old, ns, proposal, factory)
    finally:
        sources.close()
    del sources, prior
    folder.mkdir()
    changes, units, seen = [], [], set()
    for source, data in sources_for_tables(rows, metadata, record, build, ml, storage):
        role, obj = source['role'], source['object']
        installed = source.get('installed', obj)
        require(previous['objects'].count(obj) == build['objects'].count(installed) == 1
                and previous['objects'].index(obj) == build['objects'].index(installed), 'Different dispatch owner')
        _, imports = B.COFF.link_symbols(checked(obj))
        if role == R.DISPATCH and not {r['id'] for r in rows}.intersection(R.INHERITED.I.header_index(data.decode('ascii'))):
            before = after = data.decode('ascii')
            review, added = [], []
        else:
            before, after, review, added = project(data, rows, imports)
        if role == R.DISPATCH:
            after, extra = constructors.append_sites(after, ns, binding, imports.union(added))
            added = sorted(set(added).union(extra))
        ids = {r['id'] for r in review}
        require(seen.isdisjoint(ids), 'Multiple objects own a dispatch table')
        seen.update(ids)
        if 'delta' in source:
            original = R.DELTA.apply(role, before, read(source['storage_step']), reverse=True)
            delta = R.retain_delta(folder, role, source['original_assembly'], source['delta'], original, after)
            delta['storage_step'] = source['storage_step']
        else:
            patch = R.DELTA.encode(role, before, after)
            ref = write(folder / (role + '.json'), patch)
            delta = dict(original_assembly=source['original_assembly'], delta=ref, transition=ref,
                         projected_digest=patch['result'], original_pair=source['pair'])
        change = dict(delta, role=role, installed_object=installed, replaced_object=obj, tables=review)
        updated = after.encode('ascii')
        require(Z.materialize(change) == updated, 'Different dispatch replay')
        unit = D.CACHE.streamed(Z, folder, ml, role, updated, obj, reserve_bytes=reserve)
        if 'deferred' in unit:
            return unit
        require(not unit['add_exports'] and not unit['removed_imports'] and unit['add_imports'] == added,
                'Unexpected assembly dependencies for dispatch')
        prior_obj, current_obj = T.Object(checked(obj).read_bytes()), T.Object(checked(unit['object']).read_bytes())
        change['prefixes'] = verify_rows(prior_obj, current_obj, review) if review else {}
        if role == R.DISPATCH:
            constructors.check_sites(prior_obj, current_obj, binding)
        del prior_obj, current_obj
        units.append(unit)
        changes.append(change)
        print('paired dispatch', role, len(ids), sum(len(r['appended']) for r in review), flush=True)
    require(seen == {r['id'] for r in rows} and len(seen) == len(rows), 'Unowned selected dispatch table')
    guards = R.INC.GUARDS.compose(previous, units, required_roles={u['role'] for u in units}, additions=[])
    guards.pop('selection')
    require(guards['sites'] == previous['sites'] and len(guards['objects']) == len(previous['objects']),
            'Dispatch extension changed the protected procedure inventory')
    # The main table object is also the owner of all ordinary static roots.
    primary = next((u for u in units if u['role'] == R.DISPATCH), storage['unit'])
    mirrors, = [u for u in types['units'] if u['role'] == Z.CLASSES]
    modules = read(record['model'])['current_Module_capacity_retained']
    loaders = audit['root_scope']['Class_module_loader_cells'] - ns['old_type_capacity'] - modules

    def obj(unit):
        require(guards['objects'].count(unit['object']) == 1, 'Unregistered GC directory owner')
        return T.Object(checked(unit['object']).read_bytes())

    spans = [tuple(r) for r in roots['roots']['plan']['detail']['selected_spans']]
    counters = T.ROOTS.verify(obj(roots['roots']['unit']), obj(primary), obj(mirrors), spans,
                              static_cells=storage['checks']['roots_after'], type_capacity=ns['type_capacity'],
                              loader_cells=loaders, module_cells=modules)
    require(counters == types['counters'], 'Receiver edits changed GC root bounds')
    return write(folder / 'verification.json', dict(verified=True, types=types_ref, units=units, sources=changes,
                 counters=counters, declarations=proof, constructors=binding,
                 tables=len(rows), receivers=sum(len(r['appended']) for r in rows),
                 guards=write(folder / 'guards.json', dict(guards, verified=True)), runtime_metadata_installed=False,
                 **B.FLAGS))

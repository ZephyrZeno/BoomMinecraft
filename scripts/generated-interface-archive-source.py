"""Load the original interface hierarchy required by an application proxy.

The declaration, runtime type, reflection, access and archive directories must
agree before an interface can participate. Interface initialization and proxy
publication remain VM operations. A class initializer is never run here.
"""
import copy
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'proxy_archive', Path(__file__).with_name('named-annotation-archive-source.py'))
A = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(A)
L, MAX, need = A.L, A.MAX, A.need


def inheritance(entries, root):
    """Return dependency order and the direct-first transitive MHRM lists."""
    seen, visiting, holders, order = {}, set(), {}, []
    for entry in entries:
        cid = entry['uid']
        need(type(cid) is int and cid >= 0 and cid not in seen, 'Duplicate interface ID')
        seen[cid] = entry

    def visit(cid):
        need(cid in seen and cid not in visiting, 'Missing or cyclic superinterface')
        if cid in holders:
            return
        visiting.add(cid)
        direct = seen[cid]['interfaces']
        need(len(set(direct)) == len(direct), 'Duplicate direct superinterface')
        expanded = {}
        for parent in direct:
            visit(parent)
            expanded[parent] = None
            expanded.update(dict.fromkeys(holders[parent]))
        holders[cid] = list(expanded)
        order.append(cid)
        visiting.remove(cid)

    visit(root)
    need(len(order) == len(seen), 'Unrelated interface in requested closure')
    return [seen[cid] for cid in order], holders


def qualify(io, entries, definition, tables, proxy):
    """Derive original definition rows without selecting or replacing Java Code."""
    return _qualify(io, entries, definition, tables, proxy, reuse=False)


def _qualify(io, entries, definition, tables, proxy, *, reuse):
    installed = {r['class_id']: r for r in definition['rows']}
    base = definition['bootstrap_root_ClassID']
    generated = installed[proxy]
    deps = generated['dependencies']
    need(generated['policy'] == 7 and generated['defining_loader'] == 2 and
         len(deps) == 2 and deps[0] == generated['parent'] and
         installed[deps[0]]['name'] == 'java/lang/reflect/Proxy' and
         installed[base]['name'] == 'java/lang/Object' and installed[base]['defining_loader'] == 0,
         'Expected a single-interface application Proxy with original superclasses')
    ordered, holders = inheritance(entries, deps[1])
    modules = {v['module'] for v in installed.values()
               if v['policy'] == 1 and v['defining_loader'] == 2}
    occupied = {v['name'] for v in installed.values() if v['defining_loader'] <= 2}
    by_name = {}
    for uid, (name, loader, flags, reserved) in enumerate(struct.iter_unpack('<4I', tables['type_rows'])):
        if flags == 1 and loader <= 2:
            by_name.setdefault(name, []).append((uid, loader, reserved))
    result, names = [], {}
    for entry in ordered:
        cid, cat, binding = entry['uid'], entry['source'], entry['binding']
        data = io.checked(entry['Classfile']).read_bytes()
        sha = A.digest(data)
        source = A.I.Source(data)
        direct = entry['interfaces']
        retained = reuse and cid in installed
        need(cid == cat['id'] and (cid not in installed or retained) and cid < definition['type_capacity']
             and source.name == cat['name'] and (source.name not in occupied or retained)
             and source.access == cat['access'] == 0x601 and source.parent == 'java/lang/Object'
             and cat['origin']['sha256'] == sha and cat['origin']['loader'] == 'vanilla-application'
             and cat['origin']['jar_entry'] == source.name + '.class'
             and source.interfaces == cat['interfaces'] == [names[k] for k in direct],
             'Original interface Class, parent or loader differs')
        need(all(f['access'] & 0x19 == 0x19 for f in source.fields) and
             all((m['access'] == 0x401 and source.code(m) is None) or
                 (m['name'] == '<clinit>' and m['descriptor'] == '()V'
                  and m['access'] & 8 and source.code(m) is not None)
                 for m in source.methods),
             'Only original constants, abstract methods and static initialization supported')
        jr = binding['jrow'].splitlines()
        j = A._words(jr[1])
        m = A._words(binding['mrow'].splitlines()[0])
        t = binding['original_type']
        need(jr[0] == f' QWORD OFFSET boom_t{cid}' and
             len(j) == len(m) == 8 and j[:3] == [MAX, MAX, 2] and modules == {j[3]} and
             j[4:] == [0, source.access, cat['origin']['java_class_major'], 0] and
             m[:3] == [base, source.access, 2] and m[4] == cid and
             m[7] == len(holders[cid]) and binding['holders'] == holders[cid] and
             t['id'] == cid and t['kind'] == 2 and t['parent_component'] == base and
             t['name'] == source.name and t['source_sha256'] == sha and
             t['defining_loader'] == 'vanilla-application' and
             binding['alias'] == cid and binding['bound'] == 0,
             'Interface Class, member, ancestor, TYPE or access metadata differs')
        name_id, loader, flags, reserved = struct.unpack_from('<4I', tables['type_rows'], cid * 16)
        need((loader, flags, reserved) == (2, 1, 0) and by_name[name_id] == [(cid, 2, 0)]
             and L.D.canonical_name(name_id, tables['name_rows'], tables['name_units']) == source.name,
             'Ambiguous or mismatched original class-loader registration')
        occupied.add(source.name)
        names[cid] = source.name
        row = dict(class_id=cid, name=source.name, name_id=name_id, defining_loader=2,
                   module=j[3], policy=1, parent=MAX, dependencies=[base, *direct],
                   dependency_count=len(direct) + 1, PD_alias_owner=cid, runtime_package=m[3],
                   original_Class_SHA256=sha, original_Class_access=source.access,
                   original_interface=True, definition_state_initialized=False,
                   bootstrap_dependency_requires_actual_VM_definition=False,
                   superclass_views=dict(JCLS_reflective_parent=MAX, Classfile_super=base,
                                         TYPE_parent=base, MHRM_parent=base,
                                         VM_Object_acquisition_dependency=base))
        result.append((row, data, cat))
    return result


def _pending(qualified, definition, book, blob, archive):
    """Compare every reused row to its freshly derived declaration and original bytes."""
    installed = {r['class_id']: r for r in definition['rows']}
    archived = {r['class_id']: r for r in archive['rows']}
    pending = []
    for row, raw, cat in qualified:
        uid = row['class_id']
        if uid not in installed:
            pending.append((row, raw, cat))
            continue
        old = installed[uid]
        need(uid in archived and all(old.get(k) == v for k, v in row.items()),
             'Existing interface definition differs from its original declaration')
        record = archived[uid]
        matched = book['classes'][old['matcher_index']]
        origin = archive['origins'][record['origin_index']]
        start, length = matched['offset'], matched['length']
        need(origin['source_id'] == cat['origin']['source_id'] == matched['source_id']
             and record['byte_offset'] == start and record['byte_length'] == length
             and record['module'] == old['module'] and record['runtime_package'] == old['runtime_package']
             and blob[start:start + length] == raw,
             'Existing interface archive origin, location or bytes differ')
    return pending


def qualify_extension(io, entries, definition, tables, proxy, book, packed, blob, archive, names):
    """Qualify a full interface hierarchy and return only its missing definitions for append.

    The first result covers every JAR for origins(). Pass only the second to
    extend(). An empty second result means that no archive extension is needed.
    """
    L.validate_definition(definition, book, L.validate_matcher(book, packed, blob))
    A._archive_rows(archive, definition, names)
    qualified = _qualify(io, entries, definition, tables, proxy, reuse=True)
    return qualified, _pending(qualified, definition, book, blob, archive)


def origins(io, archive, qualified, manifests, objects):
    """Recheck each Class against its own complete JAR and existing protection domain."""
    verified = list(archive['origins'])
    index = {o['source_id']: i for i, o in enumerate(verified)}
    need(len(index) == len(verified), 'Duplicate retained archive origin')
    for _, raw, catalogue in qualified:
        sid = catalogue['origin']['source_id']
        position = index.get(sid, len(verified))
        if position < len(verified):
            manifest = verified[position]['Manifest_Source']
        else:
            need(sid in manifests, 'New source has no qualified manifest')
            manifest = manifests[sid]
        # Reconstruct the exact origin at its original index. Reuse requires
        # equality of the entire row, including the original protection domain.
        ref = A.archive_origin(io, dict(origins=verified[:position]), manifest,
                               catalogue, raw, objects)
        if position == len(verified):
            verified.append(ref)
            index[sid] = position
        else:
            need(ref == verified[position], 'Changed archive origin for retained JAR')
    return verified


def extend(definition, book, packed, blob, archive, names, qualified, verified_origins, epoch):
    """Append Class bytes and dependencies once and reindex both sorted directories."""
    old = L.validate_matcher(book, packed, blob)
    L.validate_definition(definition, book, old)
    A._archive_rows(archive, definition, names)
    need(qualified and type(epoch) is int and 0 < epoch < 2**64 and
         epoch != definition['Source_epoch'] and
         verified_origins[:len(archive['origins'])] == archive['origins'],
         'Fresh epoch and unchanged retained origin prefix required')
    origin_by_id = {r['source_id']: i for i, r in enumerate(verified_origins)}
    need(len(origin_by_id) == len(verified_origins) and
         set(origin_by_id) == {r['source_id'] for r in archive['origins']} |
         {cat['origin']['source_id'] for _, _, cat in qualified},
         'Origins must cover exactly the retained and added sources')
    dm, am = copy.deepcopy(definition), copy.deepcopy(archive)
    dm['Source_epoch'] = am['Source_epoch'] = epoch
    for origin in verified_origins[len(am['origins']):]:
        am['origins'].append(origin)
        am.setdefault('local_manifest_pools', []).append(origin['manifest_pool_symbol'])
    data, name_data = bytearray(blob), bytearray(names)
    records = list(book['classes'])
    available = set(old)
    for row, raw, cat in qualified:
        uid, name = row['class_id'], row['name']
        sid = cat['origin']['source_id']
        need(uid == cat['id'] and uid not in available and name == cat['name']
             and row['original_Class_SHA256'] == cat['origin']['sha256'] == A.digest(raw)
             and row['policy'] == 1 and row['defining_loader'] == 2 and row['parent'] == MAX
             and row['original_interface'] and row['definition_state_initialized'] is False
             and len(row['dependencies']) == row['dependency_count']
             and set(row['dependencies']) <= available,
             'Unqualified, duplicate or out-of-order original interface')
        available.add(uid)
        data.extend(bytes(-len(data) % 8))
        offset = len(data)
        data.extend(raw)
        records.append(dict(class_id=uid, loader=2, name=name, source_id=sid, length=len(raw),
                            FNV64=L.B.fnv64(raw), original_sha256=A.digest(raw), offset=offset))
        dm['rows'].append(dict(row, dependency_first=len(dm['dependencies'])))
        dm['dependencies'].extend(row['dependencies'])
        package = name.rpartition('/')[0]
        spans = {}
        for kind, value in [('name', name), ('package', package)]:
            binary = value.replace('/', '.').encode('utf-16-le')
            spans[kind + '_offset'] = len(name_data) // 2
            spans[kind + '_length'] = len(binary) // 2
            name_data.extend(binary)
        am['rows'].append(dict(**spans, loader=2, name_id=row['name_id'], class_id=uid,
                               origin_index=origin_by_id[sid], parent=MAX,
                               dependency_first=len(am['dependencies']), dependency_count=row['dependency_count'],
                               byte_offset=offset, byte_length=len(raw), internal_name=name, package=package,
                               original_Class_SHA256=row['original_Class_SHA256'], module=row['module'],
                               runtime_package=row['runtime_package']))
        am['dependencies'].extend(row['dependencies'])
    body = bytes(data)
    records.sort(key=L.matcher_key)
    rows = b''.join(struct.pack('<4I3Q', v['class_id'], v['loader'], v['length'], 1,
                                v['FNV64'], v['offset'], 0) for v in records)
    match = dict(book, Source_epoch=epoch, classes=records, row_count=len(records))
    for key in ('rows', 'blob'):
        match.pop(key, None)
    indices = L.validate_matcher(match, rows, body)
    dm['rows'].sort(key=lambda v: v['class_id'])
    positions = {}
    for i, row in enumerate(dm['rows']):
        uid = row['class_id']
        positions[uid] = i
        row['matcher_index'] = indices[uid]
    L.validate_definition(dm, match, indices)
    am['UTF16_units'] = len(name_data) // 2
    am['rows'].sort(key=lambda v: (v['loader'], v['name_id']))
    for row in am['rows']:
        uid = row['class_id']
        record = records[indices[uid]]
        need((row['byte_offset'], row['byte_length']) == (record['offset'], record['length']) and
             record['source_id'] == am['origins'][row['origin_index']]['source_id'],
             'Changed byte range or archive assignment')
        row.update(definition_index=positions[uid], matcher_index=indices[uid])
    A._archive_rows(am, dm, name_data)
    return dm, match, rows, body, am, bytes(name_data)

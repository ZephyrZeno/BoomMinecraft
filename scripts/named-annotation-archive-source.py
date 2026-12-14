"""Add one original, fieldless annotation interface for an application proxy.

An archive lookup uses both a sorted definition index and a byte matcher
index. Inserting a low original ClassID may move both independently. Keep
the exact old bytes, identities, protection domains and parent views.
"""
import copy
import hashlib
import importlib.util
import struct
from pathlib import Path
import zipfile


def _load(name):
    spec = importlib.util.spec_from_file_location(
        'annotation_' + name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


L = _load('named-generated-class-loading-source')
F = _load('class-archive-family-source')
M = _load('class-archive-manifest-source')
I = _load('verify-translation-ir')
need = L.need
MAX = L.MAX


def digest(data):
    return hashlib.sha256(data).hexdigest()


def archive_origin(io, archive, manifest_ref, catalogue, raw, objects):
    """Bind the server lock, complete JAR, Manifest, retained Code and PD bank."""
    manifest, _ = M.validate(io.checked(manifest_ref))
    m = io.read(manifest['outputs']['model'])
    inputs = manifest['inputs']
    jar = manifest['source_archive']
    source = catalogue['origin']
    sid, cid = source['source_id'], catalogue['id']
    locked, row = M.locked_archive(io.read(inputs['server_lock']), io.checked(jar))
    need(locked == jar == m['source_archive'] and row['id'] == sid and
         source['loader'] == 'vanilla-application' and source['jar_entry'] == catalogue['name'] + '.class' and
         digest(raw) == source['sha256'], 'Exact application Class and locked whole JAR required')
    with zipfile.ZipFile(io.checked(jar)) as z:
        names = z.namelist()
        entry = source['jar_entry']
        need(names.count(entry) == 1 and z.read(entry) == raw and
             names.count('META-INF/MANIFEST.MF') == 1 and
             z.read('META-INF/MANIFEST.MF') == io.checked(manifest['manifest']).read_bytes(),
             'Unique original Class and Manifest bytes required')
    props = m['archive_origin']['properties']
    need(not props['signature_material_present'] and not props['multi_release'] and
         not props['versioned_entries'] and not props['sealed_main'] and
         not m['expectations']['sections'], 'Unsigned unsealed single-version archive required')
    need(m['root_cells'] == 0 and m['root_slot_indices'] == [1, 2, 3] and
         m['actual_Code_owners'] and all(objects.count(u['object']) == 1 for u in m['actual_Code_owners']),
         'Original Manifest constructors and frame roots must be retained')
    domain = m['domain_index']
    factory = io.read(inputs['PD_Source_model'])
    groups = factory['groups']
    need(type(domain) is int and 0 <= domain < len(groups) == factory['domain_count'] and
         factory['scratch_cells_per_domain'] == 16 and factory['registered_root_cells'] == 17 * len(groups),
         'Complete retained protection-domain root bank required')
    g = groups[domain]
    need([b['domain_index'] for b in factory['bindings'] if b['class_id'] == cid] == [domain] and
         g['domain_index'] == domain and g['loader'] == source['loader'] and sid in g['source_ids'] and
         io.checked(g['code_source']['archive']) == io.checked(jar),
         'Single existing protection domain for this Class and CodeSource required')
    pool = m['symbols']['pool']
    origins = archive['origins']
    need(all(x['source_id'] != sid and x['JAR_SHA256'] != jar['digest']['sha256'] and
             x['PD_domain'] != domain and x.get('manifest_pool_symbol', 'boom_class_archive_manifest_pool') != pool
             for x in origins), 'Existing source must reuse its own archive record')
    return dict(index=len(origins), loader=2, PD_domain=domain, flags=1,
                URL_root=domain * 16 + 2, loader_root=domain * 16 + 3, CodeSource_root=domain * 16 + 4,
                PD_root=len(groups) * 16 + domain, manifest_bytes=manifest['manifest']['digest']['size'],
                source_id=sid, JAR_SHA256=jar['digest']['sha256'],
                manifest_SHA256=manifest['manifest']['digest']['sha256'], Source_ID_SHA256=digest(sid.encode()),
                manifest_pool_symbol=pool, original_JAR=jar, Manifest_Source=manifest_ref)


def _words(line):
    need(line.startswith(' DWORD '), 'Expected an original DWORD row')
    return [int(word) for word in line[7:].split(',')]


def annotation_row(catalogue, raw, binding, tables, definition, proxy):
    """Check both inherited interfaces and the null reflective superclass."""
    source = I.Source(raw)
    cid, sha = catalogue['id'], digest(raw)
    need(source.name == catalogue['name'] and catalogue['origin']['sha256'] == sha and
         source.access == catalogue['access'] == 0x2601 and not source.fields and
         source.parent == 'java/lang/Object' and source.interfaces == ['java/lang/annotation/Annotation'] and
         all(m['access'] == 0x401 and source.code(m) is None for m in source.methods),
         'Original public abstract annotation without fields or executable methods required')
    entries = {r['class_id']: r for r in definition['rows']}
    need(cid not in entries and 0 <= cid < definition['type_capacity'] and proxy in entries and
         not any(r['name'] == source.name and r['defining_loader'] <= 2 for r in entries.values()),
         'New unambiguous interface dependency required')
    generated = entries[proxy]
    need(generated['policy'] == 7 and generated['defining_loader'] == 2 and
         generated['dependencies'] == [generated['parent'], cid] and
         entries[generated['parent']]['name'] == 'java/lang/reflect/Proxy',
         'Direct interface of the pending application proxy required')
    base = definition['bootstrap_root_ClassID']
    direct = binding['holders']
    need(len(direct) == 1 and direct[0] in entries and entries[base]['name'] == source.parent and
         entries[direct[0]]['name'] == source.interfaces[0] and
         all(entries[k]['defining_loader'] == 0 for k in [base, *direct]),
         'Exact original Object and Annotation dependencies required')
    jr = binding['jrow'].splitlines()
    j = _words(jr[1])
    m = _words(binding['mrow'].splitlines()[0])
    t = binding['original_type']
    need(jr[0] == f' QWORD OFFSET boom_t{cid}' and len(j) == len(m) == 8 and j[1:3] == [MAX, 2] and
         j[4:6] == [0, source.access] and
         {v['module'] for v in entries.values() if v['policy'] == 1 and v['defining_loader'] == 2} == {j[3]}
         and m[:3] == [base, source.access, 2] and m[7] == 1 and
         t['id'] == cid and t['kind'] == 2 and t['parent_component'] == base and
         t['name'] == source.name and t['source_sha256'] == sha and
         t['defining_loader'] == catalogue['origin']['loader'] == 'vanilla-application' and
         binding['alias'] == cid and binding['bound'] == 0, 'Exact JCLS, MHRM, TYPE and PD binding required')
    name, loader, flags, reserved = struct.unpack_from('<4I', tables['type_rows'], cid * 16)
    need((loader, flags, reserved) == (2, 1, 0) and
         L.D.canonical_name(name, tables['name_rows'], tables['name_units']) == source.name and
         not any(n == name and lid <= loader and f == 1 and ident != cid
                 for ident, (n, lid, f, _) in enumerate(struct.iter_unpack('<4I', tables['type_rows']))),
         'Unique parent-first original application name required')
    return dict(class_id=cid, name=source.name, name_id=name, defining_loader=2, module=j[3], policy=1,
                parent=MAX, dependencies=[base, *direct], dependency_count=2, PD_alias_owner=cid,
                runtime_package=m[3], original_Class_SHA256=sha, original_Class_access=source.access,
                original_interface=True, definition_state_initialized=False,
                bootstrap_dependency_requires_actual_VM_definition=False,
                superclass_views=dict(JCLS_reflective_parent=MAX, Classfile_super=base, TYPE_parent=base,
                                      MHRM_parent=base, VM_Object_acquisition_dependency=base))


def _archive_rows(archive, definition, names):
    """Reject wrong but in-bounds references before recomputing any indices."""
    rows = archive['rows']
    deps = archive['dependencies']
    keys = [(v['loader'], v['name_id']) for v in rows]
    need(archive['Source_epoch'] == definition['Source_epoch'] and
         keys == sorted(set(keys)) and len(names) == archive['UTF16_units'] * 2 and
         [v['index'] for v in archive['origins']] == list(range(len(archive['origins']))),
         'Canonical archive directory and original names required')
    seen = set()
    for item in rows:
        pos, cid = item['definition_index'], item['class_id']
        need(0 <= pos < len(definition['rows']) and cid not in seen and
             0 <= item['origin_index'] < len(archive['origins']), 'Invalid archive identity or index')
        seen.add(cid)
        ref = definition['rows'][pos]
        first, count = item['dependency_first'], item['dependency_count']
        need(ref['class_id'] == cid and ref['policy'] == 1 and ref['defining_loader'] == item['loader'] == 2 and
             ref['name'] == item['internal_name'] and ref['name_id'] == item['name_id'] and
             ref['matcher_index'] == item['matcher_index'] and ref['parent'] == item['parent'] and
             ref['original_Class_SHA256'] == item['original_Class_SHA256'] and
             0 <= first <= first + count <= len(deps) and deps[first:first+count] == ref['dependencies'],
             'Archive definition, matcher or dependency join differs')
        for key, text in (('name', ref['name']), ('package', ref['name'].rpartition('/')[0])):
            start, length = item[key + '_offset'], item[key + '_length']
            need(0 <= start <= start + length <= len(names) // 2 and
                 names[start * 2:(start + length) * 2] == text.replace('/', '.').encode('utf-16-le'),
                 'Archive name or package range differs')


def insert(definition, book, matcher_rows, blob, archive, names, row, raw, origin, epoch):
    """Return new directories with the old name, byte and dependency prefixes."""
    old = L.validate_matcher(book, matcher_rows, blob)
    L.validate_definition(definition, book, old)
    _archive_rows(archive, definition, names)
    cid, name = row['class_id'], row['name']
    need(0 < epoch < 1 << 64 and epoch != definition['Source_epoch'] and
         cid not in old and row['policy'] == 1 and row['defining_loader'] == 2 and
         row['parent'] == MAX and row['original_interface'] and row['definition_state_initialized'] is False and
         row['original_Class_SHA256'] == digest(raw) and row['dependency_count'] == len(row['dependencies']) and
         set(row['dependencies']) <= old.keys() and origin['index'] == len(archive['origins']) and
         origin['loader'] == 2 and all(o['source_id'] != origin['source_id'] for o in archive['origins']),
         'Fresh original definition, byte identity, epoch, dependencies and origin required')
    offset = (len(blob) + 7) & ~7
    new_blob = blob + bytes(offset - len(blob)) + raw
    added = dict(class_id=cid, loader=2, name=name, source_id=origin['source_id'], length=len(raw),
                 FNV64=L.B.fnv64(raw), original_sha256=digest(raw), offset=offset)
    records = sorted([*book['classes'], added], key=L.matcher_key)
    packed = b''.join(struct.pack('<4I3Q', v['class_id'], v['loader'], v['length'], 1,
                                  v['FNV64'], v['offset'], 0) for v in records)
    match = dict(book, Source_epoch=epoch, classes=records, row_count=len(records))
    for key in ('blob', 'rows'):
        match.pop(key, None)
    indices = L.validate_matcher(match, packed, new_blob)
    dm = copy.deepcopy(definition)
    dm['Source_epoch'] = epoch
    dm['rows'].append(dict(row, dependency_first=len(dm['dependencies'])))
    dm['dependencies'].extend(row['dependencies'])
    dm['rows'].sort(key=lambda v: v['class_id'])
    positions = {}
    for i, v in enumerate(dm['rows']):
        positions[v['class_id']] = i
        v['matcher_index'] = indices[v['class_id']]
    L.validate_definition(dm, match, indices)
    am = copy.deepcopy(archive)
    am['Source_epoch'] = epoch
    for v in am['rows']:
        ident = v['class_id']
        item = records[indices[ident]]
        need((v['byte_offset'], v['byte_length']) == (item['offset'], item['length']) and
             item['source_id'] == archive['origins'][v['origin_index']]['source_id'],
             'Retained original JAR or Class byte span differs')
        v.update(definition_index=positions[ident], matcher_index=indices[ident])
    am['origins'].append(origin)
    am.setdefault('local_manifest_pools', []).append(origin['manifest_pool_symbol'])
    package = name.rpartition('/')[0]
    binary_name = name.replace('/', '.').encode('utf-16-le')
    binary_package = package.replace('/', '.').encode('utf-16-le')
    new_names = names + binary_name + binary_package
    am['UTF16_units'] = len(new_names) // 2
    am['rows'].append(dict(loader=2, name_id=row['name_id'], class_id=cid, origin_index=origin['index'],
                           parent=MAX, dependency_first=len(am['dependencies']),
                           dependency_count=row['dependency_count'], definition_index=positions[cid],
                           name_offset=len(names) // 2, name_length=len(binary_name) // 2,
                           package_offset=(len(names) + len(binary_name)) // 2,
                           package_length=len(binary_package) // 2, byte_offset=offset,
                           byte_length=len(raw), matcher_index=indices[cid], internal_name=name,
                           package=package, original_Class_SHA256=digest(raw), module=row['module'],
                           runtime_package=row['runtime_package']))
    am['dependencies'].extend(row['dependencies'])
    am['rows'].sort(key=lambda v: (v['loader'], v['name_id']))
    _archive_rows(am, dm, new_names)
    return dm, match, packed, new_blob, am, new_names

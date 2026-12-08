"""Prove absence in complete locked original archives/runtime-image inputs.

The result is an input-search proof, not an active VM loader/definition proof.
It never enables RLCM qualification or treats catalog omission as a negative.
The supplied jimage listing must be a successful invocation of the locked tool
on the locked module image. All resolved extracted classes are cross-checked.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import zipfile

spec = importlib.util.spec_from_file_location('negative_original_inputs', Path(__file__).with_name('original-source-delta.py'))
A = importlib.util.module_from_spec(spec)
spec.loader.exec_module(A)
need, artifact, checked = A.require, A.artifact, A.checked


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf8')


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def lock_identity(lock):
    files = sorted([[f['id'], f['role'], f['digest']] for f in lock['files']], key=lambda r: r[0])
    return digest(dict(schema=lock['schema'], tool=lock['tool_version'], game=lock['game_version'], side=lock['side'],
                       target=lock['target'], java_major=lock['java']['major'], java_version=lock['java']['version'],
                       java_runtime=[f['digest'] for f in lock['java']['runtime_files']], files=files,
                       classpath=lock['classpath'], main_class=lock['main_class']))


def catalog_identity(catalog):
    # This Rust identity serializes typed structs, unlike InputLock's JSON Value.
    # Preserve struct field order while sorting only the original BTreeMaps.
    def file_digest(row): return {k: row[k] for k in ['size', 'sha1', 'sha256']}
    packages = {key: {k: row[k] for k in ['module', 'loader']} for key, row in sorted(catalog['packages'].items())}
    classes = {}
    for key, row in sorted(catalog['classes'].items()):
        need(not row.get('generated'), 'Original system Class cannot be generated')
        classes[key] = {k: row[k] for k in ['loader', 'binary_name', 'source_id', 'jar_entry', 'java_class_major', 'sha256']}
    value = [catalog['schema'], catalog['mode'], catalog['input_fingerprint'], file_digest(catalog['image']['digest']),
             file_digest(catalog['extractor']['digest']), file_digest(catalog['module_snapshot']['digest']),
             catalog['module_snapshot_fingerprint'], packages, classes]
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf8')).hexdigest()


def verify_lock(lock):
    need(lock['schema'] == 1 and lock['game_version'] == '1.21.1' and lock['java']['major'] == 21
         and lock['target']['os'] == 'windows' and lock['target']['arch'] == 'x86_64', 'Locked Java21 Minecraft Windows profile required')
    need(lock['fingerprint'] == lock_identity(lock), 'Original input identity differs')
    ids = {f['id']: f for f in lock['files']}
    need(len(ids) == len(lock['files']) and lock['classpath'] and all(i in ids for i in lock['classpath']),
         'Complete ordered locked class path required')
    need(any(Path(f['path']) == Path(lock['java']['executable']) for f in lock['java']['runtime_files']),
         'Original selected tool runtime must remain locked')
    refs = [dict(path=f['path'], digest=f['digest']) for f in lock['files'] + lock['java']['runtime_files']]
    for ref in refs: checked(ref)
    return refs


def internal_name(name):
    need(isinstance(name, str) and name and len(name.encode('utf-16-le', errors='surrogatepass')) // 2 <= 65535
         and not any(c in name for c in '.;[\\:\0') and all(p for p in name.split('/')),
         'Exact scalar internal Class name required')
    return name


def safe_entry(name):
    need(name and '\\' not in name and '\0' not in name and ':' not in name
         and not name.startswith('/') and all(p not in ('', '.', '..') for p in name.split('/')),
         'Noncanonical archive/resource path')
    return name


def archive_index(path, java_major=21):
    """Read the complete central directory, effective Java21 entries and bytes."""
    need(java_major == 21, 'Only the locked Java21 search rules are admitted')
    path = Path(path)
    with zipfile.ZipFile(path) as archive:
        entries = archive.infolist()
        need(len(entries) <= 1_000_000, 'Archive entry budget exceeded')
        files = [entry for entry in entries if not entry.is_dir()]
        need(all(entry.orig_filename == entry.filename for entry in files),
             'Archive entry spelling was normalized by the host ZIP reader')
        names = [entry.filename for entry in files]
        need(len(names) == len(set(names)), 'Ambiguous duplicate archive entries')
        for name in names: safe_entry(name)
        manifest = {}
        if 'META-INF/MANIFEST.MF' in names:
            info = archive.getinfo('META-INF/MANIFEST.MF')
            need(info.file_size <= 4 * 1024 * 1024, 'Manifest input budget exceeded')
            manifest = A._manifest_main(archive.read(info))
        need(not manifest.get(b'class-path', b'').strip(), 'Manifest Class-Path requires an explicit expanded locked search profile')
        multi = manifest.get(b'multi-release', b'').lower() == b'true'
        selected, physical = {}, {}
        for entry in files:
            name = entry.filename
            if not name.endswith('.class'): continue
            release, base = 0, name
            if name.startswith('META-INF/versions/'):
                tail = name[len('META-INF/versions/'):]
                version, separator, base = tail.partition('/')
                if not separator or not re.fullmatch(r'[0-9]+', version): continue
                release = int(version)
                physical.setdefault(base, []).append(dict(entry=name, release=release, eligible=multi and 9 <= release <= java_major))
                if not multi or not 9 <= release <= java_major: continue
                # Noncanonical aliases must not silently disagree with a loader.
                need(str(release) == version, 'Noncanonical multi-release version needs a separate source rule')
            elif name.startswith('META-INF/'):
                continue
            else:
                physical.setdefault(base, []).append(dict(entry=name, release=0, eligible=True))
            if base == 'module-info.class': continue
            safe_entry(base)
            previous = selected.get(base)
            if previous is None or release > previous['release']:
                selected[base] = dict(entry=name, release=release)
        classes = {}
        for base, row in sorted(selected.items()):
            info = archive.getinfo(row['entry'])
            need(info.file_size <= 16 * 1024 * 1024, 'Original Class size budget exceeded')
            blob = archive.read(info)
            need(len(blob) >= 8 and blob[:4] == b'\xca\xfe\xba\xbe' and int.from_bytes(blob[4:6], 'big') != 65535
                 and 45 <= int.from_bytes(blob[6:8], 'big') <= 65, 'Original effective Class header/version differs')
            classes[base[:-6]] = dict(row, sha256=hashlib.sha256(blob).hexdigest(), bytes=len(blob),
                                      java_class_major=int.from_bytes(blob[6:8], 'big'))
        return dict(classes=classes, physical_classes=physical, multi_release=multi,
                    entries=len(entries), manifest_Class_Path=None, complete_central_directory_read=True)


def jimage_index(text, expected_image, expected_modules):
    lines = text.splitlines()
    need(lines and lines[0] == 'jimage: ' + str(expected_image), 'Exact original jimage input path required')
    modules, current = {}, None
    for line in lines[1:]:
        if not line.strip(): continue
        if line.startswith('Module: '):
            current = line[8:]
            need(re.fullmatch(r'[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*', current) and current not in modules,
                 'Unique canonical module header required')
            modules[current] = set()
        else:
            need(current is not None and line.startswith('    ') and line.strip() == line[4:],
                 'Unrecognized or truncated original jimage list')
            name = safe_entry(line[4:])
            need(name not in modules[current], 'Duplicate original runtime-image resource')
            modules[current].add(name)
    need(set(modules) == set(expected_modules), 'Full original runtime-image module coverage differs')
    need(all('module-info.class' in entries for entries in modules.values()), 'Incomplete module resource listing')
    return {name: sorted(entries) for name, entries in sorted(modules.items())}


def search_result(requests, archives, image):
    need(requests and len(requests) <= 4096 and len(set(requests)) == len(requests), 'Unique bounded input-search requests required')
    rows = []
    for name in requests:
        internal_name(name)
        jars = [dict(classpath_index=i, source_id=row['source_id'], effective=row['index']['classes'][name])
                for i, row in enumerate(archives) if name in row['index']['classes']]
        runtime = [module for module, entries in image.items() if name + '.class' in entries]
        rows.append(dict(internal_name=name, archive_hits=jars, all_runtime_module_hits=runtime,
                         absent_from_all_locked_original_search_inputs=not jars and not runtime))
    return rows


def prepare(lock_path, catalog_path, nominal_path, listing_path, requests):
    producer_refs = [artifact(__file__), artifact(A.__file__)]
    lock_ref, catalog_ref, nominal_ref, listing_ref = map(artifact, [lock_path, catalog_path, nominal_path, listing_path])
    lock = json.loads(checked(lock_ref).read_bytes()); locked_refs = verify_lock(lock)
    catalog = json.loads(checked(catalog_ref).read_bytes()); listing = json.loads(checked(listing_ref).read_bytes())
    need(catalog['schema'] == 1 and catalog['mode'] == 'resolved_system_classes'
         and catalog['input_fingerprint'] == lock['fingerprint'] and catalog['fingerprint'] == catalog_identity(catalog),
         'Original JDK catalog identity differs')
    need(listing['verified'] is True and listing['exit_code'] == 0 and listing['JDK_jimage_metadata_tool_executed'] is True
         and listing['guest_Java_or_JVM_fallback_executed'] is False and listing['inputs_before_after_equal'] is True,
         'Successful locked-tool metadata listing required')
    need(listing['argv'] == [catalog['extractor']['path'], 'list', catalog['image']['path']], 'Listing tool/image command differs')
    for ref in listing['inputs']: checked(ref)
    need(any(Path(f['path']) == Path(catalog['image']['path']) and f['digest'] == catalog['image']['digest']
             for f in lock['java']['runtime_files']), 'Runtime module image is not an exact original locked input')
    snapshot_ref = catalog['module_snapshot']; snapshot = json.loads(checked(snapshot_ref).read_bytes())
    need(snapshot['input_fingerprint'] == lock['fingerprint'] and snapshot['fingerprint'] == catalog['module_snapshot_fingerprint']
         and snapshot['image'] == catalog['image'] and snapshot['extractor'] == catalog['extractor'],
         'Original resolved-module snapshot identity differs')
    image = jimage_index(checked(listing['stdout']).read_text(encoding='utf8'), catalog['image']['path'], snapshot['modules'])
    resolved = set(snapshot['graph']['resolved'])
    need(resolved <= set(image) and resolved, 'Complete resolved module set required')
    physical = {str(path.relative_to(Path(catalog_path).parent / 'image')).replace('\\', '/')
                for path in (Path(catalog_path).parent / 'image').rglob('*.class') if path.name != 'module-info.class'}
    image_classes = {module + '/' + name for module in resolved for name in image[module]
                     if name.endswith('.class') and name != 'module-info.class'}
    expected = {row['jar_entry'] for row in catalog['classes'].values()}
    need(physical == expected == image_classes, 'Physical extracted Class tree, original image listing and catalog differ')
    jdk_inputs = [catalog['image'], catalog['extractor'], snapshot_ref]
    image_root = (Path(catalog_path).parent / 'image').resolve()
    for module in resolved:
        ref = artifact(image_root / module / 'module-info.class')
        need(ref['digest']['sha256'] == snapshot['modules'][module]['sha256'], 'Extracted original module descriptor differs')
        jdk_inputs.append(ref)
    jdk_origins = {}
    for binary, origin in catalog['classes'].items():
        name = binary.replace('.', '/'); module = origin['source_id'].removeprefix('jdk:')
        need(origin['source_id'].startswith('jdk:') and module in resolved and origin['binary_name'] == binary
             and origin['jar_entry'] == module + '/' + name + '.class', 'Canonical original system entry required')
        safe_entry(origin['jar_entry']); path = (image_root / origin['jar_entry']).resolve()
        need(path.is_relative_to(image_root), 'Original system Class escaped the extracted image')
        owner = catalog['packages'].get(name.rsplit('/', 1)[0])
        need(owner == dict(module=module, loader=origin['loader']), 'Original builtin package owner differs')
        ref = artifact(path); blob = checked(ref).read_bytes()
        need(ref['digest']['sha256'] == origin['sha256']
             and len(blob) >= 8 and int.from_bytes(blob[6:8], 'big') == origin['java_class_major'], 'Complete extracted original JDK Class bytes differ')
        jdk_origins[origin['loader'], binary.replace('.', '/')] = origin
        jdk_inputs.append(ref)
    by_id = {row['id']: row for row in lock['files']}; archives = []; effective = {}
    for i, ident in enumerate(lock['classpath']):
        locked = by_id[ident]; index = archive_index(checked(locked), 21)
        row = dict(classpath_index=i, source_id=ident, archive=dict(path=locked['path'], digest=locked['digest']), index=index)
        archives.append(row)
        for name, entry in index['classes'].items():
            effective.setdefault(('vanilla-application', name), dict(source_id=ident, jar_entry=entry['entry'],
                sha256=entry['sha256'], java_class_major=entry['java_class_major']))
    nominal = [json.loads(line) for line in checked(nominal_ref).read_text(encoding='utf8').splitlines()]
    original = {(row['origin']['loader'], row['name']): row['origin'] for row in nominal}
    need(len(original) == len(nominal) and set(original) == set(jdk_origins) | set(effective), 'Whole original nominal input inventory differs')
    for key, origin in jdk_origins.items(): need(original[key] == origin, 'Original JDK nominal identity differs')
    for key, entry in effective.items():
        need(all(original[key][field] == entry[field] for field in ['source_id', 'jar_entry', 'sha256', 'java_class_major']),
             'Effective original archive selection differs from nominal catalog')
    results = search_result(requests, archives, image)
    refs = [*producer_refs, lock_ref, catalog_ref, nominal_ref, listing_ref,
            listing['stdout'], listing['stderr'], *listing['inputs'], *locked_refs, *jdk_inputs]
    unique = {(ref['path'], ref['digest']['sha256']): ref for ref in refs}
    for ref in unique.values(): checked(ref)
    after = {str(path.relative_to(image_root)).replace('\\', '/')
             for path in image_root.rglob('*.class') if path.name != 'module-info.class'}
    need(after == physical, 'Extracted original Class directory membership changed during the search')
    return dict(schema='complete_locked_original_input_search_v1', verified=True, Source_only=True,
                input_fingerprint=lock['fingerprint'], jdk_fingerprint=catalog['fingerprint'], java_major=21,
                archives=archives, runtime_image_resources=image, complete_original_nominal_classes=len(nominal),
                original_JDK_classes=len(jdk_origins), effective_original_application_classes=len(effective),
                physical_JDK_image_catalog_and_jimage_list_equal=True, ordered_effective_archives_equal_original_catalog=True,
                requests=results, complete_original_input_search=True,
                all_requested_names_absent=all(row['absent_from_all_locked_original_search_inputs'] for row in results),
                runtime_loader_or_definition_profile_bound=False, RLCM_qualification_granted=False,
                JDK_jimage_metadata_tool_executed=True, guest_Java_or_JVM_fallback_executed=False,
                inputs=list(unique.values()), inputs_before_after_equal=True, full_game_ready=False)

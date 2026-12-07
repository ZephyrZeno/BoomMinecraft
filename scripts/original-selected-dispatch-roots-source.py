"""Discover missing original Code behind already-selected dispatch sites.

Replay a caller-scoped slice of current tables through the original producer.
The temporary subtraction view is only a replay device, never an historical
selection or a claim that these sites are new. Every receiver is retained.
No Java, assembly, native implementation, or runtime admission is produced.
"""
from pathlib import Path
import hashlib
import importlib.util

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('selected_dispatch_original', ROOT / 'scripts/original-dispatch-data-source.py')
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
A, require = T.A, T.A.require
spec = importlib.util.spec_from_file_location('selected_dispatch_inverse', ROOT / 'scripts/normal-lambda-initializer-source.py')
H = importlib.util.module_from_spec(spec)
spec.loader.exec_module(H)


def discover(sources, current, caller_UIDs, *, target_Class_ids=None):
    callers = set(caller_UIDs)
    require(callers and all(type(uid) is int and str(uid) in current['selected_methods'] for uid in callers),
            'Nonempty selected original caller UIDs required')
    owners = {uid: host for host in sources.classes for uid in host['method_ids']}
    original_classes, inputs, caller_rows, labels = {}, [], [], set()
    focus = None if target_Class_ids is None else set(target_Class_ids)
    require(focus is None or focus and all(type(cid) is int and 0 <= cid < len(sources.classes) and
            sources.classes[cid]['id'] == cid for cid in focus), 'Original target Class scope required')
    checked_files, cache_hits = {}, 0

    def stamp(path):
        stat = path.stat()
        return stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns, stat.st_ino

    def verify(ref):
        nonlocal cache_hits
        key = str(Path(ref['path']).resolve()).casefold()
        if key in checked_files:
            previous, path, initial = checked_files[key]
            require(previous['digest'] == ref['digest'] and stamp(path) == initial, 'Cached original source artifact changed')
            cache_hits += 1
            return path
        path = A.checked(ref)
        checked_files[key] = ref, path, stamp(path)
        return path

    original_reader, class_source_inverse = H.project(A.original_class, [
        ("directory=(checked(catalog).parent/'image').resolve()", "directory=(verify(catalog).parent/'image').resolve()"),
        ('backing=artifact(path);blob=checked(backing).read_bytes();inputs=[catalog,backing]',
         'backing=artifact(path);blob=verify(backing).read_bytes();inputs=[catalog,backing]'),
        ('with zipfile.ZipFile(checked(backing)) as archive:', 'with zipfile.ZipFile(verify(backing)) as archive:'),
    ], dict(verify=verify))

    def original(host):
        if host['id'] not in original_classes:
            blob, backing = original_reader(sources.summary, host)
            raw = T.C.I.Source(blob)
            require(raw.name == host['name'] and len(raw.methods) == len(host['method_ids']), 'Original Class method inventory differs')
            original_classes[host['id']] = raw
            # The parser cache contains only the exact original bytes just
            # checked above; this also avoids hashing the same JAR per site.
            sources.parsed[host['id']] = raw
            inputs.extend(backing)
        return original_classes[host['id']]

    for uid in sorted(callers):
        host = owners[uid]
        raw = original(host)
        method = raw.methods[host['method_ids'].index(uid)]
        code = raw.code(method)
        require(code is not None, 'Selected caller requires original Java Code')
        identity = dict(class_id=host['id'], name=method['name'], descriptor=method['descriptor'],
                        code_sha256=hashlib.sha256(code['bytes']).hexdigest(), source_sha256=host['origin']['sha256'])
        require(current['selected_methods'][str(uid)] == identity, 'Selected caller original Code differs')
        caller_rows.append(dict(UID=uid, **identity))
        for op in T.C.I.stream(code['bytes']):
            if op['opcode'] not in (182, 185):
                continue
            cp = op['operand']['Constant'] if op['opcode'] == 182 else op['operand']['Interface']['constant']
            labels.add(f'boom_batch_call_{host["id"]}_{cp}_{op["opcode"]}')
    # Derive membership from original instructions, not from the site record's
    # caller list. A modified caller list must fail replay rather than hide a site.
    sites = {key: row for key, row in current['selected_dispatch_sites'].items() if key in labels}
    require(sites, 'Selected callers must reference current original dispatch sites')
    tables = {str(row['table']): current['selected_dispatch_tables'][str(row['table'])] for row in sites.values()}
    symbols = {'boom_batch_vconstraints_' + key for key in sites} | {'boom_batch_vtable' + key for key in tables}
    data = {key: current['selected_dispatch_data_sha256'][key] for key in symbols}
    view = dict(current)
    for key, subset in (('selected_dispatch_sites', sites), ('selected_dispatch_tables', tables),
                        ('selected_dispatch_data_sha256', data)):
        view[key] = {name: row for name, row in current[key].items() if name not in subset}
    delta = A.source_difference(view, current)
    # Only the redundant whole-file hash calls change. All original table,
    # caller, Code, fragment and receiver checks remain in the replay producer.
    project, source_inverse = H.project(T.project, [
        ("A.checked(contract['index'])", "verify(contract['index'])"),
        ('path=A.checked(ref)', 'path=verify(ref)'),
    ], dict(verify=verify))
    replay = project(sources, current, delta)
    require(set(replay['sites']) == set(sites) and set(replay['tables']) == set(tables), 'Complete current replay slice required')
    target_rows, roots, no_Code, deferred = [], [], [], []
    inputs += replay['inputs']
    for uid in replay['unselected_target_UIDs']:
        host = owners[uid]
        if focus is not None and host['id'] not in focus:
            deferred.append(dict(UID=uid, Class=host['id'], owner=host['name'],
                                 Class_SHA256=host['origin']['sha256'], Code_classification_deferred=True))
            continue
        raw = original(host)
        method = raw.methods[host['method_ids'].index(uid)]
        code = raw.code(method)
        row = dict(UID=uid, Class=host['id'], loader=host['origin']['loader'], owner=host['name'],
                   name=method['name'], descriptor=method['descriptor'], access=method['access'],
                   Class_SHA256=host['origin']['sha256'],
                   Code_SHA256=hashlib.sha256(code['bytes']).hexdigest() if code is not None else None,
                   has_Java_Code=code is not None)
        target_rows.append(row)
        (roots if code is not None else no_Code).append(row)
    inputs += [A.artifact(module.__file__) for module in (H, T, T.B, T.C, T.D, A)] + [A.artifact(__file__)]
    unique = {str(Path(ref['path']).resolve()).casefold(): ref for ref in inputs}
    for ref in unique.values():
        A.checked(ref)
    for ref, path, initial in checked_files.values():
        require(stamp(path) == initial, 'Original source artifact changed before final verification')
    return dict(verified=True, caller_UIDs=sorted(callers), callers=caller_rows, sites=replay['sites'], tables=replay['tables'],
                original_callers=replay['original_callers'], replay_assembly=replay['assembly'],
                unselected_target_UIDs=replay['unselected_target_UIDs'], targets=target_rows,
                original_method_roots=roots, abstract_or_native_targets=no_Code, deferred_targets=deferred,
                target_Class_scope=sorted(focus) if focus is not None else None,
                all_original_receivers_retained=True, already_selected_sites_replayed=True,
                synthetic_subtraction_view_is_not_a_historical_delta=True, source_selection_changed=False,
                checked_artifact_cache=dict(files=len(checked_files), repeated_whole_file_hashes_avoided=cache_hits,
                                            complete_source_inverse=source_inverse, original_Class_reader_inverse=class_source_inverse,
                                            every_file_rehashed_after=True),
                Java_implementations_supplied=0, Native_executed=False, full_game_ready=False,
                inputs=list(unique.values()), inputs_before_after_equal=True)

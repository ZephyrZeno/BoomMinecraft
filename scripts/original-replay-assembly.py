"""Assemble qualified original methods in bounded, independent ML64 runs.

Each input retains its own object and relocation table. The second run uses
the reverse input order so a symbol or option leaking from the preceding
file cannot silently satisfy both builds. No link or execution occurs here.
"""
from pathlib import Path
import hashlib
import json
import os
import subprocess


MAX_FILES = 48
MAX_COMMAND_UNITS = 7900


def require(value, message):
    if not value:
        raise ValueError(message)


def _arguments(assembler, paths):
    return [str(assembler), '/nologo', '/c', *map(str, paths)]


def _length(assembler, paths):
    command = subprocess.list2cmdline(_arguments(assembler, paths))
    return len(command.encode('utf-16-le')) // 2 + 1


def _groups(assembler, sources):
    group = []
    for path in sources:
        if group and (len(group) == MAX_FILES or _length(assembler, group + [path]) > MAX_COMMAND_UNITS):
            yield group
            group = []
        require(_length(assembler, [path]) <= MAX_COMMAND_UNITS, 'Method path exceeds assembler command budget')
        group.append(path)
    if group:
        yield group


def _sources(replay, reports, checked, *, prefetch=False):
    """Bind every assembler input to a qualified method and its compiler report."""
    require(replay['verified'] is True and replay['Source_only'] is True
            and replay['nominal_ids_unchanged'] is True and (prefetch or not replay['failed_methods'])
            and replay['method_machine_admitted'] is False and replay['actual_graph_installed'] is False
            and replay['full_game_ready'] is False, 'Complete unlinked original replay required')
    methods = replay['original_methods']
    by_id = {m['UID']: m for m in methods}
    require(by_id and len(methods) == len(by_id) and all(type(i) is int and 0 <= i <= 0xffffffff for i in by_id),
            'Expected distinct original method IDs')
    failed = {m['UID']: m['diagnostic'] for m in replay['failed_methods']}
    require(len(failed) == len(replay['failed_methods']) and not failed.keys() & by_id.keys()
            and all(type(k) is int and 0 <= k <= 0xffffffff and isinstance(v, str) and v for k, v in failed.items()),
            'Invalid or duplicate failed method')
    sources = {}
    seen = set()
    for report in reports:
        rows = report['methods']
        failures = sum(row['method']['id'] in failed for row in rows)
        require(rows and len(rows) == report['requests'] == report['assembly_emitted'] + failures
                and report['failed_methods'] == failures and report['runtime_admission_complete'] is False,
                'Incomplete original compiler report')
        for row in rows:
            uid = row['method']['id']
            if uid in failed:
                require(type(uid) is int and uid not in seen and row['assembly'] is None
                        and row['method']['assembly_emitted'] is False
                        and row['method']['diagnostic'] == failed[uid], 'Changed failed method result')
                seen.add(uid)
                continue
            require(type(uid) is int and uid in by_id and uid not in seen, 'Unexpected or repeated compiler result')
            method = by_id[uid]
            require(row['class_id'] == method['Class'] and row['class_sha256'] == method['Class_SHA256']
                    and row['method']['code_sha256'] == method['Code_SHA256']
                    and row['method']['name'] == method['name'] and row['method']['descriptor'] == method['descriptor']
                    and row['method']['assembly_emitted'] is True and row['method']['operand_verified'] is True,
                    'Compiler result belongs to another original method')
            ref = row['assembly']
            path = Path(checked(ref))
            require(path.is_absolute() and path.name == f'method-{uid}.asm' and path not in sources,
                    'Expected one distinct compiler assembly file per method')
            text = path.read_bytes().replace(b'\r\n', b'\n')
            require(hashlib.sha256(text).hexdigest() == method['assembly_SHA256'],
                    'Qualified method assembly changed')
            sources[path] = (uid, ref)
            seen.add(uid)
    require(seen == by_id.keys() | failed.keys(), 'Missing original compiler result')
    return sources


def _run(assembler, paths, directory):
    directory.mkdir()
    args = _arguments(assembler, paths)
    log = directory.with_suffix('.log')
    with log.open('xb') as stream:
        with subprocess.Popen(args, cwd=directory, stdin=subprocess.DEVNULL, stdout=stream,
                              stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW) as child:
            status = child.wait()
    require(status == 0, f'ML64 failed with status {status}. See {log}')
    expected = {p.stem + '.obj' for p in paths}
    require({p.name for p in directory.iterdir()} == expected, 'Unexpected or missing ML64 output')
    return dict(pid=child.pid, exit_code=status, log=log, command_units=_length(assembler, paths))


def _pair(uid, source, left, right, *, artifact, checked, read_coff):
    require(not os.path.samefile(left, right), 'Independent objects required')
    obj, canonical = artifact(left), artifact(right)
    first, second = read_coff(left), read_coff(right)
    require(first == second, f'Nondebug COFF, symbols or relocations differ for method {uid}')
    name = 'boom_m' + str(uid)
    require(sorted(first['exports']) == [name, name + '_body'], 'Unexpected original method exports')
    for ref in (obj, canonical, source):
        checked(ref)
    return dict(UID=uid, role='original-' + str(uid), assembly=source, canonical_assembly=source,
                object=obj, canonical_object=canonical, exports=first['exports'], imports=first['imports'],
                complete_COFF_equal=True, original_assembly=None, previous=None)


def classify(units, known, diagnostics):
    """Keep diagnostic stubs separate from actual providers of imported names."""
    provided, needed, seen = set(), set(), set()
    for unit in units:
        uid = unit['UID']
        name = 'boom_m' + str(uid)
        require(type(uid) is int and uid >= 0 and uid not in seen and unit['complete_COFF_equal'] is True
                and sorted(unit['exports']) == [name, name + '_body'], 'Incomplete method object pair')
        seen.add(uid)
        provided.update(unit['exports'])
        needed.update(unit['imports'])
    require(seen and not provided.intersection(known) and not diagnostics.intersection(known),
            'Ambiguous original method providers')
    needed.difference_update(provided)
    missing = needed - known
    return dict(assembly_emitted=len(seen), complete_COFF_equal=True, available_imports=sorted(needed & known),
                absent_imports=sorted(missing - diagnostics), diagnostic_imports=sorted(missing & diagnostics),
                all_imports_resolved=not missing, diagnostic_replacements_required=sorted(provided & diagnostics))


def demand_objects(demand, batch, replay, reports, machine, *, known, diagnostics,
                   artifact, checked, read_coff):
    """Select the requested methods from a replay that also compiled future callbacks.

    Verify the original compiler requests and both objects for each selected
    method. Recompute imports with the current providers so a prefetched
    method cannot silently supply a dependency of the installed program.
    """
    wanted = _demand_ids(demand, batch)
    return _select_objects(batch, replay, reports, machine, wanted, known, diagnostics,
                           artifact, checked, read_coff)


def _demand_ids(demand, batch):
    requested = demand['compiler_requests']
    rows = batch['compiler_requests']
    count = batch['demand_count']
    require(demand['verified'] and batch['verified'] and demand['entry'] == batch['entry']
            and demand['actual_build'] == batch['actual_build'] and demand['actual_PE'] == batch['actual_PE']
            and not demand['dispatch_rows_pruned'] and not batch['dispatch_rows_pruned']
            and not demand['linked'] and not batch['linked'] and not demand['executed'] and not batch['executed'],
            'Expected unlinked requests from the same entry')
    require(type(count) is int and count == len(requested) and count > 0 and requested == rows[:count]
            and demand['calls'] == batch['calls'][:len(demand['calls'])]
            and [r['method_id'] for r in rows[count:]] == batch['prefetched_method_ids'],
            'Changed request order or lookahead boundary')
    return [row['method_id'] for row in requested]


def callback_objects(demand, hit, batch, replay, reports, machine, *, known, diagnostics,
                     artifact, checked, read_coff):
    """Reuse paired objects only after compile_entry has revalidated a later callback.

    The new request can use part of the lookahead in a different order. Bind
    each selected method to both its revalidated source and the original
    object pair. Never reuse the old image's import classification.
    """
    require(hit['implementation_ids'] == demand['implementation_ids'],
            'Different callback implementations')
    return _reused_objects(demand, hit, batch, replay, reports, machine, len(hit['reused_method_ids']),
                           known, diagnostics, artifact, checked, read_coff)


def virtual_objects(demand, hit, batch, replay, reports, machine, *, known, diagnostics,
                    artifact, checked, read_coff):
    """Recheck paired objects for the current demand prefix at a retained call."""
    site = hit['virtual_site']
    ids = hit['reused_method_ids']
    count = demand['demand_count']
    require(type(count) is int and 0 < count <= len(ids) and demand['prefetched_method_ids'] == ids[count:]
            and all(demand[k] == hit[k] for k in ('entry', 'actual_build', 'actual_PE', 'demand_count'))
            and not demand['execution_inferred'] and not demand['compiled']
            and site['target'] == ids[0], 'Different observed virtual method batch')
    require(any(not old['observed'] and all(old[k] == site[k] for k in ('target', 'table', 'label'))
                and any(row['caller'] == site['caller'] and row['PC'] == site['PC'] for row in old['occurrences'])
                for old in batch['virtual_lookahead_sites']), 'Different virtual lookahead site')
    return _reused_objects(demand, hit, batch, replay, reports, machine, count,
                           known, diagnostics, artifact, checked, read_coff)


def _reused_objects(demand, hit, batch, replay, reports, machine, count_needed,
                    known, diagnostics, artifact, checked, read_coff):
    candidate = hit['candidate']
    ids = hit['reused_method_ids']
    rows = batch['compiler_requests']
    count = batch['demand_count']
    require(demand['verified'] and batch['verified'] and candidate['verified'] and candidate['Source_only']
            and not candidate['failed_methods'] and not candidate['method_machine_admitted']
            and not candidate['actual_graph_installed'] and not candidate['full_game_ready']
            and not hit['compiler_invocations'] and not hit['factories_installed']
            and not hit['dispatch_emitted'] and not hit['implementation_observed']
            and all(not plan[k] for plan in (batch, demand)
                    for k in ('linked', 'executed', 'dispatch_rows_pruned', 'actual_graph_installed'))
            and machine['qualified_source'] == hit['source']
            and all(batch[k] == replay[k] == machine[k] for k in ('actual_build', 'actual_PE')),
            'Expected unlinked lookahead objects and a revalidated request')
    require(type(count) is int and 0 < count < len(rows)
            and batch['prefetched_method_ids'] == [r['method_id'] for r in rows[count:]],
            'Different lookahead boundary')
    future = {r['method_id']: r for r in rows[count:]}
    require(ids and all(type(i) is int and i in future for i in ids) and len(ids) == len(set(ids))
            and demand['compiler_requests'] == [future[i] for i in ids],
            'Demand does not match precompiled requests')
    chosen = ids[:count_needed]
    result = _select_objects(batch, replay, reports, machine, chosen,
                             known, diagnostics, artifact, checked, read_coff)
    require(len(candidate['original_methods']) == len(hit['assemblies']) == len(ids)
            and result['original_methods'] == candidate['original_methods'][:count_needed]
            and [checked(u['assembly']) for u in result['units']] == [checked(a) for a in hit['assemblies'][:count_needed]],
            'Different revalidated source')
    return dict(result, reused_method_ids=chosen, assembler_invocations=0,
                factories_installed=False, implementation_observed=False)


def _match_requests(rows, methods):
    ids = [r['method_id'] for r in rows]
    require(all(type(i) is int for i in ids) and len(ids) == len(set(ids))
            and set(ids) == methods.keys(), 'Incomplete or repeated batch methods')
    for row in rows:
        method = methods[row['method_id']]
        require(row == dict(method_id=method['UID'], class_id=method['Class'], name=method['name'],
                            descriptor=method['descriptor'], class_sha256=method['Class_SHA256'],
                            code_sha256=method['Code_SHA256']), 'Compiler request no longer matches original Code')


def _select_objects(batch, replay, reports, machine, wanted, known, diagnostics, artifact, checked, read_coff):
    require(machine['verified'] and machine['complete_COFF_equal'] and not machine['actual_graph_installed']
            and not machine['linked'] and not machine['executed'] and not machine['full_game_ready'],
            'Expected paired objects from an unlinked replay')
    rows = batch['compiler_requests']
    sources = {uid: ref for uid, ref in _sources(replay, reports, checked).values()}
    methods = {m['UID']: m for m in replay['original_methods']}
    units = {u['UID']: u for u in machine['units']}
    _match_requests(rows, methods)
    require(all(type(u['UID']) is int for u in machine['units'])
            and len(rows) == len(machine['units']) == machine['assembly_emitted']
            and units.keys() == methods.keys(), 'Incomplete or repeated batch methods')
    selected = []
    for uid in wanted:
        unit = units[uid]
        pair = _pair(uid, sources[uid], checked(unit['object']), checked(unit['canonical_object']),
                     artifact=artifact, checked=checked, read_coff=read_coff)
        require(pair == unit, 'Object or compiler input changed since assembly')
        selected.append(pair)
    result = classify(selected, known, diagnostics)
    originals = [methods[i] for i in wanted]
    chosen = set(wanted)
    return dict(result, verified=True, units=selected, original_methods=originals,
                original_PCs=sum(len(m['emitted_PCs']) for m in originals),
                Code_bytes=sum(len(m['Code_hex']) // 2 for m in originals),
                prefetched_method_ids=[i for i in batch['prefetched_method_ids'] if i not in chosen],
                actual_graph_installed=False,
                linked=False, executed=False, full_game_ready=False)


def assemble(replay, reports, *, assembler, work, known, diagnostics, artifact, checked, read_coff,
             progress=None):
    """Use the launch compiler's pinned assembler, artifact reader and complete COFF normalizer."""
    return _assemble(replay, _sources(replay, reports, checked), assembler=assembler, work=work, known=known,
                     diagnostics=diagnostics, artifact=artifact, checked=checked, read_coff=read_coff, progress=progress)


def assemble_prefetch(replay, reports, *, checked, **options):
    """Pair emitted candidates and keep every original failure outside the admission path."""
    sources = _sources(replay, reports, checked, prefetch=True)
    pairs = _assemble(replay, sources, checked=checked, **options)
    return dict(paired_candidates=pairs, failed_methods=replay['failed_methods'],
                runtime_admission_complete=False, actual_graph_installed=False, linked=False, executed=False)


def _assemble(replay, sources, *, assembler, work, known, diagnostics, artifact, checked, read_coff,
              progress=None):
    tool = Path(checked(assembler))
    require(tool.is_absolute() and tool.name.lower() == 'ml64.exe', 'Pinned ML64 required')
    groups = list(_groups(tool, sources))
    work = Path(work).absolute()
    work.mkdir()
    units, runs = [], []
    for index, paths in enumerate(groups):
        root = work / f'part-{index:04d}'
        root.mkdir()
        first, second = root / 'actual', root / 'canonical'
        for folder, order in ((first, paths), (second, paths[::-1])):
            run = _run(tool, order, folder)
            run['log'] = artifact(run['log'])
            runs.append(dict(run, index=index, side=folder.name, methods=[sources[p][0] for p in order]))
        for path in paths:
            uid, ref = sources[path]
            obj = path.stem + '.obj'
            units.append(_pair(uid, ref, first / obj, second / obj,
                               artifact=artifact, checked=checked, read_coff=read_coff))
        if progress:
            progress(len(units), len(sources))
    checked(assembler)
    result = classify(units, known, diagnostics)
    return dict(result, verified=True, assembler=assembler, units=units, runs=runs,
                original_PCs=sum(len(m['emitted_PCs']) for m in replay['original_methods']),
                Code_bytes=sum(len(m['Code_hex']) // 2 for m in replay['original_methods']),
                actual_graph_installed=False, linked=False, executed=False, full_game_ready=False)


def _entry_demand(result):
    route, demand = result['route'], result['demand']
    original = route['request']
    require(original['verified'] and original['compiler_requests'] and not original['dispatch_rows_pruned']
            and not original['linked'] and not original['executed']
            and (original['actual_build'], original['actual_PE'], original['entry']) ==
            (demand['actual_build'], demand['actual_PE'], demand['entry']) ==
            (route['stop']['actual_build'], route['stop']['actual_PE'], route['stop']['actual_observation'])
            and demand['compiler_requests'][:len(original['compiler_requests'])] == original['compiler_requests']
            and demand['calls'][:len(original['calls'])] == original['calls'],
            'Class preparation changed the observed entry')
    return _demand_ids(demand, result['batch'])


def reuse_entry(result, machine_ref, *, known, diagnostics, artifact, checked, read_coff):
    """Recheck a virtual hit against its pinned archive and the current image's providers."""
    hit = result['compilation']
    require(result['route']['kind'] == 'bytecode' and hit and hit.get('virtual_site')
            and hit['compiler_invocations'] == 0, 'Expected a virtual entry cache hit')
    wanted = _entry_demand(result)
    machine = json.loads(checked(machine_ref).read_bytes())
    require(machine['qualified_source'] == hit['source'], 'Objects belong to a different replay')
    replay = json.loads(checked(hit['source']).read_bytes())
    plan = json.loads(checked(replay['plan']).read_bytes())
    require(machine['plan'] == plan and replay['prefetched_method_ids'] == plan['prefetched_method_ids']
            and not replay['linked'] and not replay['executed'], 'Changed prefetch plan')
    report = json.loads(checked(replay['report']).read_bytes())
    selected = virtual_objects(result['batch'], hit, plan, replay, [report], machine,
                               known=known, diagnostics=diagnostics, artifact=artifact,
                               checked=checked, read_coff=read_coff)
    require(selected['reused_method_ids'] == wanted, 'Different entry demand')
    return selected


def assemble_entry(result, *, assembler, work, known, diagnostics, artifact, checked, read_coff,
                   progress=None):
    """Pair a fresh compiler result, keeping lookahead providers out of the demand set."""
    route, batch, compiled = result['route'], result['batch'], result['compilation']
    require(compiled and not compiled.get('reused_method_ids') and compiled.get('compiler_invocations', 1) == 1,
            'Expected one fresh compiler invocation')
    requests, report = (artifact(Path(compiled[k])) for k in ('requests', 'report'))
    rows = json.loads(Path(checked(requests)).read_bytes())
    require(rows and rows == batch['compiler_requests'], 'Compiler request file differs from entry plan')
    if route['kind'] == 'bytecode':
        wanted = _entry_demand(result)
    reports = [json.loads(Path(checked(report)).read_bytes())]
    replay = compiled['candidate']
    _match_requests(rows, {m['UID']: m for m in replay['original_methods']})
    args = dict(known=known, diagnostics=diagnostics, artifact=artifact, checked=checked, read_coff=read_coff)
    machine = assemble(replay, reports, assembler=assembler, work=work, progress=progress, **args)
    selected = None
    if route['kind'] == 'bytecode':
        selected = _select_objects(batch, replay, reports, machine, wanted, **args)
    checked(requests)
    checked(report)
    return dict(machine=machine, demand_objects=selected)

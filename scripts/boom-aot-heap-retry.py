"""Retry a verified, exhausted development entry with a matching MASM heap profile.

This profile keeps the object ABI, all Java calls and the explicit collector.
Only the process request, its receipt and the assembly range checks grow.
"""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import shutil
import subprocess


spec = spec_from_file_location('retry_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, artifact, write, require = B.read, B.checked, B.artifact, B.write, B.require
TABLES = B._load('boom-aot-tables')
PROFILE = B._load('entry-heap-budget-source')
HEAP = B._load('boom-aot-heap')
COFF = B._load('jimage-owner-candidate')
INITIAL, EXPANDED = 1 << 30, PROFILE.RETRY_BYTES
RUNTIME = HEAP.SOURCE.parent
DLL_ROLES = ('heap', 'access_context', 'class_loaders', 'module_objects', 'reflection_arrays', 'signals',
             'string_chars', 'string_lowercase', 'string_prefix', 'string_split', 'thread_natives',
             'thread_registry', 'unsafe_bootstrap')
PROVIDERS = dict(monitor_error_abort='boom_monitor_abort_error_owned', primitive_span='boom_primitive_heap_span',
                 startup_domain='boom_startup_pd_admit_main', archive_manifest='boom_class_archive_manifest',
                 windows_seed='boom_windows_seed_generate')
EXE_ROLES = ('process_entry', 'array_table', 'access_table', *PROVIDERS)


def exhausted(heap):
    """Retry only the observed early failure with at most one minimal payload left."""
    # heap.asm aligns to 16 bytes and splits only when a 32-byte header fits.
    # With no collection the free tail can be empty, header-only, or hold one
    # 16-byte payload. In particular, 16 bytes alone cannot be a free block.
    return (heap['budget'] == INITIAL and heap['capacity'] == INITIAL - 128
            and heap['remaining'] == heap['capacity'] - heap['allocated']
            and heap['remaining'] in (0, 32, 48) and heap['allocated'] == heap['peak']
            and heap['diagnostic'] == heap['cleanup'] == 0
            and not heap['collections'] and not heap['freed'] and heap['Main'] == [1, 1, 0]
            and heap['kind'] == 3 and heap['native_error'] == 20 and heap['exit_before_reports'] == 70
            and heap['directory_report_status'] == 170)


def evidence(candidate, execution):
    run, build = read(execution), read(candidate)
    if (run['process_exit'] != 74 or run['timed_out'] or not run['natural_termination']
            or build['heap_budget'] != INITIAL or 'demand_audit' not in build):
        return None
    pe = read(run['actual_PE'])
    require(run['verified'] and run['Native_executed'] and run['input_artifacts_verified_before_and_after']
            and not run['account_or_token_files_read'] and not run['full_game_ready']
            and pe['verified'] and pe['complete_named_relocation_closure'] and pe['heap']['budget'] == INITIAL
            and pe['actual_build'] == candidate == run['actual_build'] and pe['EXE'] == build['EXE'] == run['EXE']
            and build['verified'] and build['linked'] and build['development_only'] and build['server_argument'] == 'nogui'
            and build['inputs_before_after_equal'] and not build['full_game_ready']
            and 'heap_retry' not in read(build['demand_audit']), 'Unrelated heap retry evidence')
    files = [r for r in run['reports'] if Path(r['path']).name == 'entry-heap.bin']
    if len(files) != 1 or any(Path(r['path']).name == 'vm-entry-status.bin' for r in run['reports']):
        return None
    counters = PROFILE.decode(checked(files[0]).read_bytes(), INITIAL)
    if exhausted(counters):
        return dict(candidate=candidate, execution=execution, pe=run['actual_PE'], report=files[0], counters=counters)
    return None


def project(role, text):
    """Specialize the sources, never patch an executable or an object file."""
    if role == 'process_entry':
        new = PROFILE.resize(text, INITIAL, EXPANDED, expanded=True)
        require(PROFILE.resize(new, EXPANDED, INITIAL, expanded=True) == text, 'Irreversible entry budget')
        return new
    require(role in DLL_ROLES or role in EXE_ROLES, 'Unknown heap consumer')
    register = {'class_loaders': 'rcx', 'monitor_error_abort': 'r10'}.get(role, 'rax')
    check = f'cmp {register},040000000h'
    require(text.count('040000000h') == text.count(check) == 1, 'Changed heap capacity check')
    new = text.replace(check, f'cmp {register},0{EXPANDED:X}h')
    if role == 'heap':
        create = f'cmp rcx, {INITIAL}\n    ja heap_create_fail'
        require(text.count(create) == 1, 'Changed allocation bound')
        new = new.replace(create, create.replace(str(INITIAL), str(EXPANDED)))
    return new


def assemble(folder, assembler, source, budget):
    pair = B.PAIR.build(checked(assembler), folder, source, expected_sha256=sha256(source).hexdigest(),
                        reserve_bytes=1 << 30, object_budget=budget)
    return dict(pair=write(folder / 'pair.json', pair), object=artifact(folder / 'actual.obj'),
                canonical=artifact(folder / 'canonical.obj'))


def verify_pair(row, assembler, data):
    pair = read(row['pair'])
    require(pair['assembler_sha256'] == assembler['digest']['sha256']
            and pair['projected_sha256'] == sha256(data).hexdigest()
            and row['object'] != row['canonical']
            and pair['paired_sha256'] == pair['normalized_sha256'] == B.PAIR._normalized(checked(row['object']))
            == B.PAIR._normalized(checked(row['canonical'])), 'Unverified heap assembly pair')
    return [row['pair'], row['object'], row['canonical']]


def verify_limits(role, name, data, actual):
    """Accept only the imm32 bounds or the budget field of the BHEP header."""
    if name == '.data':
        require(role == 'process_entry', 'Unexpected heap data replacement')
        prefixes = [b'BHEP' + (1).to_bytes(4, 'little') + (112).to_bytes(4, 'little')]
    else:
        require(name == '.text$mn', 'Unknown heap code section')
        prefixes = {'process_entry': [b'\xb9'], 'class_loaders': [b'\x48\x81\xf9'],
                    'monitor_error_abort': [b'\x49\x81\xfa'],
                    'heap': [b'\x48\x3d', b'\x48\x81\xf9']}.get(role, [b'\x48\x3d'])
    for prefix in prefixes:
        suffix = b'\xe8' if prefix == b'\xb9' else b''
        pattern = prefix + INITIAL.to_bytes(4, 'little') + suffix
        require(data.count(pattern) == 1, 'Missing or ambiguous original heap bound')
        data = data.replace(pattern, prefix + EXPANDED.to_bytes(4, 'little') + suffix)
    require(data == actual, 'Unexpected heap instruction or data change')


def verify_unit(row, assembler, previous, source):
    require(row['previous'] == previous and row['source'] == source and row['complete_COFF_equal'],
            'Different heap component origin')
    raw = checked(source).read_text('utf8')
    projected = project(row['role'], raw).encode('utf8')
    refs = verify_pair(row['baseline'], assembler, raw.encode('utf8')) + verify_pair(row, assembler, projected)
    # ML64 records the build path in debug data. Check all execution sections, symbols and relocations.
    baseline = COFF.normalized_coff(checked(previous))
    require(baseline == COFF.normalized_coff(checked(row['baseline']['object'])), 'Different installed heap source')
    current = COFF.normalized_coff(checked(row['object']))
    changed = {'.text$mn', '.data'} if row['role'] == 'process_entry' else {'.text$mn'}
    before, after = [TABLES.Object(checked(ref).read_bytes()) for ref in (previous, row['object'])]
    for name in changed:
        sections = []
        for obj in (before, after):
            section, = [s for s in obj.sections.values() if s['name'] == name]
            sections.append(obj.bytes(section, 0, section['size']))
        verify_limits(row['role'], name, *sections)
        baseline['sections'][name]['raw_sha256'] = current['sections'][name]['raw_sha256']
    require(baseline == current and current['exports'] == row['exports'] and current['imports'] == row['imports'],
            'Changed heap symbols, layout or relocation targets')
    return [source, previous, *refs]


def component(folder, assembler, role, previous, source):
    raw = checked(source).read_text('utf8')
    # Only the build path in the debug section can change the size of these objects.
    limit = previous['digest']['size'] + 4096
    original = assemble(folder / (role + '-original'), assembler, raw.encode('utf8'), limit)
    current = assemble(folder / role, assembler, project(role, raw).encode('utf8'), limit)
    exports, imports = B.COFF.link_symbols(checked(current['object']))
    unit = dict(current, role=role, source=source, previous=previous, baseline=original,
                exports=sorted(exports), imports=sorted(imports), complete_COFF_equal=True)
    verify_unit(unit, assembler, previous, source)
    return unit


def projected_tables(audit, folder, create):
    """Materialize only the two generated owners that read a heap capacity."""
    directories = B._load('boom-aot-demand-directories')
    case = read(audit['feedback'])
    runtime = read(case['demand_runtime'])
    context = B._load('boom-aot-demand-runtime').Context(case) if create else None
    results = {}
    for name, role in [('array_table', directories.ARRAY), ('access_table', directories.ACCESS)]:
        unit, = [u for u in runtime['units'] if u['role'] == role]
        source = folder / (name + '.asm')
        if create:
            edit = directories.editor(context, role)
            old, new = context.old, context.new
            rows = new['new_normal_additions']
            if role == directories.ARRAY:
                directories.array_capacity(edit, old['type_capacity'], new['type_capacity'], rows)
            else:
                directories.access(edit, old, new, rows)
            with source.open('xb') as f:
                f.write(edit.text.encode('utf8'))
        ref = artifact(source)
        require(ref['digest']['sha256'] == unit['projected_sha256'] and unit['complete_COFF_equal'],
                'Unrelated generated heap consumer')
        results[name] = unit['object'], ref
    return results


def seed_guard(build, previous):
    saved = read(artifact(checked(previous).with_suffix('.json')))
    prior, = [e for e in read(build['guard_plan'])['changes'] if e['object'] == previous]
    require(saved['verified'] and saved['object'] == previous and saved['policy'] == prior['policy']
            and saved['source']['digest']['sha256'] == prior['policy']['original_sha256'],
            'Unrelated system entropy guard')
    stack = B._load('java-stack-budget-source')
    data = checked(saved['source']).read_bytes()
    count = prior['policy']['sites']
    original, policy = stack.project(data, count)
    updated, new = stack.project(project('windows_seed', data.decode('utf8')).encode('utf8'), count)
    require(policy == prior['policy'] and updated == project('windows_seed', original.decode('utf8')).encode('utf8'),
            'Different stack guard placement')
    return original, new


def origins(build, folder, *, create=False):
    return projected_origins(read(build['previous_build']), build, read(build['demand_audit']),
                             read(build['closure'])['entry_object'], folder, create=create)


def projected_origins(anchor, build, audit, entry_index, folder, *, create=False):
    """Derive heap providers from a verified object layout, including a not-yet-linked generation."""
    recipe = read(anchor['heap_transition'])
    old = read(recipe['previous'])
    require(recipe['verified'] and old['verified'] and recipe['runtime'] == build['runtime'] == anchor['runtime']
            and recipe['previous_runtime'] == old['runtime'] and old['objects'].count(old['object']) == 1,
            'Unrelated original heap recipe')
    ml, = [r for r in recipe['inputs'] if Path(r['path']).name.lower() == 'ml64.exe']
    libs = [r for r in recipe['inputs'] if Path(r['path']).suffix.lower() == '.lib']
    require(build['linker'] in recipe['inputs'] and checked(ml).parent == checked(build['linker']).parent,
            'Different heap toolchain')
    objects = [recipe['object'] if r == old['object'] else r for r in old['objects']]
    entry = build['objects'][entry_index]
    components = dict(process_entry=entry, heap=recipe['object'])
    for name in DLL_ROLES[1:]:
        components[name], = [r for r in objects if Path(r['path']).stem == name]
    sources = {name: artifact(RUNTIME / (name + '.asm')) for name in (*DLL_ROLES, 'monitor_error_abort')}
    sources['process_entry'] = artifact(checked(entry).with_name('unit.asm'))
    for obj in build['objects']:
        if obj['digest']['size'] > 65536:
            continue
        exports, _ = B.COFF.link_symbols(checked(obj))
        for name, label in PROVIDERS.items():
            if label in exports:
                require(name not in components, 'Duplicate heap provider')
                components[name] = obj
    require(PROVIDERS.keys() <= components.keys(), 'Missing heap range consumer')
    for name in ('primitive_span', 'startup_domain', 'archive_manifest'):
        sources[name] = artifact(checked(components[name]).with_suffix('.asm'))
    guarded, _ = seed_guard(build, components['windows_seed'])
    seed = folder / 'windows_seed.asm'
    if create:
        with seed.open('xb') as f:
            f.write(guarded)
    require(seed.read_bytes() == guarded, 'Different guarded heap consumer')
    sources['windows_seed'] = artifact(seed)
    tables = projected_tables(audit, folder, create)
    for name, (obj, source) in tables.items():
        require(build['objects'].count(obj) == 1, 'Missing generated heap consumer')
        components[name], sources[name] = obj, source
    response = artifact(checked(recipe['runtime']).with_name('link.rsp'))
    return ml, objects, libs, components, sources, response


def dll_response(recipe, work, objects, libraries, units, variant):
    lines = checked(recipe).read_text('utf8').splitlines()
    first = units['heap']
    original = first['previous']
    text = HEAP.response(lines, work, original, objects, original, libraries)
    if variant == 'previous':
        return text
    require(variant in ('object', 'canonical'), 'Unknown heap DLL output')
    for role in DLL_ROLES:
        old, new = units[role]['previous'], units[role][variant]
        line = '"' + old['path'] + '"\n'
        require(objects.count(old) == 1 and text.count(line) == 1, 'Missing heap DLL component')
        text = text.replace(line, '"' + new['path'] + '"\n')
    return text


def link_runtime(folder, build, recipe, objects, libraries, units):
    linked = {}
    for key in ('previous', 'object', 'canonical'):
        work = folder / ('runtime-' + key)
        work.mkdir()
        rsp = work / 'link.rsp'
        rsp.write_bytes(dll_response(recipe, work, objects, libraries, units, key).encode('utf8'))
        with (work / 'link.log').open('xb') as log:
            status = subprocess.run([str(checked(build['linker'])), '@' + str(rsp)], cwd=work,
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    env=dict(os.environ, TMP=str(work), TEMP=str(work)),
                                    creationflags=subprocess.CREATE_NO_WINDOW, timeout=120)
        require(not status.returncode, 'Heap runtime link failed in ' + str(work))
        linked[key] = dict(response=artifact(rsp), dll=artifact(work / 'boom-runtime.dll'))
    return linked


def verify_runtime(build, recipe, objects, libraries, units, linked):
    refs = [recipe, build['linker'], build['runtime'], *objects, *libraries]
    for key in ('previous', 'object', 'canonical'):
        pair = linked[key]
        path = checked(pair['response'])
        require(path.parent == checked(pair['dll']).parent and checked(pair['dll']).name == 'boom-runtime.dll'
                and path.read_bytes() == dll_response(recipe, path.parent, objects, libraries, units, key).encode('utf8'),
                'Different assembly runtime link inputs')
        refs.extend([pair['response'], pair['dll']])
    current, other = linked['object']['dll'], linked['canonical']['dll']
    require(linked['previous']['dll']['digest'] == build['runtime']['digest']
            and current['digest'] == other['digest'] and current != other
            and B.DLL.pe_exports(checked(current)) == B.DLL.pe_exports(checked(build['runtime'])),
            'Different runtime baseline, exports or independent link')
    return refs


def plan(image, build, audit, units):
    replacements = [units[k] for k in EXE_ROLES]
    _, policy = seed_guard(build, units['windows_seed']['previous'])
    require(read(units['windows_seed']['pair'])['projected_sha256'] == policy['projected_sha256'],
            'Unrelated guarded consumer')
    guarded = [dict(u, policy=policy) if u['role'] == 'windows_seed' else u for u in replacements]
    guards = image.E.guard_plan(read(build['guard_plan']), guarded, EXE_ROLES)
    owners = audit['symbol_owners'].copy()
    for u in replacements:
        for k in owners:
            if owners[k] == u['previous']:
                require(k in u['exports'], 'Missing retained heap symbol')
                owners[k] = u['object']
    physical = dict(guards, previous_plan=build['guard_plan'], protected_units=replacements)
    return guards, owners, physical


def check_closure(audit, closure):
    old = audit['coff']
    require(closure['verified'] and closure['changed_units'] == len(EXE_ROLES)
            and dict(old, changed_units=closure['changed_units']) == closure, 'Different heap retry image closure')


def retry(candidate, execution, folder):
    hit = evidence(candidate, execution)
    if not hit:
        return None
    build = read(candidate)
    image = B._load('boom-aot-demand-image')
    required = image.RL.required_space(build, read(build['guard_plan'])) + (128 << 20)
    if shutil.disk_usage(folder.parent).free < required:
        return dict(deferred='disk_space', required_bytes=required)
    audit, _, _, anchor = image.installed_inputs(build)
    if 'heap_transition' not in anchor:
        return dict(deferred='missing_heap_recipe')
    HEAP.validate(anchor)
    folder.mkdir()
    ml, objects, libs, previous, sources, recipe = origins(build, folder, create=True)
    refs = [candidate, execution, hit['report'], hit['pe'], ml, *objects, *libs, recipe]
    for ref in refs:
        checked(ref)
    units = {role: component(folder, ml, role, previous[role], sources[role]) for role in (*DLL_ROLES, *EXE_ROLES)}
    linked = link_runtime(folder, build, recipe, objects, libs, units)
    refs += verify_runtime(build, recipe, objects, libs, units, linked)
    runtime = linked['object']['dll']
    guards, owners, physical = plan(image, build, audit, units)
    response, closure = image.RL.L.LINK.prepare(dict(build, export_count=audit['coff']['export_count']),
                                                physical, build['libraries'], folder / 'boom-vm-entry.exe',
                                                checked=checked, required_owners=owners)
    check_closure(audit, closure)
    for ref in refs:
        checked(ref)
    report = write(folder / 'retry.json', dict(verified=True, evidence=hit, units=units, linked=linked,
                   runtime=runtime, budget=EXPANDED, assembler=ml, full_game_ready=False))
    admission = write(folder / 'admission.json', dict(audit, guards=write(folder / 'guards.json', guards),
                      symbol_owners=owners, coff=closure, heap_retry=report))
    selected = dict(audit=admission, response=response, assembler=ml, guards=guards,
                    build=dict(build, heap_budget=EXPANDED, runtime=runtime))
    print('verified assembly heap retry', INITIAL, EXPANDED, len(units), flush=True)
    return image.emit(audit['parent'], audit['feedback'], folder, selected, 1 << 30, 'demand_audit')


def validate(result, audit, guards, closure):
    """Replay the original failed run and compare both generations before allowing execution."""
    proof = read(audit['heap_retry'])
    hit = proof['evidence']
    candidate, execution = hit['candidate'], hit['execution']
    build = read(candidate)
    origin = read(build['demand_audit'])
    require(proof['verified'] and hit == evidence(candidate, execution) and not proof['full_game_ready']
            and proof['budget'] == result['heap_budget'] == EXPANDED
            and proof['runtime'] == proof['linked']['object']['dll'] == result['runtime']
            and all(result[k] == build[k] for k in ('parent', 'parent_PE', 'main_owner', 'server_argument',
                    'translation', 'libraries', 'linker', 'guard_sites', 'previous_build')), 'Unrelated heap profile')
    ml, objects, libs, previous, sources, recipe = origins(build, checked(audit['heap_retry']).parent)
    units = proof['units']
    require(proof['assembler'] == ml and units.keys() == previous.keys(), 'Different heap components')
    refs = [candidate, execution, hit['report'], hit['pe'], ml, result['demand_audit'], audit['heap_retry'],
            build['demand_audit'], build['closure'], build['guard_plan'], build['EXE'], build['link_response']]
    for role, unit in units.items():
        require(role == unit['role'], 'Changed heap owner')
        refs.extend(verify_unit(unit, ml, previous[role], sources[role]))
    refs.extend(verify_runtime(build, recipe, objects, libs, units, proof['linked']))
    image = B._load('boom-aot-demand-image')
    expected, owners, _ = plan(image, build, origin, units)
    check_closure(origin, closure)
    require(expected == guards and audit == dict(origin, guards=result['guard_plan'], coff=closure,
            symbol_owners=owners, heap_retry=audit['heap_retry']), 'Changed guard or directory ownership')
    return build, refs

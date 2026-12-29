"""Relink an admitted BoomAOT callback without changing the selected game entry or its VM resources."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import shutil


spec = spec_from_file_location('relink_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
Z = B._load('boom-aot-metadata')
L = B._load('boom-aot-link')
require, read, write, checked, artifact = B.require, B.read, B.write, B.checked, B.artifact


def physical_plan(build, guards, changed):
    """Bind the actual ordered replacements and additions to their admitted object pairs."""
    old, new = build['objects'], guards['objects']
    require(guards['verified'] and len(new) > len(old) > 1 and new[-1] == old[-1]
            and len({r['path'].casefold() for r in new}) == len(new), 'Wrong callback slot layout')
    accepted = {u['object']['path']: u for u in changed}
    require(len(accepted) == len(changed), 'Duplicate callback object')
    units = []
    for index, ref in enumerate(new[:-1]):
        previous = old[index] if index < len(old) - 1 else None
        if ref == previous:
            continue
        item = accepted.pop(ref['path'], None)
        require(item and item['object'] == ref and item['complete_COFF_equal']
                and item.get('previous', previous) == previous, 'Unverified or reordered callback input')
        units.append(dict(item, previous=previous))
    require(not accepted, 'Unused callback replacement')
    return dict(guards, previous_plan=build['guard_plan'], protected_units=units)


def required_space(build, guards, reserve_bytes=1 << 30):
    previous = build['objects'][:-1]
    growth = sum(max(0, ref['digest']['size'] - (previous[i]['digest']['size'] if i < len(previous) else 0))
                 for i, ref in enumerate(guards['objects'][:-1]))
    return L.ENTRY.required_space(build, reserve_bytes) + 3 * growth


def link(audit, folder, *, reserve_bytes=1 << 30):
    proof = read(audit)
    require(proof['verified'] and not proof['runtime_metadata_installed'] and not any(proof[k] for k in B.FLAGS),
            'Expected an unlinked callback with all runtime tables')
    build = read(proof['parent'])
    require(build['verified'] and build['linked'] and build['inputs_before_after_equal']
            and build['tool'] == 'BoomAOT' and build['development_only'] and not build['full_game_ready']
            and not build.get('callback_audit') and build['server_argument'] == 'nogui',
            'Expected a verified original development entry')
    prior = read(build['closure'])
    guards = read(proof['guards'])
    tool = build['linker']
    adaptation = read(build['runtime_adaptation'])
    require(checked(tool).name.lower() == 'link.exe' and checked(tool).parent == checked(adaptation['assembler']).parent
            and prior['verified'] and prior['objects'] == len(build['objects'])
            and adaptation['guard_plan'] == build['guard_plan'] and proof['guard_sites'] == guards['sites'],
            'Stale toolchain or guard generation')
    refs = [audit, proof['parent'], proof['metadata'], proof['members'], proof['storage'], proof['extension'],
            proof['guards'], tool, build['link_response'], build['closure'], build['runtime_adaptation'],
            build['main_owner'], build['runtime'], build['EXE'], build['current_link_map'], *build['libraries'],
            artifact(L.LINK.LINK.ENTRY_MANIFEST), *guards['objects']]
    for ref in refs:
        checked(ref)
    fresh, changed = Z.verify(proof['metadata'], members=proof['members'], storage=proof['storage'],
                              extension=proof['extension'], for_link=True)
    require(fresh == proof, 'Different callback admission on link replay')
    plan = physical_plan(build, guards, changed)
    needed = required_space(build, guards, reserve_bytes)
    require(shutil.disk_usage(folder.parent).free >= needed, 'Insufficient space for callback LINK')
    folder.mkdir()
    exe = folder / 'boom-vm-entry.exe'
    response, report = L.LINK.prepare(dict(build, export_count=prior['export_count']), plan, build['libraries'],
                                      exe, checked=checked, required_owners=proof['symbol_owners'])
    require(report == proof['coff'], 'Callback LINK differs from the verified COFF inventory')
    del plan, changed
    print('callback LINK', report['objects'], 'objects', report['changed_units'], 'changed', flush=True)
    kernel, = [lib for lib in build['libraries'] if Path(lib['path']).name.lower() == 'kernel32.lib']
    env = L.VM.native_link_environment(checked(kernel))
    env['TMP'] = env['TEMP'] = str(folder)
    index, projection, recipe, manifest = L.emit_image(exe, response, tool, env)
    runtime = folder / 'boom-runtime.dll'
    shutil.copyfile(checked(build['runtime']), runtime)
    copy = artifact(runtime)
    require(copy['digest'] == build['runtime']['digest'], 'Callback runtime DLL changed')
    for ref in [*refs, recipe]:
        checked(ref)
    result = {k: build[k] for k in ('tool', 'main_owner', 'server_argument', 'heap_budget', 'parent_PE',
                                   'translation', 'linker', 'runtime', 'parent', 'libraries')}
    result.update(verified=True, linked=True, executed=False, full_game_ready=False, development_only=True,
                  actual_graph_installed=False, inputs_before_after_equal=True, callback_audit=audit,
                  previous_build=proof['parent'], objects=guards['objects'], guard_plan=proof['guards'],
                  guard_sites=guards['sites'], closure=write(folder / 'coff.json', report), runtime_copy=copy,
                  EXE=artifact(exe), current_link_map=artifact(index), map_projection=projection,
                  link_response=recipe, link_log=artifact(folder / 'link.log'), manifest=manifest)
    return write(folder / 'verification.json', result)

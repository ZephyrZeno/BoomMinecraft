"""Rebuild just the MASM allocator against a verified DLL and retain the linked executable."""
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import subprocess


spec = spec_from_file_location('heap_batch', Path(__file__).with_name('original-server-batch.py'))
B = module_from_spec(spec)
spec.loader.exec_module(B)
read, checked, artifact, write, require = B.read, B.checked, B.artifact, B.write, B.require
SOURCE = Path(__file__).resolve().parents[1] / 'native/runtime/heap.asm'


def response(lines, out, replacement, objects, previous, libraries):
    """Allow only the exact old inputs. Redirect every LINK output into the new private directory."""
    result = []
    inputs, seen, output = [], 0, set()
    paths = dict(OUT='boom-runtime.dll', MAP='runtime.map', IMPLIB='boom-runtime.lib')
    for line in lines:
        option = line.split(':', 1)[0].lstrip('/').upper()
        if option in paths:
            require(option not in output, 'Duplicate heap DLL output')
            output.add(option)
            line = f'/{option}:"{out / paths[option]}"'
        elif line.startswith('"') and line.endswith('"'):
            path = line[1:-1]
            inputs.append(path)
            if path == previous['path']:
                line = f'"{replacement["path"]}"'
                seen += 1
        else:
            require(line in ('/NOLOGO', '/DLL', '/NOENTRY', '/MACHINE:X64', '/DYNAMICBASE', '/NXCOMPAT', '/BREPRO')
                    or line.startswith('/EXPORT:') and line[8:].isascii() and line[8:].isidentifier(),
                    'Unsupported runtime linker option')
        result.append(line)
    require(inputs == [ref['path'] for ref in [*objects, *libraries]] and seen == 1
            and {'OUT', 'MAP'} <= output, 'Different heap DLL link inputs')
    return '\n'.join(result) + '\n'


def build(base_ref, folder):
    prior = read(base_ref)
    require(prior['verified'] and prior['objects'].count(prior['object']) == 1
            and prior['runtime']['digest'] == prior['canonical_runtime']['digest'], 'Missing previous heap DLL')
    previous = checked(prior['runtime'])
    source = artifact(SOURCE)
    tool, = [ref for ref in prior['inputs'] if Path(ref['path']).name.lower() == 'link.exe']
    assembler, = [ref for ref in prior['inputs'] if Path(ref['path']).name.lower() == 'ml64.exe']
    recipe = artifact(previous.parent / 'link.rsp')
    lines = checked(recipe).read_text('utf8').splitlines()
    known = {ref['path']: ref for ref in prior['inputs']}
    libraries = [known[line[1:-1]] for line in lines if line.lower().endswith('.lib"') and line.startswith('"')]
    inputs = [base_ref, source, tool, assembler, recipe, prior['runtime'], *prior['objects'], *libraries]
    for ref in inputs:
        checked(ref)
    folder.mkdir()
    pair = B.PAIR.build(checked(assembler), folder / 'pair', checked(source).read_bytes(),
                        expected_sha256=source['digest']['sha256'], reserve_bytes=512 << 20, object_budget=1 << 20)
    first, second = [artifact(folder / 'pair' / (name + '.obj')) for name in ('actual', 'canonical')]
    require(pair['normalized_sha256'] == pair['paired_sha256']
            and B.COFF.link_symbols(checked(first)) == B.COFF.link_symbols(checked(prior['object'])),
            'Different heap functions or imports')
    images = []
    for key, obj in (('baseline', prior['object']), ('actual', first), ('canonical', second)):
        work = folder / key
        work.mkdir()
        text = response(lines, work, obj, prior['objects'], prior['object'], libraries)
        rsp = work / 'link.rsp'
        rsp.write_bytes(text.encode('utf8'))
        with (work / 'link.log').open('xb') as log:
            status = subprocess.run([str(checked(tool)), '@' + str(rsp)], cwd=work, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW,
                                    env=dict(os.environ, TEMP=str(work), TMP=str(work)), timeout=120)
        require(not status.returncode, 'Assembly runtime link failed, see ' + str(work / 'link.log'))
        images.append(artifact(work / 'boom-runtime.dll'))
    require(images[0]['digest'] == prior['runtime']['digest'] and images[1]['digest'] == images[2]['digest']
            and B.DLL.pe_exports(checked(images[1])) == B.DLL.pe_exports(previous),
            'Different runtime baseline, DLL exports or independent assembly')
    for ref in inputs:
        checked(ref)
    result = dict(verified=True, previous=base_ref, previous_runtime=prior['runtime'], source=source,
                  runtime=images[1], canonical_runtime=images[2], baseline=images[0], retained=len(prior['objects']) - 1,
                  pair=write(folder / 'pair.json', pair), object=first, canonical=second, inputs=inputs, **B.FLAGS)
    return write(folder / 'verification.json', result)


def transition(source, runtime_ref, folder):
    """Use a fresh directory and hard links. The earlier executable and runtime remain usable."""
    build = read(source)
    runtime = read(runtime_ref)
    require(build['verified'] and build['linked'] and build['development_only'] and build['callback_audit']
            and not build.get('heap_transition') and runtime['verified'] and runtime['source'] == artifact(SOURCE)
            and runtime['previous_runtime'] == build['runtime'], 'Wrong heap transition inputs')
    folder.mkdir()
    exe = folder / 'boom-vm-entry.exe'
    copy = folder / 'boom-runtime.dll'
    os.link(checked(build['EXE']), exe)
    os.link(checked(runtime['runtime']), copy)
    return write(folder / 'verification.json', dict(build, EXE=artifact(exe), runtime=runtime['runtime'],
                 runtime_copy=artifact(copy), heap_transition=runtime_ref, original_link=source))


def refresh(candidate, output):
    """Upgrade a frozen assembly heap only when its own local DLL recipe is available."""
    runtime = read(candidate)['runtime']
    path = checked(runtime)
    recipe = path.parents[2] / 'heap-dll.json'
    if not recipe.is_file():
        return candidate
    ref = artifact(recipe)
    known = read(ref)
    require(known['verified'] and known['runtime'] == runtime, 'Unrelated heap build record')
    if known['source']['digest'] == artifact(SOURCE)['digest']:
        return candidate
    updated = build(ref, output / 'heap')
    return transition(candidate, updated, output / 'updated-image')


def validate(build):
    source = read(build['original_link'])
    runtime = read(build['heap_transition'])
    require(source['verified'] and source['linked'] and source['development_only'] and not source.get('heap_transition')
            and source['EXE']['digest'] == build['EXE']['digest'] and runtime['verified']
            and runtime['previous_runtime'] == source['runtime'] and runtime['source'] == artifact(SOURCE)
            and build['runtime'] == runtime['runtime'] and runtime['baseline']['digest'] == source['runtime']['digest']
            and build['runtime']['digest'] == runtime['canonical_runtime']['digest'] == build['runtime_copy']['digest']
            and checked(build['runtime_copy']).parent == checked(build['EXE']).parent
            and checked(build['runtime_copy']).name == 'boom-runtime.dll'
            and build == dict(source, EXE=build['EXE'], runtime=runtime['runtime'], runtime_copy=build['runtime_copy'],
                              heap_transition=build['heap_transition'], original_link=build['original_link']),
            'Changed entry or unrelated heap runtime')
    pair = read(runtime['pair'])
    require(pair['normalized_sha256'] == pair['paired_sha256'] == B.PAIR._normalized(checked(runtime['object']))
            == B.PAIR._normalized(checked(runtime['canonical']))
            and pair['projected_sha256'] == runtime['source']['digest']['sha256']
            and B.DLL.pe_exports(checked(source['runtime'])) == B.DLL.pe_exports(checked(runtime['runtime'])),
            'Different heap runtime provenance')
    return source, [build['original_link'], build['heap_transition'], source['EXE'], runtime['baseline'],
                    runtime['canonical_runtime'], runtime['object'], runtime['canonical'], runtime['pair'],
                    *runtime['inputs']]

"""Reconstruct an old server image from the recorded objects and a verified toolchain.

Use a private work directory. The original image may already have been evicted.
A rebuild is usable only if it reproduces the recorded PE bytes. The retained
address index and original link response remain untouched.
"""
from hashlib import file_digest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import subprocess


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SYMBOLS = _load('native-link-symbols')
ENTRY = _load('vm-entry-source')
require = SYMBOLS.require


def _tool_inputs(build, toolchain, checked):
    """Resolve every library in LINK order using a separate, pinned installed toolchain."""
    for record in (build, toolchain):
        require(record['verified'] and record['inputs_before_after_equal']
                and record['full_candidate_link'] and not record['diagnostic_only'],
                'Expected verified native link inputs')
    manifest = build['windows_application_manifest']
    require(manifest == toolchain['windows_application_manifest']
            and checked(manifest) == SYMBOLS.LINK.ENTRY_MANIFEST, 'Different entry manifest')
    libraries = {}
    linkers = []
    for ref in toolchain['inputs']:
        path = Path(ref['path'])
        if path.name.lower() == 'link.exe':
            linkers.append(ref)
        if path.suffix.lower() == '.lib':
            key = str(path).casefold()
            require(key not in libraries, 'Duplicate import library')
            libraries[key] = ref
    require(len(linkers) == 1, 'Expected a single recorded linker')
    ordered = []
    for line in checked(build['link_response']).read_text('utf8').splitlines():
        if line.lower().endswith('.lib"'):
            ref = libraries.pop(line[1:-1].casefold(), None)
            require(line.startswith('"') and ref is not None, 'Unrecorded or repeated library')
            ordered.append(ref)
    kernel = [r for r in ordered if Path(r['path']).name.lower() == 'kernel32.lib']
    require(len(kernel) == 1, 'Missing Windows SDK kernel library')
    for ref in build['inputs']:
        path = Path(ref['path'])
        if path.name.lower() == 'link.exe' or path.suffix.lower() == '.lib':
            require(ref in linkers + ordered, 'Link input differs from recorded toolchain')
    return linkers[0], ordered, kernel[0]


def _image(path, expected):
    require(path.is_file() and not path.is_symlink() and path.resolve(strict=True) == path
            and path.stat().st_size == expected['size'], 'Unexpected rebuilt executable')
    with path.open('rb') as stream:
        digest = file_digest(stream, 'sha256').hexdigest()
    require(digest == expected['sha256'], 'Rebuilt image differs from recorded executable')
    return dict(size=path.stat().st_size, sha256=digest)


def rebuild(build, toolchain, destination, *, checked, timeout=900):
    """Perform a deterministic, offline LINK run with no game execution or cache deletion.

    The caller supplies an authenticated build and toolchain, a new child directory
    of the local build area, and checked(ref), which validates each input digest.
    The caller owns the destination, including any output left by a failed LINK.
    """
    root = Path(__file__).resolve().parents[1]
    directory = Path(destination)
    require(directory.is_absolute() and directory.parent.resolve(strict=True) == directory.parent
            and directory.parent.is_relative_to(root / '.boom') and not directory.exists(),
            'Expected a fresh directory under the local build area')
    target = directory / 'boom-vm-entry.exe'
    exe = build['EXE']
    require(Path(exe['path']).name == target.name, 'Different entry executable')
    linker, libraries, kernel = _tool_inputs(build, toolchain, checked)
    program = checked(linker)
    env = ENTRY.native_link_environment(checked(kernel))
    for key in ('LINK', '_LINK_'):
        env.pop(key, None)
    env['TEMP'] = env['TMP'] = str(directory)
    guard = dict(verified=True, previous_plan=build['guard_plan'],
                 objects=build['objects'], protected_units=[])
    response, report = SYMBOLS.prepare(build, guard, libraries, target,
                                      checked=checked, required_owners={})
    require(report['verified'] and report['objects'] == len(build['objects'])
            and '/BREPRO' in response.splitlines(), 'Unverified deterministic link')
    directory.mkdir()
    rsp = directory / 'link.rsp'
    with rsp.open('xb') as stream:
        stream.write(response.encode('utf8'))
    with (directory / 'link.log').open('xb') as log:
        result = subprocess.run([str(program), '@' + str(rsp)], cwd=root, env=env,
                                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                creationflags=subprocess.CREATE_NO_WINDOW, timeout=timeout)
    require(result.returncode == 0, 'Native relink failed')
    digest = _image(target, exe['digest'])
    for ref in [linker, *libraries, *build['objects'], build['windows_application_manifest'],
                build['link_response']]:
        checked(ref)
    return dict(verified=True, EXE=dict(path=str(target), digest=digest), original=exe,
                inventory=report, linker=linker, libraries=libraries, executed=False)

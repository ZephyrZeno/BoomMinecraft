"""Check the actual guarded x64 objects and import libraries before running LINK.

This accounts for strong MASM symbols and short code imports. Final addresses,
relocations, unwind data and actual DLL binding still need the linked PE.
"""
from contextlib import contextmanager
from hashlib import file_digest, sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
from pathlib import Path
import re
import struct
from tempfile import TemporaryDirectory


def _load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COFF = _load('verify-batch-assembly')
ARCHIVE = _load('windows-ordinal-import-source')
LINK = _load('canonical-link-response')
require = COFF.check
STACK_HELPER = 'boom_java_check_deep_stack'
STATIC_POOL = 'boom_unsafe_static_pool'
ROOT_COUNT = 'boom_probe_static_root_count'
STATIC_HEADERS = {STATIC_POOL: 128, ROOT_COUNT: 8}


def _check_static_roots(headers):
    # The directory and root bank may be in different generations of objects.
    # Check both actual owners, including any unchanged object carried forward.
    if STATIC_POOL not in headers:
        return
    pool = headers[STATIC_POOL]
    require(ROOT_COUNT in headers and struct.unpack_from('<3I', pool) == (0x54534655, 1, 128),
            'Missing static root count or invalid UFST128 header')
    expected, = struct.unpack_from('<I', pool, 84)
    actual, = struct.unpack('<Q', headers[ROOT_COUNT])
    require(0 < expected <= 0xffffff and expected == actual,
            f'Static root count mismatch (UFST {expected}, root bank {actual})')


_POSITION = re.compile(rb'[0-9a-fA-F]{4}:[0-9a-fA-F]{8}')
_ADDRESS = re.compile(rb'[0-9a-fA-F]{16}')


def _addresses(source):
    """Read the two MSVC x64 symbol blocks in order, including duplicate static names."""
    stage = 'header'
    for line in source:
        fields = line.split()
        if not fields:
            continue
        if stage == 'header':
            if fields == [b'Address', b'Publics', b'by', b'Value', b'Rva+Base', b'Lib:Object']:
                stage = 'public'
            continue
        if stage == 'public' and fields[:3] == [b'entry', b'point', b'at']:
            require(len(fields) == 4 and _POSITION.fullmatch(fields[3]), 'Invalid MAP entry point')
            stage = 'entry'
            continue
        if stage == 'entry':
            require(fields == [b'Static', b'symbols'], 'Missing static MAP symbols')
            stage = 'static'
            continue
        require(len(fields) >= 4 and _POSITION.fullmatch(fields[0]) and _ADDRESS.fullmatch(fields[2]),
                'Invalid x64 MAP symbol')
        yield stage, fields[0], fields[1], fields[2], fields[3] == b'f'
    require(stage == 'static', 'Incomplete x64 MAP')


def _check_map_paths(source, output):
    require(source.name == output.name and source.parent.parent == output.parent
            and re.fullmatch(r'map-[a-z0-9_]+', source.parent.name)
            and source.resolve(strict=True) == source and source.is_file() and output.resolve() == output,
            'Expected a local temporary MAP and a fresh sibling index')


def _index_addresses(source, index, max_bytes=None):
    counts = dict(public=0, static=0)
    digest = sha256()
    size = 0
    with source.open('rb') as original:
        for stage, position, name, va, function in _addresses(original):
            record = b' ' + position + b' ' + name + b' ' + va + (b' f\n' if function else b' -\n')
            size += len(record)
            if max_bytes is not None:
                require(size <= max_bytes, 'MAP address index exceeds its memory budget')
            index.write(record)
            digest.update(record)
            counts[stage] += 1
    require(counts['public'] > 0, 'No public MAP symbols')
    index.seek(0)
    with source.open('rb') as original:
        for _, position, name, va, function in _addresses(original):
            require(index.readline().split() == [position, name, va, b'f' if function else b'-'],
                    'Address index differs from linker output')
        require(index.tell() == size and not index.read(1), 'Unexpected address index suffix')
    with source.open('rb') as original:
        source_sha256 = file_digest(original, 'sha256').hexdigest()
    return dict(verified=True, scratch=source.parent.name, original_sha256=source_sha256,
                original_bytes=source.stat().st_size, index_bytes=size,
                index_sha256=digest.hexdigest(), counts=counts)


def retain_addresses(source, output):
    """Write and verify an address index alongside the original LINK map."""
    source, output = Path(source), Path(output)
    _check_map_paths(source, output)
    with output.open('x+b') as index:
        return _index_addresses(source, index)


@contextmanager
def buffered_addresses(output, *, max_bytes):
    """Yield a private LINK map path and a receipt populated on successful exit.

    Keep the checked index in memory until the scratch directory has closed.
    This limits peak disk usage to the larger of the two files.
    """
    output = Path(output)
    require(type(max_bytes) is int and max_bytes > 0, 'Expected a positive MAP index budget')
    require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
            and output.resolve() == output and not output.exists(), 'Expected a fresh address index')
    receipt = {}
    with BytesIO() as index:
        with TemporaryDirectory(dir=output.parent, prefix='map-') as scratch:
            source = Path(scratch) / output.name
            yield source, receipt
            _check_map_paths(source, output)
            result = _index_addresses(source, index, max_bytes)
        with output.open('xb') as stream, index.getbuffer() as data:
            require(stream.write(data) == result['index_bytes'], 'Incomplete MAP index write')
    with output.open('rb') as saved:
        require(file_digest(saved, 'sha256').hexdigest() == result['index_sha256'],
                'Saved address index differs from checked symbols')
    receipt.update(result)


def _map_output(parent):
    retained = Path(parent['current_link_map']['path'])
    projection = parent.get('map_projection')
    if projection is None:
        return str(retained)
    digest = parent['current_link_map']['digest']
    require(projection['verified'] is True and re.fullmatch(r'map-[a-z0-9_]+', projection['scratch'])
            and digest['sha256'] == projection['index_sha256'] and digest['size'] == projection['index_bytes']
            and retained == Path(parent['EXE']['path']).with_suffix('.map'), 'Changed MAP projection')
    return str(retained.parent / projection['scratch'] / retained.name)


def _response_parent(parent, checked):
    """Recover the original /OUT and /MAP pair after a verified runtime-only update."""
    if 'original_link' not in parent and 'runtime_transition' not in parent:
        return parent
    require(parent.get('original_link') and parent.get('runtime_transition'),
            'Incomplete runtime transition')
    original = json.loads(checked(parent['original_link']).read_bytes())
    transition = json.loads(checked(parent['runtime_transition']).read_bytes())
    require(original['verified'] and 'original_link' not in original and 'runtime_transition' not in original
            and transition['verified'] and transition['bindings_replayed'] is True
            and transition['original_build'] == parent['original_link']
            and transition['previous_runtime'] == original['runtime']
            and transition['identical_game_image'] == parent['EXE']
            and transition['runtime'] == parent['runtime_copy']
            and original['EXE']['digest'] == parent['EXE']['digest']
            and parent['runtime']['digest'] == parent['runtime_copy']['digest'],
            'Different executable or runtime transition')
    # Only the executable location, DLL and their evidence may change. In
    # particular, never substitute a different MAP, response or object order.
    mutable = {'EXE', 'runtime', 'runtime_copy', 'inputs', 'original_link', 'runtime_transition'}
    require({k: v for k, v in original.items() if k not in mutable}
            == {k: v for k, v in parent.items() if k not in mutable},
            'Runtime update changed the original link')
    for key in ('EXE', 'runtime', 'runtime_copy'):
        checked(parent[key])
    return original


def prepare(parent, guarded, libraries, output, *, checked, required_owners):
    """Rebuild a verified native response without moving libraries or the last stack helper.

    Parent metadata, guarded objects and expected owners come from the verified
    build and guard receipts. Return the response to the caller before any
    linker process is created.
    """
    require(parent['verified'] and guarded['verified'] and guarded['previous_plan'] == parent['guard_plan'],
            'Different native stack guard parent')
    linked = _response_parent(parent, checked)
    prior, objects = parent['objects'], guarded['objects']
    units = guarded['protected_units']
    require(prior and objects and prior[-1] == objects[-1], 'Different final stack helper')
    replaced, added = {}, []
    for unit in units:
        previous = unit.get('previous')
        if previous:
            key = previous['path']
            require(key not in replaced and previous in prior[:-1] and previous != unit['object'],
                    'Missing or repeated predecessor for ' + unit['role'])
            replaced[key] = unit['object']
        else:
            added.append(unit['object'])
    updated = [replaced.get(ref['path'], ref) for ref in prior[:-1]] + added + prior[-1:]
    require(objects == updated, 'Unexpected protected object sequence')
    output = Path(output)
    old_output, old_map = linked['EXE']['path'], linked['current_link_map']['path']
    require(output.suffix == '.exe' and output.resolve() not in
            {Path(old_output).resolve(), Path(parent['EXE']['path']).resolve()}
            and output.with_suffix('.map').resolve() != Path(old_map).resolve(),
            'Separate executable and map paths required')

    def quote(path):
        return '"' + LINK.path_text(path) + '"'

    raw = checked(parent['link_response']).read_bytes().decode('utf-8').replace('\r\n', '\n')
    require(raw.endswith('\n') and '\r' not in raw, 'Expected a line-based native response')
    lines = raw[:-1].split('\n')
    prefix = [*LINK.PREFIXES['native'], *LINK.native_manifest_options()]
    require(lines[:len(prefix)+1] == prefix + ['/OUT:' + quote(old_output)]
            and lines[-1] == '/MAP:' + quote(_map_output(linked)), 'Different native response boundaries')
    result = prefix + ['/OUT:' + quote(output)]
    exports, flags = [], []
    index = lib = 0
    for line in lines[len(prefix)+1:-1]:
        if line.casefold().endswith('.obj"'):
            require(index < len(prior) and line.casefold() == quote(prior[index]['path']).casefold(),
                    'Different predecessor object in response')
            if index == len(prior) - 1:
                result.extend(quote(ref['path']) for ref in added)
            if prior[index]['path'] in replaced:
                line = quote(replaced[prior[index]['path']]['path'])
            index += 1
        elif line.casefold().endswith('.lib"'):
            require(lib < len(libraries) and line.casefold() == quote(libraries[lib]['path']).casefold(),
                    'Different import library in response')
            lib += 1
        # The sealed entry also exports native helpers outside the boom_ namespace.
        # Preserve names verbatim and require each one in the final object inventory.
        elif re.fullmatch(r'/EXPORT:[A-Za-z_]\w*', line, re.ASCII):
            exports.append(line[len('/EXPORT:'):])
        else:
            flags.append(line)
        result.append(line)
    require(index == len(prior) and lib == len(libraries) and len(exports) == parent['export_count']
            and flags == ['/NOEXP', '/NOIMPLIB', '/CGTHREADS:1'], 'Unexpected native LINK arguments')
    result.append('/MAP:' + quote(output.with_suffix('.map')))
    report = verify(objects, libraries, units, exports, checked=checked, required_owners=required_owners)
    return '\n'.join(result) + '\n', report


def _imports(names, paths):
    """Distinguish a function thunk from its IAT slot, even when both are used."""
    found = {}
    for index, path in enumerate(paths):
        rows = ARCHIVE.short_imports(path.read_bytes())
        for row in rows:
            api = row['name']
            for symbol in (api, '__imp_' + api):
                if symbol not in names:
                    continue
                require(symbol not in found, 'Ambiguous import library provider for ' + symbol)
                require(row['import_type'] == 0 and (row['name_type'] != 0 or row['ordinal'] > 0),
                        'Expected a named or ordinal code import for ' + symbol)
                found[symbol] = dict(library=index, dll=row['dll'], symbol=api, iat=symbol != api,
                                     member_offset=row['member_header_offset'], name_type=row['name_type'],
                                     ordinal=row['ordinal'] if row['name_type'] == 0 else None)
    missing = names - found.keys()
    require(not missing, 'Unresolved external symbols ' + repr(sorted(missing)[:8]))
    return found


def _check_unit(unit, defined, undefined, checked):
    """A stack check adds an import to the guarded object only."""
    role = unit['role']
    require(unit['complete_COFF_equal'] and defined == set(unit['exports']),
            'Different paired exports for ' + role)
    expected = set(unit['imports'])
    if 'raw_object' in unit:
        require(unit['policy']['sites'] > 0 and unit['raw_object'] != unit['object']
                and STACK_HELPER not in expected, 'Invalid stack guard inputs for ' + role)
        require(COFF.link_symbols(checked(unit['raw_object'])) == (defined, expected),
                'Unexpected unguarded symbols for ' + role)
        expected.add(STACK_HELPER)
    else:
        require('policy' not in unit, 'Missing raw stack guard input for ' + role)
    require(undefined == expected, 'Different object imports for ' + role)


def verify(objects, libraries, changed_units, exports, *, checked, required_owners):
    """Use the exact ordered LINK inputs after normal per-module admission.

    checked(ref) validates the file against its manifest and returns a Path.
    required_owners maps symbols to the object refs expected to provide them,
    e.g. a newly translated method replacing a diagnostic with the same name.
    """
    def paths(refs, suffix):
        seen = set()
        require(refs, 'Missing LINK input ' + suffix)
        for ref in refs:
            path = checked(ref).resolve()
            key = str(path).casefold()
            require(key not in seen and key.endswith(suffix), 'Invalid or duplicate LINK input ' + suffix)
            seen.add(key)
            yield path

    units = {u['object']['path']: u for u in changed_units}
    require(len(units) == len(changed_units) == len({u['role'] for u in changed_units}),
            'Duplicate changed object or role')
    require(len(exports) == len(set(exports)), 'Duplicate requested export')
    owners, references, count = {}, set(), 0
    headers = {}
    for index, path in enumerate(paths(objects, '.obj')):
        ref = objects[index]
        defined, undefined, constants = COFF.link_inventory(path, STATIC_HEADERS)
        headers.update(constants)
        unit = units.pop(ref['path'], None)
        if unit is not None:
            require(unit['object'] == ref, 'Changed object digest differs')
            _check_unit(unit, defined, undefined, checked)
        for name in defined:
            if name in owners:
                raise ValueError('Multiple object definitions of ' + name)
            owners[name] = index
        references.update(undefined)
        count += len(undefined)
    require(not units, 'Changed object missing from link inputs')
    _check_static_roots(headers)
    require('boom_process_entry' in owners and all(name in owners for name in exports),
            'Missing native entry point or requested object export')
    for name, ref in required_owners.items():
        require(name in owners and objects[owners[name]] == ref, 'Unexpected definition owner for ' + name)
    if any('raw_object' in unit for unit in changed_units):
        require(owners.get(STACK_HELPER) == len(objects) - 1, 'Missing final shared stack helper')
    imports = _imports(references - owners.keys(), paths(libraries, '.lib'))
    return dict(verified=True, objects=len(objects), libraries=len(libraries), changed_units=len(changed_units),
                definitions=len(owners), references=count, distinct_references=len(references),
                imports=imports, export_count=len(exports), entry_object=owners['boom_process_entry'],
                required_owners={name: owners[name] for name in required_owners},
                linked=False, executed=False)

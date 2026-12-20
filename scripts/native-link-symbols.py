"""Check the actual guarded x64 objects and import libraries before running LINK.

This accounts for strong MASM symbols and short code imports. Final addresses,
relocations, unwind data and actual DLL binding still need the linked PE.
"""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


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


def prepare(parent, guarded, libraries, output, *, checked, required_owners):
    """Rebuild a verified native response without moving libraries or the last stack helper.

    Parent metadata, guarded objects and expected owners come from the verified
    build and guard receipts. Return the response to the caller before any
    linker process is created.
    """
    require(parent['verified'] and guarded['verified'] and guarded['previous_plan'] == parent['guard_plan'],
            'Different native stack guard parent')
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
    old_output, old_map = parent['EXE']['path'], parent['current_link_map']['path']
    require(output.suffix == '.exe' and output.resolve() != Path(old_output).resolve()
            and output.with_suffix('.map').resolve() != Path(old_map).resolve(),
            'Separate executable and map paths required')

    def quote(path):
        return '"' + LINK.path_text(path) + '"'

    raw = checked(parent['link_response']).read_bytes().decode('utf-8').replace('\r\n', '\n')
    require(raw.endswith('\n') and '\r' not in raw, 'Expected a line-based native response')
    lines = raw[:-1].split('\n')
    prefix = [*LINK.PREFIXES['native'], *LINK.native_manifest_options()]
    require(lines[:len(prefix)+1] == prefix + ['/OUT:' + quote(old_output)]
            and lines[-1] == '/MAP:' + quote(old_map), 'Different native response boundaries')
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
    for index, path in enumerate(paths(objects, '.obj')):
        ref = objects[index]
        defined, undefined = COFF.link_symbols(path)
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

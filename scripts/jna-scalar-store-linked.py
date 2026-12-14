"""Verify the scalar store library alongside the original Java wrapper objects."""
import hashlib
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('store_binding', Path(__file__).with_name('jna-scalar-store.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require = F.require

def resolve(machine, methods, source, selection, proof, reference, unit):
    """Combine independent Java and native object evidence before final link."""
    F.validate(proof)
    require(machine['verified'] and machine['complete_COFF_equal'] and not machine['diagnostic_imports']
            and proof['actual_parent'] == machine['actual_build'] and proof['actual_PE'] == machine['actual_PE'],
            'Mismatched parent or unverified Java methods')
    labels = {f"boom_m{r['method']}" for r in proof['entries']}
    require(unit['role'] == 'JNA-scalar-store' and unit['complete_COFF_equal'] and source == F.project(proof)
            and hashlib.sha256(source.encode()).hexdigest() == unit['assembly']['digest']['sha256']
            and set(unit['exports']) == labels | {n + '_native' for n in labels} | {F.SERVICE, F.REPORT},
            'Wrong native object or exports')
    added = F.providers(proof, reference)
    require(all(selection['selected_runtime_provider_natives'].get(k) == row for k, row in added.items()),
            'Missing selected scalar provider')
    absent, available = set(machine['absent_imports']), set(machine['available_imports'])
    require(labels <= absent and not labels & available, 'Conflicting native imports')
    for item in proof['calls']:
        call = item['edge']
        caller, uid = call['caller'], call['target']
        name = f'boom_m{uid}'
        hits = [r for r in methods if r['UID'] == caller]
        require(len(hits) == 1 and hits[0]['Class'] == proof['pointer_id']
                and hits[0]['Class_SHA256'] == proof['pointer_sha256']
                and hits[0]['Code_SHA256'] == item['Code_SHA256'] and hits[0]['descriptor'] == item['descriptor']
                and hits[0]['name'] == call['member']['name']
                and [u['UID'] for u in machine['units'] if name in u['imports']] == [caller],
                'Missing or mismatched Java wrapper object')
    return dict(machine, absent_imports=sorted(absent - labels), available_imports=sorted(available | labels),
                all_imports_resolved=absent == labels, scalar_object=unit['object'], scalar_source=reference)


def verify_linked(image, symbols, proof, material, wrappers):
    """Check each relocated Java-to-native call and the common locked owner path."""
    F.validate(proof)
    for entry, role in [(material, 'JNA-scalar-store'), (wrappers, 'original-jna-scalar-store')]:
        require(entry['verified'] and entry['role'] == role
                and entry['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
                'Materialized native and Java code required')

    def code(symbol, unit):
        start = symbols[symbol]
        ends = [end for begin, end, _ in unit['runtime_functions'] if begin == start]
        require(len(ends) == 1 and 0 < ends[0] - start <= 65536, 'Missing x64 method frame')
        size = ends[0] - start
        flags = image.virtual_section(start, size)['flags']
        require(flags & 0x20000000 and not flags & 0x80000000, 'Executable read-only method required')
        return start, image.at(start, size)

    def direct(symbol, unit, target):
        start, body = code(symbol, unit)
        matches = [i for i in range(len(body) - 4) if body[i] == 0xe8
                   and start + i + 5 + struct.unpack_from('<i', body, i + 1)[0] == symbols[target]]
        require(len(matches) == 1, 'Missing or duplicate direct call to ' + target)
        return start + matches[0]

    route = direct(F.SERVICE, material, F.M.MEMORY)
    results = []
    for item in proof['calls']:
        caller, target = (item['edge'][key] for key in ('caller', 'target'))
        symbol = f'boom_m{target}'
        pc = direct(f'boom_m{caller}_body', wrappers, symbol)
        adapter = direct(symbol, material, symbol + '_native')
        results.append(dict(caller=caller, target=target, wrapper_call=pc, adapter_call=adapter))
    require(F.decode(image.at(symbols[F.REPORT], 64)) ==
            dict(completed={r['name']: 0 for r in proof['entries']}, rejected=0), 'Dirty initial report')
    return dict(owner_call=route, callers=results, execution_inferred=False)

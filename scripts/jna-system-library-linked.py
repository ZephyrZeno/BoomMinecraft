"""Verify relocated Win64 system-library calls, fixed filenames and shutdown hooks."""
from collections import Counter
import importlib.util
from pathlib import Path
import struct

spec = importlib.util.spec_from_file_location('linked_jna_system', Path(__file__).with_name('jna-system-library-source.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require = F.require


def relative(base, offset, target):
    return struct.pack('<i', target - (base + offset + 4))


def verify(image, symbols, proof, library, entry):
    """Bind selected Code to exact adapter and OS call targets, without inferring execution."""
    F.validate(proof)
    for material, role in ((library, 'JNA-Context32-shared-library'), (entry, 'hidden-definition-entry')):
        require(material['verified'] and material['role'] == role
                and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
                'Missing relocated and unwind-checked object')
    frames = library['runtime_functions'] + entry['runtime_functions']

    def code(name, size):
        rva = symbols[name]
        flags = image.virtual_section(rva, size)['flags']
        require(flags & 0x20000000 and not flags & 0x80000000, 'Expected read-only executable code')
        return image.at(rva, size)

    def proc(name, bounds=frames):
        sizes = [end - start for start, end, _ in bounds if start == symbols[name]]
        require(len(sizes) == 1 and 0 < sizes[0] <= 65536, 'Missing or ambiguous unwind record for ' + name)
        return code(name, sizes[0])

    def references(data, name, target, count=1, op=b'\xe8'):
        hits = [i for i in range(len(data) - len(op) - 3) if data.startswith(op, i)
                and data[i+len(op):i+len(op)+4] == relative(symbols[name], i+len(op), symbols[target])]
        require(len(hits) == count, f'Unexpected reference count from {name} to {target} ({len(hits)})')
        return hits

    names = b''.join(struct.pack('<II20H', *row) for row in F.records())
    table = symbols['jsl_names']
    require(not image.virtual_section(table, len(names))['flags'] & 0xa0000000
            and image.at(table, len(names)) == names, 'Expected exact read-only system filenames')
    report = symbols[F.REPORT]
    require(report % 8 == 0 and image.virtual_section(report, 608)['flags'] & 0x80000000
            and image.at(report, 96) == struct.pack('<4I', 0x424c4e4a, 1, 96, 64) + bytes(80)
            and image.initial_zero(report+96, 512), 'Expected fresh library owner')
    adapters = []
    for row in proof['entries']:
        name = 'boom_m' + str(row['method'])
        leaf = name + '_native'
        start = symbols[leaf]
        expected = (b'\x4c\x8d\x05' + relative(start, 3, symbols[F.J.MODULE])
                    + b'\x41\xb9' + struct.pack('<I', row['operation'])
                    + b'\xe9' + relative(start, 14, symbols[F.SERVICE]))
        require(code(leaf, 18) == expected, 'Wrong JNA operation or ABI')
        body = proc(name)
        trace, = references(body, name, f"boom_trace_method{row['method']}", op=b'\x4c\x8d\x05')
        invoke, = references(body, name, leaf)
        require(trace < invoke, 'Missing native frame')
        adapters.append(dict(method=row['method'], operation=row['operation'], leaf=start, invoke=invoke, trace=trace))
    service = proc(F.SERVICE)
    calls = {api: references(service, F.SERVICE, api)[0] for api in
             ('GetSystemDirectoryW', 'LoadLibraryExW', 'GetModuleHandleExW', 'FreeLibrary')}
    require(calls['GetSystemDirectoryW'] < calls['LoadLibraryExW'], 'Missing system directory setup')
    free, = references(proc(F.DRAIN), F.DRAIN, 'FreeLibrary')
    start = 'boom_process_entry'
    main = proc(start)
    drain, = references(main, start, F.DRAIN)
    write, = references(main, start, F.REPORT, op=b'\x48\x8d\x15')
    require(drain < write and main[write+7:write+13] == b'\x41\xb8\x60\x00\x00\x00',
            'Library report must follow the drain')
    writes = [i for i in range(write+13, min(len(main)-4, write+48))
              if main[i:i+5] == b'\xe8' + relative(symbols[start], i+1, symbols['WriteFile'])]
    require(len(writes) == 1, 'Missing report write')
    expected = Counter(r['UID'] for r in proof['callers'] if r['selected'] and r['member']['name'] == 'open')
    require(expected, 'Expected selected Java callers')
    caller_rvas = {symbols[f'boom_m{uid}_body'] for uid in expected}
    pdata, length = image.directories[3]
    require(pdata and length and length % 12 == 0, 'Missing PE exception directory')
    bounds = [r for r in struct.iter_unpack('<III', image.at(pdata, length)) if r[0] in caller_rvas]
    sites = []
    for uid, count in sorted(expected.items()):
        name = f'boom_m{uid}_body'
        offsets = references(proc(name, bounds), name, f"boom_m{proof['observed_method']}", count)
        sites.append(dict(method=uid, offsets=offsets))
    return dict(verified=True, adapters=adapters, system_calls=calls, drain_free=free, drain=drain,
                report=write, selected_call_sites=sites, module_count=len(F.MODULES), native_execution_inferred=False)

"""Verify the selected JNA entry points in a relocated x64 image."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('linked_jna_memory', Path(__file__).with_name('jna-memory-source.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require = F.require


def relative(base, offset, target):
    return struct.pack('<i', target - (base + offset + 4))


def verify(image, symbols, proof, observation, material):
    """Recheck the calling method, three native adapters and the shared owner references."""
    F.validate(proof)
    first = proof['entries'][0]
    caller = proof['callers'][0]
    require(observation['verified'] and observation['caller'] == caller
            and observation['target']['UID'] == first['method']
            and observation['diagnostic'] == first['diagnostic_row'], 'Allocation stop changed')
    require(material['verified'] and material['role'] == 'JNA-Context32-shared-library'
            and material['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
            'Complete relocated assembly library required')
    frames = material['runtime_functions']

    def code(name, size):
        rva = symbols[name]
        flags = image.virtual_section(rva, size)['flags']
        require(flags & 0x20000000 and not flags & 0x80000000, 'Expected read-only executable code')
        return image.at(rva, size)

    def proc(name):
        bounds = [end - start for start, end, _ in frames if start == symbols[name]]
        require(len(bounds) == 1 and 0 < bounds[0] <= 4096, 'Missing or conflicting unwind bounds')
        return code(name, bounds[0])

    def reference(data, start, opcode, target):
        hits = [i for i in range(len(data) - len(opcode) - 3)
                if data.startswith(opcode, i)
                and data[i+len(opcode):i+len(opcode)+4] == relative(start, i+len(opcode), target)]
        require(len(hits) == 1, 'Missing or ambiguous reference to selected symbol')
        return hits[0]

    for name, size in ((F.OWNER, 128), (F.J.MODULE, 48)):
        addr = symbols[name]
        require(addr % 8 == 0 and image.virtual_section(addr, size)['flags'] & 0x80000000
                and image.initial_zero(addr, size), 'Expected initialized writable module and memory owner storage')
    require(abs(symbols[F.OWNER] - symbols[F.J.MODULE]) >=
            (128 if symbols[F.OWNER] < symbols[F.J.MODULE] else 48), 'Overlapping native state')
    code(F.MEMORY, 1)
    service = proc(F.SERVICE)
    owner_ref = reference(service, symbols[F.SERVICE], b'\x48\x8d\x05', symbols[F.OWNER])
    submit = reference(service, symbols[F.SERVICE], b'\xe8', symbols[F.MEMORY])
    require(owner_ref < submit, 'Memory request does not reach the owner')
    adapters = []
    for row in proof['entries']:
        name = 'boom_m' + str(row['method'])
        leaf = name + '_native'
        start = symbols[leaf]
        expected = (b'\x4c\x8d\x05' + relative(start, 3, symbols[F.J.MODULE])
                    + b'\x41\xb9' + struct.pack('<I', row['operation'])
                    + b'\xe9' + relative(start, 14, symbols[F.SERVICE]))
        require(code(leaf, 18) == expected, 'Wrong JNA module, operation or service')
        body = proc(name)
        trace = reference(body, symbols[name], b'\x4c\x8d\x05', symbols[f"boom_trace_method{row['method']}"])
        invoke = reference(body, symbols[name], b'\xe8', start)
        require(trace < invoke, 'Native call precedes the selected frame')
        adapters.append(dict(method=row['method'], operation=row['operation'], leaf=start, invoke=invoke, trace=trace))
    name = f"boom_m{caller['UID']}_body"
    previous = observation['symbols']
    offset = observation['observed_return_RVA'] - previous[name] - 5
    require(0 <= offset < 65536 and observation['rel32'] ==
            (b'\xe8' + relative(previous[name], offset+1, previous[f"boom_m{first['method']}"])).hex(),
            'Expected the actual previously observed direct call')
    require(code(name, offset+5)[offset:] ==
            b'\xe8' + relative(symbols[name], offset+1, symbols[f"boom_m{first['method']}"]),
            'Original allocator call did not reach its new entry')
    return dict(verified=True, caller=caller['UID'], allocation_call_offset=offset, adapters=adapters,
                owner_reference=owner_ref, submit_offset=submit, native_execution_inferred=False)

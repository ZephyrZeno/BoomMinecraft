"""Check the Win64 symbol adapter and the lifetime of its library reference."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('linked_symbol', Path(__file__).with_name('jna-symbol-source.py'))
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)
require = F.require


def verify(image, symbols, proof, owner, entry, methods):
    item = F.validate(proof)
    for record, role in ((owner, 'JNA-Context32-shared-library'), (entry, 'hidden-definition-entry'),
                         (methods, 'original-jna-symbol-cleaner-methods')):
        require(record['verified'] and record['role'] == role
                and record['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized'],
                'Expected the complete relocated object')
    frames = owner['runtime_functions'] + entry['runtime_functions'] + methods['runtime_functions']

    def body(at):
        lengths = [end - start for start, end, _ in frames if start == at]
        require(len(lengths) == 1 and 0 < lengths[0] <= 65536, 'Missing or ambiguous unwind record')
        flags = image.virtual_section(at, lengths[0])['flags']
        require(flags & 0x20000000 and not flags & 0x80000000, 'Expected immutable code')
        return image.at(at, lengths[0])

    def refs(start, code, target, op=b'\xe8'):
        return [i for i in range(len(code) - len(op) - 3) if code.startswith(op, i)
                and start + i + len(op) + 4 + struct.unpack_from('<i', code, i+len(op))[0] == target]

    def ref(start, target, op=b'\xe8'):
        hits = refs(start, body(start), target, op)
        require(len(hits) == 1, 'Expected a unique linked call or data reference')
        return hits[0]

    name = 'boom_m' + str(item['method'])
    wrapper, leaf = symbols[name], symbols[name + '_native']
    service = symbols[F.SERVICE]
    adapter = (b'\x4c\x8d\x05' + struct.pack('<i', symbols[F.J.MODULE] - leaf - 7)
               + b'\x41\xb9' + struct.pack('<I', item['operation'])
               + b'\xe9' + struct.pack('<i', service - leaf - 18))
    require(image.at(leaf, 18) == adapter and image.virtual_section(leaf, 18)['flags'] & 0xa0000000 == 0x20000000,
            'Wrong native adapter')
    trace = ref(wrapper, symbols['boom_trace_method' + str(item['method'])], b'\x4c\x8d\x05')
    invoke = ref(wrapper, leaf)
    require(trace < invoke, 'Missing native frame')
    caller = symbols[f"boom_m{proof['callers'][0]['UID']}_body"]
    direct = ref(caller, wrapper)
    lookup = ref(service, symbols['GetProcAddress'])
    release = ref(service, symbols['WakeAllConditionVariable'])
    require(ref(service, symbols['GetModuleHandleW']) < lookup < release, 'Invalid lookup lifecycle')
    waiters = [start for start, end, _ in owner['runtime_functions']
               if refs(start, image.at(start, end-start), symbols['SleepConditionVariableSRW'])]
    require(len(waiters) == 1, 'Missing close wait')
    close = symbols[F.L.SERVICE]
    wait = ref(close, waiters[0])
    require(wait < ref(close, symbols['FreeLibrary']), 'Unprotected module release')
    report = symbols[F.REPORT]
    require(report % 8 == 0 and image.virtual_section(report, 584)['flags'] & 0x80000000
            and image.at(report, 64) == struct.pack('<4I', 0x4d59534a, 1, 64, 64) + bytes(48)
            and image.initial_zero(report+64, 520), 'Unexpected reader state')
    main = symbols['boom_process_entry']
    off = ref(main, report, b'\x48\x8d\x15')
    code = body(main)
    require(ref(main, symbols[F.L.DRAIN]) < off and code[off+7:off+13] == b'\x41\xb8\x40\x00\x00\x00'
            and len(refs(main+off, code[off:off+48], symbols['WriteFile'])) == 1,
            'Symbol report must follow module cleanup')
    return dict(verified=True, method=item['method'], caller=caller, call=direct, trace=trace, invoke=invoke,
                leaf=leaf, service=service, lookup=lookup, release=release, close_wait=wait, wait_proc=waiters[0],
                report_write=off, native_execution_inferred=False)

"""Bind the VM's thread monitoring queries to the assembly management service."""
import copy
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'thread_management_assembly', Path(__file__).with_name('management-library-assembly.py'))
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)
M = B.M
require = M.require

# The enabled word uses the same bit positions as initOptionalSupportFields.
# It is separate from the immutable capability mask. Neither is a CPU time value.
ENABLED = 'boom_management_thread_enabled'
QUERIES = (
    ('isThreadContentionMonitoringEnabled', 'boom_management_contention_enabled',
     ('threadContentionMonitoringSupport',)),
    ('isThreadCpuTimeEnabled', 'boom_management_cpu_time_enabled',
     ('currentThreadCpuTimeSupport', 'otherThreadCpuTimeSupport')),
    ('isThreadAllocatedMemoryEnabled', 'boom_management_allocated_memory_enabled',
     ('threadAllocatedMemorySupport',)),
)


def operations():
    return [(len(M.ENTRIES) + i, name, handler, sum(1 << M.OPTIONAL.index(s) for s in flags))
            for i, (name, handler, flags) in enumerate(QUERIES)]


def qualify(cls, blob, selection, trace, diagnostics, management):
    """Require original native declarations, support slots and unresolved diagnostic rows."""
    cid = B.checked(management)
    raw = M.original(cls, blob, M.VM)
    owners = [c for c in selection['selected_classes'] if c['class_id'] == cid]
    require(cls['id'] == cid and len(owners) == 1
            and M.field_slots(cls, raw, owners[0]) == management['slots'],
            'Thread query capability owner changed')
    stubs = {m[1]: int(m[2]) for m in M.Z.STUB.finditer(diagnostics)}
    methods = []
    for op, name, handler, mask in operations():
        uid, method = M.next_method(cls, raw, name, '()Z')
        label = f'boom_m{uid}'
        require(method['access'] == 0x101 and raw.code(method) is None
                and str(uid) not in selection['selected_methods'],
                'Expected a public instance native ' + name)
        # Unreferenced declarations have no diagnostic row in a partial image.
        # Keep the ABI slots fixed even when the first operation is absent.
        require((label in selection['unprovided_diagnostic_symbols']) == (label in stubs),
                'Selection and diagnostic bank disagree for ' + name)
        if label not in stubs:
            continue
        require(str(uid) not in selection['selected_runtime_provider_natives'],
                'Native implementation still has a diagnostic entry')
        row = stubs[label]
        require(diagnostics.count(f'boom_diagnostic_row{row} DWORD {row},2,{cid},{uid},0,0\n') == 1
                and trace.count(f'boom_trace_method{uid} DWORD {uid},32\n QWORD OFFSET boom_t{cid}\n'
                                f' DWORD 0,{cid}\n QWORD 0\n') == 1,
                'Wrong thread query diagnostic or trace')
        methods.append(dict(method=uid, class_id=cid, owner=M.VM, loader='bootstrap',
                            source_id=cls['origin']['source_id'], class_sha256=cls['origin']['sha256'],
                            name=name, descriptor='()Z', access=method['access'], diagnostic_row=row,
                            operation=op, handler=handler, mask=mask))
    require(methods, 'No pending thread query declarations')
    return dict(verified=True, methods=methods, management=management, full_game_ready=False)


def checked(proof):
    base = proof['management']
    cid = B.checked(base)
    methods = proof['methods']
    active = {m['operation'] for m in methods}
    require(proof['verified'] and methods and len({m['method'] for m in methods}) == len(methods)
            and not {m['method'] for m in methods} & {m['method'] for m in base['methods']}
            and all(m['class_id'] == cid and m['owner'] == M.VM and m['access'] == 0x101
                    and m['descriptor'] == '()Z' for m in methods)
            and [(m['operation'], m['name'], m['handler'], m['mask']) for m in methods]
            == [op for op in operations() if op[0] in active],
            'Unexpected thread query declaration or operation')
    return cid


def install(selection, diagnostics, proof, source_ref):
    checked(proof)
    removed = {f"boom_m{m['method']}": m['diagnostic_row'] for m in proof['methods']}
    text, inverse = M.Z.retire(diagnostics, list(removed), factories=set(), allowed_missing=set())
    require(M.Z.restore(text, inverse) == diagnostics
            and {s['symbol']: s['row'] for s in inverse['retired']} == removed
            and removed.keys() <= set(selection['unprovided_diagnostic_symbols']),
            'Unexpected retirement of thread query diagnostics')
    current = copy.deepcopy(selection)
    providers = current['selected_runtime_provider_natives']
    for m in proof['methods']:
        uid = str(m['method'])
        require(uid not in providers and uid not in current['selected_methods'],
                'Thread query already has an implementation')
        providers[uid] = dict(m, family='VM_management', qualified_Source=source_ref)
    current['unprovided_diagnostic_symbols'] = sorted(set(current['unprovided_diagnostic_symbols']) - removed.keys())
    delta = M.A.source_difference(selection, current)
    require(not delta['new_method_ids'] and not delta['new_Class_states']
            and delta['source_map_added_counts']['selected_runtime_provider_natives'] == len(removed)
            and set(delta['removed_diagnostic_symbols']) == removed.keys(), 'Unexpected selection change')
    return current, text, inverse, delta


def service(management):
    """Extend the existing checked instance dispatch. The VM starts with monitoring off."""
    original = B.service(management)
    rows = operations()
    table = ' QWORD OFFSET boom_processor_count\n'
    limit = f' cmp edi,{len(M.ENTRIES)-1}\n ja mgv_bad\n'
    state = 'PUBLIC boom_management_epoch\n'
    result = M.replace(original, table, table + ''.join(f' QWORD OFFSET {h}\n' for _, _, h, _ in rows))
    result = M.replace(result, limit, f' cmp edi,{rows[-1][0]}\n ja mgv_bad\n')
    result = M.replace(result, state, f'PUBLIC {ENABLED}\n{ENABLED} DWORD 0\nALIGN 8\n' + state)
    for _, _, handler, mask in rows:
        result += f"""
PUBLIC {handler}
{handler} PROC
 mov eax,DWORD PTR [{ENABLED}]
 and eax,DWORD PTR [boom_management_interface+12]
 test eax,{mask}
 setnz al
 movzx eax,al
 ret
{handler} ENDP
"""
    return result


def provider(text, proof):
    checked(proof)
    base = proof['management']
    return M.replace(text, B.service(base), service(base))


def adapter_unit(proof):
    """Keep the previous seven entries and their stack guards in their original object."""
    cid = checked(proof)
    base = B.native_entries(proof['management'])
    prefix = base[:base.index('EXTERN boom_trace_method')]
    decl, code = [], []
    for m in proof['methods']:
        uid = m['method']
        decl.append(f'EXTERN boom_trace_method{uid}:BYTE\nPUBLIC boom_m{uid}\nPUBLIC boom_m{uid}_native\n')
        code.append(M.R.native_adapter(uid, cid, M.POOL, 'boom_management_service', m['operation']))
    return prefix + ''.join(decl + code) + 'END\n'


def symbols(proof):
    checked(proof)
    names = {M.POOL, ENABLED, 'boom_management_service'}
    names.update(h for _, _, h, _ in operations())
    for method in proof['methods']:
        name = 'boom_m' + str(method['method'])
        names.update((name, name + '_native'))
    return names


def verify(image, addresses, proof):
    """Follow each original native frame through the dispatcher to its status word."""
    require(symbols(proof) <= addresses.keys(), 'Missing thread query symbols')
    table, enabled = addresses[M.POOL], addresses[ENABLED]
    service_rva = addresses['boom_management_service']
    frames = {start: end for start, end, _ in image.frames}

    def code(at, size):
        require(at > 0 and image.virtual_section(at, size)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable code')
        raw = image.at(at, size)
        require(len(raw) == size, 'Truncated thread query')
        return raw

    def target(at, offset):
        return at + offset + 4 + struct.unpack('<i', image.at(at + offset, 4))[0]

    require(enabled > 0 and enabled % 4 == 0 and image.at(enabled, 4) == bytes(4)
            and image.virtual_section(enabled, 4)['flags'] & 0xa0000000 == 0x80000000,
            'Expected an initially disabled VM thread status word')
    require(table > 0 and not image.virtual_section(table, 16 + 8 * (operations()[-1][0] + 1))['flags'] & 0xa0000000
            and struct.unpack('<4I', image.at(table, 16)) == (0x544d474d, 1, 0x20040000, 0),
            'Unexpected management version or unsupported capabilities')
    require(service_rva in frames, 'Missing management service frame')
    dispatcher = code(service_rva, frames[service_rva] - service_rva)
    bound = b'\x83\xff' + bytes([operations()[-1][0]])
    require(dispatcher.count(bound) == 1 and dispatcher.split(bound)[1].startswith((b'\x77', b'\x0f\x87'))
            and dispatcher.count(b'\xff\x54\xf8\x10') == 1, 'Wrong management dispatch limit or table call')
    for op, _, handler, mask in operations():
        at = addresses[handler]
        data = code(at, 24)
        require(struct.unpack('<Q', image.at(table + 16 + 8 * op, 8))[0] == image.base + at
                and data[:2] == b'\x8b\x05' and target(at, 2) == enabled
                and data[6:8] == b'\x23\x05' and target(at, 8) == table + 12
                and data[12:] == b'\xa9' + struct.pack('<I', mask) + bytes.fromhex('0f95c0 0fb6c0 c3'),
                'Wrong thread status handler or capability mask')
    entries = []
    for m in proof['methods']:
        name = f"boom_m{m['method']}"
        entry, native = addresses[name], addresses[name + '_native']
        require(entry in frames, 'Missing original management method frame')
        data = code(entry, frames[entry] - entry)
        hits = [i for i in range(len(data) - 4) if data[i] == 0xe8 and target(entry + i, 1) == native]
        stub = code(native, 18)
        require(len(hits) == 1 and stub[:3] == b'\x4c\x8d\x05' and target(native, 3) == table
                and stub[7:14] == b'\x41\xb9' + struct.pack('<I', m['operation']) + b'\xe9'
                and target(native, 14) == service_rva, 'Wrong thread status adapter')
        entries.append(dict(uid=m['method'], operation=m['operation'], call_RVA=entry + hits[0],
                            adapter_RVA=native, handler_RVA=addresses[m['handler']]))
    return dict(verified=True, entries=entries, enabled_RVA=enabled, execution_inferred=False)

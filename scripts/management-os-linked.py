"""Check the operating system initialization path in a linked Win64 image."""
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'linked_os_initializer', Path(__file__).with_name('management-os-initializer.py'))
OS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(OS)
require, checked = OS.require, OS.checked
X, STATE, SERVICE, CALLBACK = OS.X, OS.STATE, OS.SERVICE, OS.CALLBACK


WIN32 = ('GetCurrentProcess', 'InitializeCriticalSection', 'InitOnceExecuteOnce')


def symbols(proof):
    cid, uid = checked(proof)
    return {STATE, SERVICE, CALLBACK, X.MODULE, 'boom_management_epoch', 'boom_management_interface',
            f'boom_class{cid}', f'boom_m{uid}', f'boom_m{uid}_native', f'boom_trace_method{uid}'}


def verify(image, addresses, proof):
    """Follow the native adapter, initialization callback and imports in the linked PE."""
    require(symbols(proof) | set(WIN32) <= addresses.keys(), 'Missing operating system initializer symbols')
    cid, uid = checked(proof)
    state, module = addresses[STATE], addresses[X.MODULE]
    entry, native = addresses[f'boom_m{uid}'], addresses[f'boom_m{uid}_native']
    service_rva, callback = addresses[SERVICE], addresses[CALLBACK]
    frames = {start: end for start, end, _ in image.frames}

    def code(at, size):
        require(at > 0 and size > 0 and image.virtual_section(at, size)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable code')
        raw = image.at(at, size)
        require(len(raw) == size, 'Truncated operating system initializer')
        return raw

    def target(at):
        return at + 4 + struct.unpack('<i', image.at(at, 4))[0]

    def references(at, expected):
        require(at in frames, 'Missing operating system initializer frame')
        data = code(at, frames[at] - at)
        rows = []
        for opcode, address in expected:
            offsets = [at + i for i in range(len(data) - len(opcode) - 3)
                       if data.startswith(opcode, i) and target(at + i + len(opcode)) == address]
            require(len(offsets) == 1 and (not rows or offsets[0] > rows[-1]),
                    'Wrong target or order in operating system initializer')
            rows.append(offsets[0])
        return rows

    require(state > 0 and state % 8 == 0 and image.at(state, 64) == bytes(64)
            and image.virtual_section(state, 64)['flags'] & 0xa0000000 == 0x80000000,
            'Expected writable cold operating system state')
    require(struct.unpack('<3I', image.at(module, 12)) == (0x444f4d42, 1, 5)
            and struct.unpack('<Q', image.at(module + 48, 8))[0] == image.base + addresses['boom_management_interface'],
            'Wrong management extension module')
    stub = code(native, 18)
    require(stub[:3] == b'\x4c\x8d\x05' and target(native + 3) == module
            and stub[7:14] == b'\x41\xb9\0\0\0\0\xe9' and target(native + 14) == service_rva,
            'Wrong operating system adapter')
    lea = b'\x48\x8d\x0d'
    calls = references(entry, [(lea, addresses[f'boom_class{cid}']),
                               (b'\x4c\x8d\x05', addresses[f'boom_trace_method{uid}']), (b'\xe8', native)])
    once = references(service_rva, [(b'\x48\x8d\x05', module), (lea, state),
                                    (b'\x48\x8d\x15', callback), (b'\xe8', addresses[WIN32[2]])])
    init = references(callback, [(b'\xe8', addresses[WIN32[0]]), (b'\x48\x89\x05', state + 8),
                                 (lea, state + 16), (b'\xe8', addresses[WIN32[1]])])
    return dict(verified=True, uid=uid, call_RVA=calls[-1], native_RVA=native, state_RVA=state,
                run_once_RVA=once[-1], handle_RVA=init[0], critical_section_RVA=init[-1],
                execution_inferred=False)

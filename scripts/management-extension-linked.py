"""Read the Win64 module and validate the original adapter and shutdown references."""
import importlib.util
from pathlib import Path
import struct


spec = importlib.util.spec_from_file_location('extension', Path(__file__).with_name('management-extension.py'))
E = importlib.util.module_from_spec(spec)
spec.loader.exec_module(E)
L, M, checked, require = E.L, E.M, E.checked, E.require
SERVICE, MODULE, POOL, CALLBACK, NATIVE = E.SERVICE, E.MODULE, E.POOL, E.CALLBACK, E.NATIVE


def symbols(proof):
    return L.symbols(proof['management']) | {SERVICE, MODULE, POOL, CALLBACK, NATIVE}


def verify(image, names, proof):
    """Verify the linked route in both directions, including the first shutdown row."""
    management = checked(proof)
    require(symbols(proof) <= names.keys(), 'Missing library symbols')
    base = L.verify(image, names, management)
    module, pool = names[MODULE], names[POOL]
    require(len({module, pool, base['module_RVA'], base['pool_RVA']}) == 4
            and struct.unpack('<4I2Q', image.at(pool, 32)) == (0x42494c4e, 1, 1, 64, image.base + module, 0),
            'Missing independent extension pool')
    row = struct.unpack('<4IQ2I4Q', image.at(module, 64))
    close = struct.unpack('<Q', image.at(base['module_RVA'] + 40, 8))[0]
    require(row == (0x444f4d42, 1, 5, 0, 0, 0, 0, image.base + names[CALLBACK],
                    close, image.base + names[M.POOL], 0), 'Extension module state or callbacks changed')
    frames = {start: end for start, end, _ in image.frames}

    def procedure(start):
        require(start in frames and frames[start] > start
                and image.virtual_section(start, frames[start] - start)['flags'] & 0x20000000,
                'Expected executable Win64 function')
        return image.at(start, frames[start] - start)

    def call(source, target):
        start = names[source]
        data = procedure(start)
        hits = [start + i for i in range(len(data) - 4)
                if data[i] == 232 and L.branch(image, start + i, 232) == names[target]]
        require(len(hits) == 1, 'Expected a unique library call to ' + target)
        return hits[0]

    def address(source, opcode):
        start = names[source]
        data = procedure(start)
        require(data.count(opcode) == 1, 'Ambiguous module address in ' + source)
        i = data.index(opcode) + len(opcode)
        return start + i + 4 + struct.unpack_from('<i', data, i)[0]

    require(names[CALLBACK] != names['boom_management_on_load']
            and names[NATIVE] != names['boom_management_native_library_service'],
            'Module entry aliases the management library')
    procedure(names[CALLBACK])
    procedure(names[NATIVE])
    discovery = names[f"boom_m{management['routes']['findBuiltinLib']}_native"]
    require(L.branch(image, discovery + 13, 233) == names[SERVICE], 'Incorrect builtin discovery target')
    calls = [call('boom_jna_library_service', SERVICE), call(SERVICE, NATIVE),
             call(SERVICE, M.SERVICE), call(M.SERVICE, M.J.SERVICE)]
    shutdown = 'boom_main_jimage_unload_modules'
    table = address(shutdown, b'\x4c\x8d\x25')  # lea r12, mj_module_rows
    require(b'\x83\xff\x05' in procedure(names[shutdown])
            and struct.unpack('<QIIQII', image.at(table, 32)) ==
            (image.base + module, proof['literal'], 5, image.base + base['module_RVA'], management['literal'], 4),
            'Extension must unload before management using the original two names')
    return dict(verified=True, management=base, module_RVA=module, pool_RVA=pool, calls=calls,
                discovery_RVA=discovery, unload_rows_RVA=table, executed=False)

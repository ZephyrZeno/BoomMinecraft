"""Check the Win64 IOUtil call targets, stores, and descriptor registration table."""
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location('nio_io_util', Path(__file__).with_name('nio-io-util.py'))
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)
require = B.require


def symbols(proof):
    rows = B.checked(proof)
    names = {B.POOL, B.REGISTER, B.LIMITS, f"boom_layout{proof['descriptor']['class_id']}",
             f"boom_m{rows[0]['caller']}_body"}
    for row in rows:
        names.update((f"boom_m{row['method']}", f"boom_m{row['method']}_native"))
    names.update(f"boom_s{rows[0]['class_id']}_{i}" for i in (0, 1))
    return names


def verify(image, addresses, proof):
    require(symbols(proof) <= addresses.keys(), 'Missing IOUtil symbols')
    rows, fd = B.checked(proof), proof['descriptor']
    frames = {start: end for start, end, _ in image.frames}

    def target(at):
        return at + 4 + struct.unpack('<i', image.at(at, 4))[0]

    def match(at, goal, opcode=b'\xe8'):
        require(at in frames and image.virtual_section(at, frames[at] - at)['flags'] & 0xa0000000 == 0x20000000,
                'Expected linked IOUtil frame')
        data = image.at(at, frames[at] - at)
        sites = [at + i for i in range(len(data) - len(opcode) - 3)
                 if data.startswith(opcode, i) and target(at + i + len(opcode)) == goal]
        require(len(sites) == 1, 'Missing or ambiguous IOUtil target')
        return sites[0]

    header = struct.unpack('<2I5Q', image.at(addresses[B.POOL], 48))
    require(header[:2] == (0x4f49464e, 1) and header[-2:] == (0, 0), 'Wrong file bootstrap pool')
    pool = struct.unpack('<2I3Q', image.at(header[4] - image.base, 32))
    require(pool[:2] == (0x4644504c, 1) and pool[-2:] == (0, 0), 'Wrong descriptor pool')
    table = struct.unpack('<2IQ6IQ', image.at(pool[2] - image.base, 48))
    fields = [value for field in fd['fields'] for value in (field['offset'], field['width'])]
    require(table == (0x46445442, 1, image.base + addresses[f"boom_layout{fd['class_id']}"], *fields, 0),
            'Different FileDescriptor layout')

    caller = addresses[f"boom_m{rows[0]['caller']}_body"]
    calls, order = [], []
    for i, row in enumerate(rows):
        label = f"boom_m{row['method']}"
        entry, native = addresses[label], addresses[label + '_native']
        code = image.at(native, 18)
        require(code[:3] == b'\x4c\x8d\x05' and target(native + 3) == addresses[B.POOL]
                and code[7:14] == b'\x41\xb9' + struct.pack('<I', row['operation']) + b'\xe9'
                and target(native + 14) == addresses[row['service']], 'Wrong IOUtil adapter')
        call = match(caller, entry)
        order.append(call)
        store = None
        if i:
            cell = addresses[f"boom_s{row['class_id']}_{i - 1}"]
            require(image.virtual_section(cell, 8)['flags'] & 0xa0000000 == 0x80000000
                    and image.initial_zero(cell, 8), 'Expected zero-initialized writable field')
            store = match(caller, cell, b'\x48\x89\x05')
            order.append(store)
        calls.append(dict(uid=row['method'], PC=row['PC'], caller_RVA=call, adapter_RVA=match(entry, native),
                          static_store_RVA=store))
    require(order == sorted(set(order)), 'Changed IOUtil call or static field store order')
    return dict(verified=True, entries=calls, descriptor_fields=fd['fields'], execution_inferred=False)

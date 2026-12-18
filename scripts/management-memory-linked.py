"""Check the linked path from MemoryImpl getters to real Java factories and typed arrays."""
import importlib.util
from pathlib import Path
import struct


_spec = importlib.util.spec_from_file_location(
    'linked_memory_beans', Path(__file__).with_name('management-memory-beans.py'))
B = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(B)
require = B.require
IMPORTS = ('boom_java_property_copy', 'boom_runtime_instanceof', 'boom_typed_multi_new')


def symbols(proof):
    names = {B.M.POOL}
    for m in B.checked(proof):
        names.update((B.KINDS[m['operation']][-1], f"boom_m{m['caller']}_body", f"boom_m{m['method']}",
                      f"boom_m{m['method']}_native", f"boom_m{m['factory']}", f"boom_m{m['factory']}_body",
                      f"boom_m{m['constructor']}", f"boom_t{m['component']}", f"boom_t{m['array']}"))
    return names


def verify(image, addresses, proof):
    require(symbols(proof) | set(IMPORTS) <= addresses.keys(), 'Missing memory management symbols')
    frames = {start: end for start, end, _ in image.frames}

    def code(at, size):
        require(at > 0 and size > 0 and image.virtual_section(at, size)['flags'] & 0xa0000000 == 0x20000000,
                'Expected read-only executable code')
        data = image.at(at, size)
        require(len(data) == size, 'Short memory management instruction stream')
        return data

    def target(at):
        return at + 4 + struct.unpack('<i', image.at(at, 4))[0]

    def match(at, address, opcode=b'\xe8'):
        require(at in frames, 'Missing native or original Java frame')
        data = code(at, frames[at] - at)
        sites = [at + i for i in range(len(data) - len(opcode) - 3)
                 if data.startswith(opcode, i) and target(at + i + len(opcode)) == address]
        require(len(sites) == 1, 'Expected one management reference to RVA ' + str(address))
        return sites[0]

    rows = []
    for m in B.checked(proof):
        op = m['operation']
        entry = addresses[f"boom_m{m['method']}"]
        native = addresses[f"boom_m{m['method']}_native"]
        caller = addresses[f"boom_m{m['caller']}_body"]
        handler = addresses[B.KINDS[op][-1]]
        component = addresses[f"boom_t{m['component']}"]
        array = addresses[f"boom_t{m['array']}"]
        require(struct.unpack('<4IQ', image.at(array, 24)) ==
                (0x54595045, 1, 3, 0, image.base + component), 'Memory array and component differ')
        stub = code(native, 18)
        require(stub[:3] == b'\x4c\x8d\x05' and target(native + 3) == addresses[B.M.POOL]
                and stub[7:14] == b'\x41\xb9' + struct.pack('<I', op) + b'\xe9'
                and target(native + 14) == handler, 'Memory native adapter changed')
        lea = b'\x4c\x8d\x05'
        sites = [match(handler, addresses[IMPORTS[0]]), match(handler, addresses[f"boom_m{m['factory']}"]),
                 match(handler, component, lea), match(handler, addresses[IMPORTS[1]]),
                 match(handler, array, lea), match(handler, addresses[IMPORTS[2]])]
        require(sites == sorted(set(sites)), 'Unexpected memory publication order')
        creation = match(addresses[f"boom_m{m['factory']}_body"], addresses[f"boom_m{m['constructor']}"])
        rows.append(dict(uid=m['method'], caller=m['caller'], factory=m['factory'], constructor=m['constructor'],
                         caller_RVA=match(caller, entry), adapter_RVA=match(entry, native),
                         constructor_call_RVA=creation, service_sites=sites, array=m['array']))
    return dict(verified=True, entries=rows, execution_inferred=False)

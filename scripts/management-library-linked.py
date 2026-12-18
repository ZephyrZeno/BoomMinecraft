"""Cross-check the management library, original native adapters and cleanup in one PE."""
import struct


def require(value, message):
    if not value:
        raise ValueError(message)


def symbols(proof):
    names = {'boom_management_interface', 'boom_management_service', 'boom_management_epoch',
             'boom_management_on_load', 'boom_management_start', 'boom_management_library_pool',
             'boom_management_library_module', 'boom_management_native_library_service',
             'boom_native_library_with_management_service', 'boom_jna_library_service',
             'boom_native_library_with_jimage_service', 'boom_main_jimage_prepare',
             'boom_main_jimage_unload_modules', 'boom_native_library_pins', 'boom_main_jimage_report'}
    names.update(s['symbol'] for s in proof['slots'])
    for uid in [*proof['routes'].values(), *(m['method'] for m in proof['methods'])]:
        names.update((f'boom_m{uid}', f'boom_m{uid}_native'))
    names.update(f"boom_trace_method{m['method']}" for m in proof['methods'])
    return names


def branch(image, address, opcode):
    data = image.at(address, 5)
    require(data[0] == opcode, 'Expected a direct call or jump')
    return address + 5 + struct.unpack_from('<i', data, 1)[0]


def verify(image, names, proof):
    require(proof['verified'] and len(proof['methods']) == 7 and len(proof['slots']) == 8
            and symbols(proof) <= names.keys(), 'Incomplete management symbols')
    module = names['boom_management_library_module']
    pool = names['boom_management_library_pool']
    api = names['boom_management_interface']
    require(struct.unpack('<4I2Q', image.at(pool, 32)) == (0x42494c4e, 1, 1, 64, image.base + module, 0),
            'Wrong management module pool')
    row = struct.unpack('<4IQ2I4Q', image.at(module, 64))
    require(row[:7] == (0x444f4d42, 1, 4, 0, 0, 0, 0)
            and row[7] == image.base + names['boom_management_on_load']
            and row[9:] == (image.base + api, 0), 'Wrong management module or initial state')
    items = struct.unpack('<4I7Q', image.at(api, 72))
    require(items[:4] == (0x544d474d, 1, 0x20040000, 0) and len(set(items[4:])) == 7,
            'Wrong internal management table or optional support')
    require(image.at(names['boom_management_epoch'], 24) == bytes(24), 'Startup clock already published')
    frames = {start: end for start, end, _ in image.frames}
    for ptr in (*row[7:9], *items[4:]):
        rva = ptr - image.base
        require(rva > 0 and image.virtual_section(rva, 1)['flags'] & 0x20000000,
                'Management function outside executable code')

    def calls(source, target):
        start = names[source]
        data = image.at(start, frames[start] - start)
        offsets = [i for i in range(len(data) - 4) if data[i] == 232
                   and branch(image, start + i, 232) == names[target]]
        require(len(offsets) == 1, 'Expected one linked call from ' + source + ' to ' + target)
        return start + offsets[0]

    entries = []
    for op, method in enumerate(proof['methods']):
        uid = method['method']
        label = f'boom_m{uid}'
        native = names[label + '_native']
        data = image.at(native, 13)
        require(method['operation'] == op and data[:3] == bytes.fromhex('4c8d05')
                and native + 7 + struct.unpack_from('<i', data, 3)[0] == api
                and data[7:] == b'\x41\xb9' + struct.pack('<I', op)
                and branch(image, native + 13, 233) == names['boom_management_service'],
                'Wrong management method, slot or tail target')
        call = calls(label, label + '_native')
        entries.append(dict(uid=uid, operation=op, call_RVA=call, adapter_RVA=native))
    start = calls('boom_main_jimage_prepare', 'boom_management_start')
    unload = calls('boom_main_jimage_unload_modules', 'boom_m' + str(proof['routes']['unload']))
    return dict(verified=True, entries=entries, module_RVA=module, pool_RVA=pool,
                version=items[2], start_call=start, unload_call=unload, executed=False)

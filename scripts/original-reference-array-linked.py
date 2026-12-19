"""Check the linked x64 path for a static Java (int) -> T[] factory."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('array_factory_entry', Path(__file__).with_name('original-int-getter-linked.py'))
ENTRY = module_from_spec(_spec)
_spec.loader.exec_module(ENTRY)
STEPS = ENTRY.STEPS
require = STEPS.require


def _allocation(symbols, start, body, spans, uid, array_id, call):
    """Follow the length from argv[0] to the one-dimensional allocation and areturn."""
    _, load, end = spans[0]
    require(body[:load].endswith(bytes.fromhex('488b9424 08010000 8b02 48898424 c0000000 '
                                               'c78424 e8000000 00000000'))
            and body[load:end] == bytes.fromhex('488b8424 c0000000 48898424 c8000000'),
            'Expected a 32-bit length from argument zero')
    _, lo, hi = spans[1]
    pos = lo

    def take(hex_bytes):
        nonlocal pos
        value = bytes.fromhex(hex_bytes)
        require(body.startswith(value, pos), 'Different array allocation instruction at ' + str(pos))
        pos += len(value)

    def relative(op, symbol):
        nonlocal pos
        take(op)
        require(pos + 4 <= len(body)
                and start + pos + 4 + struct.unpack_from('<i', body, pos)[0] == symbols[symbol],
                'Different array allocation target ' + symbol)
        pos += 4

    relative('488b0d', 'boom_heap_ptr')
    take('488d9424 c8000000')
    relative('4c8d05', 'boom_t' + str(array_id))
    take('41b9 01000000 488b442430 4889442420')
    require(start + pos == call['call_RVA'], 'Unexpected allocation call location')
    relative('e8', 'boom_typed_multi_new')
    take('4c8b542430 41833a00 7412 41c74204 01000000 41c74208')
    take(struct.pack('<I', uid).hex())
    take('eb')
    require(pos < len(body), 'Missing exceptional branch')
    failure = pos + 1 + struct.unpack_from('<b', body, pos)[0]
    pos += 1
    take('48898424 c8000000')
    require(pos == hi, 'Unexpected intervening array operations')
    take('c78424 e8000000 04000000')
    result = pos
    take('488b8424 c8000000 eb0c')
    require(pos == failure, 'Exception bypassed array cleanup')
    take('488b4c2430')
    relative('e8', 'boom_exception_materialize')
    take('33c0 48898424 00010000')
    relative('488d0d', 'boom_trace_pool')
    take('488d9424 d0000000 4c8b442430')
    relative('e8', 'boom_trace_leave')
    take('488b8424 00010000 4c8b542430 41ff4a0c')
    return dict(length_RVA=start + load, return_RVA=start + result, failure_RVA=start + failure,
                array_type=array_id, length_bits=32, result_bits=64, dimensions=1)


def verify(image, symbols, materialized, method, assembly, raw, array, component):
    """Bind anewarray's original class constant to the selected array mirror and allocation."""
    uid = method['UID']
    code = bytes.fromhex(method['Code_hex'])
    require(method['access'] & 0x528 == 8 and not method['original_handlers']
            and method['max_stack'] == method['max_locals'] == 1
            and method['emitted_PCs'] == [0, 1, 4] and len(code) == 5
            and code[:2] == b'\x1a\xbd' and code[4] == 0xb0,
            'Expected iload_0, anewarray and areturn in a static factory')
    name = raw.class_name(int.from_bytes(code[2:4], 'big'))
    require(name and not name.startswith('[') and array['kind'] == 3
            and array['name'] == '[L' + name + ';' and method['descriptor'] == '(I)' + array['name']
            and array['parent_component'] == component and array['id'] != component,
            'Wrong original array element or descriptor')
    ENTRY._static_entry(image, symbols, materialized, method)
    call, = STEPS.verify(image, symbols, materialized, method, assembly,
                         [dict(caller=uid, PC=1, end_PC=4, label='boom_typed_multi_new')])
    start = symbols[f'boom_m{uid}_body']
    end, = [hi for lo, hi, _ in materialized['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = STEPS._trace(body, uid, method['emitted_PCs'], assembly)
    checked = _allocation(symbols, start, body, spans, uid, array['id'], call)
    return dict(checked, verified=True, UID=uid, call=call, component=component, execution_inferred=False)

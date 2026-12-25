"""Verify linked (int argument) / (int instance field) expressions returning a Java double."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('ratio_reads', Path(__file__).with_name('original-typed-reads-linked.py'))
READ = module_from_spec(_spec)
_spec.loader.exec_module(READ)
require = READ.require


def _source(method, proof):
    code = bytes.fromhex(method['Code_hex'])
    require(method['descriptor'] == '(I)D' and not method['access'] & 0x528
            and method['max_locals'] == 2 and method['max_stack'] >= 4
            and not method['original_handlers'] and not method['bindings']
            and sha256(code).hexdigest() == method['Code_SHA256'] == proof['code']
            and method['UID'] == proof['UID'] and method['emitted_PCs'] == [0, 1, 2, 3, 6, 7, 8],
            'Different instance method or operand stack')
    require(len(proof['fields']) == 1 and not proof['static'] and not proof['types'],
            'Expected one instance field read')
    field, = proof['fields']
    # iload_1, i2d, aload_0, getfield, i2d, ddiv, dreturn
    require(len(code) == 9 and code[:4] == bytes.fromhex('1b 87 2a b4')
            and code[6:] == bytes.fromhex('87 6f af')
            and int.from_bytes(code[4:6], 'big') == field['constant'] > 0
            and field['caller'] == method['UID'] and field['PC'] == 3 and field['end_PC'] == 6
            and field['opcode'] == 180 and field['field']['descriptor'] == 'I'
            and field['storage_bytes'] == 4 and not field['reference'],
            'Expected signed int conversions and double division by the resolved field')


def _arithmetic(body, spans, throw, marker):
    # In the assembly ABI, a double occupies a single 64-bit operand slot.
    # The first two local slots hold this and the original signed int argument.
    def operand(prefix, slot):
        return bytes.fromhex(prefix) + struct.pack('<I', 192 + 8 * slot)

    def load(slot):
        return operand('488b8424', slot)

    def store(slot):
        return operand('48898424', slot)

    def convert(slot):
        # mov eax, [rsp+...], cvtsi2sd xmm0, eax, movq rax, xmm0
        return operand('8b8424', slot) + bytes.fromhex('f20f2ac0 66480f7ec0') + store(slot)

    def instruction(pc):
        _, lo, hi = spans[pc]
        return body[lo:hi]

    require(instruction(0) == load(1) + store(2) and instruction(2) == load(0) + store(3),
            'Wrong numerator or receiver slot')
    require(instruction(1) == convert(2) and instruction(6) == convert(3),
            'Expected signed 32-bit to double conversions')
    # READ.verify checks the helper, exception edge and load into the same slot.
    require(instruction(3).startswith(operand('488b8c24', 3)),
            'Field read must preserve the numerator')
    division = (operand('f20f108424', 2) + operand('f20f108c24', 3)
                + bytes.fromhex('f20f5ec1 66480f7ec0') + store(2))
    require(instruction(7) == division, 'Wrong double division or operand order')
    # Check the final PC through the jump to the shared return path. The exception
    # handler alone materializes the exception and clears the return register.
    ret = spans[7][2]
    require(0 < ret < throw and body[ret:throw] == marker + load(2) + b'\xeb\x0c'
            and body[throw+10:throw+12] == b'\x33\xc0'
            and body[throw+12:throw+16] == bytes.fromhex('48898424'),
            'Wrong double result or branch around exception handling')


def verify(image, symbols, materialized, method, assembly, proof):
    """Check the original Code, linked field map, arithmetic and normal return in one frame."""
    _source(method, proof)
    reads = READ.verify(image, symbols, materialized, method, assembly, proof)
    start = symbols[f"boom_m{method['UID']}_body"]
    end, = [hi for lo, hi, _ in materialized['runtime_functions'] if lo == start]
    body = image.at(start, end - start)
    spans = READ.STEPS._trace(body, method['UID'], method['emitted_PCs'], assembly)
    # Reuse the same trace slot as the preceding PC, regardless of its displacement width.
    marker = body[spans[6][2]:spans[7][1]-4] + struct.pack('<I', 8)
    _arithmetic(body, spans, reads['throw_RVA'] - start, marker)
    return dict(reads, signed_conversions=[1, 6], double_division=7, double_return=8)

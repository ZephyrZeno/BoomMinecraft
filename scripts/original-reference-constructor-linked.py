"""Check x64 argument flow from a generated reference constructor SAM to its Java entry."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct


_spec = spec_from_file_location('constructor_semantics',
                                Path(__file__).with_name('normal-lambda-reference-constructor-runtime-source.py'))
SOURCE = module_from_spec(_spec)
_spec.loader.exec_module(SOURCE)
require = SOURCE.require


def _marker(method, pc):
    return (b'\xc7\x84\x24\x18\x01\0\0' + struct.pack('<I', pc)
            + b'\xc7\x43\x04' + struct.pack('<I', pc) + b'\xc7\x43\x08' + struct.pack('<I', method))


def _slot(prefix, offset):
    return bytes.fromhex(prefix) + struct.pack('<I', offset)


class _Reader:
    """Read a single unwind interval. All addresses are relative to the image base."""
    def __init__(self, body, start, symbols):
        self.body, self.start, self.symbols = body, start, symbols
        self.at = 0

    def expect(self, data):
        require(self.body.startswith(data, self.at), f'Wrong constructor instruction at offset {self.at}')
        self.at += len(data)

    def relative(self, prefix, symbol):
        address = self.start + self.at
        target = self.symbols.get(symbol)
        require(type(target) is int and target > 0, 'Missing constructor symbol ' + symbol)
        self.expect(bytes.fromhex(prefix))
        displacement = target - (self.start + self.at + 4)
        require(-(1 << 31) <= displacement < (1 << 31), 'Constructor target out of range')
        self.expect(struct.pack('<i', displacement))
        return address

    def branch(self, kind):
        short, near = {'zero': ('74', '0f84'), 'nonzero': ('75', '0f85'), 'jump': ('eb', 'e9')}[kind]
        if self.body.startswith(bytes.fromhex(short), self.at):
            self.at += 1
            width = 1
        else:
            self.expect(bytes.fromhex(near))
            width = 4
        require(self.at + width <= len(self.body), 'Truncated constructor branch')
        delta = int.from_bytes(self.body[self.at:self.at + width], 'little', signed=True)
        self.at += width
        dest = self.at + delta
        require(self.at <= dest < len(self.body), 'Branch outside constructor body')
        return dest

    def guards(self, failures):
        self.expect(bytes.fromhex('833b00'))
        failures.add(self.branch('nonzero'))
        self.expect(bytes.fromhex('48837b1000'))
        failures.add(self.branch('nonzero'))


def _check_body(body, start, symbols, method, target, steps):
    """Follow the emitter's operand cells, outgoing argument area and exceptional exits."""
    r = _Reader(body, start, symbols)
    first = _marker(method, 0)
    require(steps and steps[0][:2] == (0, 187) and body.count(first) == 1, 'Missing or ambiguous allocation')
    r.at = body.index(first)
    failures, invalid, casts = set(), set(), []
    argc = 0
    invoke = None
    result = None
    owner = str(target['class_id'])
    for pc, opcode, operand in steps:
        r.expect(_marker(method, pc))
        if opcode == 187:
            r.relative('488d0d', 'boom_class' + owner)
            r.expect(bytes.fromhex('488bd3'))
            r.relative('e8', 'boom_class_ensure32')
            r.guards(failures)
            r.guards(failures)
            r.relative('488b0d', 'boom_heap_ptr')
            r.relative('488d15', 'boom_layout' + owner)
            r.expect(bytes.fromhex('4c8bc3'))
            r.relative('e8', 'boom_object_new')
            r.guards(failures)
            r.expect(bytes.fromhex('4885c0'))
            failures.add(r.branch('zero'))
            r.guards(failures)
            r.expect(_slot('48898424', 352) + bytes.fromhex('4c8bf0'))
        elif opcode == 89:
            r.expect(_slot('488b8424', 352) + _slot('48898424', 360))
        elif opcode == 25:
            argc += 1
            require(operand == argc <= 15, 'Wrong SAM argument order')
            r.expect(bytes.fromhex('498b4424') + bytes([8 * argc]) + _slot('48898424', 360 + 8 * argc))
        elif opcode == 192:
            cell = 360 + 8 * argc
            r.expect(_slot('488b8424', cell) + bytes.fromhex('4885c0'))
            null = r.branch('zero')
            r.relative('488b0d', 'boom_heap_ptr')
            r.expect(bytes.fromhex('488bd0'))
            r.relative('e8', 'boom_heap_contains')
            r.expect(bytes.fromhex('85c0'))
            invalid.add(r.branch('zero'))
            require(r.at == null, 'Null must skip only the ownership check')
            r.expect(_slot('488b8c24', cell))
            r.relative('488d15', 'boom_runtime_type_map')
            r.relative('4c8d05', 'boom_t' + str(operand))
            r.expect(bytes.fromhex('4c8bcb'))
            call = r.relative('e8', 'boom_runtime_cast')
            r.guards(failures)
            r.guards(failures)
            r.expect(_slot('48898424', cell))
            casts.append(dict(PC=pc, argument=argc, type_id=operand, call_RVA=call))
        elif opcode == 183:
            for i in range(argc + 1):
                out = 64 + 8 * i
                r.expect(_slot('488b8424', 360 + 8 * i))
                if out < 128:
                    r.expect(bytes.fromhex('48894424') + bytes([out]))
                else:
                    r.expect(_slot('48898424', out))
            r.expect(bytes.fromhex('488bcb488d542440'))
            invoke = r.relative('e8', 'boom_m' + str(target['method']))
            r.guards(failures)
            r.guards(failures)
        else:
            require(opcode == 176 and invoke is not None, 'Expected allocated object return')
            r.expect(_slot('488b8424', 352) + _slot('48898424', 320))
            result = r.branch('jump')

    require(result is not None and (not invalid or invalid == {r.at}), 'Invalid heap failure destination')
    r.expect(bytes.fromhex('c70307000000'))
    failures.add(r.branch('jump'))
    r.expect(bytes.fromhex('c70304000000'))
    require(failures == {r.at}, 'Constructor failure exits must clear the result')
    r.expect(_slot('48c78424', 320) + bytes(4))
    require(result == r.at, 'Normal return must skip the failure handlers')
    return dict(verified=True, method=method, arguments=argc, casts=casts, constructor=target['method'],
                constructor_call_RVA=invoke, failure_RVA=start + r.at - 12, execution_inferred=False)


def verify(image, symbols, record, blob, bindings):
    """Use the actual generated Class and its source-resolved type bindings."""
    plan = record['contract']
    SOURCE.semantics(blob, plan, record)
    raw = SOURCE.C.I.Source(blob)
    method = record['methods'][2]['id']
    target = plan['implementation_member']
    require(bindings.get(target['owner']) == target['class_id'], 'Different constructor class')
    steps = []
    for op in SOURCE.C.I.stream(raw.code(raw.methods[2])['bytes']):
        opcode = op['opcode']
        operand = None
        if opcode == 192:
            name = raw.class_name(op['operand']['Constant'])
            operand = bindings.get(name)
            require(type(operand) is int and operand >= 0, 'Unresolved constructor cast type')
        elif opcode == 25:
            operand = op['operand']['Local']
        steps.append((op['pc'], opcode, operand))
    start = symbols[f'boom_m{method}_body']
    frames = [end for begin, end, _ in image.frames if begin == start and end > begin]
    require(len(frames) == 1 and image.virtual_section(start, frames[0] - start)['flags'] & 0xa0000000 == 0x20000000,
            'Expected one read-only executable constructor callback frame')
    return _check_body(image.at(start, frames[0] - start), start, symbols, method, target, steps)
